//! Bounded in-memory per-terminal output ring for incremental `terminal.read --since`.
//!
//! Tracks stripped UTF-8 text per terminal with a monotonic cursor (`<epoch>.<gen>:<offset>`).
//! Enforces both per-terminal and global byte caps and bumps the cursor generation on holder
//! handover/adoption or program restart so callers never silently miss an offset discontinuity.

use std::collections::{HashMap, VecDeque};

/// Maximum retained UTF-8 output bytes per terminal.
pub const PER_TERMINAL_MAX_BYTES: usize = 512 * 1024;
/// Maximum retained UTF-8 output bytes across all terminals in this core.
pub const GLOBAL_MAX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinceRead {
    pub text: String,
    pub cursor: String,
    /// True when the requested cursor fell behind the retained window or crossed a discontinuity.
    pub truncated: bool,
    /// True specifically when the cursor epoch/generation changed or offset exceeded current end.
    pub discontinuous: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnsiState {
    Normal,
    Esc,
    Csi,
    Osc,
    OscEsc,
}

struct TerminalRing {
    generation: u64,
    base_offset: u64,
    end_offset: u64,
    buf: VecDeque<u8>,
    held: Vec<u8>,
    ansi: AnsiState,
    ansi_len: usize,
    last_touch: u64,
}

impl TerminalRing {
    fn new(generation: u64, base_offset: u64, touch: u64) -> Self {
        Self {
            generation,
            base_offset,
            end_offset: base_offset,
            buf: VecDeque::new(),
            held: Vec::new(),
            ansi: AnsiState::Normal,
            ansi_len: 0,
            last_touch: touch,
        }
    }

    /// Strips escape sequences incrementally across arbitrary chunk boundaries and keeps UTF-8 whole.
    fn decode_chunk(&mut self, raw: &[u8]) -> String {
        self.held.extend_from_slice(raw);
        let open = |at: usize| {
            std::str::from_utf8(&self.held[at..])
                .is_err_and(|e| e.valid_up_to() == 0 && e.error_len().is_none())
        };
        let at = (self.held.len().saturating_sub(3)..self.held.len())
            .find(|at| open(*at))
            .unwrap_or(self.held.len());
        let rest = self.held.split_off(at);
        let text = String::from_utf8_lossy(&self.held).into_owned();
        self.held = rest;

        let mut out = String::with_capacity(text.len());
        const MAX_ESC_CHARS: usize = 256;
        for c in text.chars() {
            match self.ansi {
                AnsiState::Normal => {
                    if c == '\x1b' {
                        self.ansi = AnsiState::Esc;
                        self.ansi_len = 0;
                    } else if !c.is_control() || c == '\n' {
                        out.push(c);
                    }
                }
                AnsiState::Esc => {
                    self.ansi = match c {
                        '[' => AnsiState::Csi,
                        ']' | 'P' | '_' => AnsiState::Osc,
                        _ => AnsiState::Normal,
                    };
                    self.ansi_len = 0;
                }
                AnsiState::Csi => {
                    self.ansi_len += 1;
                    if ('@'..='~').contains(&c) || self.ansi_len >= MAX_ESC_CHARS {
                        self.ansi = AnsiState::Normal;
                        self.ansi_len = 0;
                    }
                }
                AnsiState::Osc => {
                    if c == '\x07' {
                        self.ansi = AnsiState::Normal;
                        self.ansi_len = 0;
                    } else if c == '\x1b' {
                        self.ansi = AnsiState::OscEsc;
                    }
                }
                AnsiState::OscEsc => {
                    if c == '\\' {
                        self.ansi = AnsiState::Normal;
                        self.ansi_len = 0;
                    } else if c == '\x1b' {
                        self.ansi = AnsiState::OscEsc;
                    } else {
                        self.ansi = AnsiState::Osc;
                    }
                }
            }
        }
        out
    }

    /// Drops at least `need` bytes from the front, stopping on a valid UTF-8 boundary,
    /// and shrinks backing storage when largely empty so global LRU caps free heap memory.
    fn evict_front(&mut self, need: usize) -> usize {
        if need == 0 || self.buf.is_empty() {
            return 0;
        }
        let mut drop_n = need.min(self.buf.len());
        // Advance past UTF-8 continuation bytes (10xxxxxx) so the buffer always starts on a char boundary.
        while drop_n < self.buf.len() && (self.buf[drop_n] & 0b1100_0000) == 0b1000_0000 {
            drop_n += 1;
        }
        self.buf.drain(..drop_n);
        if self.buf.is_empty() {
            self.buf = VecDeque::new();
        } else {
            let target = self.buf.len().saturating_mul(2).max(4096);
            if self.buf.capacity() > target.saturating_mul(2) {
                self.buf.shrink_to(target);
            }
        }
        self.base_offset = self.base_offset.saturating_add(drop_n as u64);
        drop_n
    }

    fn slice_from(&self, offset: u64) -> String {
        let rel = offset.saturating_sub(self.base_offset) as usize;
        if rel >= self.buf.len() {
            return String::new();
        }
        let (front, back) = self.buf.as_slices();
        let mut out = Vec::with_capacity(self.buf.len() - rel);
        if rel < front.len() {
            out.extend_from_slice(&front[rel..]);
            out.extend_from_slice(back);
        } else {
            out.extend_from_slice(&back[rel - front.len()..]);
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

pub struct OutputRing {
    epoch: String,
    next_gen: u64,
    touch_seq: u64,
    total_bytes: usize,
    per_terminal_max: usize,
    global_max: usize,
    rings: HashMap<u32, TerminalRing>,
}

impl Default for OutputRing {
    fn default() -> Self {
        Self::with_limits(PER_TERMINAL_MAX_BYTES, GLOBAL_MAX_BYTES)
    }
}

impl OutputRing {
    pub fn with_limits(per_terminal_max: usize, global_max: usize) -> Self {
        let hex = crate::platform::random_hex();
        let epoch = hex[..hex.len().min(8)].to_string();
        Self {
            epoch,
            next_gen: 1,
            touch_seq: 0,
            total_bytes: 0,
            per_terminal_max: per_terminal_max.max(64),
            global_max: global_max.max(64),
            rings: HashMap::new(),
        }
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.saturating_add(1).max(1);
        g
    }

    fn bump_touch(&mut self) -> u64 {
        self.touch_seq = self.touch_seq.saturating_add(1);
        self.touch_seq
    }

    fn ensure(&mut self, id: u32) -> &mut TerminalRing {
        if !self.rings.contains_key(&id) {
            let generation = self.alloc_gen();
            let touch = self.bump_touch();
            self.rings.insert(id, TerminalRing::new(generation, 0, touch));
        }
        self.rings.get_mut(&id).expect("inserted")
    }

    /// Returns the terminal's current cursor, initializing its ring at offset 0 if needed.
    pub fn cursor(&mut self, id: u32) -> String {
        let touch = self.bump_touch();
        let ring = self.ensure(id);
        ring.last_touch = touch;
        let (generation, end) = (ring.generation, ring.end_offset);
        format!("{}.{}:{}", self.epoch, generation, end)
    }

    /// Appends live non-stitching output bytes (escape sequences stripped, UTF-8 boundary safe).
    pub fn push(&mut self, id: u32, raw_bytes: &[u8]) {
        if raw_bytes.is_empty() {
            return;
        }
        let touch = self.bump_touch();
        let per_max = self.per_terminal_max;
        let (added, evicted_local) = {
            let ring = self.ensure(id);
            ring.last_touch = touch;
            let text = ring.decode_chunk(raw_bytes);
            if text.is_empty() {
                return;
            }
            let bytes = text.as_bytes();
            ring.buf.extend(bytes);
            ring.end_offset = ring.end_offset.saturating_add(bytes.len() as u64);
            let evicted = if ring.buf.len() > per_max {
                ring.evict_front(ring.buf.len() - per_max)
            } else {
                0
            };
            (bytes.len(), evicted)
        };
        self.total_bytes = self.total_bytes.saturating_add(added).saturating_sub(evicted_local);
        self.enforce_global_cap(id);
    }

    /// Adopts a terminal's tail after holder handover/restart. Always advances the cursor
    /// generation so pre-handover cursors are reported as discontinuous/truncated.
    pub fn adopt_tail(&mut self, id: u32, raw_offset: u64, tail: &[u8]) {
        self.remove(id);
        let generation = self.alloc_gen();
        let touch = self.bump_touch();
        let mut ring = TerminalRing::new(generation, raw_offset, touch);
        if !tail.is_empty() {
            let text = ring.decode_chunk(tail);
            let bytes = text.as_bytes();
            ring.buf.extend(bytes);
            ring.end_offset = ring.end_offset.saturating_add(bytes.len() as u64);
            if ring.buf.len() > self.per_terminal_max {
                ring.evict_front(ring.buf.len() - self.per_terminal_max);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(ring.buf.len());
        self.rings.insert(id, ring);
        self.enforce_global_cap(id);
    }

    /// Bumps the cursor generation when a kept terminal starts a fresh replacement program.
    pub fn reset_program(&mut self, id: u32) {
        self.adopt_tail(id, 0, &[]);
    }

    /// Releases all retained bytes for a removed terminal.
    pub fn remove(&mut self, id: u32) {
        if let Some(old) = self.rings.remove(&id) {
            self.total_bytes = self.total_bytes.saturating_sub(old.buf.len());
        }
    }

    #[cfg(test)]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn enforce_global_cap(&mut self, active_id: u32) {
        while self.total_bytes > self.global_max {
            let excess = self.total_bytes - self.global_max;
            // Evict from the least-recently-touched other terminal first, then active_id if needed.
            let victim = self
                .rings
                .iter()
                .filter(|&(&tid, r)| tid != active_id && !r.buf.is_empty())
                .min_by_key(|(_, r)| r.last_touch)
                .map(|(&tid, _)| tid)
                .or_else(|| self.rings.get(&active_id).filter(|r| !r.buf.is_empty()).map(|_| active_id));
            let Some(victim_id) = victim else { break };
            let Some(ring) = self.rings.get_mut(&victim_id) else { break };
            let drop_n = ring.evict_front(excess.min(ring.buf.len()));
            if drop_n == 0 {
                break;
            }
            self.total_bytes = self.total_bytes.saturating_sub(drop_n);
        }
    }

    /// Parses `<epoch>.<gen>:<offset>` strictly.
    pub fn parse_cursor(raw: &str) -> Result<(&str, u64, u64), String> {
        let Some((head, off_str)) = raw.split_once(':') else {
            return Err(format!("invalid cursor {raw:?}: expected <epoch>.<gen>:<offset>"));
        };
        let Some((epoch, gen_str)) = head.split_once('.') else {
            return Err(format!("invalid cursor {raw:?}: expected <epoch>.<gen>:<offset>"));
        };
        if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid cursor {raw:?}: bad epoch"));
        }
        let generation = gen_str
            .parse::<u64>()
            .map_err(|_| format!("invalid cursor {raw:?}: bad generation"))?;
        let offset = off_str
            .parse::<u64>()
            .map_err(|_| format!("invalid cursor {raw:?}: bad offset"))?;
        Ok((epoch, generation, offset))
    }

    /// Reads output appended since `raw_cursor`, returning the updated cursor and truncation flags.
    pub fn read_since(&mut self, id: u32, raw_cursor: &str) -> Result<SinceRead, String> {
        let (epoch, generation, offset) = Self::parse_cursor(raw_cursor)?;
        let touch = self.bump_touch();
        let own_epoch = self.epoch.clone();
        let epoch_matches = epoch == own_epoch;
        let ring = self.ensure(id);
        ring.last_touch = touch;
        let current = format!("{own_epoch}.{}:{}", ring.generation, ring.end_offset);
        if epoch_matches
            && generation == ring.generation
            && offset >= ring.base_offset
            && offset <= ring.end_offset
        {
            return Ok(SinceRead {
                text: ring.slice_from(offset),
                cursor: current,
                truncated: false,
                discontinuous: false,
            });
        }
        let discontinuous = !epoch_matches || generation != ring.generation || offset > ring.end_offset;
        Ok(SinceRead {
            text: ring.slice_from(ring.base_offset),
            cursor: current,
            truncated: true,
            discontinuous,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_read_tracks_utf8_and_strips_ansi() {
        let mut store = OutputRing::with_limits(1024, 4096);
        let c0 = store.cursor(1);
        store.push(1, b"\x1b[32mhello ");
        store.push(1, "한글".as_bytes());
        store.push(1, b"\x1b[0m\n");
        let r1 = store.read_since(1, &c0).unwrap();
        assert_eq!(r1.text, "hello 한글\n");
        assert!(!r1.truncated);
        assert!(!r1.discontinuous);

        let r2 = store.read_since(1, &r1.cursor).unwrap();
        assert_eq!(r2.text, "");
        assert!(!r2.truncated);

        store.push(1, b"second line\n");
        let r3 = store.read_since(1, &r2.cursor).unwrap();
        assert_eq!(r3.text, "second line\n");
        assert!(!r3.truncated);
    }

    #[test]
    fn adopt_tail_bumps_generation_and_flags_discontinuity() {
        let mut store = OutputRing::with_limits(1024, 4096);
        let c0 = store.cursor(7);
        store.push(7, b"before handover\n");
        let r1 = store.read_since(7, &c0).unwrap();
        assert!(!r1.truncated);

        store.adopt_tail(7, 4096, b"after handover\n");
        let r2 = store.read_since(7, &r1.cursor).unwrap();
        assert!(r2.truncated);
        assert!(r2.discontinuous);
        assert_eq!(r2.text, "after handover\n");

        // Subsequent read with the new cursor is continuous again.
        store.push(7, b"more\n");
        let r3 = store.read_since(7, &r2.cursor).unwrap();
        assert!(!r3.truncated);
        assert!(!r3.discontinuous);
        assert_eq!(r3.text, "more\n");
    }

    #[test]
    fn global_memory_cap_evicts_lru_and_preserves_utf8_boundaries() {
        let mut store = OutputRing::with_limits(128, 160);
        let c1 = store.cursor(1);
        store.push(1, &"가".repeat(40).into_bytes()); // 120 bytes
        store.push(2, &"나".repeat(40).into_bytes()); // 120 bytes -> global cap 160 evicts from 1
        assert!(store.total_bytes() <= 160, "total={}", store.total_bytes());

        let r1 = store.read_since(1, &c1).unwrap();
        assert!(r1.truncated);
        assert!(!r1.discontinuous, "eviction within same generation is truncation, not generation jump");
        assert!(!r1.text.contains('\u{FFFD}'), "UTF-8 boundary must stay valid");
    }

    #[test]
    fn rejects_malformed_cursor() {
        let mut store = OutputRing::default();
        assert!(store.read_since(1, "not-a-cursor").is_err());
        assert!(store.read_since(1, "bad!epoch.1:0").is_err());
    }

    #[test]
    fn split_ansi_sequences_across_chunks_never_leak_and_eviction_releases_capacity() {
        let mut store = OutputRing::with_limits(512 * 1024, 512 * 1024);
        let c0 = store.cursor(1);
        store.push(1, b"pre\x1b");
        store.push(1, b"[38;5;196");
        store.push(1, b"mMID\x1b]2;ti");
        store.push(1, b"tle\x1b");
        store.push(1, b"\\post");
        // Long OSC (>256 chars, e.g. OSC 52 clipboard or OSC 8 hyperlink) must stay stripped until BEL/ST.
        store.push(1, b"\x1b]52;c;");
        store.push(1, &vec![b'A'; 512]);
        store.push(1, b"\x07end\n");
        let r = store.read_since(1, &c0).unwrap();
        assert_eq!(r.text, "preMIDpostend\n");

        // Grow terminal 1 to ~64KiB, then evict it completely via terminal 2 under a 64KiB global cap.
        let mut cap_store = OutputRing::with_limits(64 * 1024, 64 * 1024);
        cap_store.push(1, &vec![b'a'; 64 * 1024]);
        let before_cap = cap_store.rings[&1].buf.capacity();
        assert!(before_cap >= 64 * 1024);
        cap_store.push(2, &vec![b'b'; 64 * 1024]);
        assert_eq!(cap_store.rings[&1].buf.len(), 0);
        assert_eq!(cap_store.rings[&1].buf.capacity(), 0, "evicted empty ring must release heap capacity");
    }

    #[test]
    fn committed_openrpc_schema_matches_code() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/hc.openrpc.json");
        let generated = serde_json::to_string_pretty(&crate::api::openrpc()).unwrap() + "\n";
        if std::env::var_os("HC_UPDATE_SCHEMA").is_some() {
            std::fs::write(&path, &generated).unwrap();
        }
        let on_disk = std::fs::read_to_string(&path).expect("schema/hc.openrpc.json");
        assert_eq!(on_disk.replace("\r\n", "\n"), generated, "schema/hc.openrpc.json is out of sync with code");
    }
}
