//! `wait`: until a terminal is not working, driven by its events so even a
//! quick flicker counts. Already not working: it returns at once.

use crate::events::{Filter, Sink};
use crate::runtime::{Core, State};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Output kept for `output` matching.
const SEEN_MAX: usize = 64 * 1024;

impl State {
    pub(crate) fn take_message(&mut self, waiter: u32) -> Option<Option<String>> {
        self.messages.remove(&waiter).map(|from| from.map(|address| crate::remote::display_address(self, &address)))
    }
}

pub struct WaitSpec {
    /// Ends when output produced after the wait started contains this; then
    /// only blocked, error or exit end it otherwise.
    pub output: Option<String>,
    /// Ends when the terminal produces no non-stitching output for this long.
    pub quiet: Option<Duration>,
    /// Ignore status changes and wait until the terminal exits or is lost.
    pub exit: bool,
    pub timeout: Duration,
    /// End at once if this turn already ended (a wait right after a send).
    pub after_turn: Option<u64>,
}

#[derive(Serialize, Deserialize, JsonSchema, Debug)]
pub struct WaitResult {
    pub terminal: String,
    /// False on timeout: a check-in, the terminal is still running.
    pub ended: bool,
    /// status, exit (including program loss in a kept terminal), output, timeout,
    /// or not_started (after a send: it did not start working; a plain wait
    /// still follows that send's turn); with
    /// `children`: children; message (someone messaged the waiter, any
    /// wait); for each child in `children`: status, exit, or running (still
    /// working).
    pub reason: String,
    /// The exact word the program reported (current word on timeout or output).
    pub status: Option<String>,
    pub turn: u64,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// With `children`: one result per child it reports on.
    pub children: Vec<WaitResult>,
    /// With a message: the sender's address (the text is already in your input);
    /// null when a person sent it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// True when a `quiet` wait ended because output stayed silent for the requested duration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet: Option<bool>,
}

/// Whether a status change from `prev` to `new` ends the wait.
fn ends(prev: Option<&str>, new: Option<&str>) -> bool {
    new != Some("working") && (prev == Some("working") || new != prev)
}

/// Blocked or errored: no output is coming, the caller has to look.
fn stuck(word: Option<&str>) -> bool {
    matches!(word, Some("blocked" | "error"))
}

/// The text of a chunk of output after what the last one `held`: a character
/// cut at the chunk's end waits there for the rest instead of becoming U+FFFD.
pub(crate) fn text_of(held: &mut Vec<u8>, bytes: &[u8]) -> String {
    held.extend_from_slice(bytes);
    // Only a start that more bytes could still make valid; anything else is U+FFFD now.
    let open =
        |at: usize| std::str::from_utf8(&held[at..]).is_err_and(|e| e.valid_up_to() == 0 && e.error_len().is_none());
    let at = (held.len().saturating_sub(3)..held.len()).find(|at| open(*at)).unwrap_or(held.len());
    let rest = held.split_off(at);
    let text = strip(held);
    *held = rest;
    text
}

/// Output without escape sequences, for matching what a person would read.
fn strip(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            if !c.is_control() || c == '\n' {
                out.push(c);
            }
            continue;
        }
        match chars.next() {
            Some('[') => while chars.next().is_some_and(|c| !('@'..='~').contains(&c)) {},
            Some(']') | Some('P') | Some('_') => {
                while let Some(c) = chars.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// A wait's subscription and output watch, gone with it however it returns.
struct Registered<'a> {
    core: &'a Core,
    id: u32,
    events: tokio::sync::mpsc::UnboundedSender<serde_json::Value>,
    output: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        let mut st = self.core.lock();
        self.core.unsubscribe_waiter(&mut st, &self.events);
        if let Some(watchers) = st.output_watch.get_mut(&self.id) {
            watchers.retain(|w| !w.same_channel(&self.output));
            if watchers.is_empty() {
                st.output_watch.remove(&self.id);
            }
        }
    }
}

impl Core {
    /// A wait's answer from the terminal's current facts; `word` overrides its status.
    pub fn wait_result(&self, id: u32, ended: bool, reason: &str, word: Option<Option<String>>) -> WaitResult {
        let st = self.lock();
        let t = st.reg.terminals.get(&id);
        WaitResult {
            terminal: crate::terminals::address(id),
            ended,
            reason: reason.into(),
            status: word.unwrap_or_else(|| t.and_then(|t| crate::status::state(t).map(String::from))),
            turn: t.map_or(0, |t| t.turn),
            exit_code: t.and_then(|t| t.exit_code),
            signal: t.and_then(|t| t.signal),
            children: Vec::new(),
            from: None,
            quiet: None,
        }
    }

    /// A message typed into `waiter` while it works ends the wait too: it
    /// sits in the waiter's queue until this returns.
    pub async fn wait(&self, id: u32, spec: WaitSpec, waiter: Option<u32>) -> WaitResult {
        let (tx, mut events) = tokio::sync::mpsc::unbounded_channel();
        let (out_tx, mut output) = tokio::sync::mpsc::unbounded_channel();
        let watch_output = spec.output.is_some() || spec.quiet.is_some();
        let start = {
            let mut st = self.lock();
            self.subscribe(
                &mut st,
                Filter { terminal: Some(crate::terminals::address(id)), ..Default::default() },
                Sink::Waiter(tx.clone()),
            );
            if watch_output {
                st.output_watch.entry(id).or_default().push(out_tx.clone());
            }
            st.reg.terminals.get(&id).cloned()
        };
        let _registered = Registered { core: self, id, events: tx, output: out_tx };
        let result =
            |ended: bool, reason: &str, word: Option<Option<String>>| self.wait_result(id, ended, reason, word);
        let Some(start) = start.filter(|t| t.is_live() && !t.program_lost()) else {
            return result(true, "exit", None);
        };
        if !spec.exit {
            if spec.after_turn.is_some_and(|k| start.turn > k) {
                return result(true, "status", None);
            }
            // Already not working: that is the answer. A program that never reported
            // is working until it exits. Not after a send whose turn hasn't started:
            // idle then is the old turn's word.
            let now = crate::status::state(&start);
            let pending = spec.after_turn.is_some() && !stuck(now);
            let already = if watch_output {
                stuck(now)
            } else {
                start.reported && !pending && ends(Some("working"), now)
            };
            if already {
                return result(true, "status", None);
            }
        }
        let started_at = tokio::time::Instant::now();
        let deadline = started_at + spec.timeout;
        let mut quiet_deadline = spec.quiet.map(|q| started_at + q);
        let mut prev = crate::status::state(&start).map(String::from);
        let mut seen = String::new();
        let mut held = Vec::new();
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(from) = waiter.and_then(|w| self.lock().take_message(w)) {
                return WaitResult { from, ..result(false, "message", None) };
            }
            let quiet_fires = quiet_deadline.is_some_and(|q| q <= deadline);
            let quiet_at = quiet_deadline.unwrap_or(deadline);
            tokio::select! {
                _ = changed, if waiter.is_some() => {}
                event = events.recv() => {
                    let Some(event) = event else { return result(true, "exit", None) };
                    match event["type"].as_str() {
                        Some("status") => {
                            let new = crate::status::event_state(&event["data"]).map(String::from);
                            if !spec.exit {
                                let stop = if watch_output {
                                    stuck(new.as_deref())
                                } else {
                                    ends(prev.as_deref(), new.as_deref())
                                };
                                // A finish clears the status just before it says how the program
                                // ended: that is an exit, and its finished or lost event follows.
                                let gone = || !self.lock().reg.terminals.get(&id).is_some_and(|t| t.is_live() && !t.program_lost());
                                if stop && !(new.is_none() && gone()) {
                                    return result(true, "status", Some(new));
                                }
                            }
                            prev = new;
                        }
                        Some("finished") | Some("lost") | Some("removed") => {
                            // With --rm the record may already be gone: the event says how it ended.
                            let mut r = result(true, "exit", Some(None));
                            let data = &event["data"];
                            r.exit_code = r.exit_code.or(data["exit_code"].as_i64().map(|c| c as i32));
                            r.signal = r.signal.or(data["signal"].as_i64().map(|s| s as i32));
                            r.turn = r.turn.max(start.turn);
                            return r;
                        }
                        _ => {}
                    }
                }
                Some(bytes) = output.recv(), if watch_output => {
                    if !bytes.is_empty()
                        && let Some(q) = spec.quiet
                    {
                        quiet_deadline = Some(tokio::time::Instant::now() + q);
                    }
                    if spec.output.is_some() {
                        seen.push_str(&text_of(&mut held, &bytes));
                        if spec.output.as_deref().is_some_and(|needle| seen.contains(needle)) {
                            return result(true, "output", None);
                        }
                        if seen.len() > SEEN_MAX {
                            let cut = seen.len() - SEEN_MAX / 2;
                            let cut = (cut..seen.len()).find(|i| seen.is_char_boundary(*i)).unwrap_or(0);
                            seen.drain(..cut);
                        }
                    }
                }
                _ = tokio::time::sleep_until(quiet_at), if quiet_fires => {
                    return WaitResult { quiet: Some(true), ..result(true, "output", None) };
                }
                _ = tokio::time::sleep_until(deadline) => return result(false, "timeout", None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_ends_a_wait() {
        assert!(ends(Some("working"), Some("done")));
        assert!(ends(Some("working"), Some("blocked")));
        assert!(ends(Some("working"), Some("idle")));
        assert!(ends(Some("working"), Some("error")));
        assert!(ends(Some("working"), None), "cleared counts as not working");
        assert!(!ends(Some("idle"), Some("idle")), "a repeated word is no change");
        assert!(!ends(Some("idle"), Some("working")));
        assert!(ends(Some("idle"), Some("done")));
    }

    #[test]
    fn output_is_matched_without_escape_sequences() {
        assert_eq!(strip(b"\x1b[31mRE\x1b[0mADY\x1b]2;t\x07!\r\n"), "READY!\n");
    }

    #[test]
    fn a_character_cut_between_chunks_is_matched_whole() {
        let out = "é 준비 ✓ 완료 🚀\n".as_bytes();
        for cut in 0..=out.len() {
            let mut held = Vec::new();
            let text = text_of(&mut held, &out[..cut]) + &text_of(&mut held, &out[cut..]);
            assert_eq!(text, "é 준비 ✓ 완료 🚀\n", "cut at byte {cut}");
            assert!(held.is_empty());
        }
        let mut held = Vec::new();
        let text: String = out.iter().map(|b| text_of(&mut held, &[*b])).collect();
        assert_eq!(text, "é 준비 ✓ 완료 🚀\n", "one byte at a time");
        for bad in [&b"a\xc0"[..], b"a\xe0\x80", b"a\xf4\x90"] {
            assert_eq!(text_of(&mut held, bad), String::from_utf8_lossy(bad), "{bad:?} can never become a character");
            assert!(held.is_empty());
        }
    }

    fn test_core() -> (std::sync::Arc<Core>, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!("hc-wait-{}", crate::platform::random_hex()));
        let paths = crate::paths::Paths {
            state: root.join("state"),
            config: root.join("config.toml"),
            socket: root.join("run/core.sock"),
            holder_socket: root.join("run/core.holder.sock"),
        };
        paths.create_dirs().unwrap();
        let core = Core::start(paths, crate::api::CoreInfo { id: "test".into(), name: "test".into() }).unwrap();
        (core, root)
    }

    #[tokio::test]
    async fn wait_quiet_resets_on_output_ignores_stitching_and_honors_timeout() {
        let (core, root) = test_core();
        let id = {
            let mut st = core.lock();
            let id = st
                .reg
                .create(crate::terminals::NewTerminal { argv: vec!["sh".into()], ..Default::default() }, 0)
                .unwrap();
            st.screens.insert(id, ghostty_vt::Terminal::new(80, 24, 65536));
            id
        };

        // Stitching output must not reset quiet or pollute output_ring.
        {
            let mut st = core.lock();
            st.stitching.insert(id);
            core.output(&mut st, id, b"stitch-frame\n");
            st.stitching.remove(&id);
        }
        let cursor0 = core.lock().output_ring.cursor(id);
        assert_eq!(core.lock().output_ring.read_since(id, &cursor0).unwrap().text, "");

        // Quiet wait resets when real output arrives, then succeeds once quiet window passes.
        let core_bg = core.clone();
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let mut st = core_bg.lock();
            core_bg.output(&mut st, id, b"hello\n");
        });
        let started = tokio::time::Instant::now();
        let res = core
            .wait(
                id,
                WaitSpec {
                    output: None,
                    quiet: Some(Duration::from_millis(80)),
                    exit: false,
                    timeout: Duration::from_secs(2),
                    after_turn: None,
                },
                None,
            )
            .await;
        feeder.await.unwrap();
        assert!(res.ended);
        assert_eq!(res.reason, "output");
        assert_eq!(res.quiet, Some(true));
        assert!(started.elapsed() >= Duration::from_millis(100));

        // Incremental read sees the live output without the stitch frame.
        let inc = core.lock().output_ring.read_since(id, &cursor0).unwrap();
        assert_eq!(inc.text, "hello\n");
        assert!(!inc.truncated);

        // Overall timeout wins when quiet exceeds timeout.
        let timed = core
            .wait(
                id,
                WaitSpec {
                    output: None,
                    quiet: Some(Duration::from_secs(5)),
                    exit: false,
                    timeout: Duration::from_millis(60),
                    after_turn: None,
                },
                None,
            )
            .await;
        assert!(!timed.ended);
        assert_eq!(timed.reason, "timeout");
        assert_eq!(timed.quiet, None);
        drop(core);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn wait_exit_ignores_status_changes_until_finish() {
        let (core, root) = test_core();
        let id = {
            let mut st = core.lock();
            st.reg
                .create(crate::terminals::NewTerminal { argv: vec!["sh".into()], ..Default::default() }, 0)
                .unwrap()
        };
        let core_bg = core.clone();
        let driver = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            {
                let mut st = core_bg.lock();
                core_bg.emit(&mut st, "status", id, serde_json::json!({"state": "done"}));
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            {
                let mut st = core_bg.lock();
                core_bg.record_finish(&mut st, id, crate::holder_proto::Exit { code: Some(7), signal: None }, "exited");
            }
        });
        let res = core
            .wait(
                id,
                WaitSpec { output: None, quiet: None, exit: true, timeout: Duration::from_secs(2), after_turn: None },
                None,
            )
            .await;
        driver.await.unwrap();
        assert!(res.ended);
        assert_eq!(res.reason, "exit");
        assert_eq!(res.exit_code, Some(7));
        drop(core);
        let _ = std::fs::remove_dir_all(root);
    }
}
