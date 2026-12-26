//! Cooperative per-terminal inbox boundary (`open` vs `replies`) with atomic 1-reply grants.
//!
//! Note: For local callers, identity is cooperative (`HC_TERMINAL_ID`); this is a cross-pane
//! mis-send guardrail rather than an OS security sandbox. For remote callers, machine identity is
//! authenticated by the network/SSH transport.

use crate::rpc::RpcError;
use crate::runtime::{Core, State};
use crate::terminals::{InboxMode, address, id_shaped, parse_id};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Maximum queued reply grants one terminal can hold for a single peer.
pub const MAX_GRANTS_PER_PEER: u32 = 32;
/// Maximum distinct peers tracked in one terminal's `reply_grants` map.
pub const MAX_GRANT_PEERS: usize = 128;

/// Canonicalizes a `caller` address so local names resolve to their `t<N>` address and empty
/// or external shell (`ppid:<N>`) callers (people outside any terminal) return `None`.
pub fn canonical_caller(st: &State, caller: Option<&str>) -> Option<String> {
    let raw = caller?.trim();
    if raw.is_empty()
        || raw.starts_with("ppid:")
        || raw.split_once('/').is_some_and(|(_, rest)| rest.starts_with("ppid:"))
    {
        return None;
    }
    if raw.contains('/') {
        return Some(raw.to_owned());
    }
    if let Some(id) = parse_id(raw) {
        return Some(address(id));
    }
    st.reg.resolve(raw).ok().map(address).or_else(|| Some(raw.to_owned()))
}

#[derive(Clone, Debug)]
enum PendingSlotKind {
    Send(Arc<AtomicBool>, Arc<AtomicBool>),
    Child { machine_id: String, mark: String, consumed: Arc<AtomicBool>, committed: Arc<AtomicBool> },
}

/// RAII reservation of one reply grant. Automatically rolls back if the send fails or is cancelled
/// before `commit()` is called.
pub struct GrantReservation<'a> {
    core: &'a Core,
    target_id: u32,
    peer: String,
    pending_slot: Option<PendingSlotKind>,
    active: bool,
}

impl<'a> GrantReservation<'a> {
    pub fn commit(mut self) {
        self.active = false;
    }
}

impl Drop for GrantReservation<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut st = self.core.lock();
        if let Some(kind) = self.pending_slot.take() {
            match kind {
                PendingSlotKind::Send(consumed, committed) => {
                    let still_pending = st
                        .pending_send_grants
                        .get(&(self.target_id, self.peer.clone()))
                        .is_some_and(|q| q.iter().any(|(c, _)| Arc::ptr_eq(c, &consumed)));
                    if still_pending {
                        consumed.store(false, Ordering::Release);
                    } else if committed.load(Ordering::Acquire) && grant_reply(&mut st, self.target_id, &self.peer) {
                        self.core.save(&st);
                    }
                }
                PendingSlotKind::Child { machine_id, mark, consumed, committed } => {
                    let still_pending = st
                        .pending_child_runs
                        .get(&(self.target_id, machine_id, mark))
                        .is_some_and(|(c, _)| Arc::ptr_eq(c, &consumed));
                    if still_pending {
                        consumed.store(false, Ordering::Release);
                    } else if committed.load(Ordering::Acquire) && grant_reply(&mut st, self.target_id, &self.peer) {
                        self.core.save(&st);
                    }
                }
            }
            return;
        }
        if grant_reply(&mut st, self.target_id, &self.peer) {
            self.core.save(&st);
        }
    }
}

fn mirrored_child_run_mark(core: &Core, st: &State, target_id: u32, machine_id: &str, remote_tid: &str) -> Option<String> {
    let target_addr = address(target_id);
    let by_id = format!("{}/{target_addr}", core.info.id);
    let by_name = format!("{}/{target_addr}", core.info.name);
    let entries = st.mirrors.get(machine_id)?;
    entries.values().find_map(|rec| {
        let addr_matches = rec["address"]
            .as_str()
            .is_some_and(|a| a.rsplit_once('/').map_or(a, |(_, t)| t) == remote_tid);
        let parent_matches = rec["parent"]
            .as_str()
            .is_some_and(|p| p == target_addr || p == by_id || p == by_name);
        (addr_matches && parent_matches)
            .then(|| rec["labels"]["hc.inbox.run"].as_str().filter(|m| !m.is_empty()).map(str::to_owned))?
    })
}

/// Checks whether `caller` may send to `target_id`. If `target_id` is in `replies` mode,
/// atomically reserves one reply grant and returns a rollback-safe `GrantReservation`.
pub fn reserve_send<'a>(
    core: &'a Core,
    target_id: u32,
    caller: Option<&str>,
) -> Result<Option<GrantReservation<'a>>, RpcError> {
    let mut st = core.lock();
    let Some(peer) = canonical_caller(&st, caller) else {
        return Ok(None); // External/human caller outside any terminal.
    };
    let target_addr = address(target_id);
    if peer == target_addr {
        return Ok(None); // Self-send is always allowed.
    }
    let Some(target) = st.reg.terminals.get(&target_id) else {
        return Ok(None);
    };
    if target.inbox == InboxMode::Open {
        return Ok(None);
    }
    let count = target.reply_grants.get(&peer).copied().unwrap_or(0);
    if count == 0 {
        if let Some(queue) = st.pending_send_grants.get(&(target_id, peer.clone()))
            && let Some((consumed, committed)) = queue.iter().find(|(c, _)| !c.load(Ordering::Acquire)).cloned()
        {
            consumed.store(true, Ordering::Release);
            return Ok(Some(GrantReservation {
                core,
                target_id,
                peer,
                pending_slot: Some(PendingSlotKind::Send(consumed, committed)),
                active: true,
            }));
        }
        if let Some((machine_id, remote_tid)) = peer.split_once('/')
            && let Some(mark) = mirrored_child_run_mark(core, &st, target_id, machine_id, remote_tid)
        {
            let machine = machine_id.to_owned();
            if let Some((consumed, committed)) = st.pending_child_runs.get(&(target_id, machine.clone(), mark.clone())).cloned()
                && !consumed.load(Ordering::Acquire)
            {
                consumed.store(true, Ordering::Release);
                return Ok(Some(GrantReservation {
                    core,
                    target_id,
                    peer,
                    pending_slot: Some(PendingSlotKind::Child { machine_id: machine, mark, consumed, committed }),
                    active: true,
                }));
            }
        }
        return Err(RpcError::new(
            "denied",
            format!("{target_addr} only accepts replies (inbox=replies); {peer} has no reply grant"),
            format!("have {target_addr} message {peer} first, or run: hc inbox {target_addr} open"),
        ));
    }
    let target = st.reg.terminals.get_mut(&target_id).unwrap();
    if count <= 1 {
        target.reply_grants.remove(&peer);
    } else {
        target.reply_grants.insert(peer.clone(), count - 1);
    }
    core.save(&st);
    Ok(Some(GrantReservation { core, target_id, peer, pending_slot: None, active: true }))
}

/// Grants `owner_id` one reply slot from `peer` inside a `Registry` (bounded per peer and total
/// peer count). Returns true if state changed.
pub fn grant_reply_in_reg(reg: &mut crate::terminals::Registry, owner_id: u32, peer: &str) -> bool {
    let peer = peer.trim();
    if peer.is_empty() || peer == address(owner_id) {
        return false;
    }
    let Some(owner) = reg.terminals.get_mut(&owner_id) else {
        return false;
    };
    if let Some(slot) = owner.reply_grants.get_mut(peer) {
        let next = slot.saturating_add(1).min(MAX_GRANTS_PER_PEER);
        if next == *slot {
            return false;
        }
        *slot = next;
        return true;
    }
    if owner.reply_grants.len() >= MAX_GRANT_PEERS
        && let Some(evict) = owner.reply_grants.keys().next().cloned()
    {
        owner.reply_grants.remove(&evict);
    }
    owner.reply_grants.insert(peer.to_owned(), 1);
    true
}

/// Grants `owner_id` one reply slot from `peer` (bounded per peer and total peer count).
/// Returns true if state changed.
pub fn grant_reply(st: &mut State, owner_id: u32, peer: &str) -> bool {
    grant_reply_in_reg(&mut st.reg, owner_id, peer)
}

fn local_sender_id(core: &Core, caller: Option<&str>) -> Option<u32> {
    let raw = caller?.trim();
    let prefix = format!("{}/", core.info.id);
    if let Some(local) = raw.strip_prefix(&prefix) {
        return parse_id(local);
    }
    parse_id(raw)
}

fn resolve_remote_peer(st: &State, machine_id: &str, local_target: &str) -> String {
    let resolved = if id_shaped(local_target) {
        local_target.to_owned()
    } else {
        st.mirrors
            .get(machine_id)
            .and_then(|entries| {
                entries.values().find_map(|rec| {
                    let name_matches = rec["name"].as_str() == Some(local_target);
                    let live = rec["state"].as_str() == Some("live");
                    (name_matches && live).then(|| {
                        rec["address"]
                            .as_str()
                            .and_then(|a| a.split_once('/').map(|(_, t)| t).or(Some(a)))
                            .map(String::from)
                    })?
                })
            })
            .unwrap_or_else(|| local_target.to_owned())
    };
    format!("{machine_id}/{resolved}")
}

/// RAII guard for a provisional pre-call remote send reply slot. Kept out of `reply_grants`
/// while in flight so failed/cancelled sends never evict any existing peers; promoted into
/// `reply_grants` on `commit()` if not already consumed during `--wait`.
pub struct PendingRemoteGrant<'a> {
    core: &'a Core,
    owner_id: u32,
    peer: String,
    consumed: Arc<AtomicBool>,
    committed: Arc<AtomicBool>,
    done: bool,
}

impl<'a> PendingRemoteGrant<'a> {
    pub fn commit(mut self) {
        self.done = true;
        let mut st = self.core.lock();
        self.committed.store(true, Ordering::Release);
        self.remove_locked(&mut st);
        if !self.consumed.load(Ordering::Acquire) && grant_reply(&mut st, self.owner_id, &self.peer) {
            self.core.save(&st);
        }
    }

    fn remove_locked(&self, st: &mut State) {
        let key = (self.owner_id, self.peer.clone());
        if let Some(queue) = st.pending_send_grants.get_mut(&key) {
            if let Some(pos) = queue.iter().position(|(c, _)| Arc::ptr_eq(c, &self.consumed)) {
                queue.remove(pos);
            }
            if queue.is_empty() {
                st.pending_send_grants.remove(&key);
            }
        }
    }
}

impl Drop for PendingRemoteGrant<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut st = self.core.lock();
        self.remove_locked(&mut st);
    }
}

/// Registers a provisional reply slot for `<machine_id>/<resolved>` before forwarding a
/// remote `terminal.send` (so replies arriving during `--wait` are accepted without touching
/// `reply_grants` on failure/cancellation).
pub fn grant_remote_reply_pending<'a>(
    core: &'a Core,
    machine_id: &str,
    local_target: &str,
    caller: Option<&str>,
) -> Option<PendingRemoteGrant<'a>> {
    let sender_id = local_sender_id(core, caller)?;
    let mut st = core.lock();
    if !st.reg.terminals.contains_key(&sender_id) {
        return None;
    }
    let peer = resolve_remote_peer(&st, machine_id, local_target);
    let consumed = Arc::new(AtomicBool::new(false));
    let committed = Arc::new(AtomicBool::new(false));
    st.pending_send_grants
        .entry((sender_id, peer.clone()))
        .or_default()
        .push_back((consumed.clone(), committed.clone()));
    Some(PendingRemoteGrant {
        core,
        owner_id: sender_id,
        peer,
        consumed,
        committed,
        done: false,
    })
}

/// RAII guard for an in-flight remote `terminal.run` spawned by a local parent.
/// Bound 1-to-1 to the run's unique `hc.run` label so concurrent, cancelled, or older children on
/// the same machine can never steal or lose each other's initial reply slot.
pub struct PendingRemoteChildRun<'a> {
    core: &'a Core,
    parent_id: u32,
    machine_id: String,
    mark: String,
    consumed: Arc<AtomicBool>,
    committed: Arc<AtomicBool>,
    done: bool,
}

impl<'a> PendingRemoteChildRun<'a> {
    pub fn start(core: &'a Core, machine_id: &str, caller: Option<&str>, mark: &str) -> Option<Self> {
        let parent_id = local_sender_id(core, caller)?;
        if mark.is_empty() {
            return None;
        }
        let mut st = core.lock();
        if !st.reg.terminals.contains_key(&parent_id) {
            return None;
        }
        let consumed = Arc::new(AtomicBool::new(false));
        let committed = Arc::new(AtomicBool::new(false));
        st.pending_child_runs.insert(
            (parent_id, machine_id.to_owned(), mark.to_owned()),
            (consumed.clone(), committed.clone()),
        );
        Some(Self {
            core,
            parent_id,
            machine_id: machine_id.to_owned(),
            mark: mark.to_owned(),
            consumed,
            committed,
            done: false,
        })
    }

    pub fn finish(mut self, child_local_addr: Option<&str>) {
        self.done = true;
        let mut st = self.core.lock();
        self.committed.store(true, Ordering::Release);
        st.pending_child_runs.remove(&(self.parent_id, self.machine_id.clone(), self.mark.clone()));
        if !self.consumed.load(Ordering::Acquire)
            && let Some(child_addr) = child_local_addr
        {
            let local_child = child_addr.split_once('/').map_or(child_addr, |(_, t)| t);
            let peer = format!("{}/{local_child}", self.machine_id);
            if grant_reply(&mut st, self.parent_id, &peer) {
                self.core.save(&st);
            }
        }
    }
}

impl Drop for PendingRemoteChildRun<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut st = self.core.lock();
        st.pending_child_runs.remove(&(self.parent_id, self.machine_id.clone(), self.mark.clone()));
    }
}

/// Resolves a remote target (id or mirrored name on `machine_id`) and grants the local sender
/// one reply slot for `<machine_id>/<remote_id>`.
pub fn grant_remote_reply(core: &Core, machine_id: &str, local_target: &str, forwarded_caller: Option<&str>) {
    let Some(sender_id) = local_sender_id(core, forwarded_caller) else {
        return;
    };
    let mut st = core.lock();
    let peer = resolve_remote_peer(&st, machine_id, local_target);
    if grant_reply(&mut st, sender_id, &peer) {
        core.save(&st);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::CoreInfo;
    use crate::paths::Paths;
    use crate::terminals::NewTerminal;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn test_core() -> (Arc<Core>, PathBuf) {
        let root = std::env::temp_dir().join(format!("hc-inbox-{}", crate::platform::random_hex()));
        let paths = Paths {
            state: root.join("state"),
            config: root.join("config.toml"),
            socket: root.join("run/core.sock"),
            holder_socket: root.join("run/core.holder.sock"),
        };
        paths.create_dirs().unwrap();
        let core = Core::start(paths, CoreInfo { id: "localcore".into(), name: "local".into() }).unwrap();
        (core, root)
    }

    #[test]
    fn replies_mode_blocks_unsolicited_allows_one_reply_and_rolls_back_on_drop() {
        let (core, root) = test_core();
        let (a, b) = {
            let mut st = core.lock();
            let a = st.reg.create(NewTerminal { argv: vec!["sh".into()], ..Default::default() }, 0).unwrap();
            let b = st.reg.create(NewTerminal { argv: vec!["sh".into()], ..Default::default() }, 0).unwrap();
            st.reg.terminals.get_mut(&a).unwrap().inbox = InboxMode::Replies;
            (a, b)
        };
        let addr_a = address(a);
        let addr_b = address(b);

        // Unsolicited send from b to a is refused.
        let err = reserve_send(&core, a, Some(&addr_b)).err().expect("must refuse unsolicited");
        assert_eq!(err.kind, "denied");

        // External human (caller=None or ppid:<N>) is always allowed.
        assert!(reserve_send(&core, a, None).unwrap().is_none());
        assert!(reserve_send(&core, a, Some("ppid:12345")).unwrap().is_none());
        assert!(reserve_send(&core, a, Some("remotecore/ppid:12345")).unwrap().is_none());

        // Self-send is always allowed.
        assert!(reserve_send(&core, a, Some(&addr_a)).unwrap().is_none());

        // a messages b -> grants b 1 reply to a.
        {
            let mut st = core.lock();
            assert!(grant_reply(&mut st, a, &addr_b));
        }

        // First attempt dropped (failed/cancelled) -> grant rolls back!
        {
            let res = reserve_send(&core, a, Some(&addr_b)).unwrap().expect("grant reserved");
            assert_eq!(core.lock().reg.terminals[&a].reply_grants.get(&addr_b).copied().unwrap_or(0), 0);
            drop(res);
        }
        assert_eq!(core.lock().reg.terminals[&a].reply_grants.get(&addr_b).copied(), Some(1));

        // Committed send consumes the single grant; second unsolicited send is blocked again.
        {
            let res = reserve_send(&core, a, Some(&addr_b)).unwrap().expect("grant reserved");
            res.commit();
        }
        assert!(reserve_send(&core, a, Some(&addr_b)).is_err());

        drop(core);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn remote_send_hook_grants_callback_for_remote_machine_id_and_terminal() {
        let (core, root) = test_core();
        let a = {
            let mut st = core.lock();
            let a = st.reg.create(NewTerminal { argv: vec!["sh".into()], ..Default::default() }, 0).unwrap();
            st.reg.terminals.get_mut(&a).unwrap().inbox = InboxMode::Replies;
            a
        };
        let addr_a = address(a);
        let forwarded_caller = format!("localcore/{addr_a}");

        // Pre-call pending grant (To::Machine qualified caller): available immediately during --wait
        // without touching reply_grants, and disappears cleanly if dropped without commit().
        {
            let pending = grant_remote_reply_pending(&core, "remotecore", "t9", Some(&forwarded_caller))
                .expect("pending grant created");
            assert!(core.lock().reg.terminals[&a].reply_grants.get("remotecore/t9").is_none());
            let r = reserve_send(&core, a, Some("remotecore/t9")).unwrap().expect("in-flight send reply allowed");
            drop(r); // Failed reply while pending stays pending.
            drop(pending);
        }
        assert!(reserve_send(&core, a, Some("remotecore/t9")).is_err());

        // Committed pre-call grant allows reply while in flight (even before remote turn ends).
        let pending = grant_remote_reply_pending(&core, "remotecore", "t9", Some(&forwarded_caller))
            .expect("pending grant created");
        let res = reserve_send(&core, a, Some("remotecore/t9")).unwrap().expect("remote grant reserved");
        res.commit();
        pending.commit();
        assert!(reserve_send(&core, a, Some("remotecore/t9")).is_err());

        // To::Peer reverse send uses a bare local caller ("t1"); pending grant works and commits.
        let peer_pending = grant_remote_reply_pending(&core, "peercore", "t4", Some(&addr_a))
            .expect("peer pending grant created");
        peer_pending.commit();
        let peer_res = reserve_send(&core, a, Some("peercore/t4")).unwrap().expect("peer reply allowed");
        peer_res.commit();
        assert!(reserve_send(&core, a, Some("peercore/t4")).is_err());

        // Mirror t77 as a child of a (with hc.run mark) and t99 as an unrelated terminal on remotecore.
        {
            let mut st = core.lock();
            let entry = st.mirrors.entry("remotecore".into()).or_default();
            entry.insert(
                "remote/t77".into(),
                serde_json::json!({"address": "remote/t77", "parent": forwarded_caller, "labels": {"hc.inbox.run": "mark_77"}, "state": "live"}),
            );
            entry.insert(
                "remote/t99".into(),
                serde_json::json!({"address": "remote/t99", "parent": null, "labels": {"hc.inbox.run": "mark_99"}, "state": "live"}),
            );
        }

        // Remote terminal.run --wait denies unrelated remotecore/t99, allows mirrored child t77 once,
        // and if t77's send fails AFTER terminal.run finishes, restores the grant so retry succeeds.
        let pending_run = PendingRemoteChildRun::start(&core, "remotecore", Some(&forwarded_caller), "mark_77")
            .expect("pending child run started");
        assert!(reserve_send(&core, a, Some("remotecore/t99")).is_err(), "unrelated remote terminal must not steal child slot");
        let early_res = reserve_send(&core, a, Some("remotecore/t77")).unwrap().expect("mirrored child reply allowed");
        assert!(reserve_send(&core, a, Some("remotecore/t77")).is_err(), "only one in-flight reply per pending run");
        pending_run.finish(Some("t77"));
        drop(early_res); // Reply failed after run finished -> must restore into reply_grants for retry.
        let retry_res = reserve_send(&core, a, Some("remotecore/t77")).unwrap().expect("retry after post-finish drop succeeds");
        retry_res.commit();
        assert!(reserve_send(&core, a, Some("remotecore/t77")).is_err());

        // Starting a new child t80 on the same machine must NEVER allow already-exhausted old child t77
        // to send a second reply, and t80 keeps its own first reply.
        {
            let mut st = core.lock();
            st.mirrors.entry("remotecore".into()).or_default().insert(
                "remote/t80".into(),
                serde_json::json!({"address": "remote/t80", "parent": forwarded_caller, "labels": {"hc.inbox.run": "mark_80"}, "state": "live"}),
            );
        }
        let run_80 = PendingRemoteChildRun::start(&core, "remotecore", Some(&forwarded_caller), "mark_80").unwrap();
        assert!(reserve_send(&core, a, Some("remotecore/t77")).is_err(), "old exhausted child must not steal new child slot");
        let res_80 = reserve_send(&core, a, Some("remotecore/t80")).unwrap().expect("new child t80 reply allowed");
        res_80.commit();
        run_80.finish(Some("t80"));
        assert!(reserve_send(&core, a, Some("remotecore/t80")).is_err());

        // Non-wait remote terminal.run (unused during spawn) converts into specific child grant on finish().
        let nonwait_run = PendingRemoteChildRun::start(&core, "remotecore", Some(&forwarded_caller), "mark_78")
            .expect("non-wait child run started");
        nonwait_run.finish(Some("t78"));
        let child_res = reserve_send(&core, a, Some("remotecore/t78")).unwrap().expect("remote child reply allowed");
        child_res.commit();
        assert!(reserve_send(&core, a, Some("remotecore/t78")).is_err());

        // Concurrent remote children A (t81) and B (t82) on the same machine:
        // (1) B replies first, then A finishes before B -> A still gets its 1 reply and B cannot send twice.
        {
            let mut st = core.lock();
            let entry = st.mirrors.entry("remotecore".into()).or_default();
            entry.insert(
                "remote/t81".into(),
                serde_json::json!({"address": "remote/t81", "parent": forwarded_caller, "labels": {"hc.inbox.run": "mark_81"}, "state": "live"}),
            );
            entry.insert(
                "remote/t82".into(),
                serde_json::json!({"address": "remote/t82", "parent": forwarded_caller, "labels": {"hc.inbox.run": "mark_82"}, "state": "live"}),
            );
        }
        let run_a = PendingRemoteChildRun::start(&core, "remotecore", Some(&forwarded_caller), "mark_81").unwrap();
        let run_b = PendingRemoteChildRun::start(&core, "remotecore", Some(&forwarded_caller), "mark_82").unwrap();
        let b_first = reserve_send(&core, a, Some("remotecore/t82")).unwrap().expect("B first reply allowed");
        b_first.commit();
        run_a.finish(Some("t81"));
        run_b.finish(Some("t82"));
        let a_first = reserve_send(&core, a, Some("remotecore/t81")).unwrap().expect("A first reply still allowed");
        a_first.commit();
        assert!(reserve_send(&core, a, Some("remotecore/t82")).is_err(), "B must not get a second reply");

        // (2) Concurrent C (t83) and D (t84): C replies and then C's run is cancelled -> D still gets its 1 reply.
        {
            let mut st = core.lock();
            let entry = st.mirrors.entry("remotecore".into()).or_default();
            entry.insert(
                "remote/t83".into(),
                serde_json::json!({"address": "remote/t83", "parent": forwarded_caller, "labels": {"hc.inbox.run": "mark_83"}, "state": "live"}),
            );
            entry.insert(
                "remote/t84".into(),
                serde_json::json!({"address": "remote/t84", "parent": forwarded_caller, "labels": {"hc.inbox.run": "mark_84"}, "state": "live"}),
            );
        }
        let run_c = PendingRemoteChildRun::start(&core, "remotecore", Some(&forwarded_caller), "mark_83").unwrap();
        let run_d = PendingRemoteChildRun::start(&core, "remotecore", Some(&forwarded_caller), "mark_84").unwrap();
        let c_first = reserve_send(&core, a, Some("remotecore/t83")).unwrap().expect("C first reply allowed");
        c_first.commit();
        drop(run_c); // Cancelled without finish() must not consume or block D.
        let d_first = reserve_send(&core, a, Some("remotecore/t84")).unwrap().expect("D first reply allowed after C cancelled");
        d_first.commit();
        run_d.finish(Some("t84"));
        assert!(reserve_send(&core, a, Some("remotecore/t84")).is_err());

        drop(core);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn failed_remote_send_at_full_grant_table_restores_evicted_peer() {
        let (core, root) = test_core();
        let a = {
            let mut st = core.lock();
            let a = st.reg.create(NewTerminal { argv: vec!["sh".into()], ..Default::default() }, 0).unwrap();
            for i in 0..MAX_GRANT_PEERS {
                grant_reply(&mut st, a, &format!("peer_{i:03}"));
            }
            assert_eq!(st.reg.terminals[&a].reply_grants.len(), MAX_GRANT_PEERS);
            a
        };
        let forwarded_caller = format!("localcore/{}", address(a));
        // Concurrent provisional grants A and B dropped in A-then-B order must leave all 128 original
        // peers untouched and neither A nor B present.
        let pending_a = grant_remote_reply_pending(&core, "aaa", "t1", Some(&forwarded_caller))
            .expect("pending A created");
        let pending_b = grant_remote_reply_pending(&core, "aab", "t2", Some(&forwarded_caller))
            .expect("pending B created");
        drop(pending_a);
        drop(pending_b);
        let st = core.lock();
        assert_eq!(st.reg.terminals[&a].reply_grants.len(), MAX_GRANT_PEERS);
        for i in 0..MAX_GRANT_PEERS {
            assert_eq!(st.reg.terminals[&a].reply_grants.get(&format!("peer_{i:03}")).copied(), Some(1));
        }
        assert!(!st.reg.terminals[&a].reply_grants.contains_key("aaa/t1"));
        assert!(!st.reg.terminals[&a].reply_grants.contains_key("aab/t2"));
        drop(st);
        drop(core);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn spawning_many_children_caps_parent_reply_grants_at_max_grant_peers() {
        let (core, root) = test_core();
        {
            let mut st = core.lock();
            let parent = st.reg.create(NewTerminal { argv: vec!["sh".into()], ..Default::default() }, 0).unwrap();
            let parent_addr = address(parent);
            for _ in 0..(MAX_GRANT_PEERS + 5) {
                st.reg
                    .create(
                        NewTerminal { argv: vec!["sh".into()], parent: Some(parent_addr.clone()), ..Default::default() },
                        0,
                    )
                    .unwrap();
            }
            assert_eq!(st.reg.terminals[&parent].reply_grants.len(), MAX_GRANT_PEERS);
        }
        drop(core);
        let _ = std::fs::remove_dir_all(root);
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
