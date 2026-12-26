//! Turn-gated follow-up message queue with idempotency pre-reservation and
//! stop-withdraw semantics.
//!
//! Exposed through a dedicated RPC (`terminal.followup`) rather than optional
//! flags on `terminal.send` so older remote cores reject unsupported requests
//! instead of silently ignoring flags and steering a busy terminal immediately.

use crate::api::{FollowUpParams, FollowUpResult};
use crate::input::{PASTE_GAP, Step, paste, quiet, started_window, state_word, working};
use crate::notes::Job;
use crate::rpc::RpcError;
use crate::runtime::{Core, State};
use crate::terminals::{Terminal, address, parse_id};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

const MAX_QUEUED_PER_TERMINAL: usize = 64;
const MAX_RECORDS_PER_TERMINAL: usize = 256;
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

#[derive(Clone, Debug)]
struct QueuedItem {
    message_id: String,
    text: String,
    caller: Option<String>,
    force: bool,
    generation: u64,
    program_epoch: u64,
}

#[derive(Clone, Debug)]
struct Record {
    terminal: u32,
    generation: u64,
    state: &'static str,
    status: Option<String>,
    turn: u64,
    started: Option<bool>,
}

/// Per-core follow-up queue, generation counters, idempotency table, and
/// unconfirmed-delivery hold state.
#[derive(Default)]
pub struct Store {
    generations: HashMap<u32, u64>,
    /// Bumped only on program finish/loss/replacement (`clear_hold = true`),
    /// never on `interrupt`. Prevents an in-flight delivery from re-applying a
    /// stale hold after a `keep` terminal lost its program and recovered.
    program_epochs: HashMap<u32, u64>,
    queues: HashMap<u32, VecDeque<QueuedItem>>,
    tasks: HashSet<u32>,
    /// Turn at which delivery became `uncertain` or `started` was unconfirmed:
    /// holds subsequent queued follow-ups (across interrupt-bumped generations
    /// too) until the terminal advances past `turn` or exits/restarts.
    held: HashMap<u32, u64>,
    records: HashMap<String, Record>,
    /// Bounded FIFO of all record ids per terminal (including keyless entries).
    record_order: HashMap<u32, VecDeque<String>>,
    /// `(terminal_id, generation, canonical_sender, key) -> message_id`.
    dedup: HashMap<(u32, u64, String, String), String>,
    /// Reverse lookup `message_id -> dedup key` so record eviction cleans dedup too.
    dedup_by_id: HashMap<String, (u32, u64, String, String)>,
}

impl Store {
    pub fn generation(&self, id: u32) -> u64 {
        self.generations.get(&id).copied().unwrap_or(0)
    }

    pub fn program_epoch(&self, id: u32) -> u64 {
        self.program_epochs.get(&id).copied().unwrap_or(0)
    }

    /// Bumps the terminal's generation and withdraws all queued follow-ups.
    /// `clear_hold` is true when the program finished/restarted (input buffer
    /// is gone, bumps `program_epoch`) and false on `interrupt` (same program
    /// still running; pasted text may remain in the buffer).
    pub fn withdraw_terminal(&mut self, id: u32, clear_hold: bool) -> usize {
        let next = self.generation(id).saturating_add(1);
        self.generations.insert(id, next);
        if clear_hold {
            let next_epoch = self.program_epoch(id).saturating_add(1);
            self.program_epochs.insert(id, next_epoch);
            self.held.remove(&id);
        }
        let Some(queue) = self.queues.remove(&id) else {
            return 0;
        };
        let count = queue.len();
        for item in queue {
            if let Some(rec) = self.records.get_mut(&item.message_id)
                && matches!(rec.state, "queued" | "in_flight")
            {
                rec.state = "withdrawn";
            }
        }
        count
    }

    /// Cleans up all state for a removed terminal.
    pub fn forget_terminal(&mut self, id: u32) {
        self.withdraw_terminal(id, true);
        self.generations.remove(&id);
        self.program_epochs.remove(&id);
        self.tasks.remove(&id);
        if let Some(ids) = self.record_order.remove(&id) {
            for message_id in ids {
                self.records.remove(&message_id);
                if let Some(key) = self.dedup_by_id.remove(&message_id) {
                    self.dedup.remove(&key);
                }
            }
        }
        self.records.retain(|_, rec| rec.terminal != id);
    }

    fn is_held(&self, id: u32, current_turn: u64) -> bool {
        self.held.get(&id).is_some_and(|&held_turn| current_turn <= held_turn)
    }

    fn hold(&mut self, id: u32, expected_epoch: u64, turn: u64) -> bool {
        if self.program_epoch(id) != expected_epoch {
            return false;
        }
        self.held.entry(id).and_modify(|t| *t = (*t).max(turn)).or_insert(turn);
        true
    }

    fn queue_position(&self, id: u32, message_id: &str) -> Option<usize> {
        self.queues
            .get(&id)
            .and_then(|q| q.iter().position(|item| item.message_id == message_id).map(|idx| idx + 1))
    }

    fn result_of(&self, id: u32, message_id: &str, deduplicated: bool) -> FollowUpResult {
        let rec = &self.records[message_id];
        FollowUpResult {
            message_id: message_id.to_owned(),
            state: rec.state.to_owned(),
            deduplicated,
            generation: rec.generation,
            status: rec.status.clone(),
            turn: rec.turn,
            started: rec.started,
            position: self.queue_position(id, message_id),
        }
    }

    fn insert_record(&mut self, id: u32, message_id: String, record: Record, dedup_key: Option<(u64, String, String)>) {
        self.records.insert(message_id.clone(), record);
        if let Some((generation, sender, key)) = dedup_key {
            let full_key = (id, generation, sender, key);
            self.dedup.insert(full_key.clone(), message_id.clone());
            self.dedup_by_id.insert(message_id.clone(), full_key);
        }
        let order = self.record_order.entry(id).or_default();
        order.push_back(message_id);
        let mut attempts = order.len();
        while order.len() > MAX_RECORDS_PER_TERMINAL && attempts > 0 {
            attempts -= 1;
            let Some(old_id) = order.pop_front() else { break };
            let still_queued = self.queues.get(&id).is_some_and(|q| q.iter().any(|it| it.message_id == old_id));
            if still_queued {
                order.push_back(old_id);
                continue;
            }
            self.records.remove(&old_id);
            if let Some(full_key) = self.dedup_by_id.remove(&old_id) {
                self.dedup.remove(&full_key);
            }
        }
    }
}

fn canonical_sender(st: &State, caller: Option<&str>) -> String {
    match caller {
        Some(c) if !c.is_empty() => crate::remote::stable_address(st, c),
        _ => "external".to_owned(),
    }
}

fn ready_for_followup(t: &Terminal, force: bool) -> bool {
    if !t.is_live() || t.check_program().is_err() {
        return false;
    }
    if !t.reported {
        return true;
    }
    if working(t) || t.first_task_turn.is_some() {
        return false;
    }
    let word = state_word(t);
    if word.as_deref() == Some("error") {
        return false;
    }
    if word.as_deref() == Some("blocked") && !force {
        return false;
    }
    true
}

impl Core {
    /// Atomically reserves any idempotency key and queues a turn-gated follow-up
    /// message for terminal `id`.
    pub fn enqueue_followup(&self, id: u32, p: &FollowUpParams) -> Result<FollowUpResult, RpcError> {
        let key = match p.idempotency_key.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN {
                    return Err(RpcError::new(
                        "invalid_params",
                        format!("idempotency_key must be 1..={MAX_IDEMPOTENCY_KEY_LEN} non-empty characters"),
                        "",
                    ));
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };
        let tagged = self.tagged(p.caller.as_deref(), id, &p.text, false);
        let mut st = self.lock();
        let (status, turn) = {
            let t = st.reg.terminals.get(&id).ok_or_else(|| {
                RpcError::new("not_found", format!("no terminal {}", address(id)), "")
            })?;
            if !t.is_live() {
                return Err(RpcError::new(
                    "finished",
                    format!("{} has finished", address(id)),
                    format!("hc read {}", address(id)),
                ));
            }
            t.check_program()?;
            if let Some(ref submit_key) = t.submit
                && let Some(screen) = st.screens.get(&id)
            {
                let _ = crate::keys::encode(screen, submit_key)?;
            }
            (state_word(t), t.turn)
        };
        let generation = st.followups.generation(id);
        let program_epoch = st.followups.program_epoch(id);
        let sender = canonical_sender(&st, p.caller.as_deref());
        if let Some(ref k) = key
            && let Some(existing) = st.followups.dedup.get(&(id, generation, sender.clone(), k.clone())).cloned()
        {
            return Ok(st.followups.result_of(id, &existing, true));
        }
        if st.followups.queues.get(&id).is_some_and(|q| q.len() >= MAX_QUEUED_PER_TERMINAL) {
            return Err(RpcError::new(
                "unavailable",
                format!("{} already has {MAX_QUEUED_PER_TERMINAL} queued follow-ups", address(id)),
                "wait for pending turns to complete or interrupt the terminal to withdraw them",
            ));
        }
        let message_id = crate::platform::random_hex();
        st.followups.insert_record(
            id,
            message_id.clone(),
            Record {
                terminal: id,
                generation,
                state: "queued",
                status,
                turn,
                started: None,
            },
            key.map(|k| (generation, sender, k)),
        );
        st.followups.queues.entry(id).or_default().push_back(QueuedItem {
            message_id: message_id.clone(),
            text: tagged,
            caller: p.caller.clone(),
            force: p.force,
            generation,
            program_epoch,
        });
        let result = st.followups.result_of(id, &message_id, false);
        let start = st.followups.tasks.insert(id);
        drop(st);
        if start {
            let _ = self.jobs.send(Job::FollowUp(id));
        }
        self.changed.notify_waiters();
        Ok(result)
    }

    pub(crate) fn spawn_followup_drainer(self: Arc<Self>, id: u32) {
        tokio::spawn(self.deliver_followups(id));
    }

    async fn deliver_followups(self: Arc<Self>, id: u32) {
        loop {
            let next = {
                let mut st = self.lock();
                loop {
                    let Some(front) = st.followups.queues.get(&id).and_then(|q| q.front()).cloned() else {
                        st.followups.tasks.remove(&id);
                        return;
                    };
                    let cur_gen = st.followups.generation(id);
                    let live = st.reg.terminals.get(&id).filter(|t| t.is_live());
                    if live.is_none() || cur_gen != front.generation {
                        if let Some(popped) = st.followups.queues.get_mut(&id).and_then(|q| q.pop_front())
                            && let Some(rec) = st.followups.records.get_mut(&popped.message_id)
                            && matches!(rec.state, "queued" | "in_flight")
                        {
                            rec.state = "withdrawn";
                        }
                        continue;
                    }
                    let t = live.expect("checked live");
                    if st.followups.is_held(id, t.turn) {
                        break None;
                    }
                    if ready_for_followup(t, front.force) {
                        break Some(front);
                    }
                    break None;
                }
            };

            let Some(item) = next else {
                let notified = self.changed.notified();
                // Re-check once after registering the waiter so no transition is missed.
                let wake_now = {
                    let st = self.lock();
                    let Some(front) = st.followups.queues.get(&id).and_then(|q| q.front()) else {
                        continue;
                    };
                    let cur_gen = st.followups.generation(id);
                    match st.reg.terminals.get(&id).filter(|t| t.is_live()) {
                        None => true,
                        Some(t) => {
                            cur_gen != front.generation
                                || (!st.followups.is_held(id, t.turn) && ready_for_followup(t, front.force))
                        }
                    }
                };
                if !wake_now {
                    notified.await;
                }
                continue;
            };

            if self.settle(id).await.is_err() {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }

            let expected_gen = item.generation;
            let expected_epoch = item.program_epoch;
            let force = item.force;
            let text = item.text.clone();
            let message_id = item.message_id.clone();

            enum PrepareOutcome {
                Proceed {
                    status: Option<String>,
                    turn: u64,
                    reported: bool,
                },
                Withdrawn,
                RetryWait,
            }

            let attempt = self
                .type_in_guarded(id, quiet(), true, |st, t| {
                    // Re-verify generation, withdrawal, turn, and readiness AFTER waiting
                    // for human quiet/draft and acquiring the terminal input queue.
                    let cur_gen = st.followups.generation(id);
                    let still_front = st
                        .followups
                        .queues
                        .get(&id)
                        .and_then(|q| q.front())
                        .is_some_and(|f| f.message_id == message_id && f.generation == cur_gen);
                    if !still_front || cur_gen != expected_gen {
                        return Ok((PrepareOutcome::Withdrawn, Vec::new()));
                    }
                    if st.followups.is_held(id, t.turn) || !ready_for_followup(t, force) {
                        return Ok((PrepareOutcome::RetryWait, Vec::new()));
                    }
                    let screen = st.screens.get(&id).expect("live terminal has a screen");
                    let submit = match &t.submit {
                        Some(key) => crate::keys::encode(screen, key)?,
                        None => b"\r".to_vec(),
                    };
                    let gap = t.paste_gap_ms.map_or(PASTE_GAP, Duration::from_millis);
                    let bytes = paste(screen.dec_mode(2004), &text);
                    let steps = vec![
                        Step::Write(bytes),
                        Step::Pause(gap),
                        Step::SubmitIfGeneration { bytes: submit, generation: expected_gen },
                    ];
                    Ok((
                        PrepareOutcome::Proceed { status: state_word(t), turn: t.turn, reported: t.reported },
                        steps,
                    ))
                })
                .await;

            match attempt {
                Ok((PrepareOutcome::Withdrawn, _)) => {
                    let mut st = self.lock();
                    if st.followups.queues.get(&id).and_then(|q| q.front()).is_some_and(|f| f.message_id == message_id) {
                        st.followups.queues.get_mut(&id).unwrap().pop_front();
                    }
                    if let Some(rec) = st.followups.records.get_mut(&message_id)
                        && matches!(rec.state, "queued" | "in_flight")
                    {
                        rec.state = "withdrawn";
                    }
                }
                Ok((PrepareOutcome::RetryWait, _)) => {
                    // Register waiter BEFORE re-checking readiness so an idle
                    // transition between prepare and await can never be missed.
                    let notified = self.changed.notified();
                    let wake_now = {
                        let st = self.lock();
                        let cur_gen = st.followups.generation(id);
                        match st.reg.terminals.get(&id).filter(|t| t.is_live()) {
                            None => true,
                            Some(t) => {
                                cur_gen != expected_gen
                                    || (!st.followups.is_held(id, t.turn) && ready_for_followup(t, force))
                            }
                        }
                    };
                    if !wake_now {
                        notified.await;
                    }
                }
                Ok((PrepareOutcome::Proceed { status, turn, reported }, submitted)) => {
                    if !submitted {
                        // Interrupted/withdrawn AFTER paste and BEFORE Enter:
                        // mark uncertain, never resend or press extra keys, and hold
                        // subsequent items (even in the interrupt-bumped generation)
                        // until the terminal advances past the current turn or exits.
                        let mut st = self.lock();
                        if st.followups.queues.get(&id).and_then(|q| q.front()).is_some_and(|f| f.message_id == message_id) {
                            st.followups.queues.get_mut(&id).unwrap().pop_front();
                        }
                        let hold_turn = st.reg.terminals.get(&id).map_or(turn, |t| t.turn.max(turn));
                        if let Some(rec) = st.followups.records.get_mut(&message_id) {
                            rec.state = "uncertain";
                            rec.status = status;
                            rec.turn = turn;
                            rec.started = Some(false);
                        }
                        if st.reg.terminals.get(&id).is_some_and(|t| t.is_live() && t.check_program().is_ok()) {
                            st.followups.hold(id, expected_epoch, hold_turn);
                        }
                        self.changed.notify_waiters();
                        continue;
                    }
                    // Update bookkeeping matching terminal.send.
                    if let Some(child) = item.caller.as_deref().and_then(parse_id) {
                        let mut st = self.lock();
                        if let Some(c) = st
                            .reg
                            .terminals
                            .get_mut(&child)
                            .filter(|c| c.parent.as_deref() == Some(address(id).as_str()))
                        {
                            c.told_parent = true;
                        }
                    }
                    self.saw(item.caller.as_deref(), id);
                    let started = if reported {
                        let went = |st: &State| {
                            st.followups.generation(id) != expected_gen
                                || st
                                    .reg
                                    .terminals
                                    .get(&id)
                                    .is_none_or(|t| t.turn > turn || working(t) || !t.is_live())
                        };
                        self.wait_for(started_window(), went).await;
                        let st = self.lock();
                        Some(
                            st.followups.generation(id) == expected_gen
                                && st.reg.terminals.get(&id).is_some_and(|t| t.turn > turn || working(t)),
                        )
                    } else {
                        None
                    };
                    let mut st = self.lock();
                    if st.followups.queues.get(&id).and_then(|q| q.front()).is_some_and(|f| f.message_id == message_id) {
                        st.followups.queues.get_mut(&id).unwrap().pop_front();
                    }
                    if let Some(rec) = st.followups.records.get_mut(&message_id) {
                        rec.state = "delivered";
                        rec.status = status;
                        rec.turn = turn;
                        rec.started = started;
                    }
                    // If `started` was not confirmed on a reporting agent, hold the next
                    // queued follow-up until the terminal advances past `turn` — only if
                    // the same program instance is still running (never after holder_lost/exit).
                    if reported
                        && started != Some(true)
                        && st.reg.terminals.get(&id).is_some_and(|t| t.is_live() && t.check_program().is_ok())
                    {
                        st.followups.hold(id, expected_epoch, turn);
                    }
                    self.changed.notify_waiters();
                }
                Err(err) => {
                    // Permanent prepare/config errors (e.g. invalid template submit key)
                    // must not spin forever and block later items in the queue.
                    let retry_sleep = {
                        let mut st = self.lock();
                        let alive = st.reg.terminals.get(&id).is_some_and(|t| t.is_live());
                        if !alive || st.followups.generation(id) != expected_gen {
                            st.followups.withdraw_terminal(id, !alive);
                            false
                        } else if err.kind != "unavailable" {
                            if st.followups.queues.get(&id).and_then(|q| q.front()).is_some_and(|f| f.message_id == message_id) {
                                st.followups.queues.get_mut(&id).unwrap().pop_front();
                            }
                            if let Some(rec) = st.followups.records.get_mut(&message_id) {
                                rec.state = "failed";
                            }
                            false
                        } else {
                            true
                        }
                    };
                    if retry_sleep {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::Status;
    use crate::terminals::{NewTerminal, Registry};

    fn live_terminal(id: u32, reported: bool, state: Option<&str>) -> Terminal {
        let mut reg = Registry::default();
        let real_id = reg
            .create(
                NewTerminal {
                    argv: vec!["sh".into()],
                    cwd: ".".into(),
                    cols: 80,
                    rows: 24,
                    sized: true,
                    identity: "test".into(),
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        let mut t = reg.terminals.remove(&real_id).unwrap();
        t.address = address(id);
        t.reported = reported;
        t.status = state.map(|s| Status {
            state: s.to_owned(),
            kind: None,
            progress: None,
            app: "claude-code".into(),
            title: String::new(),
            msg: String::new(),
        });
        t
    }

    #[test]
    fn ready_for_followup_guards_working_blocked_error_and_first_task() {
        let working_t = live_terminal(1, true, Some("working"));
        assert!(!ready_for_followup(&working_t, false));
        assert!(!ready_for_followup(&working_t, true));

        let blocked_t = live_terminal(1, true, Some("blocked"));
        assert!(!ready_for_followup(&blocked_t, false));
        assert!(ready_for_followup(&blocked_t, true));

        let error_t = live_terminal(1, true, Some("error"));
        assert!(!ready_for_followup(&error_t, false));
        assert!(!ready_for_followup(&error_t, true));

        let mut first_task = live_terminal(1, true, Some("idle"));
        first_task.first_task_turn = Some(0);
        assert!(!ready_for_followup(&first_task, false));

        let done_t = live_terminal(1, true, Some("done"));
        assert!(ready_for_followup(&done_t, false));

        let plain_t = live_terminal(1, false, None);
        assert!(ready_for_followup(&plain_t, false));
    }

    #[test]
    fn store_dedup_generation_withdraw_hold_across_interrupt_and_record_cap() {
        let mut store = Store::default();
        assert_eq!(store.generation(7), 0);

        store.insert_record(
            7,
            "m1".into(),
            Record { terminal: 7, generation: 0, state: "queued", status: Some("working".into()), turn: 3, started: None },
            Some((0, "t1".into(), "k1".into())),
        );
        store.queues.entry(7).or_default().push_back(QueuedItem {
            message_id: "m1".into(),
            text: "hi".into(),
            caller: Some("t1".into()),
            force: false,
            generation: 0,
            program_epoch: 0,
        });

        // Uncertain/unconfirmed hold persists across interrupt (clear_hold=false) so a new G+1
        // message in the same turn cannot submit leftover pasted text until turn advances.
        assert!(store.hold(7, 0, 3));
        assert!(store.is_held(7, 3));
        let withdrawn = store.withdraw_terminal(7, false);
        assert_eq!(withdrawn, 1);
        assert_eq!(store.generation(7), 1);
        assert_eq!(store.program_epoch(7), 0, "interrupt must not bump program_epoch");
        assert_eq!(store.records["m1"].state, "withdrawn");
        assert!(store.queues.get(&7).is_none());
        assert!(store.is_held(7, 3), "interrupt must keep uncertain hold for the same turn");
        assert!(!store.is_held(7, 4), "advancing turn releases the hold");

        // Program finish/holder_lost (clear_hold=true) bumps program_epoch, clears the hold,
        // and rejects any late hold attempt from the old program_epoch (e.g. kept terminal recovery).
        store.withdraw_terminal(7, true);
        assert_eq!(store.program_epoch(7), 1);
        assert!(!store.is_held(7, 3));
        assert!(!store.hold(7, 0, 3), "stale program_epoch must not re-apply hold after holder_lost");
        assert!(!store.is_held(7, 3));

        // Old dedup key does not collide with new generation or another sender.
        assert!(!store.dedup.contains_key(&(7, 1, "t1".into(), "k1".into())));
        assert!(!store.dedup.contains_key(&(7, 0, "t2".into(), "k1".into())));

        // Keyless records are bounded to MAX_RECORDS_PER_TERMINAL (no unbounded growth).
        for i in 0..(MAX_RECORDS_PER_TERMINAL + 50) {
            store.insert_record(
                7,
                format!("keyless-{i}"),
                Record { terminal: 7, generation: 2, state: "delivered", status: None, turn: i as u64, started: None },
                None,
            );
        }
        assert!(store.records.len() <= MAX_RECORDS_PER_TERMINAL);

        store.forget_terminal(7);
        assert!(store.records.is_empty());
        assert!(store.dedup.is_empty());
    }

    #[tokio::test]
    async fn core_enqueue_dedup_withdraw_and_paste_gap_uncertain_guard() {
        use crate::api::CoreInfo;
        use crate::paths::Paths;
        use crate::runtime::now_ms;

        let root = std::env::temp_dir().join(format!("hc-followup-{}", crate::platform::random_hex()));
        let paths = Paths {
            state: root.join("state"),
            config: root.join("config.toml"),
            socket: root.join("run/core.sock"),
            holder_socket: root.join("run/core.holder.sock"),
        };
        paths.create_dirs().unwrap();
        let core = Core::start(paths, CoreInfo { id: "test".into(), name: "test".into() }).unwrap();

        let id = {
            let mut st = core.lock();
            let id = st
                .reg
                .create(
                    NewTerminal {
                        argv: vec!["claude".into()],
                        cwd: ".".into(),
                        cols: 80,
                        rows: 24,
                        sized: true,
                        identity: "test".into(),
                        ..Default::default()
                    },
                    now_ms(),
                )
                .unwrap();
            let t = st.reg.terminals.get_mut(&id).unwrap();
            t.reported = true;
            t.status = Some(Status {
                state: "working".into(),
                kind: None,
                progress: None,
                app: "claude-code".into(),
                title: String::new(),
                msg: String::new(),
            });
            t.turn = 5;
            st.screens.insert(id, ghostty_vt::Terminal::new(80, 24, 1024));
            id
        };

        let p = FollowUpParams {
            terminal: address(id),
            text: "next step".into(),
            idempotency_key: Some("req-1".into()),
            force: false,
            caller: Some("t9".into()),
        };
        let first = core.enqueue_followup(id, &p).unwrap();
        assert_eq!(first.state, "queued");
        assert!(!first.deduplicated);
        assert_eq!(first.generation, 0);
        assert_eq!(first.position, Some(1));

        // Same (generation, sender, key) deduplicates atomically.
        let dup = core.enqueue_followup(id, &p).unwrap();
        assert!(dup.deduplicated);
        assert_eq!(dup.message_id, first.message_id);

        // Different sender with same key gets a distinct queued item.
        let p_other = FollowUpParams { caller: Some("t10".into()), ..p.clone() };
        let second = core.enqueue_followup(id, &p_other).unwrap();
        assert!(!second.deduplicated);
        assert_ne!(second.message_id, first.message_id);
        assert_eq!(second.position, Some(2));

        // Stop-withdraw bumps generation and withdraws both queued items.
        {
            let mut st = core.lock();
            let withdrawn = st.followups.withdraw_terminal(id, false);
            assert_eq!(withdrawn, 2);
            assert_eq!(st.followups.generation(id), 1);
            assert_eq!(st.followups.records[&first.message_id].state, "withdrawn");
            assert_eq!(st.followups.records[&second.message_id].state, "withdrawn");
        }

        // Invalid template submit key is rejected at enqueue instead of spinning forever.
        {
            let mut st = core.lock();
            st.reg.terminals.get_mut(&id).unwrap().submit = Some("no-such-key-xyz".into());
        }
        let bad = core.enqueue_followup(id, &p);
        assert_eq!(bad.err().map(|e| e.kind).as_deref(), Some("invalid_params"));
        {
            let mut st = core.lock();
            st.reg.terminals.get_mut(&id).unwrap().submit = None;
        }

        // Same idempotency_key in the new generation is accepted cleanly.
        let after_withdraw = core.enqueue_followup(id, &p).unwrap();
        assert!(!after_withdraw.deduplicated);
        assert_eq!(after_withdraw.generation, 1);
        assert_ne!(after_withdraw.message_id, first.message_id);

        // Step::SubmitIfGeneration aborts cleanly (returns submitted=false) if generation bumped mid-gap.
        let (_, submitted) = core
            .type_in_guarded(id, Duration::ZERO, false, |_, _| {
                Ok(((), vec![Step::SubmitIfGeneration { bytes: b"\r".to_vec(), generation: 0 }]))
            })
            .await
            .unwrap();
        assert!(!submitted, "stale generation must abort SubmitIfGeneration without sending Enter");

        drop(core);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn committed_openrpc_schema_matches_code() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/hc.openrpc.json");
        let generated = serde_json::to_string_pretty(&crate::api::openrpc()).unwrap() + "\n";
        if std::env::var_os("HC_UPDATE_SCHEMA").is_some() {
            std::fs::write(&path, &generated).unwrap();
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
        assert_eq!(committed, generated, "schema/hc.openrpc.json is stale");
    }
}
