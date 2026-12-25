//! Two distinct namespaces, three (kind, value) keys, two retained entries and
//! two ticks of TTL. Time is quotiented by remaining lifetime. Zero means an
//! expired but still resident entry: a clock tick alone does not evict it.
use broxy_vault::{RefHandle, RefKind, TaintLevel, Vault, VaultConfig, VaultError};
use std::collections::{HashSet, VecDeque};
use std::num::NonZeroU32;

const KEYS: [(RefKind, &[u8]); 3] = [
    (RefKind::Secret, b"a"),
    (RefKind::Env, b"a"),
    (RefKind::Secret, b"b"),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Session {
    ttl: [Option<u8>; 3],
    sealed: bool,
    // Witnesses retained across successful burns, independently of the new TTL slots.
    retired: [bool; 3],
}

type State = [Session; 2];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Action {
    Put(usize, usize),
    Resolve {
        owner: usize,
        reader: usize,
        key: usize,
    },
    Tick,
    Reseed(usize, bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Reply {
    Stored,
    Full,
    Sealed,
    Found,
    Missing,
    Tick,
    Burned,
    EntropyFailure,
}

fn count(session: Session) -> usize {
    session.ttl.iter().flatten().count()
}

fn evict(session: &mut Session) {
    for slot in &mut session.ttl {
        if *slot == Some(0) {
            *slot = None;
        }
    }
}

fn transition(state: &mut State, action: Action) -> Reply {
    match action {
        Action::Tick => {
            for ticks in state.iter_mut().flat_map(|s| s.ttl.iter_mut().flatten()) {
                *ticks = ticks.saturating_sub(1);
            }
            Reply::Tick
        }
        Action::Reseed(s, ok) => {
            let session = &mut state[s];
            for (old, live) in session.retired.iter_mut().zip(session.ttl) {
                *old |= ok && live.is_some();
            }
            session.ttl = [None; 3];
            session.sealed = !ok;
            if ok {
                Reply::Burned
            } else {
                Reply::EntropyFailure
            }
        }
        Action::Put(s, k) => {
            let session = &mut state[s];
            if session.sealed {
                return Reply::Sealed;
            }
            if !session.ttl[k].is_some_and(|n| n > 0) {
                if session.ttl[k].is_some() || count(*session) == 2 {
                    evict(session);
                }
                if count(*session) == 2 {
                    return Reply::Full;
                }
            }
            session.ttl[k] = Some(2);
            Reply::Stored
        }
        Action::Resolve { owner, reader, key } => {
            if owner != reader {
                return Reply::Missing;
            }
            match state[reader].ttl[key] {
                Some(0) => {
                    evict(&mut state[reader]);
                    Reply::Missing
                }
                Some(_) => Reply::Found,
                None => Reply::Missing,
            }
        }
    }
}

fn actions() -> Vec<Action> {
    let mut all = vec![Action::Tick];
    for s in 0..2 {
        all.extend([Action::Reseed(s, true), Action::Reseed(s, false)]);
        for key in 0..KEYS.len() {
            all.push(Action::Put(s, key));
            for reader in 0..2 {
                all.push(Action::Resolve {
                    owner: s,
                    reader,
                    key,
                });
            }
        }
    }
    all
}

fn path(parents: &[Option<(usize, Action)>], mut idx: usize, last: Action) -> Vec<Action> {
    let mut result = vec![last];
    while let Some((p, a)) = parents[idx] {
        result.push(a);
        idx = p;
    }
    result.reverse();
    result
}

fn valid(before: State, after: State, a: Action, reply: Reply) -> bool {
    if after
        .iter()
        .any(|s| count(*s) > 2 || s.sealed && count(*s) != 0)
    {
        return false;
    }
    for session in after {
        for (key, slot) in session.ttl.iter().enumerate() {
            if slot.is_some() && (KEYS[key].0.taint() == TaintLevel::Clean) != (key == 1) {
                return false;
            }
        }
    }
    match a {
        Action::Resolve { owner, reader, key } => {
            let live = owner == reader && before[owner].ttl[key].is_some_and(|t| t > 0);
            (reply == Reply::Found) == live
        }
        Action::Put(s, _) if before[s].sealed => reply == Reply::Sealed && before == after,
        Action::Reseed(s, false) => after[s].sealed && count(after[s]) == 0,
        _ => true,
    }
}

#[test]
fn exhaustive() -> Result<(), VaultError> {
    let start = State::default();
    let mut seen = HashSet::from([start]);
    let mut queue = VecDeque::from([(start, 0)]);
    let mut parents = vec![None];
    let mut covered = HashSet::new();
    let all = actions();
    let mut replayed_post_reseed_reput = 0;
    let mut edges = 0;
    while let Some((state, idx)) = queue.pop_front() {
        for &a in &all {
            edges += 1;
            let mut next = state;
            let reply = transition(&mut next, a);
            assert!(valid(state, next, a, reply), "{:?}", path(&parents, idx, a));
            // Replay each operation/outcome in each local pre-state. Resolves
            // use a concrete minted handle (including resident expired ones).
            let local = match a {
                Action::Put(s, _) | Action::Reseed(s, _) => Some(state[s]),
                Action::Resolve { owner, key, .. } if state[owner].ttl[key].is_some() => {
                    Some(state[owner])
                }
                Action::Resolve { .. } => None,
                Action::Tick => Some(state[0]),
            };
            let reader_slot = match a {
                Action::Resolve { reader, key, .. } => state[reader].ttl[key],
                _ => None,
            };
            if let Some(s) = local
                && covered.insert((a, reply, s, reader_slot))
            {
                replayed_post_reseed_reput += usize::from(replay(&path(&parents, idx, a))?);
            }
            if next != state && seen.insert(next) {
                queue.push_back((next, parents.len()));
                parents.push(Some((idx, a)));
            }
        }
    }
    assert!(replayed_post_reseed_reput > 0);
    // Detect accidental pruning even if every remaining transition is valid.
    assert_eq!(
        (seen.len(), edges, covered.len()),
        (92_416, 2_125_568, 8_384)
    );
    eprintln!(
        "vault: {} states, {edges} edges, {} replay traces, including {replayed_post_reseed_reput} post-reseed reput",
        seen.len(),
        covered.len()
    );
    Ok(())
}

fn replay(trace: &[Action]) -> Result<bool, VaultError> {
    let config = VaultConfig {
        ttl_ms: 2,
        max_entries: 2,
        ..VaultConfig::default()
    };
    let mut vaults = [
        Vault::new_scoped(config, NonZeroU32::MIN)?,
        Vault::new_scoped(config, NonZeroU32::new(2).expect("namespace two"))?,
    ];
    let mut handles: [[Option<RefHandle>; 3]; 2] = Default::default();
    // The observer retains all retired generations, even after the same key is put again.
    let mut retired: [[Vec<RefHandle>; 3]; 2] = Default::default();
    let mut post_reseed_reput = false;
    let mut just_burned: Option<(usize, [Option<u8>; 3])> = None;
    let mut state = State::default();
    let mut now = 0;
    let mut burned = [0; 2];
    for &a in trace {
        let before = state;
        let reply = transition(&mut state, a);
        match a {
            Action::Tick => now += 1,
            Action::Put(s, k) => {
                let (kind, value) = KEYS[k];
                match vaults[s].put(kind, value, now) {
                    Ok(h) => {
                        assert_eq!(reply, Reply::Stored, "{trace:?}");
                        assert_eq!(h.taint() == TaintLevel::Clean, k == 1, "{trace:?}");
                        if before[s].ttl[k].is_some_and(|t| t > 0) {
                            assert_eq!(handles[s][k].as_ref(), Some(&h), "{trace:?}");
                        }
                        if just_burned
                            .is_some_and(|(owner, slots)| owner == s && slots[k].is_some())
                        {
                            assert!(state[s].retired[k] && !retired[s][k].is_empty());
                            post_reseed_reput = true;
                        }
                        handles[s][k] = Some(h);
                    }
                    Err(VaultError::Sealed) => assert_eq!(reply, Reply::Sealed, "{trace:?}"),
                    Err(VaultError::CapacityExceeded { limit: 2 }) => {
                        assert_eq!(reply, Reply::Full, "{trace:?}")
                    }
                    Err(e) => return Err(e),
                }
            }
            Action::Resolve { owner, reader, key } => {
                if let Some(h) = &handles[owner][key] {
                    match vaults[reader].verify_stored_eq(h, KEYS[key].1, now) {
                        Ok(matched) => {
                            assert_eq!(reply, Reply::Found, "{trace:?}");
                            assert!(matched, "{trace:?}");
                            assert_eq!(!h.is_tainted(), key == 1, "{trace:?}");
                        }
                        Err(VaultError::NotFound(_)) => {
                            assert_eq!(reply, Reply::Missing, "{trace:?}")
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    assert_eq!(reply, Reply::Missing, "{trace:?}");
                }
            }
            Action::Reseed(s, true) => {
                assert_eq!(vaults[s].burn_and_reseed()?, count(before[s]), "{trace:?}")
            }
            Action::Reseed(s, false) => {
                let err = VaultError::EntropyUnavailable("injected".into());
                assert_eq!(
                    vaults[s].burn_and_reseed_with(|| Err(err.clone())),
                    Err(err),
                    "{trace:?}"
                );
            }
        }
        just_burned = match a {
            Action::Reseed(s, true) => Some((s, before[s].ttl)),
            _ => None,
        };
        for s in 0..2 {
            let inserted = matches!(a, Action::Put(i,k) if i==s && reply==Reply::Stored && !before[s].ttl[k].is_some_and(|t| t>0));
            burned[s] += count(before[s]) + usize::from(inserted) - count(state[s]);
            let stats = vaults[s].stats();
            assert_eq!(stats.live_entries, count(state[s]), "{trace:?}");
            assert_eq!(vaults[s].retained_bytes(), count(state[s]), "{trace:?}");
            assert_eq!(stats.burned_total, burned[s], "{trace:?}");
            assert_eq!(stats.sealed, state[s].sealed, "{trace:?}");
            for (key, &(_, bytes)) in KEYS.iter().enumerate() {
                if state[s].ttl[key].is_some_and(|n| n > 0) {
                    let h = handles[s][key].as_ref().expect("live handle was minted");
                    assert!(vaults[s].verify_stored_eq(h, bytes, now)?, "{trace:?}");
                    assert_eq!(
                        !broxy_vault::is_tainted_text(h.as_str()),
                        key == 1,
                        "{trace:?}"
                    );
                }
            }
            if matches!(a,Action::Reseed(owner,_) if owner==s) {
                for (current, old) in handles[s].iter_mut().zip(&mut retired[s]) {
                    old.extend(current.take());
                }
            }
            for (key, generation) in retired[s].iter().enumerate() {
                assert!(!state[s].retired[key] || !generation.is_empty());
                for h in generation {
                    assert!(
                        matches!(
                            vaults[s].verify_stored_eq(h, KEYS[key].1, now),
                            Err(VaultError::NotFound(_))
                        ),
                        "{trace:?}"
                    );
                }
            }
            let tainted = [0, 2]
                .into_iter()
                .filter(|&k| state[s].ttl[k].is_some())
                .count();
            assert_eq!(stats.tainted_entries, tainted, "{trace:?}");
        }
    }
    Ok(post_reseed_reput)
}
