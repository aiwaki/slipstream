//! Read-only socket attribution in the paired Discord preview. Windows
//! reports a local bind, not a peer, a packet direction or a call.
use std::collections::HashSet;
use std::io;
use std::net::Ipv4Addr;
use std::time::Instant;

#[cfg(windows)]
mod table;
pub(super) mod window;
pub(super) mod wire;

#[cfg(not(test))]
pub(super) fn clock() -> u64 {
    table::now()
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    local: Ipv4Addr,
    port: u16,
    pid: u32,
    created: u64,
}

// Resolve conflicts before applying any process or address filters. A
// wildcard may overlap a specific address and two identical rows are
// ambiguous too. A conflict on a third port can invalidate a candidate pair.
fn unique(rows: &mut Vec<Binding>, conflicts: &mut Vec<Binding>) {
    rows.sort_unstable_by_key(|r| r.port);
    let mut n = 0;
    for i in 0..rows.len() {
        let port = rows[i].port;
        if port != 0
            && (i == 0 || rows[i - 1].port != port)
            && rows.get(i + 1).is_none_or(|next| next.port != port)
        {
            rows[n] = rows[i];
            n += 1;
        } else if port != 0 && rows[i].pid != 0 {
            conflicts.push(rows[i]);
        }
    }
    rows.truncate(n);
}

// First check the owning process against a pinned launch. Then take a
// second UDP snapshot to reject bind changes during process observation.
// No PID, address, port or creation timestamp is printed.
fn verified_snapshot(
    root: u32,
    mut rows: Vec<Binding>,
    source: Ipv4Addr,
    launch: u64,
    now: u64,
    mut owns: impl FnMut(u32, u64) -> io::Result<bool>,
    reread: impl FnOnce() -> io::Result<Vec<Binding>>,
) -> io::Result<Snapshot> {
    let mut conflicts = Vec::new();
    unique(&mut rows, &mut conflicts);
    rows.retain(|r| {
        (r.local.is_unspecified() || r.local == source)
            && r.pid != 0
            && launch != 0
            && (launch..=now).contains(&r.created)
    });
    rows.sort_unstable_by_key(|r| (r.pid, r.created, r.port));
    let mut accepted = Vec::new();
    for group in rows.chunk_by(|a, b| a.pid == b.pid) {
        // Checking the oldest socket covers every newer one for this PID.
        // On PID reuse skip the entire group until stale rows are gone.
        if owns(group[0].pid, group[0].created)? {
            accepted.extend_from_slice(group);
        }
    }
    let mut stable_set = false;
    if !accepted.is_empty() {
        let mut current = reread()?;
        unique(&mut current, &mut conflicts);
        let before = accepted.len();
        accepted.retain(|r| {
            current
                .binary_search_by_key(&r.port, |row| row.port)
                .is_ok_and(|idx| current[idx] == *r)
        });
        // Counts use the stable intersection. Admission also requires that
        // nothing disappeared or appeared, even after the first read's `now`.
        stable_set = accepted.len() == before;
        if stable_set {
            for row in current.into_iter().chain(conflicts) {
                if row.pid == 0
                    || row.created < launch
                    || !(row.local.is_unspecified() || row.local == source)
                {
                    continue;
                }
                let key = |r: &Binding| (r.pid, r.created, r.port);
                if accepted.binary_search_by_key(&key(&row), key).is_err()
                    && (accepted.binary_search_by_key(&row.pid, |r| r.pid).is_ok()
                        || owns(row.pid, row.created)?)
                {
                    stable_set = false;
                    break;
                }
            }
        }
    }
    Ok(Snapshot {
        stable_set,
        bindings: accepted,
        root,
    })
}

#[cfg(test)]
fn verified(
    rows: Vec<Binding>,
    source: Ipv4Addr,
    launch: u64,
    now: u64,
    owns: impl FnMut(u32, u64) -> io::Result<bool>,
    reread: impl FnOnce() -> io::Result<Vec<Binding>>,
) -> io::Result<Vec<Binding>> {
    Ok(verified_snapshot(0, rows, source, launch, now, owns, reread)?.bindings)
}

// Compare complete generations even when a pair of sockets is replaced
// between ticks and its count does not change. Only the aggregate is printable.
#[derive(PartialEq, Eq)]
pub(super) struct Snapshot {
    stable_set: bool,
    bindings: Vec<Binding>,
    root: u32,
}

impl std::fmt::Display for Snapshot {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let main = self
            .bindings
            .iter()
            .filter(|row| row.pid == self.root)
            .count();
        let wildcard = self
            .bindings
            .iter()
            .filter(|row| row.local.is_unspecified())
            .count();
        write!(
            out,
            "Discord IPv4 UDP bindings | main {main} child {} wildcard {wildcard}",
            self.bindings.len() - main
        )
    }
}

#[derive(Default, PartialEq, Eq)]
pub(super) enum Observation {
    #[default]
    Initial,
    Unavailable,
    Observed(Snapshot),
}

impl Observation {
    pub(super) fn record(&mut self, snapshot: Option<Snapshot>, mut output: impl io::Write) {
        let next = snapshot.map_or(Self::Unavailable, Self::Observed);
        if *self == next {
            return;
        }
        match &next {
            Self::Observed(value) => {
                let _ = writeln!(output, "{value}");
            }
            _ => {
                let _ = writeln!(output, "Discord IPv4 UDP bindings | unavailable");
            }
        }
        *self = next;
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) fn sample(pair: &super::paired::Pair, source: Ipv4Addr) -> io::Result<Snapshot> {
    sample_with_stamp(pair, source).map(|(snapshot, _)| snapshot)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) fn sample_with_stamp(
    pair: &super::paired::Pair,
    source: Ipv4Addr,
) -> io::Result<(Snapshot, Instant)> {
    let result = observe(
        pair.discord_pid(),
        source,
        pair.discord_start(),
        table::read,
        table::now,
        discord_clients,
        |pid, created| pair.owns_discord_socket(pid, created),
    )?;
    if !super::paired::pair_alive(pair)? {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(result)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn discord_clients() -> io::Result<HashSet<u32>> {
    // Discard unrelated processes before opening any process handles.
    // The name is only a prefilter. Pair verifies the actual live chain.
    let mut clients = HashSet::new();
    crate::owner::parents(|entry| {
        if crate::owner::named(entry, "Discord.exe") {
            clients.insert(entry.th32ProcessID);
        }
    })
    .ok_or_else(|| io::Error::other("Cannot observe Discord processes"))?;
    Ok(clients)
}

fn observe(
    root: u32,
    source: Ipv4Addr,
    launch: u64,
    mut read: impl FnMut() -> io::Result<Vec<Binding>>,
    now: impl FnOnce() -> u64,
    mut clients: impl FnMut() -> io::Result<HashSet<u32>>,
    owns: impl FnMut(u32, u64) -> io::Result<bool>,
) -> io::Result<(Snapshot, Instant)> {
    // Take a fresh process list after each table read. Keep other rows
    // as unowned so they still participate in shared-port detection.
    let mut prefilter = |mut rows: Vec<Binding>| -> io::Result<_> {
        let clients = clients()?;
        for row in &mut rows {
            if !clients.contains(&row.pid) {
                row.pid = 0;
            }
        }
        Ok(rows)
    };
    let mut stamp = Instant::now();
    let rows = read()?;
    let now = now();
    let snapshot = verified_snapshot(root, prefilter(rows)?, source, launch, now, owns, || {
        // Bound the age of the final read, including scheduling and
        // ownership checks before the worker hands the result back.
        stamp = Instant::now();
        prefilter(read()?)
    })?;
    Ok((snapshot, stamp))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);
    const ROW: Binding = Binding {
        local: Ipv4Addr::UNSPECIFIED,
        port: 49961,
        pid: 7,
        created: 101,
    };

    #[test]
    fn ambiguous_bindings_are_rejected_before_filtering_and_again_on_reread() {
        for other in [
            ROW,
            Binding {
                local: SOURCE,
                ..ROW
            },
            Binding {
                pid: 0,
                created: 0,
                ..ROW
            },
            Binding {
                local: Ipv4Addr::LOCALHOST,
                pid: 11,
                ..ROW
            },
        ] {
            let both = vec![other, ROW];
            assert!(
                verified(both.clone(), SOURCE, 90, 110, |_, _| panic!(), || panic!())
                    .unwrap()
                    .is_empty()
            );
            assert!(
                verified(vec![ROW], SOURCE, 90, 110, |_, _| Ok(true), || Ok(both))
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn a_rebind_or_exit_invalidates_the_first_observation() {
        for current in [
            vec![],
            vec![Binding { pid: 8, ..ROW }],
            vec![Binding {
                created: 102,
                ..ROW
            }],
            vec![Binding {
                local: SOURCE,
                ..ROW
            }],
            vec![Binding { port: 49962, ..ROW }],
        ] {
            assert!(
                verified(vec![ROW], SOURCE, 90, 110, |_, _| Ok(true), || Ok(current))
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(verified(
            vec![ROW],
            SOURCE,
            90,
            110,
            |_, _| Ok(true),
            || Err(io::ErrorKind::PermissionDenied.into())
        )
        .is_err());
    }

    #[test]
    fn invalid_binds_never_trigger_process_checks() {
        for row in [
            Binding {
                local: Ipv4Addr::LOCALHOST,
                ..ROW
            },
            Binding { port: 0, ..ROW },
            Binding { pid: 0, ..ROW },
            Binding {
                created: 111,
                ..ROW
            },
            Binding { created: 89, ..ROW },
        ] {
            assert!(
                verified(vec![row], SOURCE, 90, 110, |_, _| panic!(), || panic!())
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(
            verified(vec![ROW], SOURCE, 90, 110, |_, _| Ok(false), || panic!())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn two_child_sockets_are_checked_once_against_the_earliest_binding() {
        let rows = vec![
            Binding {
                port: 49964,
                created: 100,
                ..ROW
            },
            ROW,
            Binding {
                local: SOURCE,
                port: 49963,
                pid: 1,
                ..ROW
            },
        ];
        let mut checks = vec![];
        let live = verified_snapshot(
            1,
            rows.clone(),
            SOURCE,
            90,
            110,
            |pid, created| {
                checks.push((pid, created));
                Ok(true)
            },
            || Ok(rows),
        )
        .unwrap();
        assert_eq!(checks, [(1, 101), (7, 100)]);
        assert!(live.stable_set);
        assert_eq!(
            live.to_string(),
            "Discord IPv4 UDP bindings | main 1 child 2 wildcard 2"
        );
    }

    #[test]
    fn proof_age_includes_the_final_table_read_and_owner_checks() {
        let mut reads = Vec::new();
        let (snapshot, stamp) = observe(
            1,
            SOURCE,
            90,
            || {
                reads.push(Instant::now());
                Ok(vec![ROW, Binding { port: 49962, ..ROW }])
            },
            || 110,
            || Ok(HashSet::from([7])),
            |_, _| Ok(true),
        )
        .unwrap();
        assert!(snapshot.stable_set);
        assert_eq!(reads.len(), 2);
        assert!((reads[0]..=reads[1]).contains(&stamp));
    }

    #[test]
    fn refreshing_the_process_list_preserves_port_conflicts_and_propagates_errors() {
        let run = |refresh| {
            let pair = vec![ROW, Binding { port: 49962, ..ROW }];
            let mut after = pair.clone();
            after.push(Binding { pid: 42, ..ROW });
            let mut reads = [pair, after].into_iter();
            let mut lists = [Ok(HashSet::from([7])), refresh].into_iter();
            observe(
                1,
                SOURCE,
                90,
                || Ok(reads.next().unwrap()),
                || 110,
                || lists.next().unwrap(),
                |pid, _| {
                    assert_eq!(pid, 7);
                    Ok(true)
                },
            )
        };
        let (snapshot, _) = run(Ok(HashSet::from([7]))).unwrap();
        assert!(!snapshot.stable_set);
        assert_eq!(snapshot.bindings.len(), 1);
        assert!(matches!(
            run(Err(io::ErrorKind::PermissionDenied.into())),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    fn a_new_child_after_the_first_process_list_invalidates_the_pair() {
        let pair = vec![ROW, Binding { port: 49962, ..ROW }];
        let mut after = pair.clone();
        after.push(Binding {
            pid: 8,
            created: 111,
            port: 49963,
            ..ROW
        });
        let mut reads = [pair, after].into_iter();
        let mut clients = [HashSet::from([7]), HashSet::from([7, 8])].into_iter();
        let (snapshot, _) = observe(
            1,
            SOURCE,
            90,
            || Ok(reads.next().unwrap()),
            || 110,
            || Ok(clients.next().unwrap()),
            |pid, _| Ok(matches!(pid, 7 | 8)),
        )
        .unwrap();
        assert!(!snapshot.stable_set);
    }

    #[test]
    fn a_stable_intersection_must_not_hide_a_changing_bind_set() {
        let pair = vec![ROW, Binding { port: 49962, ..ROW }];
        let third = Binding { port: 49963, ..ROW };
        let triple = |r| vec![r, pair[1], pair[0]];
        let sample = |before, after| {
            let snapshot = verified_snapshot(
                1,
                before,
                SOURCE,
                90,
                110,
                |pid, _| Ok(matches!(pid, 1 | 7 | 8)),
                || Ok(after),
            )
            .unwrap();
            assert_eq!(
                snapshot.to_string(),
                "Discord IPv4 UDP bindings | main 0 child 2 wildcard 2"
            );
            snapshot.stable_set
        };
        for extra in [
            third,
            Binding { pid: 8, ..third },
            Binding { pid: 1, ..third },
        ] {
            assert!(!sample(triple(extra), pair.clone()));
            assert!(!sample(pair.clone(), triple(extra)));
        }
        assert!(!sample(
            pair.clone(),
            triple(Binding {
                created: 111,
                ..third
            })
        ));
        assert!(!sample(
            triple(third),
            triple(Binding {
                created: 108,
                ..third
            })
        ));
        assert!(sample(pair.clone(), triple(Binding { pid: 42, ..third })));
        let mut conflict = triple(third);
        conflict.push(Binding { pid: 42, ..third });
        assert!(!sample(pair.clone(), conflict.clone()));
        assert!(!sample(conflict.clone(), pair.clone()));
        conflict[0].pid = 43;
        assert!(sample(pair.clone(), conflict));
        assert!(sample(pair.clone(), vec![pair[1], pair[0]]));
    }

    #[test]
    fn unchanged_count_still_reports_turnover_and_gaps_without_identifiers() {
        let mut history = Observation::default();
        let mut output = Vec::new();
        let pair = |time| {
            Some(Snapshot {
                stable_set: true,
                bindings: vec![
                    Binding {
                        created: time,
                        ..ROW
                    },
                    Binding {
                        port: 49962,
                        created: time,
                        ..ROW
                    },
                ],
                root: 1,
            })
        };
        for sample in [pair(90), pair(90), pair(95), None, None, pair(95)] {
            history.record(sample, &mut output);
        }
        let visible = String::from_utf8(output).unwrap();
        assert_eq!(visible.matches("main 0 child 2 wildcard 2").count(), 3);
        assert_eq!(visible.matches("unavailable").count(), 1);
        assert!(!visible.contains("4996"));
    }
}
