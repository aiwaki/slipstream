//! Read-only socket attribution in the paired Discord preview. Windows
//! reports a local bind, not a peer, a packet direction or a call.
use std::io;
use std::net::Ipv4Addr;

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
// ambiguous too. Never admit a surviving subset of a shared port.
fn unique(rows: &mut Vec<Binding>) {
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
    unique(&mut rows);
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
        unique(&mut current);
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
            for row in current {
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
    use super::paired::pair_alive;
    let rows = table::read()?;
    let now = table::now();
    // Discard unrelated processes before opening any process handles.
    // The name is only a prefilter. Pair verifies the actual live chain.
    let mut clients = std::collections::HashSet::new();
    crate::owner::parents(|entry| {
        if crate::owner::named(entry, "Discord.exe") {
            clients.insert(entry.th32ProcessID);
        }
    })
    .ok_or_else(|| io::Error::other("Cannot observe Discord processes"))?;
    let snapshot = verified_snapshot(
        pair.discord_pid(),
        rows,
        source,
        pair.discord_start(),
        now,
        |pid, created| {
            if clients.contains(&pid) {
                pair.owns_discord_socket(pid, created)
            } else {
                Ok(false)
            }
        },
        table::read,
    )?;
    if !pair_alive(pair)? {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(snapshot)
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
