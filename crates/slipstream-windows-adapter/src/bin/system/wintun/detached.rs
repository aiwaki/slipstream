//! Shared, read-only Discord restart gate. PnP can remove a device long
//! before IP Helper drops its interface row. No identity returned here
//! authorizes opening, reconfiguring or deleting an existing adapter.
use std::io;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND};

// Keep the same IP Helper responses in portable tray tests.
#[cfg(all(test, not(windows)))]
const ERROR_FILE_NOT_FOUND: u32 = 2;
#[cfg(all(test, not(windows)))]
const ERROR_NOT_FOUND: u32 = 1168;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Link {
    pub(super) luid: u64,
    pub(super) index: u32,
    pub(super) alias: [u16; 16],
    pub(super) guid: (u32, u16, u16, [u8; 8]),
    pub(super) received: u64,
    pub(super) sent: u64,
    pub(super) detached: bool,
}

pub(super) fn busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Адаптер Slipstream занят или изменился. Проверь другие запущенные копии.",
    )
}

// Windows can retire the second session before removing the first one's
// row. Only a shrinking set is admissible, regardless of enumeration order.
// Check every survivor even while the count alone prevents a restart.
pub(crate) fn permits_restart(previous: &[Link], current: &[Link]) -> io::Result<bool> {
    let mut ready = current.len() <= 1;
    for next in current {
        let old = previous
            .iter()
            .find(|old| old.luid == next.luid)
            .ok_or_else(busy)?;
        if *old
            != (Link {
                detached: old.detached,
                ..*next
            })
            || (old.detached && !next.detached)
        {
            return Err(busy());
        }
        ready &= old.detached && next.detached;
    }
    Ok(ready)
}

fn watched(previous: &[Link], current: &[Link], luid: u64, index: u32) -> bool {
    previous
        .iter()
        .chain(current)
        .any(|link| link.luid == luid || link.index == index)
}

#[cfg(test)]
#[test]
fn address_and_route_checks_include_disappeared_rows_by_either_identifier() {
    let gone = Link {
        luid: 7,
        index: 3,
        received: 0,
        sent: 0,
        alias: [48; 16],
        guid: (1, 0, 0, [0; 8]),
        detached: true,
    };
    let survivor = Link {
        luid: 8,
        index: 4,
        ..gone
    };
    let old = [gone, survivor];
    for (luid, index) in [(7, 0), (0, 3), (8, 0), (0, 4)] {
        assert!(watched(&old, &[survivor], luid, index));
    }
    assert!(watched(&old, &[], 7, 0));
    assert!(watched(&[], &old, 0, 3));
    assert!(!watched(&old, &[survivor], 9, 5));
}

#[derive(PartialEq, Eq)]
enum Bindings {
    Detached,
    Present,
    MissingInterface,
}

fn bindings(statuses: [u32; 2]) -> io::Result<Bindings> {
    for code in statuses {
        match code {
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND | 0 => {}
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    // A live binding in either family wins over a missing interface in the other.
    Ok(if statuses.contains(&0) {
        Bindings::Present
    } else if statuses.contains(&ERROR_FILE_NOT_FOUND) {
        Bindings::MissingInterface
    } else {
        Bindings::Detached
    })
}

fn snapshot_with(
    expected: &[Link],
    mut tables: impl FnMut(&[Link]) -> io::Result<Vec<Link>>,
    mut ip_status: impl FnMut(&Link) -> [u32; 2],
) -> io::Result<Vec<Link>> {
    let mut observe = || -> io::Result<_> {
        // Keep watching every original LUID and index on both reads, even
        // if the first interface table no longer listed some of them.
        let mut found = tables(expected)?;
        let mut disappearing = false;
        let mut stable = true;
        for link in &mut found {
            let state = bindings(ip_status(link))?;
            link.detached &= link.guid != Default::default();
            stable &= link.detached && expected.contains(link) && state != Bindings::Present;
            disappearing |= state == Bindings::MissingInterface;
            link.detached &= state == Bindings::Detached;
        }
        Ok((found, disappearing && stable))
    };
    let (found, recheck) = observe()?;
    // PnP can remove one of several detached rows between GetIfTable2
    // and GetIpInterfaceEntry. Recheck all original IDs once. Missing rows
    // were marked non-detached above, so none can survive this comparison.
    if recheck {
        let (again, _) = observe()?;
        if again
            .iter()
            .any(|link| !link.detached || !found.contains(link))
        {
            return Err(busy());
        }
        return Ok(again);
    }
    Ok(found)
}

#[cfg(windows)]
pub(crate) fn snapshot(expected: &[Link]) -> io::Result<Vec<Link>> {
    snapshot_with(expected, read_tables, ip_status)
}

#[cfg(windows)]
fn read_tables(expected: &[Link]) -> io::Result<Vec<Link>> {
    use super::tables::{preview_link, status, table_any, ADAPTER_PREFIX};
    use windows_sys::Win32::{
        NetworkManagement::{
            IpHelper::{
                GetIfTable2, GetIpForwardTable2, GetUnicastIpAddressTable, MIB_IF_ROW2,
                MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW,
            },
            Ndis::{IfOperStatusDown, MediaConnectStateUnknown},
        },
        Networking::WinSock::AF_UNSPEC,
    };

    let mut found: Vec<Link> = Vec::new();
    let conflict = table_any!(GetIfTable2(), |row: &MIB_IF_ROW2| {
        // SAFETY: Value is the numeric view of the initialized IP Helper LUID.
        let luid = unsafe { row.InterfaceLuid.Value };
        if !preview_link(row) {
            // Renaming the original link is not proof of its removal.
            return watched(expected, &[], luid, row.InterfaceIndex);
        }
        if luid == 0
            || row.InterfaceIndex == 0
            || row.OperStatus != IfOperStatusDown
            || row.MediaConnectState != MediaConnectStateUnknown
        {
            return true;
        }
        let guid = row.InterfaceGuid;
        let link = Link {
            luid,
            index: row.InterfaceIndex,
            alias: std::array::from_fn(|i| row.Alias[ADAPTER_PREFIX.len() + i]),
            guid: (guid.data1, guid.data2, guid.data3, guid.data4),
            received: row.InOctets,
            sent: row.OutOctets,
            detached: row.InterfaceAndOperStatusFlags._bitfield == 0,
        };
        if watched(&found, &[], luid, row.InterfaceIndex)
            || found
                .iter()
                .any(|old| old.alias == link.alias || old.guid == link.guid)
        {
            return true;
        }
        found.push(link);
        false
    });
    if conflict {
        return Err(busy());
    }
    // Include disappeared rows for one final check of both IP families.
    if !expected.is_empty() || !found.is_empty() {
        let matches = |luid, index| watched(expected, &found, luid, index);
        if table_any!(
            GetIpForwardTable2(AF_UNSPEC),
            |row: &MIB_IPFORWARD_ROW2| unsafe {
                matches(row.InterfaceLuid.Value, row.InterfaceIndex)
            }
        ) || table_any!(
            GetUnicastIpAddressTable(AF_UNSPEC),
            |row: &MIB_UNICASTIPADDRESS_ROW| unsafe {
                matches(row.InterfaceLuid.Value, row.InterfaceIndex)
            }
        ) {
            return Err(busy());
        }
    }
    Ok(found)
}

#[cfg(windows)]
fn ip_status(link: &Link) -> [u32; 2] {
    use windows_sys::Win32::{
        NetworkManagement::{
            IpHelper::{GetIpInterfaceEntry, MIB_IPINTERFACE_ROW},
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
    };
    [AF_INET, AF_INET6].map(|family| {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceLuid: NET_LUID_LH { Value: link.luid },
            InterfaceIndex: link.index,
            ..Default::default()
        };
        // SAFETY: the LUID selects a single stack-owned row.
        unsafe { GetIpInterfaceEntry(&mut row) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIRST: Link = Link {
        luid: 7,
        index: 3,
        received: 1024,
        sent: 48,
        alias: [48; 16],
        guid: (1, 0, 0, [0; 8]),
        detached: true,
    };
    const SECOND: Link = Link {
        luid: 8,
        index: 4,
        alias: [49; 16],
        guid: (2, 0, 0, [0; 8]),
        ..FIRST
    };
    const MISSING: [u32; 2] = [ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND];
    const THIRD: Link = Link {
        luid: 9,
        index: 5,
        alias: [50; 16],
        guid: (3, 0, 0, [0; 8]),
        ..FIRST
    };

    #[test]
    fn retiring_multiple_links_rechecks_the_whole_set_before_restart() {
        for (prior, survivor) in [
            (vec![FIRST, SECOND], vec![FIRST]),
            (vec![SECOND, FIRST], vec![SECOND]),
            (vec![FIRST, SECOND], vec![]),
            (vec![FIRST, SECOND, THIRD], vec![THIRD, FIRST]),
        ] {
            let mut reads = [prior.clone(), survivor.clone()].into_iter();
            let actual = snapshot_with(
                &prior,
                |watch| {
                    assert!(watch == prior);
                    Ok(reads.next().unwrap())
                },
                |row| {
                    if survivor.contains(row) {
                        [ERROR_NOT_FOUND; 2]
                    } else {
                        MISSING
                    }
                },
            )
            .unwrap();
            assert_eq!(
                permits_restart(&prior, &actual).unwrap(),
                survivor.len() <= 1
            );
            assert!(actual == survivor && reads.next().is_none());
        }
    }

    #[test]
    fn only_explicit_absence_of_both_ip_families_qualifies() {
        assert!(bindings([ERROR_NOT_FOUND; 2]).unwrap() == Bindings::Detached);
        for pending in [0, ERROR_FILE_NOT_FOUND] {
            assert!(bindings([pending, ERROR_NOT_FOUND]).unwrap() != Bindings::Detached);
            assert!(bindings([ERROR_NOT_FOUND, pending]).unwrap() != Bindings::Detached);
            assert!(bindings([pending, 5]).is_err());
        }
    }

    #[test]
    fn retiring_multiple_links_rejects_reappearance_or_mutation_on_either_read() {
        let prior = [FIRST, SECOND, THIRD];
        for survivor in [
            FIRST,
            THIRD,
            Link { sent: 49, ..SECOND },
            Link {
                index: 42,
                ..SECOND
            },
            Link {
                detached: false,
                ..SECOND
            },
        ] {
            // FIRST vanishes during the initial read, THIRD was already
            // absent. Only the unchanged and still detached SECOND may remain.
            let mut reads = [vec![FIRST, SECOND], vec![survivor]].into_iter();
            let mut codes = [MISSING, [ERROR_NOT_FOUND; 2], [ERROR_NOT_FOUND; 2]].into_iter();
            let got = snapshot_with(
                &prior,
                |watch| {
                    assert!(watch == prior);
                    Ok(reads.next().unwrap())
                },
                |_| codes.next().unwrap(),
            );
            assert!(matches!(got, Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
            assert!(reads.next().is_none());
        }
        for (row, state) in [
            (
                Link {
                    received: 1025,
                    ..SECOND
                },
                [ERROR_NOT_FOUND; 2],
            ),
            (SECOND, [0, ERROR_NOT_FOUND]),
            (THIRD, [ERROR_NOT_FOUND; 2]),
        ] {
            // A second read must not erase a change seen on the first one.
            let mut once = Some(vec![FIRST, row]);
            let mut codes = [MISSING, state].into_iter();
            let found = snapshot_with(
                &prior[..2],
                |_| Ok(once.take().unwrap()),
                |_| codes.next().unwrap(),
            )
            .unwrap();
            assert!(permits_restart(&prior[..2], &found).is_err());
        }
    }

    #[test]
    fn retiring_multiple_links_requires_all_missing_rows_to_go_away() {
        let prior = [FIRST, SECOND, THIRD];
        for status in [MISSING, [0, ERROR_NOT_FOUND], [ERROR_NOT_FOUND; 2]] {
            let mut reads = [prior.to_vec(), vec![THIRD, SECOND]].into_iter();
            let mut codes = [
                MISSING,
                MISSING,
                [ERROR_NOT_FOUND; 2],
                [ERROR_NOT_FOUND; 2],
                status,
            ]
            .into_iter();
            let got = snapshot_with(
                &prior,
                |_| Ok(reads.next().unwrap()),
                |_| codes.next().unwrap(),
            );
            assert!(matches!(got, Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
            assert!(codes.next().is_none());
        }
    }

    #[test]
    fn disappearing_last_link_needs_a_full_empty_snapshot() {
        for (expected, status) in [
            (vec![FIRST], MISSING),
            (vec![FIRST, SECOND], [ERROR_NOT_FOUND, ERROR_FILE_NOT_FOUND]),
            (vec![FIRST], [ERROR_FILE_NOT_FOUND; 2]),
        ] {
            let mut reads = [vec![FIRST], vec![]].into_iter();
            let current = snapshot_with(
                &expected,
                |watch| {
                    assert!(watch == expected);
                    Ok(reads.next().unwrap())
                },
                |_| status,
            )
            .unwrap();
            assert!(current.is_empty() && reads.next().is_none());
            assert!(permits_restart(&expected, &current).unwrap());
        }
    }

    #[test]
    fn a_changed_or_rebound_link_cannot_be_retried_as_disappeared() {
        let reject = |row, status| {
            let mut once = Some(vec![row]);
            let found = snapshot_with(&[FIRST], |_| Ok(once.take().unwrap()), |_| status).unwrap();
            assert!(permits_restart(&[FIRST], &found).is_err());
        };
        for row in [
            Link {
                detached: false,
                ..FIRST
            },
            Link { sent: 49, ..FIRST },
            Link {
                received: 1025,
                ..FIRST
            },
            Link {
                guid: SECOND.guid,
                ..FIRST
            },
            Link {
                alias: SECOND.alias,
                ..FIRST
            },
            Link { index: 4, ..FIRST },
            Link { luid: 8, ..FIRST },
        ] {
            reject(row, MISSING);
        }
        reject(FIRST, [0, ERROR_FILE_NOT_FOUND]);
        reject(FIRST, [ERROR_FILE_NOT_FOUND, 0]);
        let mut once = Some(vec![FIRST, SECOND]);
        let found = snapshot_with(&[FIRST], |_| Ok(once.take().unwrap()), |_| MISSING).unwrap();
        assert!(permits_restart(&[FIRST], &found).is_err());
    }

    #[test]
    fn no_replacement_or_second_ambiguous_snapshot_after_disappearance() {
        for (row, status) in [
            (FIRST, MISSING),
            (FIRST, [ERROR_NOT_FOUND; 2]),
            (FIRST, [0, ERROR_NOT_FOUND]),
            (SECOND, [ERROR_NOT_FOUND; 2]),
            (Link { index: 3, ..SECOND }, MISSING),
            (Link { luid: 7, ..SECOND }, MISSING),
        ] {
            let mut reads = [vec![FIRST], vec![row]].into_iter();
            let mut codes = [MISSING, status].into_iter();
            let result = snapshot_with(
                &[FIRST],
                |_| Ok(reads.next().unwrap()),
                |_| codes.next().unwrap(),
            );
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
            assert!(codes.next().is_none());
        }
    }

    #[test]
    fn reread_rejects_residual_routes_addresses_and_read_errors() {
        for (luid, index) in [(7, 0), (0, 3), (8, 0), (0, 4)] {
            let mut first = true;
            let result = snapshot_with(
                &[FIRST, SECOND],
                |watch| {
                    if std::mem::take(&mut first) {
                        return Ok(vec![FIRST]);
                    }
                    if watched(watch, &[], luid, index) {
                        return Err(busy());
                    }
                    Ok(vec![])
                },
                |_| MISSING,
            );
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
        }
        let mut reads = [Ok(vec![FIRST]), Err(io::ErrorKind::PermissionDenied.into())].into_iter();
        let result = snapshot_with(&[FIRST], |_| reads.next().unwrap(), |_| MISSING);
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
    }
}
