//! Shared, read-only Discord restart gate. PnP can remove a device long
//! before IP Helper drops its interface row. No identity returned here
//! authorizes opening, reconfiguring or deleting an existing adapter.
use std::io;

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

#[cfg(windows)]
fn families_detached(statuses: [u32; 2]) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND};
    let mut detached = true;
    for code in statuses {
        match code {
            ERROR_NOT_FOUND => {}
            // If the row disappeared mid-snapshot, wait for a fresh table.
            ERROR_FILE_NOT_FOUND | 0 => detached = false,
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Ok(detached)
}

#[cfg(windows)]
pub(crate) fn snapshot(expected: &[Link]) -> io::Result<Vec<Link>> {
    use super::tables::{preview_link, status, table_any, ADAPTER_PREFIX};
    use windows_sys::Win32::{
        NetworkManagement::{
            IpHelper::{
                GetIfTable2, GetIpForwardTable2, GetIpInterfaceEntry, GetUnicastIpAddressTable,
                MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
            },
            Ndis::{IfOperStatusDown, MediaConnectStateUnknown, NET_LUID_LH},
        },
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC},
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
    for link in &mut found {
        let codes = [AF_INET, AF_INET6].map(|family| {
            let mut row = MIB_IPINTERFACE_ROW {
                Family: family,
                InterfaceLuid: NET_LUID_LH { Value: link.luid },
                InterfaceIndex: link.index,
                ..Default::default()
            };
            // SAFETY: the LUID selects a single stack-owned row.
            unsafe { GetIpInterfaceEntry(&mut row) }
        });
        link.detached &= families_detached(codes)? && link.guid != Default::default();
    }
    Ok(found)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND,
    };

    #[test]
    fn only_explicit_absence_of_both_ip_families_qualifies() {
        assert!(families_detached([ERROR_NOT_FOUND; 2]).unwrap());
        for pending in [0, ERROR_FILE_NOT_FOUND] {
            assert!(!families_detached([pending, ERROR_NOT_FOUND]).unwrap());
            assert!(!families_detached([ERROR_NOT_FOUND, pending]).unwrap());
            assert!(families_detached([pending, ERROR_ACCESS_DENIED]).is_err());
        }
    }
}
