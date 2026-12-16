//! Restrict preview connections to the browser instance started by this run.
use std::collections::HashMap;
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES, ERROR_SUCCESS, FILETIME,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB,
    MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub(super) fn belongs_to_browser(
    client: SocketAddr,
    listener: SocketAddr,
    browser_pid: u32,
) -> bool {
    if browser_pid == 0
        || client.ip() != Ipv4Addr::LOCALHOST
        || listener.ip() != Ipv4Addr::LOCALHOST
        || client.port() == 0
        || listener.port() == 0
        || client == listener
    {
        return false;
    }
    let Some(pid) = connection_owner(client.port(), listener.port()) else {
        return false;
    };
    if pid == browser_pid {
        return true;
    }
    parents(|_| {}).is_some_and(|map| has_ancestor(pid, browser_pid, &map, created_at))
}

pub(super) fn connection_owner(client: u16, listener: u16) -> Option<u32> {
    tcp_owner(client, Some(listener))
}

pub(super) fn listener_owner(port: u16) -> Option<u32> {
    tcp_owner(port, None)
}

fn tcp_owner(local: u16, remote: Option<u16>) -> Option<u32> {
    // Keep the common case to one call. The table may grow between retries.
    let mut bytes = 16 * 1024u32;
    for _ in 0..3 {
        if !(4..=4 * 1024 * 1024).contains(&bytes) {
            return None;
        }
        let mut buffer = vec![0u32; (bytes as usize).div_ceil(size_of::<u32>())];
        let mut size = bytes;
        // Both IPv4 OWNER_PID table classes return MIB_TCPTABLE_OWNER_PID.
        let result = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET.into(),
                if remote.is_some() {
                    TCP_TABLE_OWNER_PID_CONNECTIONS
                } else {
                    TCP_TABLE_OWNER_PID_LISTENER
                },
                0,
            )
        };
        match result {
            ERROR_INSUFFICIENT_BUFFER if size > bytes => bytes = size,
            ERROR_SUCCESS if size <= bytes => {
                let rows = table_rows(&buffer, size as usize)?;
                return match remote {
                    Some(port) => match_owner(rows, local, port),
                    None => match_listener(rows, local),
                };
            }
            _ => return None,
        }
    }
    None
}

fn table_rows(buffer: &[u32], size: usize) -> Option<&[MIB_TCPROW_OWNER_PID]> {
    const START: usize = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let count = *buffer.first()? as usize;
    let length = count.checked_mul(size_of::<MIB_TCPROW_OWNER_PID>())?;
    if size > std::mem::size_of_val(buffer) || START.checked_add(length)? > size {
        return None;
    }
    // The C table is a DWORD count followed by a variable number of DWORD-only
    // rows. The slice borrows the aligned buffer, never the nominal one-row array.
    const _: () = assert!(align_of::<MIB_TCPROW_OWNER_PID>() == align_of::<u32>());
    Some(unsafe { std::slice::from_raw_parts(buffer.as_ptr().byte_add(START).cast(), count) })
}

fn match_owner(rows: &[MIB_TCPROW_OWNER_PID], client: u16, listener: u16) -> Option<u32> {
    let localhost = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let mut matches = rows.iter().filter(|row| {
        row.dwState == MIB_TCP_STATE_ESTAB as u32
            && row.dwLocalAddr == localhost
            && row.dwRemoteAddr == localhost
            && u16::from_be(row.dwLocalPort as u16) == client
            && u16::from_be(row.dwRemotePort as u16) == listener
    });
    let pid = matches.next()?.dwOwningPid;
    (pid != 0 && matches.next().is_none()).then_some(pid)
}

fn match_listener(rows: &[MIB_TCPROW_OWNER_PID], port: u16) -> Option<u32> {
    let mut matches = rows.iter().filter(|row| {
        row.dwState == MIB_TCP_STATE_LISTEN as u32
            && u16::from_be(row.dwLocalPort as u16) == port
            && (row.dwLocalAddr == 0
                || row.dwLocalAddr == u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()))
    });
    let row = matches.next()?;
    (port != 0 && row.dwOwningPid != 0 && row.dwLocalAddr != 0 && matches.next().is_none())
        .then_some(row.dwOwningPid)
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(crate) fn named(entry: &PROCESSENTRY32W, expected: &str) -> bool {
    let name = &entry.szExeFile;
    name.get(expected.len()) == Some(&0)
        && name
            .iter()
            .zip(expected.bytes())
            .all(|(&wide, byte)| u8::try_from(wide).is_ok_and(|c| c.eq_ignore_ascii_case(&byte)))
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) fn discord_stopped() -> std::io::Result<bool> {
    let mut stopped = true;
    parents(|entry| {
        if named(entry, "Discord.exe") {
            stopped = false;
        }
    })
    .ok_or_else(|| std::io::Error::other("Could not check running processes for Discord."))?;
    Ok(stopped)
}

pub(super) fn parents(mut visit: impl FnMut(&PROCESSENTRY32W)) -> Option<HashMap<u32, u32>> {
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return None;
    }
    // Own and close the snapshot even on an incomplete enumeration.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } == 0 {
        return None;
    }
    let mut map = HashMap::new();
    loop {
        visit(&entry);
        if map.len() >= 16_384
            || map
                .insert(entry.th32ProcessID, entry.th32ParentProcessID)
                .is_some()
        {
            return None;
        }
        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } == 0 {
            return (unsafe { GetLastError() } == ERROR_NO_MORE_FILES).then_some(map);
        }
    }
}

// A parent PID can outlive its process and be reassigned. Reject a broken
// chain, a cycle, or any parent born after the corresponding child.
pub(crate) fn has_ancestor(
    mut pid: u32,
    root: u32,
    parents: &HashMap<u32, u32>,
    mut created: impl FnMut(u32) -> Option<u64>,
) -> bool {
    let mut chain = Vec::new();
    while pid != root {
        if pid == 0 || chain.len() == 16 || chain.contains(&pid) {
            return false;
        }
        chain.push(pid);
        let Some(&parent) = parents.get(&pid) else {
            return false;
        };
        pid = parent;
    }
    let Some(mut parent_time) = created(root) else {
        return false;
    };
    for child in chain.into_iter().rev() {
        let Some(child_time) = created(child) else {
            return false;
        };
        if child_time < parent_time {
            return false;
        }
        parent_time = child_time;
    }
    true
}

fn created_at(pid: u32) -> Option<u64> {
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    if unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return None;
    }
    Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_loopback_accepts_this_process_and_rejects_an_unrelated_pid() {
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let local = listener.local_addr().unwrap();
        let client = TcpStream::connect(local).unwrap();
        let (_accepted, peer) = listener.accept().unwrap();
        assert_eq!(listener_owner(local.port()), Some(std::process::id()));
        assert_eq!(
            connection_owner(local.port(), peer.port()),
            Some(std::process::id())
        );
        assert_eq!(client.local_addr().unwrap(), peer);
        assert!(belongs_to_browser(peer, local, std::process::id()));
        assert!(!belongs_to_browser(peer, local, u32::MAX));
        assert!(!belongs_to_browser(peer, local, 0));
    }

    #[test]
    fn exact_established_client_only() {
        let addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let row = MIB_TCPROW_OWNER_PID {
            dwState: MIB_TCP_STATE_ESTAB as u32,
            dwLocalAddr: addr,
            dwLocalPort: 41234u16.to_be().into(),
            dwRemoteAddr: addr,
            dwRemotePort: 3128u16.to_be().into(),
            dwOwningPid: 91,
        };
        let server = MIB_TCPROW_OWNER_PID {
            dwLocalPort: row.dwRemotePort,
            dwRemotePort: row.dwLocalPort,
            dwOwningPid: 29,
            ..row
        };
        assert_eq!(match_owner(&[server, row], 41234, 3128), Some(91));
        assert_eq!(match_owner(&[row, row], 41234, 3128), None);
        for invalid in [
            server,
            MIB_TCPROW_OWNER_PID { dwState: 0, ..row },
            MIB_TCPROW_OWNER_PID {
                dwOwningPid: 0,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwRemoteAddr: 0,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwLocalAddr: 0,
                ..row
            },
        ] {
            assert_eq!(match_owner(&[invalid], 41234, 3128), None);
        }
    }

    #[test]
    fn truncated_tables_are_rejected() {
        assert!(table_rows(&[u32::MAX], 4).is_none());
        assert!(table_rows(&[0], 5).is_none());
        assert!(table_rows(&[1, 0, 0, 0, 0, 0, 0], 27).is_none());
        assert_eq!(
            table_rows(&[1, 0, 0, 0, 0, 0, 51], 28).unwrap()[0].dwOwningPid,
            51
        );
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn process_name_prefilter_is_case_insensitive_and_requires_the_entire_name() {
        let mut entry = PROCESSENTRY32W::default();
        for (dst, c) in entry.szExeFile.iter_mut().zip("diSCord.exe".encode_utf16()) {
            *dst = c;
        }
        assert!(named(&entry, "Discord.exe"));
        assert!(!named(&entry, "discord"));
        entry.szExeFile[11] = b'x' as u16;
        assert!(!named(&entry, "Discord.exe"));
        entry.szExeFile[11] = 0;
        entry.szExeFile[0] += 256;
        assert!(!named(&entry, "Discord.exe"));
    }

    #[test]
    fn checks_each_process_in_order_and_rejects_replaced_or_missing_intermediates() {
        let map = HashMap::from([(40, 30), (30, 20), (20, 10), (99, 1)]);
        let mut held = Vec::new();
        assert!(has_ancestor(40, 10, &map, |id| {
            held.push(id);
            Some(u64::from(id))
        }));
        assert_eq!(held, [10, 20, 30, 40]);
        for invalid in [None, Some(41)] {
            assert!(!has_ancestor(40, 10, &map, |id| {
                if id == 30 {
                    invalid
                } else {
                    Some(u64::from(id))
                }
            }));
        }
        assert!(!has_ancestor(99, 10, &map, |_| panic!("unrelated tree")));
    }

    #[test]
    fn requires_a_complete_ordered_browser_chain() {
        let map = HashMap::from([(7, 6), (6, 1), (8, 9), (9, 8)]);
        let time = |pid| Some(u64::from(pid));
        assert!(has_ancestor(7, 1, &map, time));
        assert!(has_ancestor(6, 1, &map, time));
        assert!(!has_ancestor(7, 2, &map, time));
        assert!(!has_ancestor(8, 1, &map, time));
        assert!(!has_ancestor(7, 1, &map, |_| None));
        assert!(!has_ancestor(7, 1, &map, |pid| Some(20 - u64::from(pid))));
    }
}
