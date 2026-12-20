//! Verify the owners of browser, Discord and managed Geph connections.
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::FILETIME;
#[cfg(all(test, feature = "media-engine", target_arch = "x86_64"))]
use windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W;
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

#[path = "tcp_owners.rs"]
mod tcp_owners;
pub(crate) use tcp_owners::{connection_owner, listener_owner};
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
#[allow(unused_imports)]
pub(crate) use tcp_owners::{established_owner, media_owners};

// Match the original TCP tuple to a live, pinned process. Callers decide
// separately what that identity permits for Discord media or Geph.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn desktop_tcp_owner<T>(
    source: Option<std::net::SocketAddrV4>,
    destination: std::net::SocketAddrV4,
    pinned: impl FnOnce(u32) -> Option<T>,
) -> std::io::Result<T> {
    use std::{io, time::Duration};
    let unknown = || io::Error::other("Cannot verify desktop TCP owner or pinned process");
    let source = source.ok_or_else(unknown)?;
    // Keep table enumeration off the adapter thread. No direct or SOCKS
    // fallback when a flow disappeared or the selected process died.
    let owner = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(move || tcp_owners::established_owner(source, destination)),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
    .map_err(io::Error::other)?;
    owner.and_then(pinned).ok_or_else(unknown)
}

#[path = "processes.rs"]
mod processes;
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(crate) use processes::named;
pub(crate) use processes::parents;

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(crate) fn discord_stopped() -> std::io::Result<bool> {
    let mut stopped = true;
    parents(|entry| {
        if named(entry, "Discord.exe") {
            stopped = false;
        }
    })
    .ok_or_else(|| std::io::Error::other("Could not check running processes for Discord."))?;
    Ok(stopped)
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

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[tokio::test]
    async fn desktop_key_geph_transport_distinguishes_self_other_and_unknown() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(remote) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let client = TcpStream::connect(remote).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let SocketAddr::V4(source) = client.local_addr().unwrap() else {
            unreachable!()
        };
        for expected in [Some(true), Some(false), None] {
            let result = desktop_tcp_owner(Some(source), remote, |pid| {
                assert_eq!(pid, std::process::id());
                expected
            })
            .await;
            assert_eq!(result.ok(), expected);
        }
        for absent in [None, Some(remote)] {
            assert!(
                desktop_tcp_owner::<bool>(absent, remote, |_| unreachable!())
                    .await
                    .is_err()
            );
        }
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
