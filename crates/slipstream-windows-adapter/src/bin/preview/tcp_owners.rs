//! A bounded IPv4 ownership snapshot. Only exact, unique owners are usable.
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, SocketAddrV4};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB,
    MIB_TCP_STATE_LISTEN, TCP_TABLE_CLASS, TCP_TABLE_OWNER_PID_CONNECTIONS,
    TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

pub(crate) fn connection_owner(client: u16, listener: u16) -> Option<u32> {
    // SOCKS and browser admission always use both loopback endpoints.
    established_owner(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, client),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener),
    )
}

pub(super) fn established_owner(local: SocketAddrV4, remote: SocketAddrV4) -> Option<u32> {
    tcp_owner(TCP_TABLE_OWNER_PID_CONNECTIONS, |rows| {
        match_owner(rows, local, remote)
    })
}

pub(crate) fn listener_owner(port: u16) -> Option<u32> {
    tcp_owner(TCP_TABLE_OWNER_PID_LISTENER, |rows| {
        match_listener(rows, port)
    })
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
#[allow(dead_code)]
pub(crate) fn media_owners(pairs: &[(SocketAddrV4, SocketAddrV4)]) -> Option<Vec<Option<u32>>> {
    tcp_owner(TCP_TABLE_OWNER_PID_CONNECTIONS, |rows| {
        Some(
            pairs
                .iter()
                .map(|&(local, remote)| match_owner(rows, local, remote))
                .collect(),
        )
    })
}

fn tcp_owner<T>(
    class: TCP_TABLE_CLASS,
    lookup: impl FnOnce(&[MIB_TCPROW_OWNER_PID]) -> Option<T>,
) -> Option<T> {
    read_owner_table(
        |buffer, size| {
            // SAFETY: the aligned writable buffer holds at least *size bytes.
            // Both IPv4 OWNER_PID table classes return MIB_TCPTABLE_OWNER_PID.
            unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast(),
                    size,
                    0,
                    AF_INET.into(),
                    class,
                    0,
                )
            }
        },
        lookup,
    )
}

fn read_owner_table<T>(
    read: impl FnMut(&mut [u32], &mut u32) -> u32,
    lookup: impl FnOnce(&[MIB_TCPROW_OWNER_PID]) -> Option<T>,
) -> Option<T> {
    let (buffer, used) = crate::ip_table::read(16 * 1024, read).ok()?;
    lookup(table_rows(&buffer, used)?)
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

fn match_owner(
    rows: &[MIB_TCPROW_OWNER_PID],
    local: SocketAddrV4,
    remote: SocketAddrV4,
) -> Option<u32> {
    if local.port() == 0 || remote.port() == 0 || local == remote {
        return None;
    }
    let source = u32::from_ne_bytes(local.ip().octets());
    let destination = u32::from_ne_bytes(remote.ip().octets());
    let mut matches = rows.iter().filter(|row| {
        row.dwState == MIB_TCP_STATE_ESTAB as u32
            && row.dwLocalAddr == source
            && row.dwRemoteAddr == destination
            && u16::from_be(row.dwLocalPort as u16) == local.port()
            && u16::from_be(row.dwRemotePort as u16) == remote.port()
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

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn desktop_key_media_owners_check_each_tuple_in_one_snapshot() {
        use std::net::{SocketAddr, TcpListener, TcpStream};
        let listen = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(peer) = listen.local_addr().unwrap() else {
            unreachable!()
        };
        let connect = || {
            let client = TcpStream::connect(peer).unwrap();
            let (server, SocketAddr::V4(local)) = listen.accept().unwrap() else {
                unreachable!()
            };
            (local, (client, server))
        };
        let (a, _first) = connect();
        let (b, _second) = connect();
        let pid = Some(std::process::id());
        assert_eq!(
            media_owners(&[(a, peer), (a, b), (b, peer)]),
            Some(vec![pid, None, pid])
        );
    }

    #[test]
    fn desktop_key_gateway_finds_the_same_owner_while_other_connections_open() {
        let source = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40123);
        let peer = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 32), 443);
        let row = [
            MIB_TCP_STATE_ESTAB as u32,
            u32::from_ne_bytes(source.ip().octets()),
            source.port().to_be().into(),
            u32::from_ne_bytes(peer.ip().octets()),
            peer.port().to_be().into(),
            12,
        ];
        for duplicate in [false, true] {
            // 683 rows just exceed 16 KiB. One more unrelated connection
            // appears between each size report and the next snapshot.
            let mut rows = 682;
            let pid = read_owner_table(
                |buffer, size| {
                    rows += 1;
                    let needed = 4 + rows * size_of::<MIB_TCPROW_OWNER_PID>() as u32;
                    let offered = *size;
                    *size = needed;
                    if needed > offered {
                        return ERROR_INSUFFICIENT_BUFFER;
                    }
                    buffer[0] = rows;
                    buffer[1..7].copy_from_slice(&row);
                    if duplicate {
                        buffer[7..13].copy_from_slice(&row);
                    }
                    ERROR_SUCCESS
                },
                |snapshot| match_owner(snapshot, source, peer),
            );
            assert_eq!(pid, (!duplicate).then_some(12));
            assert_eq!(rows, 684);
        }
    }

    #[test]
    fn desktop_key_tcp_owner_growth_stays_bounded() {
        const LIMIT: u32 = 4 * 1024 * 1024;
        for request in [0, 16384, LIMIT + 1, u32::MAX] {
            let mut reads = 0;
            let pid: Option<u32> = read_owner_table(
                |_, size| {
                    reads += 1;
                    *size = request;
                    ERROR_INSUFFICIENT_BUFFER
                },
                |_| panic!("incomplete table"),
            );
            assert_eq!(pid, None);
            assert_eq!(reads, 1);
        }
        let pid: Option<u32> = read_owner_table(
            |buffer, size| {
                if *size == 16384 {
                    *size = LIMIT - 24;
                    return ERROR_INSUFFICIENT_BUFFER;
                }
                assert_eq!(*size, LIMIT);
                assert_eq!(size_of_val(buffer), LIMIT as usize);
                *size = 4;
                ERROR_SUCCESS
            },
            |rows| Some(rows.len() as u32),
        );
        assert_eq!(pid, Some(0));

        let mut reads = 0;
        let pid: Option<u32> = read_owner_table(
            |_, size| {
                reads += 1;
                *size += 24;
                ERROR_INSUFFICIENT_BUFFER
            },
            |_| panic!("exhausted attempts"),
        );
        assert_eq!(pid, None);
        assert_eq!(reads, 3);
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
        let client = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41234);
        let proxy = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3128);
        assert_eq!(match_owner(&[server, row], client, proxy), Some(91));
        assert_eq!(match_owner(&[row, row], client, proxy), None);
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
            assert_eq!(match_owner(&[invalid], client, proxy), None);
        }
    }

    #[test]
    fn desktop_key_geph_owner_needs_one_exact_established_ipv4_tuple() {
        let local = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40123);
        let remote = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 32), 443);
        let row = MIB_TCPROW_OWNER_PID {
            dwState: MIB_TCP_STATE_ESTAB as u32,
            dwLocalAddr: u32::from_ne_bytes(local.ip().octets()),
            dwLocalPort: local.port().to_be().into(),
            dwRemoteAddr: u32::from_ne_bytes(remote.ip().octets()),
            dwRemotePort: remote.port().to_be().into(),
            dwOwningPid: 12,
        };
        let other = MIB_TCPROW_OWNER_PID {
            dwOwningPid: 31,
            ..row
        };
        assert_eq!(match_owner(&[row, other], local, remote), None);
        assert_eq!(match_owner(&[row], remote, local), None);
        assert_eq!(
            match_owner(
                &[row],
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, local.port()),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, remote.port())
            ),
            None
        );
        for unrelated in [
            MIB_TCPROW_OWNER_PID {
                dwLocalAddr: other.dwLocalAddr ^ 1,
                ..other
            },
            MIB_TCPROW_OWNER_PID {
                dwRemoteAddr: other.dwRemoteAddr ^ 1,
                ..other
            },
            MIB_TCPROW_OWNER_PID {
                dwLocalPort: 40124u16.to_be().into(),
                ..other
            },
            MIB_TCPROW_OWNER_PID {
                dwRemotePort: 444u16.to_be().into(),
                ..other
            },
            MIB_TCPROW_OWNER_PID {
                dwState: MIB_TCP_STATE_LISTEN as u32,
                ..other
            },
        ] {
            assert_eq!(match_owner(&[unrelated], local, remote), None);
            assert_eq!(match_owner(&[unrelated, row], local, remote), Some(12));
        }
    }

    #[test]
    fn desktop_key_geph_listener_rejects_wildcard_or_ambiguous() {
        let row = MIB_TCPROW_OWNER_PID {
            dwState: MIB_TCP_STATE_LISTEN as u32,
            dwLocalAddr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
            dwLocalPort: 9050u16.to_be().into(),
            dwRemoteAddr: 0,
            dwRemotePort: 0,
            dwOwningPid: 12,
        };
        let wildcard = MIB_TCPROW_OWNER_PID {
            dwLocalAddr: 0,
            ..row
        };
        assert_eq!(match_listener(&[row], 9050), Some(12));
        assert_eq!(match_listener(&[row], 9051), None);
        assert_eq!(match_listener(&[row, row], 9050), None);
        assert_eq!(match_listener(&[wildcard], 9050), None);
        assert_eq!(match_listener(&[row, wildcard], 9050), None);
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
}
