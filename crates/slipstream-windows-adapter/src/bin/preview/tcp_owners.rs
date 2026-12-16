//! A bounded IPv4 ownership snapshot. Only exact, unique owners are usable.
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, SocketAddrV4};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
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

fn tcp_owner(
    class: TCP_TABLE_CLASS,
    lookup: impl FnOnce(&[MIB_TCPROW_OWNER_PID]) -> Option<u32>,
) -> Option<u32> {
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
                class,
                0,
            )
        };
        match result {
            ERROR_INSUFFICIENT_BUFFER if size > bytes => bytes = size,
            ERROR_SUCCESS if size <= bytes => {
                return lookup(table_rows(&buffer, size as usize)?);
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
