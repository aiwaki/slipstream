//! IPv4 IP Helper view. This call does not open the application's sockets.
//! https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable
use super::Binding;
use std::io;
use std::mem::{align_of, offset_of, size_of, size_of_val};
use std::net::Ipv4Addr;
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FILETIME},
    NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_MODULE as Row, MIB_UDPTABLE_OWNER_MODULE as Table,
        UDP_TABLE_OWNER_MODULE,
    },
    Networking::WinSock::AF_INET,
    System::SystemInformation::GetSystemTimeAsFileTime,
};

pub(super) fn now() -> u64 {
    let mut time = FILETIME::default();
    // SAFETY: time is writable and the function has no failure return.
    unsafe { GetSystemTimeAsFileTime(&mut time) };
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

fn decode(buffer: &[u64], used: usize) -> io::Result<Vec<Binding>> {
    const START: usize = offset_of!(Table, table);
    const _: () = {
        assert!(align_of::<Table>() <= align_of::<u64>());
        assert!(START % align_of::<Row>() == 0);
    };
    if used < START || used > size_of_val(buffer) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let count = buffer[0] as u32 as usize;
    if count > (used - START) / size_of::<Row>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: count and aligned offset were checked against this actual
    // allocation. The Windows table has a DWORD count and padding before
    // its variable tail. The initialized row fields contain only integers.
    let rows =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().byte_add(START).cast::<Row>(), count) };
    Ok(rows
        .iter()
        .map(|r| Binding {
            local: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()),
            port: u16::from_be(r.dwLocalPort as u16),
            pid: r.dwOwningPid,
            created: u64::try_from(r.liCreateTimestamp).unwrap_or_default(),
        })
        .collect())
}

pub(super) fn read() -> io::Result<Vec<Binding>> {
    let mut bytes = 64 * 1024u32;
    for _ in 0..3 {
        if bytes > 4 * 1024 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut buffer = vec![0u64; (bytes as usize).div_ceil(size_of::<u64>())];
        let mut size = bytes;
        // SAFETY: the aligned writable allocation covers the advertised size.
        let result = unsafe {
            GetExtendedUdpTable(
                buffer.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET.into(),
                UDP_TABLE_OWNER_MODULE,
                0,
            )
        };
        match result {
            ERROR_INSUFFICIENT_BUFFER if size > bytes => bytes = size,
            ERROR_SUCCESS if size <= bytes => return decode(&buffer, size as usize),
            ERROR_SUCCESS => return Err(io::ErrorKind::InvalidData.into()),
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::ErrorKind::WouldBlock.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn rejects_truncated_and_oversized_tables() {
        let start = offset_of!(Table, table);
        assert!(decode(&[], 0).is_err());
        assert!(decode(&[0], start - 1).is_err());
        assert!(decode(&[0], start + 1).is_err());
        assert!(decode(&[1], start).is_err());
        assert!(decode(&[u64::MAX], start).is_err());
        assert!(decode(&[0], start).unwrap().is_empty());
    }

    #[test]
    fn windows_udp_pair_is_visible_and_closed_sockets_disappear() -> io::Result<()> {
        let a = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let pa = a.local_addr()?.port();
        let pb = b.local_addr()?.port();
        let pid = std::process::id();
        let matches = |r: &Binding| r.pid == pid && (r.port == pa || r.port == pb);
        let mut live = vec![];
        // The table may briefly lag a local bind or close. Only wait for
        // publication, never retry malformed snapshots or system errors.
        for _ in 0..10 {
            live = super::super::verified(
                read()?,
                Ipv4Addr::LOCALHOST,
                1,
                now(),
                |candidate, _| Ok(candidate == pid),
                read,
            )?;
            if live.iter().filter(|r| matches(r)).count() == 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(live
            .iter()
            .any(|r| r.port == pa && r.local.is_unspecified()));
        assert!(live
            .iter()
            .any(|r| r.port == pb && r.local == Ipv4Addr::LOCALHOST));
        drop((a, b));
        for _ in 0..10 {
            if !read()?.iter().any(matches) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(!read()?.iter().any(matches));
        Ok(())
    }
    // This helper runs only as a child of the test below. No packet is sent.
    #[cfg(target_arch = "x86_64")]
    #[test]
    #[ignore = "child of windows_binds_belong_to_only_the_live_child"]
    fn dual_bind_child() -> io::Result<()> {
        use std::io::Read;
        if std::env::var("SLIPSTREAM_UDP_BIND_FIXTURE").as_deref() != Ok("1") {
            return Ok(());
        }
        // Some Windows versions report bind times at whole-second precision.
        // Wait until even a truncated timestamp will postdate this process.
        std::thread::sleep(std::time::Duration::from_millis(1050));
        let _first = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        let _second = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        io::stdin().read_exact(&mut [0])
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn windows_binds_belong_to_only_the_live_child() -> io::Result<()> {
        use crate::media_engine::paired::own_test_process;
        use std::io::Write;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        let pair = own_test_process()?;
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "media_engine::voice::table::tests::dual_bind_child",
            ])
            .env("SLIPSTREAM_UDP_BIND_FIXTURE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let pid = child.id();
        let limit = Instant::now() + Duration::from_secs(8);
        let bindings = loop {
            let bindings = super::super::verified(
                read()?,
                Ipv4Addr::UNSPECIFIED,
                pair.discord_start(),
                now(),
                |candidate, created| {
                    if candidate != pid {
                        return Ok(false);
                    }
                    pair.owns_discord_socket(candidate, created)
                },
                read,
            )?;
            if bindings.len() == 2 || Instant::now() >= limit || child.try_wait()?.is_some() {
                break bindings;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        child.stdin.take().unwrap().write_all(&[1])?;
        assert!(child.wait()?.success());
        assert_eq!(bindings.len(), 2);
        for bind in bindings {
            assert_eq!(bind.pid, pid);
            assert!(!pair.owns_discord_socket(pid, bind.created)?);
        }
        Ok(())
    }
}
