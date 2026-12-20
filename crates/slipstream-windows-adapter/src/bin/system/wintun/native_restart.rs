//! Real adapter lifecycle on a fresh Windows x64 runner. The only configured
//! address is the preview's 192.0.2.1/32. No capture routes or packet pump.
use super::{
    detached, interface,
    tables::{preview_link, status, table_any, ADAPTER_PREFIX},
    Tun,
};
use std::{env, io, path::Path, time::Instant};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GetIfEntry2, GetIfTable2, GetIpForwardTable2, GetUnicastIpAddressTable, MIB_IF_ROW2,
        MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW,
    },
    Networking::WinSock::AF_UNSPEC,
};

struct Identity {
    luid: u64,
    index: u32,
    guid: (u32, u16, u16, [u8; 8]),
    alias: [u16; 16],
}

fn cycle(package: &Path) -> io::Result<Identity> {
    let reservation = Tun::exclusive_check()?;
    // WinDivert is outside this test. Exercise both real IP Helper checks.
    Tun::check_desktop_idle(true, || Ok(()))?;
    // The paired tray owner keeps its own reservation through cleanup.
    let tun = Tun::open_reserved(package, reservation.try_clone()?)?;
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: tun.luid,
        ..Default::default()
    };
    // SAFETY: the live creation handle supplied this LUID.
    status("GetIfEntry2", unsafe { GetIfEntry2(&mut row) })?;
    assert!(preview_link(&row));
    assert_eq!(row.InterfaceIndex, tun.index());
    // SAFETY: read the numeric representation of each initialized LUID.
    let luid = unsafe { row.InterfaceLuid.Value };
    assert_eq!(luid, unsafe { tun.luid.Value });
    let guid = row.InterfaceGuid;
    let id = Identity {
        luid,
        index: row.InterfaceIndex,
        guid: (guid.data1, guid.data2, guid.data3, guid.data4),
        alias: std::array::from_fn(|i| row.Alias[ADAPTER_PREFIX.len() + i]),
    };
    assert_ne!(id.guid, (0, 0, 0, [0; 8]));
    assert_eq!(
        Tun::exclusive_check().unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        interface::check_address().unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    // Both restart gates must see the live link. An address conflict
    // alone must not mask a missed adapter in the paired check.
    assert_eq!(
        Tun::check_session_link().unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(matches!(
        detached::snapshot(&[]),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists
    ));
    assert_eq!(
        Tun::check_desktop_idle(true, || Ok(())).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    tun.close_with_observation(|| false)?;
    assert_eq!(
        Tun::exclusive_check().unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(detached::snapshot(&[])?.is_empty());
    drop(reservation);
    println!("Verified Wintun reservation through adapter cleanup");
    Ok(id)
}

fn verify_removed(closed: &[Identity]) -> io::Result<()> {
    let _reservation = Tun::exclusive_check()?;
    Tun::check_session_idle(|| Ok(()))?;
    // Windows can reuse indices. Check every creation LUID on fresh
    // tables before another launch can hide a transient leftover.
    let ours = |id| closed.iter().any(|entry| entry.luid == id);
    assert!(!table_any!(GetIfTable2(), |row: &MIB_IF_ROW2| unsafe {
        ours(row.InterfaceLuid.Value)
    }));
    assert!(!table_any!(
        GetIpForwardTable2(AF_UNSPEC),
        |row: &MIB_IPFORWARD_ROW2| unsafe { ours(row.InterfaceLuid.Value) }
    ));
    assert!(!table_any!(
        GetUnicastIpAddressTable(AF_UNSPEC),
        |row: &MIB_UNICASTIPADDRESS_ROW| unsafe { ours(row.InterfaceLuid.Value) }
    ));
    Ok(())
}

#[test]
#[ignore = "requires a disposable GitHub-hosted Windows x64 runner and verified Wintun"]
fn three_wintun_cycles_on_disposable_x64() -> io::Result<()> {
    for (name, value) in [
        ("GITHUB_ACTIONS", "true"),
        ("SLIPSTREAM_WINDOWS_DISPOSABLE_CI", "1"),
        ("MEDIA_RUNNER", "github-hosted"),
    ] {
        assert_eq!(env::var(name).as_deref(), Ok(value), "{name}");
    }
    let package = env::var_os("SLIPSTREAM_TEST_WINTUN_DIR").expect("missing Wintun directory");
    let package = Path::new(&package);
    {
        let _reservation = Tun::exclusive_check()?;
        Tun::check_session_idle(|| Ok(()))?;
        Tun::verify(package)?;
    }
    const CYCLES: usize = 3;
    let mut closed = Vec::<Identity>::with_capacity(CYCLES);
    let started = Instant::now();
    for number in 1..=CYCLES {
        let cycle_started = Instant::now();
        let current = cycle(package)?;
        let reused = closed.iter().any(|old| old.index == current.index);
        for old in &closed {
            assert_ne!(old.guid, current.guid);
            assert_ne!(old.alias, current.alias);
        }
        closed.push(current);
        verify_removed(&closed)?;
        println!(
            "Wintun cycle {number}/{CYCLES}: IPv4 and IPv6 clear, {} ms, index reused={reused}",
            cycle_started.elapsed().as_millis()
        );
    }
    println!(
        "Verified {} Wintun cycles in {} ms",
        closed.len(),
        started.elapsed().as_millis()
    );
    Ok(())
}
