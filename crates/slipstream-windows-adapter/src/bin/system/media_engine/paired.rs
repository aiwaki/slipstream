//! Process identity for a single foreground Discord launch. No driver handles.
use crate::wintun::pin_directories;
use std::fs::File;
use std::io;
use std::net::SocketAddrV4;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{
        GetProcessId, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    },
};

// Both image names come from live process handles, independent of argv[0].
pub(super) fn process_image(handle: RawHandle) -> io::Result<Vec<u16>> {
    let mut name = vec![0; 32_768];
    let mut len = name.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, name.as_mut_ptr(), &mut len)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    name.truncate(len as usize);
    Ok(name)
}

pub(super) fn created(handle: RawHandle) -> io::Result<u64> {
    let [mut start, mut end, mut kernel, mut user] = [FILETIME::default(); 4];
    if unsafe { GetProcessTimes(handle, &mut start, &mut end, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime))
}

// Keep both original handles. A reused PID, another interactive desktop
// or a later launch must not keep this foreground window running.
pub(super) struct Pair {
    launcher: OwnedHandle,
    discord: OwnedHandle,
    discord_pid: u32,
    discord_start: u64,
    discord_image: Vec<u16>,
    _client_file: File,
    _directories: Vec<File>,
}

// The signed Discord tree owns the loopback client. Its paired launcher
// alone owns the outgoing TCP connection seen by the system adapter.
#[derive(Clone)]
pub(crate) struct Launcher(Arc<Pair>);

impl Launcher {
    pub(super) fn new(pair: &Arc<Pair>) -> Self {
        Self(Arc::clone(pair))
    }

    pub(crate) fn active(&self) -> bool {
        pair_alive(&self.0).unwrap_or(false)
    }

    fn matches_owner(&self, pid: u32) -> bool {
        // SAFETY: the pair retains the original process handle with query
        // access. Check both handles again after the TCP table snapshot.
        let launcher = unsafe { GetProcessId(self.0.launcher.as_raw_handle()) };
        pid != 0 && pid == launcher && self.active()
    }

    pub(crate) async fn owns_tcp(
        &self,
        owners: &super::media_owners::MediaOwners,
        source: Option<SocketAddrV4>,
        original: SocketAddrV4,
    ) -> bool {
        let Some(source) = source else { return false };
        if !self.active() {
            return false;
        }
        // Check the exact ESTABLISHED tuple, then recheck this launch
        // before admitting the connection. No route or name fallback.
        owners
            .lookup(source, original)
            .await
            .is_some_and(|pid| self.matches_owner(pid))
    }

    // Gateway is DIRECT in the desktop PAC. Its TCP owner must belong to
    // the signed Discord tree, not the media proxy. Check the tuple again
    // after walking the tree off the adapter thread.
    pub(crate) async fn owns_discord_tcp(
        &self,
        source: SocketAddrV4,
        peer: SocketAddrV4,
        deadline: std::time::Instant,
    ) -> bool {
        // A cancelled queue entry must not pin Discord files until
        // another client's blocking work finishes.
        let pair = Arc::downgrade(&self.0);
        super::foreground::verify_gateway_socket(
            deadline,
            move || crate::owner::established_owner(source, peer),
            move |pid| {
                pair.upgrade()
                    .is_some_and(|pair| matches!(pair.live_process_start(pid), Ok(Some(_))))
            },
        )
        .await
            && self.active()
    }
}

fn alive(process: &OwnedHandle) -> io::Result<bool> {
    // SAFETY: observe_process owns a synchronizable process handle.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Ok(false),
        WAIT_TIMEOUT => Ok(true),
        _ => Err(io::Error::last_os_error()),
    }
}

impl Pair {
    // An unrelated process may be inaccessible or already gone by the
    // time we look it up. Neither case establishes ownership.
    fn discord_process(&self, pid: u32) -> Option<(OwnedHandle, u64)> {
        let process = observe_process(pid).ok()?;
        let handle = process.as_raw_handle();
        let start = created(handle).ok()?;
        if start < self.discord_start || process_image(handle).ok()? != self.discord_image {
            return None;
        }
        Some((process, start))
    }

    pub(super) fn discord_start(&self) -> u64 {
        self.discord_start
    }

    pub(super) fn discord_pid(&self) -> u32 {
        self.discord_pid
    }

    pub(super) fn owns_discord_socket(&self, pid: u32, socket_created: u64) -> io::Result<bool> {
        // Both times come from Windows in FILETIME ticks. No rounding up
        // to accept an older bind, even in the same wall-clock second.
        Ok(self
            .live_process_start(pid)?
            .is_some_and(|start| start <= socket_created))
    }

    fn live_process_start(&self, pid: u32) -> io::Result<Option<u64>> {
        if pid == 0 || !pair_alive(self)? {
            return Ok(None);
        }
        if pid == self.discord_pid {
            return Ok(Some(self.discord_start));
        }

        // Pin the leaf before taking a fresh snapshot. Keep every process
        // open through the final liveness checks, including intermediates.
        let Some((leaf, leaf_start)) = self.discord_process(pid) else {
            return Ok(None);
        };
        let tree = crate::owner::parents(|_| {})
            .ok_or_else(|| io::Error::other("Cannot observe the Discord process tree"))?;
        let mut chain = vec![leaf];
        let related = crate::owner::has_ancestor(pid, self.discord_pid, &tree, |id| {
            if id == self.discord_pid {
                return Some(self.discord_start);
            }
            if id == pid {
                return Some(leaf_start);
            }
            let (ancestor, start) = self.discord_process(id)?;
            chain.push(ancestor);
            Some(start)
        });
        if !related {
            return Ok(None);
        }
        for process in &chain {
            if !alive(process)? {
                return Ok(None);
            }
        }
        Ok(pair_alive(self)?.then_some(leaf_start))
    }
}

fn observe_process(pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: query and wait only. Own the returned handle on success.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

const PREVIEW: &str = "slipstream-windows-preview.exe";

#[cfg(not(test))]
pub(super) fn discord_pair(controller: Option<u32>) -> io::Result<Option<Pair>> {
    find(
        &std::env::current_exe()?.with_file_name(PREVIEW),
        created(unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() })?,
        controller,
    )
}

fn find(expected: &Path, earliest: u64, controller: Option<u32>) -> io::Result<Option<Pair>> {
    use std::os::windows::ffi::OsStringExt;
    let mut launchers = Vec::new();
    let mut clients = Vec::new();
    let parents = crate::owner::parents(|row| {
        if crate::owner::named(row, PREVIEW) {
            launchers.push(row.th32ProcessID);
        } else if crate::owner::named(row, "Discord.exe") {
            clients.push((row.th32ProcessID, row.th32ParentProcessID));
        }
    })
    .ok_or_else(|| io::Error::other("Cannot observe the Discord launcher"))?;
    let mut matching = clients
        .into_iter()
        .filter(|(_, parent)| launchers.contains(parent));
    let Some((client, launcher)) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Err(io::Error::other("Ambiguous Discord launch"));
    }
    let (preview_handle, discord_handle) = super::foreground::pin_launch(
        &parents,
        launcher,
        client,
        controller,
        observe_process,
        || crate::owner::parents(|_| {}),
    )?;
    let preview = preview_handle.as_raw_handle();
    let discord = discord_handle.as_raw_handle();
    let preview_start = created(preview)?;
    let discord_start = created(discord)?;
    let discord_image = process_image(discord)?;
    let image = |p: &[u16]| PathBuf::from(std::ffi::OsString::from_wide(p));
    let path = image(&discord_image);
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if preview_start < earliest
        || preview_start > discord_start
        || image(&process_image(preview)?) != expected
        || !dir
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|s| s.eq_ignore_ascii_case("Discord"))
    {
        return Err(io::Error::other(
            "Use Open-Discord.cmd from this folder after the prompt.",
        ));
    }
    // Verify once, then keep the file and its path pinned for this launch.
    let directories = pin_directories(dir)?;
    let client_file =
        slipstream_windows_adapter::packet_adapter::open_signed_discord_client(&path)?;
    Ok(Some(Pair {
        launcher: preview_handle,
        discord: discord_handle,
        discord_pid: client,
        discord_start,
        discord_image,
        _client_file: client_file,
        _directories: directories,
    }))
}

pub(super) fn pair_alive(pair: &Pair) -> io::Result<bool> {
    Ok(alive(&pair.launcher)? && alive(&pair.discord)?)
}

// Exercise the live handle and process-tree checks on the test process.
// This fixture does not test the publisher check in find().
#[cfg(test)]
pub(super) fn own_test_process() -> io::Result<Pair> {
    let pid = std::process::id();
    let process = observe_process(pid)?;
    Ok(Pair {
        launcher: observe_process(pid)?,
        discord_pid: pid,
        discord_start: created(process.as_raw_handle())?,
        discord_image: process_image(process.as_raw_handle())?,
        discord: process,
        _client_file: File::open(std::env::current_exe()?)?,
        _directories: vec![],
    })
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn desktop_key_launcher_requires_its_exact_live_tcp_tuple() -> io::Result<()> {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

    let launcher = Launcher::new(&Arc::new(own_test_process()?));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let (_peer, _) = listener.accept()?;
    let (SocketAddr::V4(source), SocketAddr::V4(dest)) =
        (client.local_addr()?, client.peer_addr()?)
    else {
        unreachable!();
    };
    let owners = super::media_owners::MediaOwners::start(crate::owner::media_owners);
    assert!(launcher.owns_tcp(&owners, Some(source), dest).await);
    let deadline = || std::time::Instant::now() + std::time::Duration::from_secs(2);
    assert!(launcher.owns_discord_tcp(source, dest, deadline()).await);
    assert!(!launcher.matches_owner(0));
    assert!(!launcher.matches_owner(std::process::id().wrapping_add(1)));
    assert!(!launcher.owns_tcp(&owners, None, dest).await);
    let other = Ipv4Addr::new(127, 0, 0, 2);
    let wrong_source = SocketAddrV4::new(other, source.port());
    let wrong_dest = SocketAddrV4::new(other, dest.port());
    assert!(!launcher.owns_tcp(&owners, Some(wrong_source), dest).await);
    assert!(!launcher.owns_tcp(&owners, Some(source), wrong_dest).await);
    assert!(
        !launcher
            .owns_discord_tcp(wrong_source, dest, deadline())
            .await
    );
    assert!(
        !launcher
            .owns_discord_tcp(source, wrong_dest, deadline())
            .await
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn desktop_key_pins_both_live_edges_and_refuses_an_unrelated_controller() -> io::Result<()> {
    use std::process::{Command, Stdio};
    const CHILD: &str = "SLIPSTREAM_LAUNCH_TREE_FIXTURE";
    if std::env::var_os(CHILD).is_some() {
        io::copy(&mut io::stdin(), &mut io::sink())?;
        return Ok(());
    }

    // The test runner, this process and its stdin-bound child stand in
    // for the tray, launcher and Discord. No routing or publisher bypass.
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", "media_engine::paired::desktop_key_pins_both_live_edges_and_refuses_an_unrelated_controller"])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let launcher = std::process::id();
    let parents = crate::owner::parents(|_| {}).unwrap();
    let controller = parents[&launcher];
    let pin = |pid| {
        super::foreground::pin_launch(
            &parents,
            launcher,
            child.id(),
            Some(pid),
            observe_process,
            || crate::owner::parents(|_| {}),
        )
    };
    assert!(pin(child.id()).is_err());
    let (parent, leaf) = pin(controller)?;
    assert!(alive(&parent)? && alive(&leaf)?);
    drop(child.stdin.take());
    assert!(child.wait()?.success());
    assert!(alive(&parent)? && !alive(&leaf)?);
    Ok(())
}

#[cfg(test)]
#[test]
fn desktop_key_launcher_rejects_either_exited_handle_even_with_matching_pid() -> io::Result<()> {
    use std::os::windows::io::AsHandle;
    use std::process::{Command, Stdio};

    let mut child = Command::new(std::env::current_exe()?)
        .arg("--list")
        .stdout(Stdio::null())
        .spawn()?;
    let exited = child.as_handle().try_clone_to_owned()?;
    assert!(child.wait()?.success());
    let mut pair = own_test_process()?;
    pair.discord = exited.try_clone()?;
    let launcher = Launcher::new(&Arc::new(pair));
    assert!(!launcher.active());
    assert!(!launcher.matches_owner(std::process::id()));
    let mut pair = own_test_process()?;
    pair.launcher = exited;
    let stale = Launcher::new(&Arc::new(pair));
    assert!(!stale.active());
    assert!(!stale.matches_owner(child.id()));
    Ok(())
}

// Run explicitly beside an already checked, active private kit over SSH.
// No launcher, voice, or driver action. No names, PIDs, or ports in output.
#[cfg(test)]
#[test]
#[ignore = "requires an existing paired private Discord desktop session"]
fn live_signed_launch_and_descendants() -> io::Result<()> {
    use std::os::windows::ffi::OsStringExt;
    let mut systems = Vec::new();
    let mut clients = Vec::new();
    let parents = crate::owner::parents(|entry| {
        if crate::owner::named(entry, "slipstream-windows-system.exe") {
            systems.push(entry.th32ProcessID);
        } else if crate::owner::named(entry, "Discord.exe") {
            clients.push(entry.th32ProcessID);
        }
    })
    .ok_or_else(|| io::Error::other("Missing process snapshot"))?;
    // A short media operation may own a child with the same executable.
    let all_systems = systems.clone();
    systems.retain(|pid| {
        parents
            .get(pid)
            .is_some_and(|parent| !all_systems.contains(parent))
    });
    assert_eq!(systems.len(), 1);
    let system = observe_process(systems[0])?;
    let image = process_image(system.as_raw_handle())?;
    let preview = PathBuf::from(std::ffi::OsString::from_wide(&image)).with_file_name(PREVIEW);
    let launch = find(&preview, created(system.as_raw_handle())?, None)?
        .ok_or_else(|| io::Error::other("No paired launch"))?;
    assert!(launch.live_process_start(std::process::id())?.is_none());
    assert!(launch.live_process_start(systems[0])?.is_none());
    let mut children = 0;
    for pid in clients {
        if pid == launch.discord_pid() {
            continue;
        }
        if let Some(birth) = launch.live_process_start(pid)? {
            assert!(birth >= launch.discord_start());
            assert!(!launch.owns_discord_socket(pid, birth - 1)?);
            children += 1;
        }
    }
    assert!(children > 0);
    println!("Verified descendants {children} | wildcard only");
    let mut observation = super::voice::Observation::default();
    let mut output = Vec::new();
    let start = std::time::Instant::now();
    for tick in 0..30 {
        if tick > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        let observed = super::voice::sample(&launch, std::net::Ipv4Addr::UNSPECIFIED)?;
        assert!(alive(&system)? && pair_alive(&launch)?);
        observation.record(Some(observed), &mut output);
        if !output.is_empty() {
            print!(
                "+{} ms | {}",
                start.elapsed().as_millis(),
                String::from_utf8_lossy(&output)
            );
            output.clear();
        }
    }
    Ok(())
}
