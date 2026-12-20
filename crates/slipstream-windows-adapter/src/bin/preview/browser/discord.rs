//! Private user-initiated Discord launch. No installation or profile writes.
use crate::discord_start::Failure;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "../../system/wintun/directories.rs"]
mod directories;

fn version(name: &str) -> Option<[u32; 3]> {
    let mut parts = name.strip_prefix("app-")?.split('.');
    let mut result = [0; 3];
    for part in &mut result {
        let n = parts.next()?;
        if !n.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *part = n.parse().ok()?;
        if n != part.to_string() {
            return None;
        }
    }
    parts.next().is_none().then_some(result)
}

fn reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

fn latest(root: &Path) -> io::Result<([u32; 3], PathBuf)> {
    let folder = |_| Failure::Folder.error();
    let mut newest = None;
    for entry in fs::read_dir(root).map_err(folder)? {
        let entry = entry.map_err(folder)?;
        if let Some(v) = entry.file_name().to_str().and_then(version) {
            let meta = entry.metadata().map_err(folder)?;
            if reparse(&meta) {
                return Err(Failure::Folder.error());
            }
            if meta.is_dir() && newest.as_ref().is_none_or(|(prev, _)| v > *prev) {
                newest = Some((v, entry.path()));
            }
        }
    }
    newest.ok_or_else(|| Failure::Folder.error())
}

fn updating(error: &io::Error) -> bool {
    #[cfg(windows)]
    if error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32)
    {
        return true;
    }
    error.kind() == io::ErrorKind::NotFound
}

fn verify_ready<F>(exe: &Path, verify: impl Fn(&Path) -> io::Result<F>) -> io::Result<Option<F>> {
    match fs::symlink_metadata(exe) {
        Ok(meta) if meta.is_file() && !reparse(&meta) => {}
        Err(e) if updating(&e) => return Ok(None),
        _ => return Err(Failure::Folder.error()),
    }
    match verify(exe) {
        Ok(file) => Ok(Some(file)),
        Err(e) if updating(&e) => Ok(None),
        Err(_) => Err(Failure::Signature.error()),
    }
}

// An update can create the new directory before the executable. Never
// downgrade, or reuse the signature check after a version change.
fn prepare<D, F>(
    root: &Path,
    deadline: Instant,
    active: impl Fn() -> io::Result<()>,
    pin: impl Fn(&Path) -> io::Result<D>,
    verify: impl Fn(&Path) -> io::Result<F>,
) -> io::Result<(PathBuf, D, F)> {
    active()?;
    let (mut current, mut dir) = latest(root)?;
    let mut changed = false;
    loop {
        let checked = match pin(&dir) {
            Ok(dirs) => verify_ready(&dir.join("Discord.exe"), &verify)?.map(|file| (dirs, file)),
            // A directory can be replaced while the pins are released.
            // Re-enumerate below, retaining the deadline and version floor.
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err(Failure::Folder.error()),
        };
        active()?;
        let (next, path) = latest(root)?;
        if next == current {
            if let Some((dirs, file)) = checked {
                return Ok((dir, dirs, file));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(Duration::from_millis(100)));
        } else if changed || next < current {
            return Err(Failure::Updating.error());
        } else {
            changed = true;
            (current, dir) = (next, path);
        }
        active()?;
        if Instant::now() >= deadline {
            return Err(Failure::Updating.error());
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) fn launch(
    root: &Path,
    port: u16,
    controller: Option<&crate::lease::Monitor>,
) -> io::Result<std::process::Child> {
    use std::process::{Command, Stdio};
    // The Wintun owner runs separately. Never let it start a per-user app
    // with an administrator token.
    if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Open the Discord launcher as a regular user.",
        ));
    }
    let active = || {
        if let Some(monitor) = controller {
            if !monitor.active()? {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        Ok(())
    };
    let _root = directories::pin_directories(root).map_err(|_| Failure::Folder.error())?;
    let (dir, _pins, _pin) = prepare(
        root,
        Instant::now() + Duration::from_secs(3),
        active,
        directories::pin_directories,
        slipstream_windows_adapter::packet_adapter::open_signed_discord_client,
    )?;
    if !crate::owner::discord_stopped()? {
        return Err(Failure::AlreadyRunning.error());
    }
    let mut command = Command::new(dir.join("Discord.exe"));
    command
        .current_dir(dir)
        .arg(super::proxy_arg(port, super::Scope::DiscordClient))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Directory checks and signature verification can outlast the session.
    active()?;
    command.spawn().map_err(|_| Failure::Spawn.error())
}

#[test]
fn discord_client_selects_numeric_versions_only() {
    assert!(version("app-1.0.10000") > version("app-1.0.9999"));
    assert_eq!(version("app-1.0.10"), Some([1, 0, 10]));
    for bad in [
        "app-1.0.10.old",
        "app-1.0.1-beta",
        "app-1.0.000",
        "app-1.2",
        "app-1.0.+1",
        "app-1.0.4294967296",
        "../app-1.0.1",
    ] {
        assert_eq!(version(bad), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct Install(PathBuf);

    impl Install {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("discord-test-{}-{id}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            let root = Self(dir);
            fs::create_dir(root.0.join("app-1.0.9")).unwrap();
            fs::write(root.0.join("app-1.0.9/Discord.exe"), b"fixture").unwrap();
            root
        }
    }

    impl Drop for Install {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn discord_client_skips_a_version_named_file() {
        let Install(ref root) = Install::new();
        fs::write(root.join("app-1.0.10"), b"partial").unwrap();
        assert_eq!(latest(root).unwrap().1, root.join("app-1.0.9"));
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(3)
    }

    #[test]
    fn discord_client_waits_for_the_new_executable_without_downgrading() {
        let Install(ref root) = Install::new();
        let dir = root.join("app-1.0.10");
        fs::create_dir(&dir).unwrap();
        let calls = Cell::new(0);
        let (_, pinned, file) = prepare(
            root,
            deadline(),
            || Ok(()),
            |candidate| {
                assert_eq!(candidate, dir);
                if calls.replace(calls.get() + 1) == 1 {
                    fs::write(dir.join("Discord.exe"), b"complete")?;
                }
                Ok(candidate.to_owned())
            },
            |exe| fs::read(exe),
        )
        .unwrap();
        assert_eq!(pinned, dir);
        assert_eq!(file, b"complete");
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn discord_client_repins_after_an_updater_replaces_the_directory() {
        for error in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            let Install(ref root) = Install::new();
            let staging = root.join("app-1.0.10");
            let ready = root.join("app-1.0.11");
            fs::create_dir(&staging).unwrap();
            let calls = Cell::new(0);
            let result = prepare(
                root,
                deadline(),
                || Ok(()),
                |dir| {
                    let n = calls.replace(calls.get() + 1);
                    if n == 1 {
                        assert_eq!(dir, staging);
                        fs::rename(&staging, &ready)?;
                        fs::write(ready.join("Discord.exe"), b"new")?;
                        return Err(error.into());
                    }
                    Ok(dir.to_owned())
                },
                |exe| fs::read(exe),
            );
            if error == io::ErrorKind::NotFound {
                let (dir, pinned, file) = result.unwrap();
                assert_eq!((dir, pinned, file), (ready.clone(), ready, b"new".to_vec()));
                assert_eq!(calls.get(), 3);
            } else {
                assert_eq!(
                    Failure::exit_code(&result.unwrap_err()),
                    Failure::Folder as i32
                );
                assert_eq!(calls.get(), 2);
            }
        }
    }

    #[test]
    fn discord_client_reopens_after_a_rename_during_verification() {
        let Install(ref root) = Install::new();
        let calls = Cell::new(0);
        let (_, _, file) = prepare(
            root,
            deadline(),
            || Ok(()),
            |_| Ok(()),
            |exe| {
                if calls.replace(calls.get() + 1) == 0 {
                    fs::remove_file(exe)?;
                    let result = fs::read(exe);
                    fs::write(exe, b"replacement")?;
                    result
                } else {
                    fs::read(exe)
                }
            },
        )
        .unwrap();
        assert_eq!(file, b"replacement");
        assert_eq!(calls.get(), 2);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn discord_client_waits_for_a_writer_then_rejects_unsigned_content() {
        use slipstream_windows_adapter::packet_adapter::open_signed_discord_client;
        let Install(ref root) = Install::new();
        let exe = root.join("app-1.0.9/Discord.exe");
        let writer = Cell::new(Some(fs::OpenOptions::new().write(true).open(exe).unwrap()));
        let calls = Cell::new(0);
        let error = prepare(
            root,
            deadline(),
            || Ok(()),
            |_| Ok(()),
            |path| {
                calls.set(calls.get() + 1);
                let result = open_signed_discord_client(path);
                drop(writer.take());
                result
            },
        )
        .unwrap_err();
        assert_eq!(calls.get(), 2);
        assert_eq!(error.to_string(), Failure::Signature.error().to_string());
    }

    #[test]
    fn discord_client_rechecks_after_signing_and_stops_on_a_second_change() {
        for repeated in [false, true] {
            let Install(ref root) = Install::new();
            let checks = Cell::new(0);
            let result = prepare(
                root,
                deadline(),
                || Ok(()),
                |_| Ok(()),
                |exe| {
                    let i = checks.replace(checks.get() + 1);
                    if i == 0 || repeated {
                        let next = root.join(format!("app-1.0.{}", 10 + i));
                        fs::create_dir(&next)?;
                        fs::write(next.join("Discord.exe"), b"next")?;
                    }
                    Ok(exe.to_owned())
                },
            );
            assert_eq!(checks.get(), 2);
            if repeated {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    Failure::Updating.error().to_string()
                );
            } else {
                assert_eq!(result.unwrap().2, root.join("app-1.0.10/Discord.exe"));
            }
        }
    }

    #[test]
    fn discord_client_expiry_cancellation_and_bad_signatures_stop_launch() {
        let Install(ref root) = Install::new();
        let dir = root.join("app-1.0.10");
        fs::create_dir(&dir).unwrap();
        let never = |_: &Path| -> io::Result<()> { panic!("no executable to verify") };
        let error = prepare(root, Instant::now(), || Ok(()), |_| Ok(()), never).unwrap_err();
        assert_eq!(error.to_string(), Failure::Updating.error().to_string());
        let live = Cell::new(true);
        let cancel = || {
            if live.get() {
                Ok(())
            } else {
                Err(io::ErrorKind::Interrupted.into())
            }
        };
        let error = prepare(
            root,
            deadline(),
            cancel,
            |_| {
                live.set(false);
                Ok(())
            },
            never,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        fs::write(dir.join("Discord.exe"), b"unsigned").unwrap();
        let error = prepare(
            root,
            deadline(),
            || Ok(()),
            |_| Ok(()),
            |exe| {
                assert_eq!(exe, dir.join("Discord.exe"));
                Err::<(), _>(io::ErrorKind::PermissionDenied.into())
            },
        )
        .unwrap_err();
        assert_eq!(error.to_string(), Failure::Signature.error().to_string());
    }

    #[cfg(unix)]
    #[test]
    fn discord_client_rejects_redirects_in_both_paths() {
        use std::os::unix::fs::symlink;
        let Install(ref root) = Install::new();
        let dir = root.join("app-1.0.10");
        symlink(root.join("app-1.0.9"), &dir).unwrap();
        assert!(latest(root).is_err());
        fs::remove_file(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
        symlink(root.join("app-1.0.9/Discord.exe"), dir.join("Discord.exe")).unwrap();
        assert!(prepare(root, deadline(), || Ok(()), |_| Ok(()), |_| Ok(())).is_err());
    }
}
