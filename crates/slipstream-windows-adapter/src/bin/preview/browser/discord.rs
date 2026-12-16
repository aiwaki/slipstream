//! Private user-initiated Discord launch. No installation or profile writes.
use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};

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

pub(super) fn launch(
    root: &Path,
    port: u16,
    controller: Option<&crate::lease::Monitor>,
) -> io::Result<Child> {
    // The Wintun owner runs separately. Never let it start a per-user app
    // with an administrator token.
    if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Open the Discord launcher as a regular user.",
        ));
    }
    let folder_error = |error: io::Error| {
        io::Error::new(
            error.kind(),
            "Could not verify the installed Discord folder.",
        )
    };
    let _root = directories::pin_directories(root).map_err(folder_error)?;
    let mut newest = None;
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if let Some(v) = entry.file_name().to_str().and_then(version) {
            if newest.as_ref().is_none_or(|(prev, _)| v > *prev) {
                newest = Some((v, entry.path()));
            }
        }
    }
    let (_, dir) =
        newest.ok_or_else(|| io::Error::other("No installed stable Discord client found."))?;
    let _pins = directories::pin_directories(&dir).map_err(folder_error)?;
    let exe = dir.join("Discord.exe");
    let _pin = slipstream_windows_adapter::packet_adapter::open_signed_discord_client(&exe)?;
    if !crate::owner::discord_stopped()? {
        return Err(io::Error::other(
            "Quit Discord from the tray before starting the media check.",
        ));
    }
    let mut command = Command::new(exe);
    command
        .current_dir(dir)
        .arg(super::proxy_arg(port, super::Scope::DiscordClient))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Directory checks and signature verification can outlast the session.
    if let Some(monitor) = controller {
        if !monitor.active()? {
            return Err(io::ErrorKind::Interrupted.into());
        }
    }
    command.spawn()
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
