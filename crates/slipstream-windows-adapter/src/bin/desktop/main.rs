//! Private per-user x64 controller. Opening the tray, including at login,
//! does not touch the network or start a privileged process.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(windows)]
mod companion;
#[cfg(windows)]
mod control;
#[cfg(any(windows, test))]
mod diagnostics;
#[cfg(windows)]
#[path = "../system/wintun/directories.rs"]
mod directories;
#[cfg(any(windows, test))]
#[allow(dead_code)]
mod discord_start;
#[cfg(windows)]
#[path = "../preview/ip_table.rs"]
mod ip_table;
#[cfg(any(windows, test))]
mod lease;
#[cfg(windows)]
mod login;
#[cfg(windows)]
#[path = "../preview/managed_child.rs"]
mod managed_child;
#[cfg(windows)]
#[allow(dead_code)]
#[path = "../preview/tcp_owners.rs"]
mod owner;
#[cfg(windows)]
#[path = "../preview/processes.rs"]
mod processes;
#[cfg(any(windows, test))]
mod retiring;
#[cfg(any(windows, test))]
mod session;
#[cfg(windows)]
#[path = "../system/wintun/tables.rs"]
mod tables;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
use control::App;

#[cfg(not(windows))]
fn main() {
    eprintln!("Slipstream Desktop requires Windows x64.");
    std::process::exit(1)
}

#[cfg(windows)]
fn main() {
    use std::{ffi::OsStr, io};
    use windows_sys::{
        core::w,
        Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK},
    };
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.as_slice() == [OsStr::new("--check-desktop")] {
        // Read-only package test. No UAC, startup changes, Discord or routes.
        std::process::exit(if control::check().and_then(|_| tray::check()).is_ok() {
            0
        } else {
            1
        });
    }
    let interactive = args.is_empty();
    let result = (|| -> io::Result<()> {
        if !interactive && args.as_slice() != [OsStr::new("--login")] {
            return Err(io::Error::other("Неизвестный параметр запуска Slipstream."));
        }
        let Some(_instance) = control::instance()? else {
            return Ok(());
        };
        tray::run(App::default())
    })();
    if let Err(error) = result {
        let message: Vec<u16> = error.to_string().encode_utf16().chain([0]).collect();
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                message.as_ptr(),
                w!("Slipstream"),
                MB_ICONERROR | MB_OK,
            );
        }
        std::process::exit(1)
    }
}
