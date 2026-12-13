//! Exercise the actual diagnostic EXE in a disposable Windows desktop session.
#![cfg(windows)]

use std::{
    process::{Child, Command},
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::HWND,
    UI::{
        Controls::TDM_CLICK_BUTTON,
        WindowsAndMessaging::{
            EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible, PostMessageW,
            IDCANCEL, IDRETRY,
        },
    },
};

struct DialogProcess(Child);

impl Drop for DialogProcess {
    fn drop(&mut self) {
        // Only the child process handle we created. Never reopen a process by PID.
        if self.0.try_wait().is_ok_and(|status| status.is_none()) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct Search {
    pid: u32,
    previous: HWND,
    found: HWND,
}

unsafe extern "system" fn find_dialog(hwnd: HWND, data: isize) -> i32 {
    // SAFETY: EnumWindows runs synchronously with a unique, live Search.
    let search = unsafe { &mut *(data as *mut Search) };
    let mut pid = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid != search.pid || hwnd == search.previous || unsafe { IsWindowVisible(hwnd) } == 0 {
        return 1;
    }
    let mut buf = [0u16; 64];
    let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len > 0
        && ["Slipstream Diagnostics", "Slipstream — Диагностика"]
            .iter()
            .any(|title| {
                title
                    .encode_utf16()
                    .eq(buf.iter().take(len as usize).copied())
            })
    {
        search.found = hwnd;
        return 0;
    }
    1
}

#[test]
#[ignore = "opens a real window on disposable native Windows runners"]
fn refresh_then_close_the_diagnostic_dialog() {
    let path = env!("CARGO_BIN_EXE_slipstream-windows-status");
    let mut app = DialogProcess(Command::new(path).spawn().expect("launch status dialog"));
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut search = Search {
        pid: app.0.id(),
        previous: null_mut(),
        found: null_mut(),
    };
    for button in [IDRETRY, IDCANCEL] {
        search.found = null_mut();
        while search.found.is_null() {
            assert!(
                Instant::now() < deadline,
                "missing diagnostic dialog before button {button}"
            );
            assert!(app.0.try_wait().unwrap().is_none(), "premature dialog exit");
            thread::sleep(Duration::from_millis(50));
            unsafe { EnumWindows(Some(find_dialog), (&mut search as *mut Search) as isize) };
        }
        let mut owner = 0;
        unsafe { GetWindowThreadProcessId(search.found, &mut owner) };
        assert_eq!(owner, app.0.id());
        assert_ne!(
            unsafe { PostMessageW(search.found, TDM_CLICK_BUTTON as u32, button as usize, 0) },
            0
        );
        search.previous = search.found;
    }
    loop {
        if let Some(status) = app.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "close did not exit");
        thread::sleep(Duration::from_millis(50));
    }
}
