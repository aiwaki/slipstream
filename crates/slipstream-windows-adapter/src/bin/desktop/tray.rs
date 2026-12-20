//! One hidden top-level window receives Explorer's TaskbarCreated broadcast.
//! The icon is passive until the user chooses a command from the native menu.
use super::App;
use std::{
    cell::Cell,
    io,
    mem::size_of,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{GetLastError, HWND, LPARAM, LRESULT, WPARAM},
        System::LibraryLoader::GetModuleHandleW,
        UI::{Shell::*, WindowsAndMessaging::*},
    },
};

const CALLBACK: u32 = WM_APP + 1;
const ICON: u32 = 1;
const TIMER: usize = 1;
const START_DISCORD: usize = 1;
const STOP: usize = 2;
const LOGIN: usize = 3;
const QUIT: usize = 4;
const START_SYSTEM: usize = 5;
const DIAGNOSTICS: usize = 6;
const START_GEPH: usize = 7;
const KEY_SELECT: u32 = NIN_SELECT | NINF_KEY;

thread_local! {
    static CREATED: Cell<u32> = const { Cell::new(0) };
    static REFRESH: Cell<bool> = const { Cell::new(false) };
    static OPEN: Cell<Option<WPARAM>> = const { Cell::new(None) };
    static EXIT: Cell<bool> = const { Cell::new(false) };
    static MODAL: Cell<Option<App>> = const { Cell::new(None) };
}

// Popup menus and dialogs pump their own messages. Move the app into
// the timer's slot while they are open so startup and cleanup keep advancing.
// No app pointer or borrow crosses into the window procedure.
fn modal<T>(app: App, show: impl FnOnce() -> T) -> (App, T) {
    MODAL.set(Some(app));
    let result = show();
    OPEN.set(None);
    (MODAL.take().expect("modal timer returned the app"), result)
}

unsafe extern "system" fn window(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_TIMER if w == TIMER => {
            if let Some(mut app) = MODAL.take() {
                app.tick();
                MODAL.set(Some(app));
            }
        }
        WM_CLOSE | WM_ENDSESSION if msg == WM_CLOSE || w != 0 => {
            EXIT.set(true);
            // EndMenu cannot dismiss a diagnostics dialog. Cancel pending
            // startup now, before the outer message loop regains control.
            if let Some(mut app) = MODAL.take() {
                app.stop();
                MODAL.set(Some(app));
            }
            // SAFETY: cancel our thread's popup if shutdown interrupted it.
            unsafe { EndMenu() };
        }
        CALLBACK => {
            let code = l as u32 & 0xffff;
            if l as u32 >> 16 == ICON && matches!(code, NIN_SELECT | KEY_SELECT | WM_CONTEXTMENU) {
                OPEN.set(Some(w));
            }
        }
        _ if msg == CREATED.get() => REFRESH.set(true),
        // SAFETY: pass the original window procedure arguments through unchanged.
        _ => return unsafe { DefWindowProcW(hwnd, msg, w, l) },
    }
    0
}

struct Tray {
    data: NOTIFYICONDATAW,
    shell_used: bool,
}

impl Tray {
    fn new() -> io::Result<Self> {
        // SAFETY: the class, title and callback are static. A message-only
        // window would miss the shell broadcast when Explorer restarts.
        let hwnd = unsafe {
            let created = RegisterWindowMessageW(w!("TaskbarCreated"));
            if created == 0 {
                return Err(io::Error::last_os_error());
            }
            CREATED.set(created);
            let instance = GetModuleHandleW(null());
            if instance.is_null() {
                return Err(io::Error::last_os_error());
            }
            let class = WNDCLASSW {
                hInstance: instance,
                lpszClassName: w!("Slipstream.Desktop.Tray"),
                lpfnWndProc: Some(window),
                ..Default::default()
            };
            // A class belongs to the module, even when separate UI threads
            // create their own windows and maintain their own modal state.
            static CLASS: std::sync::OnceLock<Result<(), i32>> = std::sync::OnceLock::new();
            if let Err(code) = CLASS.get_or_init(|| {
                if RegisterClassW(&class) == 0 {
                    Err(GetLastError() as i32)
                } else {
                    Ok(())
                }
            }) {
                return Err(io::Error::from_raw_os_error(*code));
            }
            CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class.lpszClassName,
                w!("Slipstream"),
                WS_POPUP,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                instance,
                null(),
            )
        };
        if hwnd.is_null() {
            return Err(io::Error::last_os_error());
        }
        let data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: ICON,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
            uCallbackMessage: CALLBACK,
            Anonymous: NOTIFYICONDATAW_0 {
                uVersion: NOTIFYICON_VERSION_4,
            },
            ..Default::default()
        };
        let mut tray = Self {
            data,
            shell_used: false,
        };
        #[repr(align(4))]
        struct Logo<const N: usize>([u8; N]);
        let png = Logo(*include_bytes!(
            "../../../../../app-tauri/src-tauri/icons/32x32.png"
        ));
        // SAFETY: DWORD-aligned, embedded PNG. We own the icon and the
        // window until the message loop ends, including early errors.
        unsafe {
            tray.data.hIcon =
                CreateIconFromResourceEx(png.0.as_ptr(), png.0.len() as u32, 1, 0x30000, 0, 0, 0);
            if tray.data.hIcon.is_null() || SetTimer(hwnd, TIMER, 300, None) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(tray)
    }

    fn update(
        &mut self,
        status: &str,
        adding: bool,
        mut notify: impl FnMut(u32, &NOTIFYICONDATAW) -> bool,
    ) -> bool {
        self.data.szTip.fill(0);
        for (c, slot) in format!("Slipstream — {status}")
            .encode_utf16()
            .zip(&mut self.data.szTip[..127])
        {
            *slot = c;
        }
        // Explorer can disappear between a status update and its broadcast.
        // Conversely, a DPI change can broadcast TaskbarCreated with the
        // original icon still present. Try the other operation in both cases.
        if !adding && notify(NIM_MODIFY, &self.data) {
            return true;
        }
        if !(notify(NIM_ADD, &self.data) || adding && notify(NIM_MODIFY, &self.data)) {
            return false;
        }
        if !notify(NIM_SETVERSION, &self.data) {
            notify(NIM_DELETE, &self.data);
            return false;
        }
        true
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        // SAFETY: only this thread owns these handles. The package check
        // never contacts the shell, including during cleanup.
        unsafe {
            KillTimer(self.data.hWnd, TIMER);
            if self.shell_used {
                Shell_NotifyIconW(NIM_DELETE, &self.data);
            }
            if !self.data.hIcon.is_null() {
                DestroyIcon(self.data.hIcon);
            }
            DestroyWindow(self.data.hWnd);
        }
    }
}

struct Menu(HMENU);

impl Drop for Menu {
    fn drop(&mut self) {
        // SAFETY: the popup was created by this object and never attached.
        unsafe { DestroyMenu(self.0) };
    }
}

impl Menu {
    fn add(&self, id: usize, flags: u32, label: &str) -> io::Result<()> {
        let text: Vec<u16> = label.encode_utf16().chain([0]).collect();
        // SAFETY: AppendMenuW copies the terminated label during the call.
        if unsafe { AppendMenuW(self.0, flags, id, text.as_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn empty() -> io::Result<Self> {
        // SAFETY: no parameters; the handle is scoped to one menu.
        let raw = unsafe { CreatePopupMenu() };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(raw))
    }

    fn session(&self, can_start: bool, can_stop: bool, has_discord: bool) -> io::Result<()> {
        let enabled = |yes| if yes { MF_STRING } else { MF_GRAYED };
        self.add(
            START_SYSTEM,
            enabled(can_start),
            "Включить &системный режим (IPv4 на всём ПК)",
        )?;
        self.add(
            START_GEPH,
            enabled(can_start),
            "Включить системный режим с &Geph…",
        )?;
        self.add(
            START_DISCORD,
            enabled(can_start),
            "&Запустить Discord и включить системный режим",
        )?;
        self.add(STOP, enabled(can_stop), "&Остановить Slipstream")?;
        if has_discord {
            self.add(0, MF_GRAYED, "После остановки перезапусти Discord")?;
        }
        self.add(0, MF_SEPARATOR, "")?;
        self.add(DIAGNOSTICS, MF_STRING, "Состояние и &диагностика…")
    }

    fn new(app: &App, login: Option<bool>) -> io::Result<Self> {
        let menu = Self::empty()?;
        menu.add(0, MF_GRAYED, &format!("Slipstream — {}", app.status()))?;
        menu.add(0, MF_SEPARATOR, "")?;
        menu.session(app.can_start(), app.can_stop(), app.has_discord())?;
        let flags = match login {
            Some(true) => MF_CHECKED,
            Some(false) => MF_STRING,
            None => MF_GRAYED,
        };
        menu.add(LOGIN, flags, "&Показывать значок при входе в Windows")?;
        menu.add(
            QUIT,
            MF_STRING,
            if app.idle() {
                "&Выйти"
            } else {
                "Остановить и &выйти"
            },
        )?;
        Ok(menu)
    }

    fn choose(&self, hwnd: HWND, point: WPARAM) -> usize {
        // Version 4 passes signed screen coordinates for both keyboard and mouse.
        let x = point as i16 as i32;
        let y = (point >> 16) as i16 as i32;
        // SAFETY: synchronous menu on its owning thread. The return value
        // selects the command; WM_COMMAND never triggers app actions.
        unsafe {
            SetForegroundWindow(hwnd);
            let id = TrackPopupMenu(
                self.0,
                TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RIGHTALIGN,
                x,
                y,
                0,
                hwnd,
                null(),
            );
            PostMessageW(hwnd, WM_NULL, 0, 0);
            id as usize
        }
    }
}

/// Installed-package probe. It does not show the menu, dispatch commands,
/// access the login setting or require a running Explorer.
pub(super) fn check() -> io::Result<()> {
    check_window(&Tray::new()?)
}

fn check_window(tray: &Tray) -> io::Result<()> {
    let app = App::default();
    let menu = Menu::new(&app, Some(false))?;
    let hwnd = tray.data.hWnd;
    // SAFETY: both handles belong to this thread and outlive all queries.
    unsafe {
        if IsWindowVisible(hwnd) != 0 || GetMenuItemCount(menu.0) != 10 {
            return Err(io::Error::other("Unexpected desktop window or menu"));
        }
        for id in [
            START_SYSTEM,
            START_GEPH,
            START_DISCORD,
            STOP,
            DIAGNOSTICS,
            LOGIN,
            QUIT,
        ] {
            let state = GetMenuState(menu.0, id as u32, MF_BYCOMMAND);
            if state == u32::MAX || (state & (MF_DISABLED | MF_GRAYED) != 0) != (id == STOP) {
                return Err(io::Error::other("Unexpected desktop command state"));
            }
        }
    }

    // Require a real tick from SetTimer. A missing timer must not hang setup.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut msg = MSG::default();
    // SAFETY: poll our own window and dispatch only its callback-free timer.
    while unsafe { PeekMessageW(&mut msg, hwnd, WM_TIMER, WM_TIMER, PM_REMOVE) } == 0 {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if msg.hwnd != hwnd || msg.message != WM_TIMER || msg.wParam != TIMER || msg.lParam != 0 {
        return Err(io::Error::other("Unexpected desktop timer"));
    }
    // SAFETY: the window and message stay live throughout both callbacks.
    let (app, _) = modal(app, || unsafe { DispatchMessageW(&msg) });
    if !app.idle() || EXIT.get() {
        return Err(io::Error::other("Unexpected desktop startup"));
    }
    // SAFETY: synchronous, targeted only to the hidden window above.
    unsafe { SendMessageW(hwnd, WM_CLOSE, 0, 0) };
    if !EXIT.take() {
        return Err(io::Error::other("Desktop close was not handled"));
    }
    Ok(())
}

pub(super) fn run(mut app: App) -> io::Result<()> {
    let mut tray = Tray::new()?;
    let hwnd = tray.data.hWnd;
    let mut last = None;
    let mut missing = None;
    let mut quitting = None;
    loop {
        if EXIT.get() && quitting.is_none() {
            app.stop();
            quitting = Some(Instant::now());
        }
        if let Some(started) = quitting {
            if app.idle() {
                return app
                    .take_error()
                    .map_or(Ok(()), |e| Err(io::Error::other(e)));
            }
            if started.elapsed() >= Duration::from_secs(15) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Не удалось подтвердить остановку Slipstream за 15 секунд.",
                ));
            }
        }
        let status = if quitting.is_some() {
            "Завершение работы…"
        } else {
            app.status()
        };
        let adding = REFRESH.replace(false) || last.is_none();
        if adding || last != Some(status) {
            tray.shell_used = true;
            // SAFETY: synchronous shell calls with our live window and icon.
            if tray.update(status, adding, |op, data| unsafe {
                Shell_NotifyIconW(op, data) != 0
            }) {
                last = Some(status);
                missing = None;
            } else {
                // Login can run before Explorer. Retry on the regular timer.
                last = None;
                if missing.get_or_insert_with(Instant::now).elapsed() > Duration::from_secs(30) {
                    return Err(io::Error::other("Не удалось показать значок Slipstream."));
                }
            }
        }

        let mut msg = MSG::default();
        // SAFETY: MSG is writable and DispatchMessageW receives the same
        // message. The window stays alive until this loop returns.
        unsafe {
            match GetMessageW(&mut msg, null_mut(), 0, 0) {
                -1 => return Err(io::Error::last_os_error()),
                0 => return Ok(()),
                _ => {
                    DispatchMessageW(&msg);
                }
            }
        }
        if msg.message == WM_TIMER && msg.wParam == TIMER {
            app.tick();
        }
        if EXIT.get() {
            continue;
        }
        let mut error = None;
        if let Some(point) = OPEN.take() {
            let login = app.autostart().ok();
            let popup = Menu::new(&app, login)?;
            let id;
            (app, id) = modal(app, || popup.choose(hwnd, point));
            if EXIT.get() {
                continue;
            }
            // The state may have changed while the menu was open.
            match id {
                0 => {
                    // SAFETY: restore keyboard focus after menu cancellation.
                    unsafe { Shell_NotifyIconW(NIM_SETFOCUS, &tray.data) };
                }
                START_SYSTEM if app.can_start() => error = app.start_system().err(),
                START_GEPH if app.can_start() => error = app.start_geph().err(),
                START_DISCORD if app.can_start() => error = app.start().err(),
                STOP if app.can_stop() => app.stop(),
                DIAGNOSTICS => {
                    app.tick();
                    let text: Vec<u16> = app.diagnostics().encode_utf16().chain([0]).collect();
                    // SAFETY: the snapshot outlives the dialog, even if a tick
                    // completes startup or cleanup while the user reads it.
                    (app, error) = modal(app, || unsafe {
                        let result = MessageBoxW(
                            hwnd,
                            text.as_ptr(),
                            w!("Slipstream — Состояние и диагностика"),
                            MB_ICONINFORMATION | MB_OK,
                        );
                        (result == 0).then(io::Error::last_os_error)
                    });
                }
                LOGIN => {
                    if let Some(old) = login {
                        error = app.set_autostart(!old).err();
                    }
                }
                QUIT => EXIT.set(true),
                _ => {}
            }
        }
        if let Some(message) = error.map(|e| e.to_string()).or_else(|| app.take_error()) {
            let text: Vec<u16> = message.encode_utf16().chain([0]).collect();
            // SAFETY: both strings outlive the synchronous dialog.
            (app, _) = modal(app, || unsafe {
                MessageBoxW(hwnd, text.as_ptr(), w!("Slipstream"), MB_ICONERROR | MB_OK)
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_native_popup_is_idle_and_reflects_login_setting() {
        let app = App::default();
        for login in [Some(false), Some(true), None] {
            let popup = Menu::new(&app, login).unwrap();
            let disabled = MF_DISABLED | MF_GRAYED;
            // SAFETY: query this thread's real popup without showing it,
            // changing startup settings or launching any processes.
            unsafe {
                let menu = popup.0;
                assert_eq!(GetMenuItemCount(menu), 10);
                assert_eq!(GetMenuItemID(menu, 2), START_SYSTEM as u32);
                assert_eq!(GetMenuItemID(menu, 3), START_GEPH as u32);
                assert_eq!(GetMenuItemID(menu, 4), START_DISCORD as u32);
                for (id, label, enabled) in [
                    (
                        START_SYSTEM,
                        "Включить &системный режим (IPv4 на всём ПК)",
                        true,
                    ),
                    (START_GEPH, "Включить системный режим с &Geph…", true),
                    (
                        START_DISCORD,
                        "&Запустить Discord и включить системный режим",
                        true,
                    ),
                    (STOP, "&Остановить Slipstream", false),
                    (DIAGNOSTICS, "Состояние и &диагностика…", true),
                    (
                        LOGIN,
                        "&Показывать значок при входе в Windows",
                        login.is_some(),
                    ),
                    (QUIT, "&Выйти", true),
                ] {
                    let mut buf = [0; 128];
                    let n = GetMenuStringW(
                        menu,
                        id as u32,
                        buf.as_mut_ptr(),
                        buf.len() as i32,
                        MF_BYCOMMAND,
                    );
                    assert!(n > 0);
                    assert_eq!(String::from_utf16_lossy(&buf[..n as usize]), label);
                    let state = GetMenuState(menu, id as u32, MF_BYCOMMAND);
                    assert_ne!(state, u32::MAX);
                    assert_eq!(state & disabled == 0, enabled);
                    assert_eq!(state & MF_CHECKED != 0, id == LOGIN && login == Some(true));
                }
                for index in [1, 6] {
                    assert_ne!(GetMenuState(menu, index, MF_BYPOSITION) & MF_SEPARATOR, 0);
                }
                assert_ne!(GetMenuState(menu, 0, MF_BYPOSITION) & disabled, 0);
            }
        }
    }

    #[test]
    fn desktop_active_session_disables_all_starts_and_only_hints_for_discord() {
        for discord in [false, true] {
            for can_stop in [true, false] {
                let menu = Menu::empty().unwrap();
                menu.session(false, can_stop, discord).unwrap();
                // SAFETY: inspect the native popup before it is destroyed on this thread.
                unsafe {
                    for id in [START_SYSTEM, START_GEPH, START_DISCORD, STOP, DIAGNOSTICS] {
                        let state = GetMenuState(menu.0, id as u32, MF_BYCOMMAND);
                        assert_ne!(state, u32::MAX);
                        assert_eq!(
                            state & (MF_DISABLED | MF_GRAYED) == 0,
                            id == DIAGNOSTICS || (id == STOP && can_stop)
                        );
                    }
                    assert_eq!(GetMenuItemCount(menu.0), if discord { 7 } else { 6 });
                    if discord {
                        let mut buf = [0; 128];
                        let n = GetMenuStringW(
                            menu.0,
                            4,
                            buf.as_mut_ptr(),
                            buf.len() as i32,
                            MF_BYPOSITION,
                        );
                        assert!(n > 0);
                        assert_eq!(
                            String::from_utf16_lossy(&buf[..n as usize]),
                            "После остановки перезапусти Discord"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn desktop_modal_close_signals_stop_before_the_dialog_returns() {
        let tray = Tray::new().unwrap();
        let hwnd = tray.data.hWnd;
        for (message, wparam) in [(WM_CLOSE, 0), (WM_ENDSESSION, 1)] {
            let (app, stopped) = App::waiting_discord_for_test();
            let (mut app, ()) = modal(app, || {
                // SAFETY: only this thread's hidden window receives the
                // simulated cancelled logoff and subsequent exit request.
                unsafe { SendMessageW(hwnd, WM_ENDSESSION, 0, 0) };
                assert!(!EXIT.get() && !stopped());
                unsafe { SendMessageW(hwnd, message, wparam, 0) };
                assert!(EXIT.get() && stopped());
            });
            assert!(EXIT.take());
            let deadline = Instant::now() + Duration::from_secs(3);
            while !app.idle() && Instant::now() < deadline {
                app.tick();
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(app.idle());
            assert!(app.take_error().is_none());
        }
    }

    #[test]
    fn desktop_explorer_recreation_reinstalls_the_versioned_callback() {
        let mut tray = Tray::new().unwrap();
        check_window(&tray).unwrap();
        let mut calls = Vec::new();
        // SAFETY: deliver the shell restart message only to our hidden
        // window. No visible tray entry and no interaction with Explorer.
        unsafe {
            SendMessageW(
                tray.data.hWnd,
                RegisterWindowMessageW(w!("TaskbarCreated")),
                0,
                0,
            )
        };
        let adding = REFRESH.replace(false);
        assert!(adding);
        for event in [NIN_SELECT, KEY_SELECT, WM_CONTEXTMENU] {
            // SAFETY: this window is ours. A callback queues a position, not a command.
            unsafe {
                SendMessageW(
                    tray.data.hWnd,
                    CALLBACK,
                    42,
                    ((ICON << 16) | event) as LPARAM,
                );
            }
            assert_eq!(OPEN.take(), Some(42));
        }
        assert!(tray.update("Готов", adding, |op, data| {
            assert_eq!(data.uCallbackMessage, CALLBACK);
            assert!(!data.hIcon.is_null());
            calls.push(op);
            true
        }));
        assert_eq!(calls, [NIM_ADD, NIM_SETVERSION]);
        calls.clear();
        assert!(!tray.update("Запуск", false, |op, _| {
            calls.push(op);
            op != NIM_MODIFY && op != NIM_SETVERSION
        }));
        assert_eq!(calls, [NIM_MODIFY, NIM_ADD, NIM_SETVERSION, NIM_DELETE]);
    }
}
