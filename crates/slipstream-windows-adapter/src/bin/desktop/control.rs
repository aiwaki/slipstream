//! The tray stays at user integrity. Only the pinned adjacent system
//! executable can request elevation. Neither helper receives a command
//! or executable path from another process.
use super::{
    directories, lease, processes,
    session::{Mode, Phase, Step},
};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    ptr,
    sync::{
        mpsc::{channel, Receiver, Sender},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{
            GetLastError, SetLastError, ERROR_ALREADY_EXISTS, ERROR_CANCELLED,
            ERROR_FILE_NOT_FOUND, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        },
        System::{
            Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
            Threading::{
                CreateEventW, CreateMutexW, GetExitCodeProcess, GetProcessId, OpenMutexW, SetEvent,
                WaitForSingleObject, SYNCHRONIZATION_SYNCHRONIZE,
            },
        },
        UI::{
            Shell::{
                IsUserAnAdmin, ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC,
                SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            },
            WindowsAndMessaging::SW_HIDE,
        },
    },
};

const SYSTEM: &str = "slipstream-windows-system.exe";
const CLIENT: &str = "slipstream-windows-preview.exe";
const PREPARE: &str = "Подготовка системы";
const STOPPING: &str = "Остановка и восстановление сети";
const IDLE: &str = "Остановлен";
const INTERVAL: Duration = Duration::from_millis(150);

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn regular_user() -> io::Result<()> {
    if !cfg!(target_arch = "x86_64") {
        return Err(io::Error::other("Нужна Windows x64."));
    }
    if unsafe { IsUserAnAdmin() } != 0 {
        return Err(io::Error::other("Запусти Slipstream от обычного пользователя. Отдельное подтверждение потребуется только для сетевого компонента."));
    }
    Ok(())
}

pub(super) fn instance() -> io::Result<Option<OwnedHandle>> {
    regular_user()?;
    // The per-user installer uses the same session-local lock.
    let (h, error) = unsafe {
        SetLastError(0);
        let h = CreateMutexW(ptr::null(), 0, w!(r"Local\Slipstream-Desktop-x64"));
        (h, GetLastError())
    };
    if h.is_null() {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(h) };
    Ok((error != ERROR_ALREADY_EXISTS).then_some(handle))
}

struct Bundle {
    dir: PathBuf,
    _pins: Vec<File>,
}

impl Bundle {
    fn verify() -> io::Result<Self> {
        let dir = std::env::current_exe()?
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?
            .to_owned();
        let mut pins = directories::pin_directories(&dir)?;
        for (name, expected) in [
            (SYSTEM, option_env!("SLIPSTREAM_DESKTOP_SYSTEM_SHA256")),
            (CLIENT, option_env!("SLIPSTREAM_DESKTOP_PREVIEW_SHA256")),
        ] {
            let mismatch = || {
                io::Error::other(format!(
                    "Файл {name} не соответствует сборке Slipstream. Переустанови приложение."
                ))
            };
            // Hold the original image, denying writers and delete/rename,
            // through launch and cleanup of the privileged child.
            let mut file = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(dir.join(name))?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || metadata.len() > 64 * 1024 * 1024
            {
                return Err(mismatch());
            }
            let mut hash = Sha256::new();
            io::copy(&mut file, &mut hash)?;
            if format!("{:x}", hash.finalize()) != expected.ok_or_else(mismatch)? {
                return Err(mismatch());
            }
            pins.push(file);
        }
        Ok(Self { dir, _pins: pins })
    }
}

struct Stop {
    key: String,
    event: OwnedHandle,
}

impl Stop {
    fn new() -> io::Result<Self> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|_| io::Error::other("Не удалось создать идентификатор сеанса."))?;
        let key = format!("{}-{:032x}", std::process::id(), u128::from_le_bytes(bytes));
        let id = lease::Key::parse(OsStr::new(&key)).ok_or(io::ErrorKind::InvalidInput)?;
        let name = id.name();
        let (raw, error) = unsafe {
            SetLastError(0);
            let raw = CreateEventW(ptr::null(), 1, 0, name.as_ptr());
            (raw, GetLastError())
        };
        if raw.is_null() {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        let event = unsafe { OwnedHandle::from_raw_handle(raw) };
        if error == ERROR_ALREADY_EXISTS {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(Self { key, event })
    }
    fn signal(&self) {
        // A crash is independently detected by the controller process handle.
        unsafe {
            SetEvent(self.event.as_raw_handle());
        }
    }
    fn cancelled(&self) -> bool {
        unsafe { WaitForSingleObject(self.event.as_raw_handle(), 0) != WAIT_TIMEOUT }
    }
}

pub(super) fn check() -> io::Result<()> {
    let _bundle = Bundle::verify()?;
    let stop = Stop::new()?;
    let id = lease::Key::parse(OsStr::new(&stop.key)).ok_or(io::ErrorKind::InvalidData)?;
    let first = lease::Monitor::open(id)?;
    let second = lease::Monitor::open(id)?;
    if !first.active()? || !second.active()? {
        return Err(io::ErrorKind::Interrupted.into());
    }
    stop.signal();
    if first.active()? || second.active()? || lease::Monitor::open(id)?.active()? {
        return Err(io::Error::other(
            "SLIPSTREAM_DESKTOP_X64_V2 stop check failed",
        ));
    }
    Ok(())
}

struct Owner {
    handle: OwnedHandle,
    pid: u32,
}

impl Owner {
    fn launch(dir: &Path, key: &str, mode: Mode) -> io::Result<Self> {
        let path = wide(dir.join(SYSTEM).as_os_str());
        let params = wide(OsStr::new(&format!("{} {key}", mode.argument())));
        let folder = wide(dir.as_os_str());
        let mut request = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpVerb: w!("runas"),
            lpFile: path.as_ptr(),
            lpParameters: params.as_ptr(),
            lpDirectory: folder.as_ptr(),
            nShow: SW_HIDE,
            ..Default::default()
        };
        // This worker owns a fresh apartment. Keep all buffers alive
        // through synchronous activation and let Windows handle consent.
        let hr = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) };
        if hr < 0 {
            return Err(io::Error::other(
                "Не удалось запустить системное подтверждение Windows.",
            ));
        }
        let success = unsafe { ShellExecuteExW(&mut request) };
        let error = io::Error::last_os_error();
        unsafe {
            CoUninitialize();
        }
        if success == 0 {
            return Err(if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                io::Error::other("Windows отменила запуск системного режима.")
            } else {
                error
            });
        }
        if request.hProcess.is_null() {
            return Err(io::Error::other("Потеряна связь с системным компонентом."));
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(request.hProcess) };
        let pid = unsafe { GetProcessId(handle.as_raw_handle()) };
        if pid == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle, pid })
    }
    fn ended(&self) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(false),
            WAIT_OBJECT_0 => Ok(true),
            _ => Err(io::Error::last_os_error()),
        }
    }
    fn marker(&self, name: &str) -> io::Result<bool> {
        let name = wide(OsStr::new(&format!(
            r"Local\Slipstream-{name}-{}",
            self.pid
        )));
        let h = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
        if !h.is_null() {
            drop(unsafe { OwnedHandle::from_raw_handle(h) });
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            Ok(false)
        } else {
            Err(e)
        }
    }
    fn finish(&self) -> io::Result<()> {
        while !self.ended()? {
            thread::sleep(INTERVAL);
        }
        let mut code = 0;
        if unsafe { GetExitCodeProcess(self.handle.as_raw_handle(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if code != 0 {
            return Err(io::Error::other(format!(
                "Системный компонент завершился с кодом {code}. Проверь подключение и наличие другого сетевого режима."
            )));
        }
        Ok(())
    }
}

fn supervise(
    mode: Mode,
    bundle: &Bundle,
    owner: &Owner,
    client: &mut Option<Child>,
    stop: &Stop,
    tx: &Sender<&'static str>,
) -> io::Result<()> {
    let mut phase = Phase::WaitingForRoutes(mode);
    let mut since = Instant::now();
    loop {
        let routes = owner.marker(mode.ready_marker())?;
        let marker = match phase {
            Phase::WaitingForRoutes(_) => routes,
            Phase::WaitingForDiscord => owner.marker("DiscordAttached")?,
            Phase::Attached(_) => false,
        };
        let client_alive = match client {
            None => false,
            Some(child) => child.try_wait()?.is_none(),
        };
        match phase.step(
            since.elapsed(),
            stop.cancelled(),
            !owner.ended()? && (matches!(phase, Phase::WaitingForRoutes(_)) || routes),
            client_alive,
            marker,
        ) {
            Step::Launch => {
                if stop.cancelled() {
                    return Ok(());
                }
                if owner.ended()? || !owner.marker("VoiceReady")? {
                    return Err(io::Error::other(
                        "Системный режим остановился до запуска Discord.",
                    ));
                }
                *client = Some(
                    Command::new(bundle.dir.join(CLIENT))
                        .current_dir(&bundle.dir)
                        .args(["--desktop-discord-client", &stop.key])
                        .spawn()?,
                );
                phase = Phase::WaitingForDiscord;
                since = Instant::now();
                let _ = tx.send("Запускается Discord");
            }
            Step::Attached => {
                phase = Phase::Attached(mode);
                let _ = tx.send(match mode {
                    Mode::System => "Системный режим включён (IPv4)",
                    Mode::Discord => "Discord запущен, системный режим включён",
                });
            }
            Step::Wait => {}
            Step::Stop => return Ok(()),
            Step::Failed(reason) => return Err(io::Error::other(reason)),
        }
        thread::sleep(INTERVAL);
    }
}

fn worker(mode: Mode, stop: Arc<Stop>, tx: Sender<&'static str>) -> io::Result<()> {
    struct CancelOnDrop(Arc<Stop>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.signal();
        }
    }
    let _guard = CancelOnDrop(stop.clone());
    let mut discord = false;
    let mut other = false;
    processes::parents(|p| {
        discord |= processes::named(p, "Discord.exe");
        other |= processes::named(p, CLIENT) || processes::named(p, SYSTEM);
    })
    .ok_or_else(|| io::Error::other("Не удалось проверить запущенные приложения."))?;
    if mode == Mode::Discord && discord {
        return Err(io::Error::other(
            "Выйди из Discord через значок в трее и запусти его из меню Slipstream.",
        ));
    }
    if other {
        return Err(io::Error::other(
            "Сначала закрой предыдущую копию тестового режима Slipstream.",
        ));
    }
    let bundle = Bundle::verify()?;
    if stop.cancelled() {
        return Ok(());
    }
    let _ = tx.send("Ожидание подтверждения Windows");
    let owner = Owner::launch(&bundle.dir, &stop.key, mode)?;
    let _ = tx.send("Подготовка маршрутов IPv4");
    let mut client = None;
    let outcome = supervise(mode, &bundle, &owner, &mut client, &stop, &tx);
    let _ = tx.send(STOPPING);
    stop.signal();
    let cleanup = owner.finish();
    let proxy = match client.map(|mut child| child.wait()).transpose() {
        Ok(Some(exit)) if !exit.success() => Err(io::Error::other(format!(
            "Локальный прокси Discord завершился с ошибкой ({exit}). Перезапусти Discord."
        ))),
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    };
    finish_session(outcome, cleanup, proxy)
}

// Keep the first failure and any errors observed while releasing the
// helpers. A generic process exit must not hide a launch deadline.
fn finish_session(
    outcome: io::Result<()>,
    cleanup: io::Result<()>,
    proxy: io::Result<()>,
) -> io::Result<()> {
    let mut failures = [outcome, cleanup, proxy]
        .into_iter()
        .filter_map(Result::err);
    let Some(first) = failures.next() else {
        return Ok(());
    };
    Err(failures.fold(first, |first, next| {
        io::Error::new(first.kind(), format!("{first}\n{next}"))
    }))
}

struct Running {
    mode: Mode,
    started: Instant,
    stop: Arc<Stop>,
    job: JoinHandle<io::Result<()>>,
    changes: Receiver<&'static str>,
    status: &'static str,
}

impl Drop for App {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Default)]
pub(super) struct App {
    running: Option<Running>,
    error: Option<String>,
    last_session: Option<String>,
}

fn description(mode: Mode, elapsed: Duration) -> String {
    let mode = match mode {
        Mode::System => "Системный режим IPv4",
        Mode::Discord => "Системный режим IPv4 с Discord",
    };
    let seconds = elapsed.as_secs();
    format!("{mode} · {} мин {} с", seconds / 60, seconds % 60)
}

impl App {
    pub(super) fn start(&mut self) -> io::Result<()> {
        self.start_mode(Mode::Discord)
    }
    pub(super) fn start_system(&mut self) -> io::Result<()> {
        self.start_mode(Mode::System)
    }
    pub(super) fn has_discord(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|r| r.mode == Mode::Discord)
    }
    fn start_mode(&mut self, mode: Mode) -> io::Result<()> {
        if !self.idle() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        regular_user()?;
        let stop = Arc::new(Stop::new()?);
        let (tx, changes) = channel();
        let cancel = Arc::clone(&stop);
        let job = thread::Builder::new()
            .name("desktop-session".into())
            .spawn(move || worker(mode, cancel, tx))?;
        self.running = Some(Running {
            mode,
            started: Instant::now(),
            stop,
            job,
            changes,
            status: PREPARE,
        });
        Ok(())
    }
    pub(super) fn idle(&self) -> bool {
        self.running.is_none()
    }
    pub(super) fn can_start(&self) -> bool {
        self.idle()
    }
    pub(super) fn can_stop(&self) -> bool {
        self.running.as_ref().is_some_and(|r| !r.stop.cancelled())
    }
    pub(super) fn status(&self) -> &'static str {
        self.running.as_ref().map_or(IDLE, |r| r.status)
    }
    pub(super) fn diagnostics(&self) -> String {
        let version = env!("CARGO_PKG_VERSION");
        let mut text = format!("Slipstream Desktop {version} · x64\n{}", self.status());
        if let Some(r) = &self.running {
            text.push_str(&format!("\n{}", description(r.mode, r.started.elapsed())));
            if r.mode == Mode::Discord {
                text.push_str("\nПосле остановки Slipstream перезапусти Discord.");
            }
        } else if let Some(last) = &self.last_session {
            text.push_str(&format!("\n\nПоследний сеанс\n{last}"));
        }
        text.push_str("\n\nIPv6 остаётся у Windows. Geph в этой сборке не используется.");
        if let (Some(system), Some(client)) = (
            option_env!("SLIPSTREAM_DESKTOP_SYSTEM_SHA256"),
            option_env!("SLIPSTREAM_DESKTOP_PREVIEW_SHA256"),
        ) {
            text.push_str(&format!(
                "\nКомпоненты IPv4 и Discord · {system:.10} / {client:.10}"
            ));
        }
        text
    }
    pub(super) fn take_error(&mut self) -> Option<String> {
        self.error.take()
    }
    pub(super) fn stop(&mut self) {
        if let Some(r) = &mut self.running {
            r.stop.signal();
            r.status = STOPPING;
        }
    }
    pub(super) fn tick(&mut self) {
        let Some(r) = &mut self.running else {
            return;
        };
        while let Ok(status) = r.changes.try_recv() {
            if r.status != STOPPING {
                r.status = status;
            }
        }
        if r.job.is_finished() {
            let running = self.running.take().unwrap();
            let result = running.job.join().unwrap_or_else(|_| {
                Err(io::Error::other(
                    "Компонент Slipstream неожиданно завершился.",
                ))
            });
            self.error = result.err().map(|err| err.to_string());
            self.last_session = Some(format!(
                "{}\n{}",
                description(running.mode, running.started.elapsed()),
                self.error.as_deref().unwrap_or("Сеанс завершён.")
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_reports_launch_and_cleanup_errors_in_order() {
        let timeout = io::Error::new(io::ErrorKind::TimedOut, "deadline");
        let result = finish_session(
            Err(timeout),
            Err(io::Error::other("system")),
            Err(io::Error::other("client")),
        )
        .unwrap_err();
        assert_eq!(result.kind(), io::ErrorKind::TimedOut);
        assert_eq!(result.to_string(), "deadline\nsystem\nclient");
        assert!(finish_session(Ok(()), Ok(()), Ok(())).is_ok());
        assert!(finish_session(Ok(()), Ok(()), Err(io::Error::other("client"))).is_err());
    }

    #[test]
    fn desktop_diagnostics_remember_the_failure_after_dismissing_the_dialog() {
        let mut app = App::default();
        let stop = Arc::new(Stop::new().unwrap());
        let (tx, changes) = channel();
        let job = thread::spawn(move || {
            tx.send("starting").unwrap();
            Err(io::Error::other("fixture failure"))
        });
        app.running = Some(Running {
            mode: Mode::System,
            started: Instant::now(),
            stop,
            job,
            changes,
            status: PREPARE,
        });
        assert!(app.diagnostics().contains("Системный режим IPv4"));
        let start = Instant::now();
        while !app.idle() && start.elapsed() < Duration::from_secs(3) {
            app.tick();
            thread::yield_now();
        }
        assert_eq!(app.take_error().as_deref(), Some("fixture failure"));
        assert!(app.take_error().is_none());
        assert!(app.diagnostics().contains("fixture failure"));
    }
}
