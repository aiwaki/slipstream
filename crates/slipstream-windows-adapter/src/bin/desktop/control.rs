//! The tray stays at user integrity. Only the pinned adjacent system
//! executable can request elevation. Neither helper receives a command
//! or executable path from another process.
use super::{
    companion, directories,
    discord_start::Failure,
    lease, managed_child, processes, retiring,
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
        Arc, OnceLock,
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
    pins: Vec<File>,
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
            pins.push(
                pin_image(&dir.join(name), expected.ok_or_else(mismatch)?)
                    .map_err(|_| mismatch())?,
            );
        }
        Ok(Self { dir, pins })
    }
}

// Deny writers and replacement throughout launch and route cleanup.
fn pin_image(path: &Path, expected: &str) -> io::Result<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() > 64 * 1024 * 1024
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    if format!("{:x}", hash.finalize()) != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

const GEPH_READY: &str = "Системный режим включён · клиент Geph запущен";
const GEPH_LOST: &str = "Geph недоступен · останови режим и включи его снова";

// Private x64 experimental build, separate from the desktop installer.
const GEPH_SHA256: &str = "5221f92821eb1136dc82a2deff2b8b286292f7fc21da44941ae631c039b69a98";

fn prepare_geph(app_dir: &Path) -> io::Result<(PathBuf, PathBuf, Vec<File>)> {
    let exe = companion::executable(app_dir)?;
    let dir = exe.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let missing = || {
        io::Error::other(
            r"Для Geph распакуй отдельный комплект Slipstream-Geph-Windows-x64.zip в %LOCALAPPDATA%\Slipstream Geph Private.",
        )
    };
    let mut pins = directories::pin_directories(dir).map_err(|_| missing())?;
    pins.push(pin_image(&exe, GEPH_SHA256).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            missing()
        } else {
            io::Error::other("Не удалось проверить версию geph5-client.exe. Используй комплект Geph для этой сборки.")
        }
    })?);
    let config = dir.join("geph.yaml");
    // Only the child reads the config. Reject links and hold the original
    // file against replacement. No config contents in memory or diagnostics.
    let bad_config = || {
        io::Error::other("Подготовь личный файл geph.yaml рядом с geph5-client.exe по образцу geph.example.yaml. Оставь SOCKS на 127.0.0.1:9954.")
    };
    let handle = OpenOptions::new()
        .access_mode(windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&config)
        .map_err(|_| bad_config())?;
    let metadata = handle.metadata().map_err(|_| bad_config())?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(bad_config());
    }
    pins.push(handle);
    Ok((exe, config, pins))
}

impl Bundle {
    fn start_geph(&mut self, stop: &Stop) -> io::Result<managed_child::Managed> {
        regular_user()?;
        let (exe, config, pins) = prepare_geph(&self.dir)?;
        self.pins.extend(pins);
        managed_child::start(&exe, &config, companion::PORT, || stop.cancelled()).map_err(|e| {
            match e.kind() {
                io::ErrorKind::AddrInUse => {
                    io::Error::other("Порт Geph 9954 занят. Отдельный клиент останется запущенным.")
                }
                io::ErrorKind::Interrupted => e,
                _ => io::Error::other(
                    "Не удалось запустить Geph. Проверь geph.yaml и локальный порт 9954.",
                ),
            }
        })
    }
}

struct Stop {
    key: String,
    event: OwnedHandle,
    geph: OnceLock<managed_child::Shutdown>,
    discord: OnceLock<Arc<Owner>>,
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
        Ok(Self {
            key,
            event,
            geph: OnceLock::new(),
            discord: OnceLock::new(),
        })
    }
    fn signal(&self) {
        // A crash is independently detected by the controller process handle.
        unsafe {
            SetEvent(self.event.as_raw_handle());
        }
        // The worker might still be waiting for Windows elevation or
        // route cleanup. Do not leave our SOCKS listener tied to that wait.
        if let Some(child) = self.geph.get() {
            child.signal();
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
            "SLIPSTREAM_DESKTOP_X64_V2 SLIPSTREAM_DESKTOP_X64_V3 SLIPSTREAM_DESKTOP_X64_V4 stop check failed",
        ));
    }
    Ok(())
}

struct Owner {
    handle: OwnedHandle,
    pid: u32,
}

impl Owner {
    fn launch(
        dir: &Path,
        key: &str,
        mode: Mode,
        child: Option<&managed_child::Managed>,
    ) -> io::Result<Self> {
        let path = wide(dir.join(SYSTEM).as_os_str());
        let args = match (mode, child) {
            (Mode::Geph, Some(child)) => format!("{} {key} {}", mode.argument(), child.id()),
            (Mode::Discord | Mode::System, None) => format!("{} {key}", mode.argument()),
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let params = wide(OsStr::new(&args));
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
        Self::read_marker(&format!(r"Local\Slipstream-{name}-{}", self.pid))
    }
    fn progress(&self, label: &str) -> io::Result<bool> {
        Self::read_marker(&format!(
            r"Global\Slipstream-VoiceProgress-{}-{label}",
            self.pid
        ))
    }
    fn read_marker(name: &str) -> io::Result<bool> {
        let name = wide(OsStr::new(name));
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
            if retiring::snapshot(&[]).is_ok_and(|links| !links.is_empty()) {
                return Err(io::Error::other(format!(
                    "Системный компонент завершился с кодом {code}. Windows ещё показывает отключённый адаптер Slipstream. При повторном запуске Discord Slipstream проверит, освободились ли сетевые ресурсы."
                )));
            }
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
    owner: &Arc<Owner>,
    client: &mut Option<Child>,
    geph: Option<&managed_child::Managed>,
    stop: &Stop,
    tx: &Sender<&'static str>,
) -> io::Result<()> {
    let mut phase = Phase::WaitingForRoutes(mode);
    let mut since = Instant::now();
    let mut next_health = since;
    let mut available = true;
    loop {
        let routes = owner.marker(mode.ready_marker())?;
        let marker = match phase {
            Phase::WaitingForRoutes(_) => routes,
            Phase::WaitingForDiscord => owner.marker("DiscordAttached")?,
            Phase::Attached(_) => false,
        };
        let client_alive = match client {
            None => false,
            Some(child) => match child.try_wait()? {
                // wait() below delivers the specific launch error once.
                Some(exit) if exit.code().and_then(Failure::from_code).is_some() => return Ok(()),
                status => status.is_none(),
            },
        };
        let step = phase.step(
            since.elapsed(),
            stop.cancelled(),
            !owner.ended()? && (matches!(phase, Phase::WaitingForRoutes(_)) || routes),
            client_alive,
            marker,
        );
        if let Some(child) = geph.filter(|_| {
            step == Step::Attached || (step == Step::Wait && Instant::now() >= next_health)
        }) {
            next_health = Instant::now() + Duration::from_secs(2);
            let healthy = child.listening(companion::PORT).unwrap_or(false);
            if !healthy && !matches!(phase, Phase::Attached(_)) {
                return Err(io::Error::other(
                    "Geph остановился до включения системного режима.",
                ));
            }
            // Keep the original route policy on failure. Never revoke the
            // system session or silently replace a failed client.
            if available != healthy {
                let _ = tx.send(if healthy { GEPH_READY } else { GEPH_LOST });
                available = healthy;
            }
        }
        match step {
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
                if mode == Mode::Discord {
                    // Share the actual launched process only after pairing.
                    // Progress markers never select or authorize an owner.
                    let _ = stop.discord.set(Arc::clone(owner));
                }
                let _ = tx.send(match mode {
                    Mode::System => "Системный режим включён (IPv4)",
                    Mode::Geph => GEPH_READY,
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

// A competing helper always blocks startup. Only the paired launch
// also needs Discord itself to have exited.
fn check_processes() -> io::Result<bool> {
    let mut discord = false;
    let mut other = false;
    processes::parents(|p| {
        discord |= processes::named(p, "Discord.exe");
        other |= processes::named(p, CLIENT) || processes::named(p, SYSTEM);
    })
    .ok_or_else(|| io::Error::other("Не удалось проверить запущенные приложения."))?;
    if other {
        return Err(io::Error::other(
            "Сначала закрой предыдущую копию тестового режима Slipstream.",
        ));
    }
    Ok(discord)
}

fn worker(mode: Mode, stop: Arc<Stop>, tx: Sender<&'static str>) -> io::Result<()> {
    struct CancelOnDrop(Arc<Stop>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.signal();
        }
    }
    let _guard = CancelOnDrop(stop.clone());
    if mode == Mode::Discord {
        let started = Instant::now();
        let next = retiring::wait_for_discord(
            check_processes,
            || started.elapsed(),
            || stop.cancelled(),
            || {
                let _ = tx.send("Ждём завершения Discord");
            },
            || {
                // SAFETY: stop owns the event throughout this wait.
                unsafe { WaitForSingleObject(stop.event.as_raw_handle(), 150) };
            },
        )?;
        if next == retiring::Next::Cancelled || stop.cancelled() {
            return Ok(());
        }
        let next = retiring::wait_interruptible(
            retiring::snapshot,
            || started.elapsed(),
            || stop.cancelled(),
            || {
                let _ = tx.send("Проверяем, освободила ли Windows адаптер для Discord");
            },
            || {
                // SAFETY: stop owns the manual-reset event for this worker's lifetime.
                unsafe { WaitForSingleObject(stop.event.as_raw_handle(), 1000) };
            },
        )?;
        if next == retiring::Next::Cancelled || stop.cancelled() {
            return Ok(());
        }
    } else {
        check_processes()?;
    }
    let mut bundle = Bundle::verify()?;
    // Both the adapter wait and file verification can outlast an
    // updater restart. Recheck before requesting elevation.
    if mode == Mode::Discord {
        let present = check_processes();
        if stop.cancelled() {
            return Ok(());
        }
        if present? {
            return Err(io::Error::other(retiring::DISCORD_ACTIVE));
        }
    }
    let geph = if mode == Mode::Geph && !stop.cancelled() {
        let _ = tx.send("Запускается Geph");
        match bundle.start_geph(&stop) {
            Ok(child) => {
                stop.geph
                    .set(child.shutdown.clone())
                    .map_err(|_| io::ErrorKind::AlreadyExists)?;
                Some(child)
            }
            Err(_) if stop.cancelled() => return Ok(()),
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    if stop.cancelled() {
        return Ok(());
    }
    let _ = tx.send("Ожидание подтверждения Windows");
    let owner = Arc::new(Owner::launch(&bundle.dir, &stop.key, mode, geph.as_ref())?);
    let _ = tx.send("Подготовка маршрутов IPv4");
    let mut client = None;
    let outcome = supervise(
        mode,
        &bundle,
        &owner,
        &mut client,
        geph.as_ref(),
        &stop,
        &tx,
    );
    let _ = tx.send(STOPPING);
    stop.signal();
    let cleanup = owner.finish();
    let proxy = match client.map(|mut child| child.wait()).transpose() {
        Ok(Some(exit)) if !exit.success() => Err(match exit.code().and_then(Failure::from_code) {
            Some(failure) => failure.error(),
            None => io::Error::other(format!(
                "Локальный прокси Discord завершился с ошибкой ({exit}). Перезапусти Discord."
            )),
        }),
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

impl Running {
    fn discord_snapshot(&self, read: impl FnOnce(&Owner) -> String) -> Option<String> {
        if self.mode != Mode::Discord {
            return None;
        }
        let owner = self.stop.discord.get()?;
        // The helper may start teardown while the tray reads progress. Never
        // cache those markers or attach a partial snapshot to another session.
        let active = || {
            matches!(owner.marker(Mode::Discord.ready_marker()), Ok(true))
                && matches!(owner.marker("DiscordAttached"), Ok(true))
                && matches!(owner.ended(), Ok(false))
                && !self.stop.cancelled()
                && !self.job.is_finished()
        };
        if !active() {
            return None;
        }
        let text = read(owner);
        active().then_some(text)
    }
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
        Mode::Geph => "Системный режим IPv4 с Geph",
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
    pub(super) fn start_geph(&mut self) -> io::Result<()> {
        self.start_mode(Mode::Geph)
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
                if let Some(snapshot) = r.discord_snapshot(|owner| {
                    super::diagnostics::describe(|label| owner.progress(label))
                }) {
                    text.push_str("\n\nDiscord на момент открытия окна\n");
                    text.push_str(&snapshot);
                    text.push('\n');
                }
                text.push_str("\nПосле остановки Slipstream перезапусти Discord.");
            }
        } else if let Some(last) = &self.last_session {
            text.push_str(&format!("\n\nПоследний сеанс\n{last}"));
        }
        text.push_str("\n\nIPv6 остаётся у Windows.");
        if self.running.as_ref().is_some_and(|r| r.mode == Mode::Geph) {
            text.push_str("\nGeph выбран для отдельных сайтов HTTPS. Discord и YouTube идут локально. Доступность сайтов проверяется отдельно.");
        } else {
            text.push_str(
                "\nGeph выключен. Для него нужен отдельный комплект Geph для Windows x64.",
            );
        }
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
            let completed = if running.stop.discord.get().is_some() {
                "Сеанс завершён. Если Discord остался открыт или перезапустился, выйди из него через трей и запусти из меню Slipstream."
            } else {
                "Сеанс завершён."
            };
            self.last_session = Some(format!(
                "{}\n{}",
                description(running.mode, running.started.elapsed()),
                self.error.as_deref().unwrap_or(completed)
            ));
        }
    }
}

#[cfg(test)]
impl App {
    pub(super) fn waiting_discord_for_test() -> (Self, impl Fn() -> bool) {
        let stop = Arc::new(Stop::new().unwrap());
        let worker = Arc::clone(&stop);
        let job = thread::spawn(move || {
            // Drop for App signals this event even on assertion failure.
            unsafe { WaitForSingleObject(worker.event.as_raw_handle(), 10_000) };
            Ok(())
        });
        let app = Self {
            running: Some(Running {
                mode: Mode::Discord,
                started: Instant::now(),
                stop: Arc::clone(&stop),
                job,
                changes: channel().1,
                status: PREPARE,
            }),
            error: None,
            last_session: None,
        };
        (app, move || stop.cancelled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mutex(name: &str) -> OwnedHandle {
        let name = wide(OsStr::new(name));
        let raw = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        assert!(!raw.is_null());
        unsafe { OwnedHandle::from_raw_handle(raw) }
    }

    fn discord_fixture(owner: Owner) -> App {
        let (app, _) = App::waiting_discord_for_test();
        let stop = &app.running.as_ref().unwrap().stop;
        assert!(stop.discord.set(Arc::new(owner)).is_ok());
        app
    }

    #[test]
    fn desktop_discord_diagnostics_read_only_current_live_progress_on_open() {
        use windows_sys::Win32::System::Threading::OpenProcess;
        let pid = std::process::id();
        let raw = unsafe { OpenProcess(SYNCHRONIZATION_SYNCHRONIZE, 0, pid) };
        assert!(!raw.is_null());
        let mut app = discord_fixture(Owner {
            handle: unsafe { OwnedHandle::from_raw_handle(raw) },
            pid,
        });
        let _foreign = mutex(r"Global\Slipstream-VoiceProgress-0-GatewayPaired");
        let _ready = mutex(&format!(r"Local\Slipstream-VoiceReady-{pid}"));
        assert!(!app.diagnostics().contains("Gateway за сеанс"));
        let attached = mutex(&format!(r"Local\Slipstream-DiscordAttached-{pid}"));
        let first = app.diagnostics();
        assert!(first.contains("Gateway за сеанс"));
        assert!(!first.contains("клиент и адрес подтверждены"));

        let paired_name = format!(r"Global\Slipstream-VoiceProgress-{pid}-GatewayPaired");
        let paired = mutex(&paired_name);
        let _changed = mutex(&format!(
            r"Global\Slipstream-VoiceProgress-{pid}-GatewayChanged"
        ));
        let _udp = mutex(&format!(
            r"Global\Slipstream-VoiceProgress-{pid}-UdpExchanged"
        ));
        let activity = mutex(&format!(
            r"Global\Slipstream-VoiceProgress-{pid}-UdpFlowDuplex"
        ));
        let next = app.diagnostics();
        assert!(next.contains("клиент и адрес подтверждены"));
        assert!(next.contains("применена другая стратегия"));
        assert!(next.contains("ответ принят"));
        assert!(next.contains("на одном сокете"));
        drop(activity);
        let _sent = mutex(&format!(
            r"Global\Slipstream-VoiceProgress-{pid}-UdpFlowSent"
        ));
        let changed = app.diagnostics();
        assert!(changed.contains("ответ принят"));
        assert!(changed.contains("последние 10 с · только отправка"));
        assert!(!changed.contains("на одном сокете"));

        // A different object type in the same namespace is a read error.
        // Creating it also proves that the previous snapshot closed its handle.
        drop(paired);
        let name = wide(OsStr::new(&paired_name));
        let raw = unsafe { CreateEventW(ptr::null(), 1, 0, name.as_ptr()) };
        assert!(!raw.is_null());
        let _collision = unsafe { OwnedHandle::from_raw_handle(raw) };
        assert!(app.diagnostics().contains("данные недоступны"));
        assert!(app.can_stop());

        let running = app.running.as_ref().unwrap();
        assert!(running
            .discord_snapshot(|_| {
                drop(attached);
                "obsolete".to_owned()
            })
            .is_none());
        let _again = mutex(&format!(r"Local\Slipstream-DiscordAttached-{pid}"));
        assert!(app.diagnostics().contains("Gateway за сеанс"));
        app.stop();
        assert!(!app.diagnostics().contains("Gateway за сеанс"));
    }

    #[test]
    fn desktop_discord_stop_keeps_restart_hint_after_both_kinds_of_exit() {
        use windows_sys::Win32::System::Threading::OpenProcess;
        for manual in [true, false] {
            let pid = std::process::id();
            let raw = unsafe { OpenProcess(SYNCHRONIZATION_SYNCHRONIZE, 0, pid) };
            assert!(!raw.is_null());
            let mut app = discord_fixture(Owner {
                handle: unsafe { OwnedHandle::from_raw_handle(raw) },
                pid,
            });
            if manual {
                app.stop();
            } else {
                app.running.as_ref().unwrap().stop.signal();
            }
            let start = Instant::now();
            while !app.idle() && start.elapsed() < Duration::from_secs(3) {
                app.tick();
                thread::yield_now();
            }
            assert!(app.can_start() && !app.can_stop());
            assert!(app.take_error().is_none());
            let last = app.diagnostics();
            assert!(last.contains("перезапустился"));
            assert!(!last.contains("Gateway за сеанс"));
        }
    }

    #[test]
    fn desktop_discord_diagnostics_ignore_markers_left_after_process_exit() {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(child.wait().unwrap().success());
        let app = discord_fixture(Owner {
            handle: child.into(),
            pid,
        });
        let _ready = mutex(&format!(r"Local\Slipstream-VoiceReady-{pid}"));
        let _attached = mutex(&format!(r"Local\Slipstream-DiscordAttached-{pid}"));
        let _paired = mutex(&format!(
            r"Global\Slipstream-VoiceProgress-{pid}-GatewayPaired"
        ));
        assert!(!app.diagnostics().contains("Gateway за сеанс"));
    }

    #[test]
    fn desktop_geph_requires_a_matching_private_kit_before_elevation() {
        let id = Stop::new().unwrap();
        let parent = std::env::temp_dir().join(format!("slipstream-desktop-test-{}", id.key));
        let dir = parent.join("Slipstream Desktop Private");
        let exe = companion::executable(&dir).unwrap();
        assert_eq!(
            exe,
            parent.join(r"Slipstream Geph Private\geph5-client.exe")
        );
        assert_eq!(companion::PORT, 9954);
        std::fs::create_dir(&parent).unwrap();
        std::fs::create_dir(&dir).unwrap();
        let missing = prepare_geph(&dir).unwrap_err();
        assert!(missing
            .to_string()
            .contains("Slipstream-Geph-Windows-x64.zip"));
        std::fs::create_dir(exe.parent().unwrap()).unwrap();
        let dummy = b"fixture only";
        std::fs::write(&exe, dummy).unwrap();
        let hash = format!("{:x}", Sha256::digest(dummy));
        let pin = pin_image(&exe, &hash).unwrap();
        assert!(std::fs::write(&exe, b"cannot replace pinned image").is_err());
        drop(pin);
        let mismatch = prepare_geph(&dir).unwrap_err();
        assert!(mismatch.to_string().contains("geph5-client.exe"));
        std::fs::remove_file(&exe).unwrap();
        std::fs::remove_dir(exe.parent().unwrap()).unwrap();
        std::fs::remove_dir(dir).unwrap();
        std::fs::remove_dir(parent).unwrap();
    }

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
        assert!(!app.diagnostics().contains("перезапустился"));
    }
}
