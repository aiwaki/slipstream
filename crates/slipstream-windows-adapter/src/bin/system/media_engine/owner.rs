//! A foreground media check can disappear without unwinding. Keep the sole
//! service handle in a separate process, tied to the caller's pipe and lifetime.
use super::{
    driver::{self, Driver},
    stage::Stage,
};
use crate::wintun::pin_directories;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::windows::{
    fs::{MetadataExt, OpenOptionsExt},
    io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    process::CommandExt,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::{ERROR_BROKEN_PIPE, FILETIME, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    },
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        Pipes::PeekNamedPipe,
        Threading::{
            GetCurrentProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
            WaitForSingleObject, CREATE_NO_WINDOW, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        },
    },
};

const FLAG: &str = "--media-engine-owner";
const START: Duration = Duration::from_secs(8);
const STOP: Duration = Duration::from_secs(8);
const LIFETIME: Duration = Duration::from_secs(45);
const POLL: Duration = Duration::from_millis(20);
type Challenge = [u8; 16];

fn image(dir: &Path) -> io::Result<PathBuf> {
    let path = std::env::current_exe()?;
    if !path.is_absolute()
        || path.parent() != Some(dir)
        || !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        || path
            .file_name()
            .is_none_or(|name| name.as_encoded_bytes().contains(&b':'))
    {
        return Err(io::Error::other("Unexpected media owner executable"));
    }
    Ok(path)
}

// Both image names come from live process handles, independent of argv[0].
fn process_image(handle: RawHandle) -> io::Result<Vec<u16>> {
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

fn created(handle: RawHandle) -> io::Result<u64> {
    let [mut start, mut end, mut kernel, mut user] = [FILETIME::default(); 4];
    if unsafe { GetProcessTimes(handle, &mut start, &mut end, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime))
}

// Derive the parent from the OS, never from arguments or input. Preserve
// the exact process handle and reject a reused PID or a different image.
fn parent() -> io::Result<OwnedHandle> {
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut row = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut row) };
    while found != 0 && row.th32ProcessID != std::process::id() {
        found = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut row) };
    }
    if found == 0 || row.th32ParentProcessID == 0 || row.th32ParentProcessID == row.th32ProcessID {
        return Err(io::Error::other("Media owner requires a live parent"));
    }
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            row.th32ParentProcessID,
        )
    };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let this = unsafe { GetCurrentProcess() };
    if created(raw)? > created(this)? || process_image(raw)? != process_image(this)? {
        return Err(io::Error::other("Unexpected media owner parent"));
    }
    Ok(process)
}

// Keep both original handles. A reused PID, another interactive desktop
// or a later launch must not keep this foreground window running.
pub(crate) struct Pair(OwnedHandle, OwnedHandle);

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

pub(crate) fn discord_pair() -> io::Result<Option<Pair>> {
    use std::os::windows::ffi::OsStringExt;
    const PREVIEW: &str = "slipstream-windows-preview.exe";
    let mut launchers = Vec::new();
    let mut clients = Vec::new();
    crate::owner::parents(|row| {
        let n = row
            .szExeFile
            .iter()
            .position(|&x| x == 0)
            .unwrap_or(row.szExeFile.len());
        let name = String::from_utf16_lossy(&row.szExeFile[..n]);
        if name.eq_ignore_ascii_case(PREVIEW) {
            launchers.push(row.th32ProcessID);
        } else if name.eq_ignore_ascii_case("Discord.exe") {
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
    let pair = Pair(observe_process(launcher)?, observe_process(client)?);
    let preview = pair.0.as_raw_handle();
    let discord = pair.1.as_raw_handle();
    let image = |h| process_image(h).map(|p| PathBuf::from(std::ffi::OsString::from_wide(&p)));
    if created(preview)? < created(unsafe { GetCurrentProcess() })?
        || created(preview)? > created(discord)?
        || image(preview)? != std::env::current_exe()?.with_file_name(PREVIEW)
        || !image(discord)?
            .file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("Discord.exe"))
    {
        return Err(io::Error::other(
            "Use Open-Discord.cmd from this folder after the prompt.",
        ));
    }
    Ok(Some(pair))
}

pub(crate) fn pair_alive(pair: &Pair) -> io::Result<bool> {
    for handle in [&pair.0, &pair.1] {
        // SAFETY: the pair keeps both synchronizable handles open.
        match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => return Ok(false),
            WAIT_TIMEOUT => {}
            _ => return Err(io::Error::last_os_error()),
        }
    }
    Ok(true)
}

// There is only one reader per pipe. Never block waiting for a partial
// handshake. Subsequent input is forbidden; closing stdin signals stop.
fn peek(pipe: &impl AsRawHandle, bytes: &mut [u8]) -> io::Result<usize> {
    let mut available = 0;
    let dst = if bytes.is_empty() {
        null_mut()
    } else {
        bytes.as_mut_ptr().cast()
    };
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            dst,
            bytes.len() as u32,
            null_mut(),
            &mut available,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if available as usize > bytes.len() {
        return Err(io::Error::other("Unexpected media owner pipe data"));
    }
    Ok(available as usize)
}

fn pause(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Media owner timed out",
        ));
    }
    std::thread::sleep(POLL);
    Ok(())
}

fn checked<T>(result: io::Result<T>, cleanup: io::Result<()>) -> io::Result<T> {
    match (result, cleanup) {
        (Err(error), Err(other)) => Err(io::Error::new(
            error.kind(),
            format!("{error} (cleanup: {other})"),
        )),
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(error),
    }
}

pub(super) struct Owner {
    child: Option<Child>,
    deadline: Instant,
}

impl Owner {
    pub(super) fn start(dir: &Path) -> io::Result<Self> {
        driver::absent()?;
        let exe = image(dir)?;
        let _dirs = pin_directories(dir)?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&exe)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other("Invalid media owner image"));
        }
        let mut challenge = Challenge::default();
        getrandom::fill(&mut challenge)
            .map_err(|_| io::Error::other("Media owner randomness unavailable"))?;
        let started = Instant::now();
        // Keep the child out of console close events so it can still clean
        // up after the foreground process. No shell, elevation or user args.
        let child = Command::new(exe)
            .arg(FLAG)
            .current_dir(dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut owner = Self {
            child: Some(child),
            deadline: started + LIFETIME,
        };
        if let Err(error) = owner.handshake(challenge, started + START) {
            return checked(Err(error), owner.close());
        }
        Ok(owner)
    }

    fn handshake(&mut self, challenge: Challenge, deadline: Instant) -> io::Result<()> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io::Error::other("Media owner closed"))?;
        if process_image(child.as_raw_handle())? != process_image(unsafe { GetCurrentProcess() })? {
            return Err(io::Error::other("Wrong media owner image"));
        }
        child
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::other("No media owner stdin"))?
            .write_all(&challenge)?;
        let mut reply = Challenge::default();
        loop {
            self.running()?;
            let stdout = self
                .child
                .as_ref()
                .and_then(|c| c.stdout.as_ref())
                .ok_or_else(|| io::Error::other("No media owner stdout"))?;
            if peek(stdout, &mut reply)? == reply.len() {
                if Instant::now() >= deadline || reply != challenge {
                    return Err(io::Error::other("Incorrect media owner handshake"));
                }
                return Ok(());
            }
            pause(deadline)?;
        }
    }

    pub(super) fn running(&mut self) -> io::Result<()> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io::Error::other("Media owner closed"))?;
        if Instant::now() >= self.deadline || child.try_wait()?.is_some() {
            return Err(io::Error::other("Media owner stopped early"));
        }
        Ok(())
    }

    fn shutdown(&mut self) -> io::Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        drop(child.stdin.take());
        let deadline = Instant::now() + STOP;
        // Never terminate the process holding the only service handle.
        let result = loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break Ok(()),
                Ok(Some(status)) => {
                    break Err(io::Error::other(format!("Media owner failed: {status}")))
                }
                Err(error) => break Err(error),
                Ok(None) => {
                    if let Err(error) = pause(deadline) {
                        break Err(error);
                    }
                }
            }
        };
        checked(result, driver::absent())
    }

    pub(super) fn close(mut self) -> io::Result<()> {
        self.shutdown()
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            let _ = writeln!(io::stderr(), "Media owner cleanup: {error}");
        }
    }
}

fn active(parent: &OwnedHandle, input: &io::Stdin) -> io::Result<bool> {
    match unsafe { WaitForSingleObject(parent.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => return Ok(false),
        WAIT_TIMEOUT => {}
        _ => return Err(io::Error::last_os_error()),
    }
    match peek(input, &mut []) {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) fn guard(dir: &Path) -> io::Result<()> {
    let started = Instant::now();
    if std::env::args_os()
        .skip(1)
        .ne([std::ffi::OsString::from(FLAG)])
    {
        return Err(io::Error::other("Unexpected media owner arguments"));
    }
    image(dir)?;
    let parent = parent()?;
    let mut input = io::stdin();
    let mut challenge = Challenge::default();
    while peek(&input, &mut challenge)? != challenge.len() {
        pause(started + START)?;
    }
    input.read_exact(&mut challenge)?;
    let authorized = || {
        if Instant::now() >= started + START || !active(&parent, &input)? {
            return Err(io::Error::other("Media owner startup cancelled"));
        }
        Ok(())
    };
    authorized()?;
    let stage = Stage::new(dir)?;
    let result = (|| {
        authorized()?;
        let driver = Driver::start(stage.dir())?;
        let run = (|| {
            authorized()?;
            let mut out = io::stdout().lock();
            out.write_all(&challenge)?;
            out.flush()?;
            while active(&parent, &input)? {
                pause(started + LIFETIME)?;
            }
            Ok(())
        })();
        checked(run, driver.close())
    })();
    checked(checked(result, stage.close()), driver::absent())
}
