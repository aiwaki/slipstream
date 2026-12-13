//! One foreground diagnostic in the caller's pinned, verified directory.
//! Never adopt, signal or wait on a process found by name or PID.
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::{
        SetHandleInformation, ERROR_INSUFFICIENT_BUFFER, HANDLE, HANDLE_FLAG_INHERIT, WAIT_FAILED,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    System::{
        JobObjects::*,
        Pipes::{CreatePipe, PeekNamedPipe},
        SystemInformation::GetSystemWindowsDirectoryW,
        Threading::*,
    },
};

const STARTED: &[u8] = b"windivert initialized. capture is started.";
const OUTPUT_LIMIT: usize = 16 * 1024;
const START_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Child {
    job: Option<OwnedHandle>,
    process: OwnedHandle,
    stdout: OwnedHandle,
    started: Instant,
}

fn job() -> io::Result<OwnedHandle> {
    // Unnamed and non-inheritable. Only the guard owns this job handle.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    if unsafe {
        SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

// Keep the attribute buffers and both borrowed lists alive through CreateProcessW.
struct Attributes<'a> {
    storage: Vec<usize>,
    _lists: [&'a [HANDLE]; 2],
}

impl<'a> Attributes<'a> {
    fn new(jobs: &'a [HANDLE], handles: &'a [HANDLE]) -> io::Result<Self> {
        let mut size = 0;
        // The size query is documented to fail with ERROR_INSUFFICIENT_BUFFER.
        if unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size) } != 0
            || io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
            || size == 0
        {
            return Err(io::Error::other("Cannot size process attributes"));
        }
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = storage.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(list, 2, 0, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let attrs = Self {
            storage,
            _lists: [jobs, handles],
        };
        for (key, values) in [
            (PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs),
            (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles),
        ] {
            if unsafe {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    key as usize,
                    values.as_ptr().cast(),
                    size_of_val(values),
                    null_mut(),
                    null(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(attrs)
    }
}

impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.storage.as_mut_ptr().cast()) }
    }
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut units: Vec<_> = value.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    units.push(0);
    Ok(units)
}

fn command_line(args: &[String]) -> io::Result<Vec<u16>> {
    // argv[0] is fixed; the absolute executable is supplied separately. The
    // generated arguments contain no quotes, controls, or final backslashes.
    let mut command = String::from("winws.exe");
    for arg in args {
        if arg.is_empty() || arg.chars().any(|c| c.is_control() || c == '"') || arg.ends_with('\\')
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        command.push_str(" \"");
        command.push_str(arg);
        command.push('"');
    }
    wide(OsStr::new(&command))
}

fn environment() -> io::Result<Vec<u16>> {
    // Supply SystemRoot for the Windows loader without importing parent variables.
    let mut root = [0u16; 260];
    let n = unsafe { GetSystemWindowsDirectoryW(root.as_mut_ptr(), root.len() as u32) } as usize;
    if n == 0 || n >= root.len() {
        return Err(io::Error::other("Cannot determine Windows directory"));
    }
    let mut block: Vec<u16> = "SystemRoot=".encode_utf16().collect();
    block.extend_from_slice(&root[..n]);
    block.extend_from_slice(&[0, 0]);
    Ok(block)
}

impl Child {
    pub(super) fn spawn(dir: &Path, args: &[String]) -> io::Result<Self> {
        if !dir.is_absolute() || args.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let exe = wide(dir.join("winws.exe").as_os_str())?;
        let cwd = wide(dir.as_os_str())?;
        let mut command = command_line(args)?;
        let env = environment()?;
        let job = job()?;
        let nul = OpenOptions::new().read(true).write(true).open(r"\\.\NUL")?;
        let (mut read, mut write) = (null_mut(), null_mut());
        if unsafe { CreatePipe(&mut read, &mut write, null(), (4 * OUTPUT_LIMIT) as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // CreatePipe returned two new, distinct, non-inheritable handles.
        let stdout = unsafe { OwnedHandle::from_raw_handle(read) };
        let writer = unsafe { OwnedHandle::from_raw_handle(write) };
        let handles = [nul.as_raw_handle(), writer.as_raw_handle()];
        for handle in handles {
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let jobs = [job.as_raw_handle()];
        let mut attrs = Attributes::new(&jobs, &handles)?;
        let startup = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: size_of::<STARTUPINFOEXW>() as u32,
                dwFlags: STARTF_USESTDHANDLES,
                hStdInput: handles[0],
                hStdOutput: handles[1],
                hStdError: handles[0],
                ..Default::default()
            },
            lpAttributeList: attrs.storage.as_mut_ptr().cast(),
        };
        let mut info = PROCESS_INFORMATION::default();
        // Windows 10+: assign the job atomically at creation. Never fall back
        // to spawning first and assigning later, even under a restrictive job.
        if unsafe {
            CreateProcessW(
                exe.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                env.as_ptr().cast(),
                cwd.as_ptr(),
                (&startup as *const STARTUPINFOEXW).cast(),
                &mut info,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // Both handles belong to this caller on success. No thread handle is needed.
        let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
        drop(unsafe { OwnedHandle::from_raw_handle(info.hThread) });
        Ok(Self {
            job: Some(job),
            process,
            stdout,
            started: Instant::now(),
        })
    }

    fn exited(&self, millis: u32) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), millis) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other("Unexpected process wait result")),
        }
    }

    fn snapshot(&self, buffer: &mut [u8]) -> io::Result<usize> {
        // This is the only reader. A snapshot preserves partial lines across
        // polls, with no pending read or background thread to join on timeout.
        let (mut copied, mut available) = (0, 0);
        let dst = if buffer.is_empty() {
            null_mut()
        } else {
            buffer.as_mut_ptr().cast()
        };
        if unsafe {
            PeekNamedPipe(
                self.stdout.as_raw_handle(),
                dst,
                buffer.len() as u32,
                &mut copied,
                &mut available,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if available as usize > OUTPUT_LIMIT {
            return Err(io::Error::other("Diagnostic output limit exceeded"));
        }
        if self.exited(0)? {
            return Err(io::Error::other("Diagnostic process exited"));
        }
        Ok(copied as usize)
    }

    fn inspect(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let result = self.snapshot(buffer);
        // The caller may retain the guard to finish reporting a failed probe.
        // Release the job before returning the failure, even in that case.
        if result.is_err() {
            self.stop()?;
        }
        result
    }

    pub(super) async fn ready(&mut self) -> io::Result<()> {
        let mut buffer = vec![0; OUTPUT_LIMIT];
        while self.started.elapsed() < START_TIMEOUT {
            let count = self.inspect(&mut buffer)?;
            if buffer[..count]
                .split_inclusive(|&c| c == b'\n')
                .any(|line| {
                    line.strip_suffix(b"\n")
                        .is_some_and(|s| s.strip_suffix(b"\r").unwrap_or(s) == STARTED)
                })
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        self.stop()?;
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Diagnostic readiness timed out",
        ))
    }

    pub(super) fn running(&mut self) -> io::Result<()> {
        self.inspect(&mut []).map(|_| ())
    }

    fn stop(&mut self) -> io::Result<()> {
        // Job closure only requests termination. Keep waiting on the same
        // process handle if cleanup runs again after a timeout.
        drop(self.job.take());
        if !self.exited(1_000)? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Diagnostic shutdown timed out",
            ));
        }
        Ok(())
    }

    pub(super) fn close(mut self) -> io::Result<()> {
        self.stop()
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = "packet_check::child::tests::stand_in";

    #[test]
    #[ignore = "only run as the job-owned child of the foreground process test"]
    fn stand_in() {
        use std::io::Write;
        if std::env::current_exe().unwrap().file_name().unwrap() != "winws.exe" {
            return;
        }
        println!("\nwindivert initialized. capture is started.");
        std::io::stdout().flush().unwrap();
        std::thread::sleep(Duration::from_secs(12));
    }

    #[tokio::test]
    async fn job_owns_only_the_test_executable_without_a_driver() {
        let dir =
            std::env::temp_dir().join(format!("Slipstream-job-{:016x}", getrandom::u64().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("winws.exe");
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        let result = async {
            let args = ["--ignored", "--nocapture", "--exact", FIXTURE].map(str::to_owned);
            let mut good = Child::spawn(&dir, &args)?;
            good.ready().await?;
            good.running()?;
            let mut ended = Child::spawn(&dir, &["--list".into()])?;
            assert!(ended.ready().await.is_err());
            assert!(ended.exited(0)?);
            good.running()?;
            good.close()
        }
        .await;
        if let Err(ref error) = result {
            eprintln!("Child test failed before cleanup: {error}");
        }
        super::super::release_image(|| std::fs::remove_file(&exe)).unwrap();
        std::fs::remove_dir(dir).unwrap();
        result.unwrap();
    }
}
