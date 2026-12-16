//! Windows 10+ Geph child creation. Assign the job before the first
//! instruction runs, even if the controller dies during startup.
use super::job_attributes::Attributes;
use std::{
    ffi::{OsStr, OsString},
    fs::OpenOptions,
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    process::Command,
    ptr::null,
};
use windows_sys::Win32::{
    Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT},
    System::Threading::{
        CreateProcessW, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
        PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
    },
};

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut out: Vec<_> = value.encode_wide().collect();
    if out.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    out.push(0);
    Ok(out)
}

// The only production arguments are --config and a local regular file.
// Windows file names cannot contain quotes or end with a backslash.
fn command_line(command: &Command) -> io::Result<Vec<u16>> {
    let mut line = Vec::new();
    for arg in std::iter::once(command.get_program()).chain(command.get_args()) {
        let units: Vec<_> = arg.encode_wide().collect();
        if units.is_empty() || units.iter().any(|&u| u < 32 || u == 34) || units.last() == Some(&92)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if !line.is_empty() {
            line.push(32);
        }
        line.push(34);
        line.extend(units);
        line.push(34);
    }
    line.push(0);
    Ok(line)
}

fn environment(command: &Command) -> io::Result<Vec<u16>> {
    // Don't forward arbitrary tray/CI variables to a networking client.
    let mut vars = std::collections::BTreeMap::<OsString, OsString>::new();
    for key in [
        "APPDATA",
        "LOCALAPPDATA",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "WINDIR",
    ] {
        if let Some(value) = std::env::var_os(key) {
            vars.insert(key.into(), value);
        }
    }
    for (name, value) in command.get_envs() {
        if let Some(value) = value {
            vars.insert(name.into(), value.into());
        }
    }
    vars.insert("RUST_LOG".into(), "off".into());
    let mut block = Vec::new();
    for (mut key, value) in vars {
        key.push("=");
        key.push(value);
        block.extend(wide(&key)?);
    }
    block.push(0);
    Ok(block)
}

pub(super) fn spawn_in_job(command: &Command, job: &OwnedHandle) -> io::Result<(OwnedHandle, u32)> {
    let exe = wide(command.get_program())?;
    let mut line = command_line(command)?;
    let env = environment(command)?;
    let nul = OpenOptions::new().read(true).write(true).open(r"\\.\NUL")?;
    let streams = [nul.as_raw_handle()];
    let jobs = [job.as_raw_handle()];
    // SAFETY: NUL is owned until after CreateProcessW. Only NUL may be
    // inherited. In particular the job and controller handles cannot be.
    if unsafe { SetHandleInformation(streams[0], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut attrs = Attributes::new(&jobs, &streams)?;
    let startup = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: streams[0],
            hStdOutput: streams[0],
            hStdError: streams[0],
            ..Default::default()
        },
        lpAttributeList: attrs.as_ptr(),
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the absolute application is supplied separately. The writable
    // command buffer, environment and both handle lists outlive this call.
    if unsafe {
        CreateProcessW(
            exe.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            env.as_ptr().cast(),
            null(),
            (&startup as *const STARTUPINFOEXW).cast(),
            &mut info,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both returned handles now belong exclusively to this process.
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    drop(unsafe { OwnedHandle::from_raw_handle(info.hThread) });
    Ok((process, info.dwProcessId))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn desktop_geph_keeps_unicode_config_as_one_argument() {
        let mut command = Command::new(r"C:\Program Files\geph5-client.exe");
        command.arg("--config").arg(r"C:\Данные Geph\geph.yaml");
        let text = String::from_utf16(&command_line(&command).unwrap()).unwrap();
        assert_eq!(
            text,
            "\"C:\\Program Files\\geph5-client.exe\" \"--config\" \"C:\\Данные Geph\\geph.yaml\"\0"
        );
        for bad in ["", "tail\\", "a\"b", "a\nb", "a\0b"] {
            assert!(command_line(Command::new("x").arg(bad)).is_err());
        }
    }
}
