//! Opt-in per-user tray startup. Never claim another installation's entry.
use super::App;
use std::{io, os::windows::ffi::OsStrExt, ptr};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
        System::Registry::{
            RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ,
            RRF_RT_REG_SZ,
        },
    },
};

const RUN: *const u16 = w!(r"Software\Microsoft\Windows\CurrentVersion\Run");
const NAME: *const u16 = w!("SlipstreamDesktop");

fn command() -> io::Result<Vec<u16>> {
    let path = std::env::current_exe()?;
    let value: Vec<u16> = std::iter::once(b'"' as u16)
        .chain(path.as_os_str().encode_wide())
        .chain("\" --login\0".encode_utf16())
        .collect();
    if value.len() > 260 {
        return Err(io::Error::other(
            "Путь к приложению слишком длинный для автозапуска.",
        ));
    }
    Ok(value)
}

fn read(expected: &[u16]) -> io::Result<bool> {
    let mut buffer = [0u16; 260];
    let mut len = std::mem::size_of_val(&buffer) as u32;
    // The value must match the complete REG_SZ, including its terminator.
    let result = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            RUN,
            NAME,
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut len,
        )
    };
    match result {
        ERROR_FILE_NOT_FOUND => Ok(false),
        ERROR_SUCCESS
            if len as usize == std::mem::size_of_val(expected) && buffer.starts_with(expected) =>
        {
            Ok(true)
        }
        ERROR_SUCCESS => Err(io::Error::other(
            "Автозапуск уже использует другая копия Slipstream.",
        )),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

impl App {
    pub(super) fn autostart(&self) -> io::Result<bool> {
        read(&command()?)
    }

    pub(super) fn set_autostart(&self, enable: bool) -> io::Result<()> {
        let expected = command()?;
        if read(&expected)? == enable {
            return Ok(());
        }
        let result = if enable {
            unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    RUN,
                    NAME,
                    REG_SZ,
                    expected.as_ptr().cast(),
                    std::mem::size_of_val(expected.as_slice()) as u32,
                )
            }
        } else {
            unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, NAME) }
        };
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        if read(&expected)? != enable {
            return Err(io::Error::other(
                "Не удалось подтвердить настройку автозапуска.",
            ));
        }
        Ok(())
    }
}
