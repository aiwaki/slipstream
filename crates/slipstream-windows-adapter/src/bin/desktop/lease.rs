//! One launch, one manual-reset stop event. The process handle also
//! detects a controller crash. Neither identifier grants network access.
use std::ffi::OsStr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Key {
    pid: u32,
    nonce: u128,
}

impl Key {
    #[cfg(all(windows, feature = "media-engine", target_arch = "x86_64", not(test)))]
    #[allow(dead_code)]
    pub(crate) fn controller_pid(self) -> u32 {
        self.pid
    }

    pub(crate) fn parse(text: &OsStr) -> Option<Self> {
        let (pid, nonce) = text.to_str()?.split_once('-')?;
        if pid.starts_with('0')
            || !pid.bytes().all(|c| c.is_ascii_digit())
            || nonce.len() != 32
            || !nonce.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
        {
            return None;
        }
        let key = Self {
            pid: pid.parse().ok()?,
            nonce: u128::from_str_radix(nonce, 16).ok()?,
        };
        (key.nonce != 0).then_some(key)
    }

    pub(crate) fn name(self) -> Vec<u16> {
        format!(
            r"Local\Slipstream-Desktop-Stop-{}-{:032x}",
            self.pid, self.nonce
        )
        .encode_utf16()
        .chain([0])
        .collect()
    }
}

#[cfg(windows)]
pub(crate) use native::Monitor;

#[cfg(windows)]
mod native {
    use super::Key;
    use std::{
        io,
        os::windows::{
            ffi::OsStringExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
    };
    use windows_sys::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{
            OpenEventW, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
            PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            SYNCHRONIZATION_SYNCHRONIZE,
        },
    };

    pub(crate) struct Monitor {
        controller: OwnedHandle,
        stop: OwnedHandle,
    }

    fn pending(handle: &OwnedHandle) -> io::Result<bool> {
        // Both handles have SYNCHRONIZE access and remain open through the wait.
        match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    impl Monitor {
        pub(crate) fn open(key: Key) -> io::Result<Self> {
            // Keep the original process object. A later PID reuse must never
            // keep an old session alive.
            let raw = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    0,
                    key.pid,
                )
            };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let controller = unsafe { OwnedHandle::from_raw_handle(raw) };
            let mut path = vec![0u16; 32768];
            let mut size = path.len() as u32;
            if unsafe {
                QueryFullProcessImageNameW(
                    controller.as_raw_handle(),
                    PROCESS_NAME_WIN32,
                    path.as_mut_ptr(),
                    &mut size,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let image =
                std::path::PathBuf::from(std::ffi::OsString::from_wide(&path[..size as usize]));
            let expected =
                std::env::current_exe()?.with_file_name("slipstream-windows-desktop.exe");
            if image != expected {
                return Err(io::Error::other("Expected the adjacent desktop controller"));
            }
            let event = unsafe { OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, 0, key.name().as_ptr()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let stop = unsafe { OwnedHandle::from_raw_handle(event) };
            // A stop issued while UAC was visible is a normal cancellation.
            // Both helpers check active() immediately before doing any work.
            Ok(Self { controller, stop })
        }

        pub(crate) fn active(&self) -> io::Result<bool> {
            Ok(pending(&self.controller)? && pending(&self.stop)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn monitor_rejects_an_unrelated_test_process() {
        let name = format!("{}-0123456789abcdef0123456789abcdef", std::process::id());
        let result = super::Monitor::open(Key::parse(OsStr::new(&name)).unwrap());
        assert!(result.and_then(|m| m.active()).is_err());
    }
    #[test]
    fn desktop_key_is_a_single_canonical_process_and_nonce() {
        let ok = "1234-0123456789abcdef0123456789abcdef";
        let key = Key::parse(OsStr::new(ok)).unwrap();
        assert_eq!(
            String::from_utf16(&key.name()).unwrap(),
            format!("Local\\Slipstream-Desktop-Stop-{ok}\0")
        );
        for bad in [
            "",
            "01234",
            "+1234",
            "-1",
            "0",
            "4294967296",
            "abc",
            "1234 ",
        ] {
            assert!(Key::parse(OsStr::new(&format!("{bad}-{}", &ok[5..]))).is_none());
        }
        for bad in [
            "",
            "00000000000000000000000000000000",
            "0123456789ABCDEF0123456789abcdef",
            "01",
            "0123456789abcdef0123456789abcde\\",
            "0123456789abcdef0123456789abcdef0",
        ] {
            assert!(Key::parse(OsStr::new(&format!("1234-{bad}"))).is_none());
        }
    }
}
