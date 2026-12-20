//! One launch, one manual-reset stop event. The process handle also
//! detects a controller crash. Neither identifier grants network access.
use std::ffi::OsStr;
#[cfg(all(feature = "media-engine", any(target_arch = "x86_64", test)))]
use std::net::SocketAddrV4;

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

    // Both helpers compute this independently: CONNECT authority on the
    // client, visible TLS name on the adapter. Never infer a name from IP.
    #[cfg(all(feature = "media-engine", any(target_arch = "x86_64", test)))]
    fn media_id(self, source: SocketAddrV4, peer: SocketAddrV4, host: &str) -> Option<String> {
        let site = match host {
            "cdn.discordapp.com" => "cdn",
            "media.discordapp.net" => "media",
            _ => return None,
        };
        if source.ip().octets() != [192, 0, 2, 1]
            || source.port() == 0
            || peer.port() != 443
            || !slipstream_windows_adapter::packet_egress::is_safe_public_destination(
                (*peer.ip()).into(),
            )
        {
            return None;
        }
        Some(format!(
            "{}-{:032x}-{source}-{peer}-{site}",
            self.pid, self.nonce
        ))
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
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        key: Key,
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
            Ok(Self {
                #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
                key,
                controller,
                stop,
            })
        }

        pub(crate) fn active(&self) -> io::Result<bool> {
            Ok(pending(&self.controller)? && pending(&self.stop)?)
        }
    }

    // Each binary uses one side of the handshake. No wait, no inherited
    // handle, no routing authority. The transfer owns the creator handle.
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[allow(dead_code)]
    impl Monitor {
        pub(crate) fn controller_pid(&self) -> u32 {
            self.key.pid
        }

        fn media_name(
            &self,
            source: super::SocketAddrV4,
            peer: super::SocketAddrV4,
            host: &str,
        ) -> Option<Vec<u16>> {
            use sha2::{Digest, Sha256};
            // No host, addresses, ports or session key in kernel object names.
            let digest = Sha256::digest(self.key.media_id(source, peer, host)?);
            Some(
                format!(r"Local\Slipstream-Desktop-Media-{digest:x}")
                    .encode_utf16()
                    .chain([0])
                    .collect(),
            )
        }

        pub(crate) fn announce_media(
            &self,
            source: super::SocketAddrV4,
            peer: super::SocketAddrV4,
            host: &str,
        ) -> Option<OwnedHandle> {
            use windows_sys::Win32::{
                Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS},
                System::Threading::CreateMutexW,
            };
            let name = self.media_name(source, peer, host)?;
            if !self.active().ok()? {
                return None;
            }
            // SAFETY: name is NUL-terminated. No thread takes ownership.
            let (raw, error) = unsafe {
                SetLastError(0);
                let raw = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
                (raw, GetLastError())
            };
            if raw.is_null() {
                return None;
            }
            let marker = unsafe { OwnedHandle::from_raw_handle(raw) };
            (error != ERROR_ALREADY_EXISTS && self.active().ok()?).then_some(marker)
        }

        pub(crate) fn media_handoff(
            &self,
            source: super::SocketAddrV4,
            peer: super::SocketAddrV4,
            host: &str,
        ) -> bool {
            use windows_sys::Win32::System::Threading::OpenMutexW;
            let Some(name) = self.media_name(source, peer, host) else {
                return false;
            };
            // SAFETY: borrow the name only for this lookup. Do not retain
            // a second handle that would outlive the announcing transfer.
            let raw = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
            if raw.is_null() {
                return false;
            }
            drop(unsafe { OwnedHandle::from_raw_handle(raw) });
            self.active().unwrap_or(false)
        }
    }

    #[cfg(all(test, feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn desktop_key_media_mutex_lives_only_for_the_exact_transfer() -> io::Result<()> {
        use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};
        fn event() -> io::Result<OwnedHandle> {
            let raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
        }

        let client = Monitor {
            key: Key {
                pid: std::process::id(),
                nonce: 0x1234,
            },
            controller: event()?,
            stop: event()?,
        };
        let mut adapter = Monitor {
            key: client.key,
            controller: client.controller.try_clone()?,
            stop: client.stop.try_clone()?,
        };
        let source = "192.0.2.1:50001".parse().unwrap();
        let peer = "1.1.1.1:443".parse().unwrap();
        let cdn = "cdn.discordapp.com";
        let media = "media.discordapp.net";
        let name = String::from_utf16(&client.media_name(source, peer, cdn).unwrap()).unwrap();
        assert!(!name.contains("1.1.1.1") && !name.contains("192.0.2.1") && !name.contains(cdn));
        assert!(!adapter.media_handoff(source, peer, cdn));
        let guard = client.announce_media(source, peer, cdn).unwrap();
        assert!(client.announce_media(source, peer, cdn).is_none());
        assert!(adapter.media_handoff(source, peer, cdn));
        assert!(!adapter.media_handoff(source, peer, media));
        assert!(!adapter.media_handoff("192.0.2.1:50002".parse().unwrap(), peer, cdn));
        assert!(!adapter.media_handoff(source, "8.8.8.8:443".parse().unwrap(), cdn));
        adapter.key.nonce += 1;
        assert!(!adapter.media_handoff(source, peer, cdn));
        adapter.key = client.key;
        drop(guard);
        assert!(!adapter.media_handoff(source, peer, cdn));
        let _next = client.announce_media(source, peer, media).unwrap();
        assert!(adapter.media_handoff(source, peer, media));
        assert!(!adapter.media_handoff(source, peer, cdn));
        assert_ne!(unsafe { SetEvent(client.stop.as_raw_handle()) }, 0);
        assert!(!adapter.media_handoff(source, peer, media));
        assert!(client.announce_media(source, peer, cdn).is_none());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "media-engine")]
    #[test]
    fn desktop_key_media_requires_two_exact_names_and_an_outgoing_adapter_tuple() {
        let key = Key {
            pid: 13,
            nonce: 123,
        };
        let source = "192.0.2.1:53001".parse().unwrap();
        let peer = "1.1.1.1:443".parse().unwrap();
        let host = "cdn.discordapp.com";
        let id = key.media_id(source, peer, host).unwrap();
        assert_ne!(
            id,
            key.media_id(source, peer, "media.discordapp.net").unwrap()
        );
        assert_ne!(
            id,
            (Key { pid: 14, ..key })
                .media_id(source, peer, host)
                .unwrap()
        );
        assert_ne!(
            id,
            (Key { nonce: 124, ..key })
                .media_id(source, peer, host)
                .unwrap()
        );
        for bad in [
            "",
            "discord.com",
            "cdn.discordapp.com.",
            "other.cdn.discordapp.com",
        ] {
            assert!(key.media_id(source, peer, bad).is_none());
        }
        for bad in ["192.0.2.1:0", "127.0.0.1:53001", "192.0.2.2:53001"] {
            assert!(key.media_id(bad.parse().unwrap(), peer, host).is_none());
        }
        for bad in ["1.1.1.1:80", "10.0.0.1:443", "127.0.0.1:443"] {
            assert!(key.media_id(source, bad.parse().unwrap(), host).is_none());
        }
    }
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
