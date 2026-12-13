//! Explicitly selected, already-running Geph. No client discovery, DNS or
//! direct retry. Only the browser speaks TLS on a successfully opened tunnel.
use slipstream_core::routing_policy::{
    classify_route_policy, RouteClass, RoutingPolicyTables, StrategySet,
};
use slipstream_windows_adapter::packet_adapter::is_canonical_policy_host;
use std::{io, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub(super) struct Geph {
    port: u16,
    // Checks the server side of the established loopback connection.
    owns_peer: Arc<dyn Fn(u16, u16) -> bool + Send + Sync>,
}

impl Geph {
    pub(super) fn valid_target(port: u16, exe: &Path) -> bool {
        let name = exe.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        port != 0
            && exe.is_absolute()
            && (name.eq_ignore_ascii_case("geph5-client.exe")
                || name.eq_ignore_ascii_case("geph5_client.exe"))
    }

    pub(super) fn verify(port: u16, exe: &Path) -> io::Result<Self> {
        if !Self::valid_target(port, exe) {
            return Err(io::Error::other(
                "Expected a nonzero SOCKS port and the absolute path to geph5-client.exe.",
            ));
        }
        #[cfg(windows)]
        {
            Self::pin_listener(port, exe)
        }
        #[cfg(not(windows))]
        Err(io::ErrorKind::Unsupported.into())
    }

    #[cfg(windows)]
    fn pin_listener(port: u16, exe: &Path) -> io::Result<Self> {
        use super::owner::{connection_owner, listener_owner};
        use std::ffi::OsString;
        use std::os::windows::{
            ffi::OsStringExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        };
        use windows_sys::Win32::{
            Foundation::WAIT_TIMEOUT,
            System::Threading::{
                OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            },
        };

        let denied =
            || io::Error::other("Cannot verify the Geph listener. Check its path and port.");
        let pid = listener_owner(port).ok_or_else(denied)?;
        // Keep this exact process object for the session. A later process with
        // the same name, executable path or PID cannot revive its handle.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if raw.is_null() {
            return Err(denied());
        }
        let process = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut image = vec![0u16; 32_768];
        let mut len = image.len() as u32;
        // Compare the reported image path directly. Do not follow links or
        // touch a network path supplied on the command line.
        let ok = unsafe {
            QueryFullProcessImageNameW(
                process.as_raw_handle(),
                PROCESS_NAME_WIN32,
                image.as_mut_ptr(),
                &mut len,
            )
        };
        let alive =
            move || unsafe { WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_TIMEOUT };
        if ok == 0
            || Path::new(&OsString::from_wide(&image[..len as usize])) != exe
            || listener_owner(port) != Some(pid)
            || !alive()
        {
            return Err(denied());
        }
        Ok(Self {
            port,
            owns_peer: Arc::new(move |server, client| {
                connection_owner(server, client) == Some(pid) && alive()
            }),
        })
    }

    pub(super) async fn connect(
        &self,
        host: &str,
        tables: &RoutingPolicyTables,
    ) -> Result<TcpStream, &'static str> {
        if !is_canonical_policy_host(host) {
            return Err("policy");
        }
        let policy = classify_route_policy(host, tables);
        if policy.route_class != RouteClass::GeoExit
            || policy.strategy_set != StrategySet::Geph
            || policy.service_group.is_protected_local_bypass()
        {
            return Err("policy");
        }
        timeout(Duration::from_secs(8), self.tunnel(host))
            .await
            .map_err(|_| "timeout")?
            .map_err(|_| "geph")
    }

    async fn tunnel(&self, host: &str) -> io::Result<TcpStream> {
        let server = self.port;
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).await?;
        let client = stream.local_addr()?.port();
        let owns_peer = self.owns_peer.clone();
        // A listener can be replaced between verification and connect. Send
        // nothing, even a greeting, until this socket has the pinned owner.
        if !tokio::task::spawn_blocking(move || owns_peer(server, client)).await? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }

        // RFC 1928, no authentication, CONNECT by domain name on HTTPS only.
        stream.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        stream.read_exact(&mut method).await?;
        if method != [5, 0] {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let len = u8::try_from(host.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut request = vec![5, 1, 0, 3, len];
        request.extend_from_slice(host.as_bytes());
        request.extend_from_slice(&443u16.to_be_bytes());
        stream.write_all(&request).await?;

        // Consume exactly BND.ADDR and BND.PORT, leaving any payload buffered.
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await?;
        let bound_len = match reply {
            [5, 0, 0, 1] => 4,
            [5, 0, 0, 4] => 16,
            [5, 0, 0, 3] => match stream.read_u8().await? {
                0 => return Err(io::ErrorKind::InvalidData.into()),
                n => usize::from(n),
            },
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        stream.read_exact(&mut [0; 257][..bound_len + 2]).await?;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slipstream_core::routing_policy::{bundled_policy_v1, ServiceGroup};
    use tokio::net::TcpListener;

    async fn accept(listener: &TcpListener) -> (TcpStream, std::net::SocketAddr) {
        timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap()
    }

    #[test]
    fn refuses_implicit_port_relative_path_and_unrelated_image() {
        let exe = std::env::current_exe().unwrap();
        assert!(Geph::verify(0, &exe.with_file_name("geph5-client.exe")).is_err());
        assert!(Geph::verify(1080, Path::new("geph5-client.exe")).is_err());
        assert!(Geph::verify(1080, &exe).is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn policy_denies_before_dial() {
        let client = Geph {
            port: 0,
            owns_peer: Arc::new(|_, _| unreachable!()),
        };
        let mut tables = bundled_policy_v1();
        for host in [
            "updates.discord.com",
            "gateway.discord.gg",
            "youtube.com",
            "r1.googlevideo.com",
            "github.com",
            "google.com",
            "unknown.example",
            "chatgpt.com.example",
            "chatgpt.com.",
            "bad..openai.com",
            "127.0.0.1",
        ] {
            assert_eq!(
                client.connect(host, &tables).await.unwrap_err(),
                "policy",
                "{host}"
            );
        }
        tables.geo_exit_routes[0].service_group = ServiceGroup::Discord;
        assert_eq!(
            client.connect("chatgpt.com", &tables).await.unwrap_err(),
            "policy"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn changed_owner_gets_no_bytes() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let observed = Arc::new(std::sync::OnceLock::new());
        let checked = observed.clone();
        let client = Geph {
            port,
            owns_peer: Arc::new(move |server, peer| {
                checked.set((server, peer)).unwrap();
                false
            }),
        };
        let tables = bundled_policy_v1();
        let (result, peer) = tokio::join!(client.connect("claude.ai", &tables), async {
            let (mut socket, peer) = accept(&listener).await;
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            peer
        });
        assert_eq!(observed.get(), Some(&(port, peer.port())));
        assert_eq!(result.unwrap_err(), "geph");
    }

    async fn exchange(method: [u8; 2], reply: &[u8]) -> Result<TcpStream, &'static str> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        #[cfg(not(windows))]
        let client = Geph {
            port,
            owns_peer: Arc::new(|_, _| true),
        };
        #[cfg(windows)]
        let client = {
            // Exercise the real PID, image and accepted TCP tuple checks.
            let exe = std::env::current_exe().unwrap();
            assert!(Geph::verify(port, &exe.with_file_name("geph5-client.exe")).is_err());
            Geph::pin_listener(port, &exe).unwrap()
        };
        let tables = bundled_policy_v1();
        let (result, _) = tokio::join!(client.connect("chatgpt.com", &tables), async {
            let (mut socket, _) = accept(&listener).await;
            let mut hello = [0; 3];
            socket.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            socket.write_all(&method).await.unwrap();
            if method != [5, 0] {
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
                return;
            }
            let expected = b"\x05\x01\x00\x03\x0bchatgpt.com\x01\xbb";
            let mut request = [0; 18];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, expected);
            socket.write_all(reply).await.unwrap();
        });
        result
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sends_remote_domain_and_preserves_coalesced_payload() {
        for bound in [&[1, 127, 0, 0, 1][..], &[3, 3, b'f', b'o', b'o'], &[4; 17]] {
            let reply = [&[5, 0, 0][..], bound, &[0, 80], b"payload"].concat();
            let mut stream = exchange([5, 0], &reply).await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"payload");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn refuses_authentication_errors_and_incomplete_replies() {
        for method in [[5, 2], [5, 255], [4, 0]] {
            assert_eq!(exchange(method, &[]).await.unwrap_err(), "geph");
        }
        for reply in [
            &[5, 1, 0, 1, 0, 0, 0, 0, 0, 0][..],
            &[4, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            &[5, 0, 1, 1, 0, 0, 0, 0, 0, 0],
            &[5, 0, 0, 2],
            &[5, 0, 0, 3, 0, 0, 0],
            &[5, 0, 0, 3, 254, 0],
            &[5, 0, 0, 1, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(exchange([5, 0], reply).await.unwrap_err(), "geph");
        }
    }
}
