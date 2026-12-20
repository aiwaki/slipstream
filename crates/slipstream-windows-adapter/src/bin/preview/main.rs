//! Optional per-browser preview. No interaction with SCM or system routes.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(any(windows, test))]
mod adaptive;
#[cfg(any(windows, test))]
mod browser;
#[cfg(any(windows, test))]
mod connect;
#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
#[path = "../desktop/discord_start.rs"]
#[allow(dead_code)]
mod discord_start;
#[cfg(windows)]
mod dns_tcp;
#[cfg(any(windows, test))]
mod geph;
#[cfg(windows)]
mod ip_table;
#[cfg(all(feature = "media-engine", target_arch = "x86_64", any(windows, test)))]
#[path = "../desktop/lease.rs"]
mod lease;
#[cfg(windows)]
mod managed;
#[cfg(windows)]
mod owner;
#[cfg(any(windows, test))]
mod records;
#[cfg(any(windows, test))]
mod relay;

#[cfg(any(windows, test))]
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
enum Pages {
    #[default]
    Dashboard,
    Examples,
    Media,
    Gallery,
    ScopedGallery,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    DiscordClient,
}

#[cfg(any(windows, test))]
impl Pages {
    fn private_mode(arg: &std::ffi::OsStr) -> Option<Self> {
        match arg.to_str()? {
            "--check-discord-gallery" => Some(Self::Gallery),
            "--check-discord-scoped-gallery" => Some(Self::ScopedGallery),
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            "--discord-client" => Some(Self::DiscordClient),
            _ => None,
        }
    }

    fn is_scoped(self) -> bool {
        match self {
            Self::ScopedGallery => true,
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            Self::DiscordClient => true,
            _ => false,
        }
    }

    fn is_gallery(self) -> bool {
        matches!(self, Self::Gallery | Self::ScopedGallery)
    }
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct Options {
    pages: Pages,
    geph: Option<(u16, std::path::PathBuf, Option<std::path::PathBuf>)>,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    desktop: Option<lease::Key>,
}

#[cfg(any(windows, test))]
fn options(mut args: impl Iterator<Item = std::ffi::OsString>) -> std::io::Result<Options> {
    let mut pages = Pages::Dashboard;
    let mut port = None;
    let mut path = None;
    let mut config = None;
    let usage = || {
        std::io::Error::other(
            "Expected --check-discord-gallery, --check-discord-scoped-gallery or [--sites | --media] [--geph-exe ABSOLUTE_PATH --geph-socks-port PORT [--geph-config ABSOLUTE_PATH]]",
        )
    };
    while let Some(key) = args.next() {
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if key == "--desktop-discord-client" {
            let lease = args.next().and_then(|value| lease::Key::parse(&value));
            if pages != Pages::Dashboard
                || port.is_some()
                || path.is_some()
                || config.is_some()
                || lease.is_none()
                || args.next().is_some()
            {
                return Err(std::io::Error::other(
                    "SLIPSTREAM_DESKTOP_CLIENT_V1 SLIPSTREAM_DESKTOP_CLIENT_V2 requires one session",
                ));
            }
            return Ok(Options {
                pages: Pages::DiscordClient,
                geph: None,
                desktop: lease,
            });
        }
        if let Some(private) = Pages::private_mode(&key) {
            if pages != Pages::Dashboard
                || port.is_some()
                || path.is_some()
                || config.is_some()
                || args.next().is_some()
            {
                return Err(usage());
            }
            return Ok(Options {
                pages: private,
                geph: None,
                #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
                desktop: None,
            });
        }
        match key.to_str() {
            Some("--sites") if pages == Pages::Dashboard => pages = Pages::Examples,
            Some("--media") if pages == Pages::Dashboard => pages = Pages::Media,
            Some("--geph-exe") if path.is_none() => {
                path = Some(std::path::PathBuf::from(args.next().ok_or_else(usage)?))
            }
            Some("--geph-config") if config.is_none() => {
                config = Some(std::path::PathBuf::from(args.next().ok_or_else(usage)?))
            }
            Some("--geph-socks-port") if port.is_none() => {
                port = Some(
                    args.next()
                        .and_then(|v| v.to_str()?.parse::<u16>().ok())
                        .ok_or_else(usage)?,
                );
            }
            _ => return Err(usage()),
        }
    }
    let geph = match (port, path) {
        (None, None) if config.is_none() => None,
        (Some(port), Some(path)) if geph::Geph::valid_target(port, &path) => {
            Some((port, path, config))
        }
        _ => return Err(usage()),
    };
    Ok(Options {
        pages,
        geph,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        desktop: None,
    })
}

#[cfg(test)]
#[test]
fn opt_in_requires_both_geph_options() {
    let parse = |s: &str| options(s.split_whitespace().map(Into::into));
    assert_eq!(parse("").unwrap().pages, Pages::Dashboard);
    assert!(parse("").unwrap().geph.is_none());
    assert_eq!(parse("--sites").unwrap().pages, Pages::Examples);
    assert_eq!(parse("--media").unwrap().pages, Pages::Media);
    for bad in [
        "--sites --media",
        "--geph-exe a.exe",
        "--geph-config config.json",
        "--geph-socks-port 9909",
        "--geph-socks-port 65536 --geph-exe a.exe",
        "--geph-socks-port 1 --geph-socks-port 2 --geph-exe a.exe",
    ] {
        assert!(parse(bad).is_err());
    }
}

#[test]
fn desktop_discord_client_requires_exact_lease_without_extra_options() {
    let parse = |s: &str| options(s.split_whitespace().map(Into::into));
    let cmd = "--desktop-discord-client 1234-0123456789abcdef0123456789abcdef";
    for bad in [
        "--desktop-discord-client",
        "--desktop-discord-client 1234",
        "--desktop-discord-client --discord-client",
    ] {
        assert!(parse(bad).is_err());
    }
    for other in [
        "--discord-client",
        "--sites",
        "--media",
        "--geph-socks-port 8080",
        "--geph-exe foo",
        "--check-discord-gallery",
        cmd,
    ] {
        assert!(parse(&format!("{cmd} {other}")).is_err());
        assert!(parse(&format!("{other} {cmd}")).is_err());
    }
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    {
        let opts = parse(cmd).unwrap();
        assert_eq!(opts.pages, Pages::DiscordClient);
        assert!(opts.desktop.is_some() && opts.geph.is_none());
        assert!(parse("--discord-client").unwrap().desktop.is_none());
    }
    #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
    assert!(parse(cmd).is_err());
}

#[test]
fn gallery_check_is_exclusive() {
    let parse = |s: &str| options(s.split_whitespace().map(Into::into));
    for check in ["--check-discord-gallery", "--check-discord-scoped-gallery"] {
        let opts = parse(check).unwrap();
        assert!(opts.pages.is_gallery() && opts.geph.is_none());
        for extra in [
            "--sites",
            "--media",
            "--check-discord-gallery",
            "--check-discord-scoped-gallery",
            "example.com",
            "--geph-exe a.exe --geph-socks-port 9909",
        ] {
            assert!(parse(&format!("{check} {extra}")).is_err());
            assert!(parse(&format!("{extra} {check}")).is_err());
        }
    }
}

#[cfg(test)]
#[test]
fn discord_client_is_private_exclusive_and_never_a_gallery_job() {
    let parse = |s: &str| options(s.split_whitespace().map(Into::into));
    for args in [
        "--discord-client --media",
        "--sites --discord-client",
        "--discord-client --geph-exe foo",
        "--discord-client --check-discord-scoped-gallery",
        "--discord-client C:\\other.exe",
        "--geph-socks-port 8080 --discord-client",
    ] {
        assert!(parse(args).is_err());
    }
    let opts = parse("--discord-client");
    if cfg!(all(feature = "media-engine", target_arch = "x86_64")) {
        let opts = opts.unwrap();
        assert!(opts.pages.is_scoped() && !opts.pages.is_gallery() && opts.geph.is_none());
    } else {
        assert!(opts.is_err());
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Slipstream Browser Preview requires Windows.");
    std::process::exit(1);
}

#[cfg(windows)]
fn random_id() -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| std::io::Error::other("Cannot create a session ID"))?;
    Ok(format!("{:032x}", u128::from_le_bytes(bytes)))
}

// The headless child can exit between timeout and termination. Never
// wait indefinitely or remove a profile while its owner is still alive.
#[cfg(windows)]
async fn stop_gallery(child: &mut std::process::Child) -> std::io::Result<()> {
    use tokio::time::{sleep, Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(2);
    let error = child.kill().err();
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            return Err(error.unwrap_or_else(|| std::io::ErrorKind::TimedOut.into()));
        }
        sleep(Duration::from_millis(25)).await;
    }
    Ok(())
}

// The system helper can observe Discord's exit and trigger a stop before
// our next poll. Preserve an already available failure without waiting for
// or closing a client that is still running.
#[cfg(any(test, all(windows, feature = "media-engine", target_arch = "x86_64")))]
fn desktop_stop_result(child: &mut std::process::Child) -> std::io::Result<()> {
    if child.try_wait()?.is_some_and(|exit| !exit.success()) {
        return Err(std::io::Error::other("Discord exited unexpectedly."));
    }
    Ok(())
}

#[test]
fn desktop_key_stop_preserves_a_failed_exit_and_leaves_a_live_client_alone() {
    use std::{
        io::{Read, Write},
        process::{Command, Stdio},
    };

    // A real process stays alive until the parent chooses its exit code.
    const CHILD: &str = "SLIPSTREAM_TEST_DESKTOP_STOP_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let mut code = [0];
        std::io::stdin().read_exact(&mut code).unwrap();
        std::process::exit(i32::from(code[0]));
    }
    for code in [0u8, 31] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "desktop_key_stop_preserves_a_failed_exit_and_leaves_a_live_client_alone",
            ])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        desktop_stop_result(&mut child).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        child.stdin.as_mut().unwrap().write_all(&[code]).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(i32::from(code)));
        assert_eq!(desktop_stop_result(&mut child).is_err(), code != 0);
    }
}

#[cfg(windows)]
async fn run(options: Options) -> std::io::Result<()> {
    use std::{io, net::Ipv4Addr, sync::Arc, time::Duration};
    use tokio::{
        net::TcpListener,
        task::JoinSet,
        time::{interval, timeout},
    };
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let desktop = options.desktop.map(lease::Monitor::open).transpose()?;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if let Some(monitor) = &desktop {
        if !monitor.active()? {
            return Ok(());
        }
    }
    let Options { pages, geph, .. } = options;
    let (geph, _managed) = match geph {
        Some((port, exe, Some(cfg))) => {
            let (client, child) = managed::start(&exe, &cfg, port)?;
            (Some(client), Some(child))
        }
        Some((port, exe, None)) => (Some(geph::Geph::verify(port, &exe)?), None),
        None => (None, None),
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let local = listener.local_addr()?;
    let token = random_id()?;
    let session = Arc::new(match pages {
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        Pages::DiscordClient => {
            let mut session = relay::Session::discord_client(local, &token);
            session.desktop = desktop;
            session
        }
        Pages::ScopedGallery => relay::Session::media_only(local, &token),
        _ => relay::Session::new(local, &token, geph),
    });
    let mut gallery_job = pages.is_gallery().then(managed::job).transpose()?;
    let mut browser = match browser::launch(
        local.port(),
        &token,
        pages,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        session.desktop.as_ref(),
    ) {
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        Err(e) if e.kind() == io::ErrorKind::Interrupted && session.desktop.is_some() => {
            return Ok(())
        }
        result => result?,
    };
    let pid = browser.child.id();
    // Drain the pipe while the owned browser runs. No DOM or child logs
    // leave this process. A normal interactive window has no deadline.
    let mut gallery = None;
    let mut deadline = None;
    if let Some(job) = &gallery_job {
        if let Err(error) = managed::attach(job, &browser.child) {
            stop_gallery(&mut browser.child).await?;
            browser.cleanup()?;
            return Err(error);
        }
        let stdout = browser
            .child
            .stdout
            .take()
            .expect("gallery stdout is piped");
        gallery = Some(tokio::task::spawn_blocking(move || {
            browser::gallery::read_proof(stdout)
        }));
        deadline = Some(tokio::time::Instant::now() + Duration::from_secs(17));
    }
    let mut tasks = JoinSet::new();
    let mut check = interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = check.tick() => {
                #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
                if let Some(monitor) = &session.desktop {
                    if !monitor.active()? {
                        // Release only this session's listener and relays.
                        // The running Discord client belongs to the user.
                        drop(listener);
                        tasks.shutdown().await;
                        return desktop_stop_result(&mut browser.child);
                    }
                }
                let status = match browser.child.try_wait()? {
                    Some(exit) => exit.success(),
                    None if deadline.is_some_and(|t| tokio::time::Instant::now() >= t) => {
                        // Only this fresh, non-interactive gallery process is ours.
                        drop(gallery_job.take());
                        stop_gallery(&mut browser.child).await?;
                        false
                    }
                    None => continue,
                };
                drop(listener);
                tasks.shutdown().await;
                drop(gallery_job.take());
                browser.cleanup()?;
                if let Some(read) = gallery {
                    let verified = matches!(timeout(Duration::from_secs(1), read).await, Ok(Ok(Ok(true))));
                    return session.report_gallery(verified, status, io::stdout().lock(), io::stderr());
                }
                return if status {
                    Ok(())
                } else if pages.is_scoped() {
                    Err(io::Error::other("Discord exited unexpectedly."))
                } else {
                    Err(io::Error::other("The preview browser exited unexpectedly."))
                };
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            incoming = listener.accept() => {
                let (socket, peer) = match incoming {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                // As in the join_next branch, a failed task has left the set.
                if matches!(connect::relay_slot_available(&mut tasks), Ok(false)) {
                    session.error("busy");
                    continue;
                }
                let shared = session.clone();
                tasks.spawn(async move {
                    // An idle speculative connection should not cause process queries.
                    if !matches!(timeout(Duration::from_secs(10),socket.peek(&mut [0])).await,Ok(Ok(1))) {
                        return;
                    }
                    let owner = tokio::task::spawn_blocking(move || owner::belongs_to_browser(peer,local,pid));
                    if matches!(timeout(Duration::from_secs(3),owner).await,Ok(Ok(true))) {
                        shared.handle(socket).await;
                    }
                });
            }
        }
    }
}

#[cfg(windows)]
fn main() {
    use std::{ptr::null_mut, time::Duration};
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let check = std::env::args_os()
        .skip(1)
        .any(|a| Pages::private_mode(&a).is_some_and(Pages::is_gallery));
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(connect::BLOCKING_WORKERS)
        .build()
        .and_then(|runtime| {
            let result =
                options(std::env::args_os().skip(1)).and_then(|opts| runtime.block_on(run(opts)));
            runtime.shutdown_timeout(Duration::from_secs(2));
            result
        });
    if let Err(error) = result {
        let desktop = std::env::args_os()
            .nth(1)
            .is_some_and(|s| s == "--desktop-discord-client");
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if desktop {
            std::process::exit(discord_start::Failure::exit_code(&error));
        }
        if check || desktop {
            // A machine-readable check must never wait for a modal dialog.
            std::process::exit(1);
        }
        let title: Vec<_> = if std::env::args_os()
            .nth(1)
            .and_then(|a| Pages::private_mode(&a))
            .is_some_and(Pages::is_scoped)
        {
            "Slipstream Discord Preview\0"
        } else {
            "Slipstream Browser Preview\0"
        }
        .encode_utf16()
        .collect();
        let message: Vec<_> = format!("{error}\0").encode_utf16().collect();
        // Both UTF-16 buffers live through this synchronous dialog.
        unsafe {
            MessageBoxW(
                null_mut(),
                message.as_ptr(),
                title.as_ptr(),
                MB_ICONERROR | MB_OK,
            )
        };
        std::process::exit(1);
    }
}
