//! Optional per-browser preview. No interaction with SCM or system routes.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(any(windows, test))]
mod adaptive;
#[cfg(any(windows, test))]
mod browser;
#[cfg(any(windows, test))]
mod connect;
#[cfg(windows)]
mod dns_tcp;
#[cfg(any(windows, test))]
mod geph;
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
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct Options {
    pages: Pages,
    geph: Option<(u16, std::path::PathBuf, Option<std::path::PathBuf>)>,
}

#[cfg(any(windows, test))]
fn options(mut args: impl Iterator<Item = std::ffi::OsString>) -> std::io::Result<Options> {
    let mut pages = Pages::Dashboard;
    let mut port = None;
    let mut path = None;
    let mut config = None;
    let usage = || {
        std::io::Error::other(
            "Expected [--sites | --media] [--geph-exe ABSOLUTE_PATH --geph-socks-port PORT [--geph-config ABSOLUTE_PATH]]",
        )
    };
    while let Some(key) = args.next() {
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
    Ok(Options { pages, geph })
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

#[cfg(windows)]
async fn run() -> std::io::Result<()> {
    use std::{io, net::Ipv4Addr, sync::Arc, time::Duration};
    use tokio::{
        net::TcpListener,
        task::JoinSet,
        time::{interval, timeout},
    };
    let Options { pages, geph } = options(std::env::args_os().skip(1))?;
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
    let session = Arc::new(relay::Session::new(local, &token, geph));
    let mut browser = browser::launch(local.port(), &token, pages)?;
    let pid = browser.child.id();
    let mut tasks = JoinSet::new();
    let mut check = interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = check.tick() => {
                if let Some(exit) = browser.child.try_wait()? {
                    drop(listener);
                    tasks.shutdown().await;
                    browser.cleanup()?;
                    return if exit.success() {Ok(())} else {Err(io::Error::other("The preview browser exited unexpectedly."))};
                }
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
                if tasks.len() >= 256 {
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

    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(connect::BLOCKING_WORKERS)
        .build()
        .and_then(|runtime| {
            let result = runtime.block_on(run());
            runtime.shutdown_timeout(Duration::from_secs(2));
            result
        });
    if let Err(error) = result {
        let title: Vec<_> = "Slipstream Browser Preview\0".encode_utf16().collect();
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
