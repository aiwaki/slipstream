//! Optional per-browser preview. No interaction with SCM or system routes.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(any(windows, test))]
mod browser;
#[cfg(any(windows, test))]
mod connect;
#[cfg(windows)]
mod owner;
#[cfg(any(windows, test))]
mod relay;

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
    let mut args = std::env::args_os().skip(1);
    let examples = match (args.next(), args.next()) {
        (None, None) => false,
        (Some(arg), None) if arg == "--sites" => true,
        _ => return Err(io::Error::other("Expected no arguments or --sites")),
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let local = listener.local_addr()?;
    let token = random_id()?;
    let session = Arc::new(relay::Session::new(local, &token));
    let mut browser = browser::launch(local.port(), &token, examples)?;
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
