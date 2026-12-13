//! Read-only Windows production-host diagnostics. No install or service controls.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(all(windows, target_env = "msvc", not(target_feature = "crt-static")))]
compile_error!("slipstream-windows-status requires the statically linked MSVC CRT");

#[cfg(any(test, windows))]
mod report;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [] => windows::show(),
        [flag] if flag == "--json" => {
            use std::io::Write;
            let mut output = std::io::stdout().lock();
            if serde_json::to_writer(&mut output, &windows::read()).is_ok()
                && writeln!(output).and_then(|_| output.flush()).is_ok()
            {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => ExitCode::from(2),
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("Slipstream service diagnostics require Windows.");
    std::process::ExitCode::FAILURE
}
