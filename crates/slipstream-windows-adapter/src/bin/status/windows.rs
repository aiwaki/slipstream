use super::report::Report;
use slipstream_windows_adapter::service_observer::{WindowsScmObserver, WindowsServiceObserver};
use std::{mem::size_of, process::ExitCode, ptr::null_mut};
use windows_sys::Win32::{
    Globalization::GetUserDefaultUILanguage,
    System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES},
    UI::{
        Controls::{
            TaskDialogIndirect, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0, TASKDIALOG_BUTTON,
            TDF_ALLOW_DIALOG_CANCELLATION, TDF_USE_HICON_MAIN, TD_INFORMATION_ICON,
        },
        WindowsAndMessaging::{CreateIconFromResourceEx, DestroyIcon, IDCANCEL, IDRETRY},
    },
};

pub fn read() -> Report {
    let mut power = SYSTEM_POWER_CAPABILITIES::default();
    // SAFETY: the OS writes one complete caller-owned structure. A failed call
    // leaves no usable capability evidence.
    let modes = unsafe { GetPwrCapabilities(&mut power) }.then(|| {
        [
            (power.SystemS1, "S1"),
            (power.SystemS2, "S2"),
            (power.SystemS3, "S3"),
            (power.AoAc, "Modern Standby"),
        ]
        .into_iter()
        .filter_map(|(supported, name)| supported.then_some(name))
        .collect()
    });
    Report::new(WindowsScmObserver::new().observe(), modes)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub fn show() -> ExitCode {
    // SAFETY: GetUserDefaultUILanguage takes no pointers. Only the primary language matters.
    let ru = unsafe { GetUserDefaultUILanguage() } & 0x03ff == 0x19;
    let title = wide(if ru {
        "Slipstream — Диагностика"
    } else {
        "Slipstream Diagnostics"
    });
    let footer = wide(if ru {
        "Тестовая сборка Windows. Маршрутизация трафика пока отключена."
    } else {
        "Windows test build. Traffic routing is not enabled yet."
    });
    let refresh = wide(if ru { "Обновить" } else { "Refresh" });
    let close = wide(if ru { "Закрыть" } else { "Close" });
    let buttons = [
        TASKDIALOG_BUTTON {
            nButtonID: IDRETRY,
            pszButtonText: refresh.as_ptr(),
        },
        TASKDIALOG_BUTTON {
            nButtonID: IDCANCEL,
            pszButtonText: close.as_ptr(),
        },
    ];
    // CreateIconFromResourceEx requires DWORD alignment. The PNG is a trusted
    // build input shared with the desktop app, never a file from the working directory.
    #[repr(align(4))]
    struct Icon<const N: usize>([u8; N]);
    let logo = Icon(*include_bytes!(
        "../../../../../app-tauri/src-tauri/icons/64x64.png"
    ));
    // SAFETY: the aligned resource outlives all dialogs. No LR_SHARED, so we
    // release the returned icon once after the last synchronous dialog.
    let icon = unsafe {
        CreateIconFromResourceEx(logo.0.as_ptr(), logo.0.len() as u32, 1, 0x30000, 0, 0, 0)
    };
    let result = loop {
        let report = read();
        let heading = wide(report.title(ru));
        let detail = wide(&report.details(ru));
        let mut config = TASKDIALOGCONFIG {
            cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
            dwFlags: TDF_ALLOW_DIALOG_CANCELLATION,
            pszWindowTitle: title.as_ptr(),
            pszMainInstruction: heading.as_ptr(),
            pszContent: detail.as_ptr(),
            pszFooter: footer.as_ptr(),
            cButtons: buttons.len() as u32,
            pButtons: buttons.as_ptr(),
            nDefaultButton: IDCANCEL,
            Anonymous1: TASKDIALOGCONFIG_0 {
                pszMainIcon: TD_INFORMATION_ICON,
            },
            ..Default::default()
        };
        if !icon.is_null() {
            config.dwFlags |= TDF_USE_HICON_MAIN;
            config.Anonymous1 = TASKDIALOGCONFIG_0 { hMainIcon: icon };
        }
        let mut selected = 0;
        // SAFETY: strings and the button array remain alive until the call returns.
        if unsafe { TaskDialogIndirect(&config, &mut selected, null_mut(), null_mut()) } < 0 {
            break ExitCode::FAILURE;
        }
        if selected != IDRETRY {
            break ExitCode::SUCCESS;
        }
    };
    if !icon.is_null() {
        unsafe { DestroyIcon(icon) };
    }
    result
}
