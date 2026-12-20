//! Private exit codes between the pinned launcher and tray. No paths,
//! process details or arbitrary error text cross the boundary.
use std::{fmt, io};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub(crate) enum Failure {
    Folder = 71,
    Updating = 72,
    Signature = 73,
    AlreadyRunning = 74,
    Spawn = 75,
}

impl Failure {
    const ALL: [Self; 5] = [
        Self::Folder,
        Self::Updating,
        Self::Signature,
        Self::AlreadyRunning,
        Self::Spawn,
    ];

    pub(crate) fn from_code(code: i32) -> Option<Self> {
        Self::ALL.into_iter().find(|f| *f as i32 == code)
    }

    pub(crate) fn error(self) -> io::Error {
        io::Error::other(self)
    }

    pub(crate) fn exit_code(error: &io::Error) -> i32 {
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<Self>())
            .map_or(1, |f| *f as i32)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Folder => "Не удалось проверить папку Discord. Проверь установку обычной версии Discord.",
            Self::Updating => "Обновление Discord ещё не завершено. Дождись его окончания и запусти Discord через Slipstream.",
            Self::Signature => "Не удалось подтвердить подпись Discord. Проверь установку Discord.",
            Self::AlreadyRunning => "Discord уже запущен. Выйди из него через трей и запусти снова через Slipstream.",
            Self::Spawn => "Windows не удалось запустить Discord. Проверь установку Discord.",
        })
    }
}

impl std::error::Error for Failure {}

#[test]
fn discord_client_reports_only_known_launch_failures() {
    for failure in Failure::ALL {
        assert_eq!(
            Failure::from_code(Failure::exit_code(&failure.error())),
            Some(failure)
        );
    }
    for other in [0, 1, -1, 70, 76, 255] {
        assert!(Failure::from_code(other).is_none());
    }
    assert_eq!(Failure::exit_code(&io::Error::from_raw_os_error(72)), 1);
}
