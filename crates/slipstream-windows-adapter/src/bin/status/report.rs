//! Minimal projection of the two local queries, excluding executable paths and command lines.
use serde::Serialize;
use slipstream_windows_adapter::service_observer::{
    WindowsScmState, WindowsServiceObservation, WindowsServiceObserverError,
};

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Absent,
    Running,
    Stopped,
    Paused,
    Transition,
    Unknown,
}

#[derive(Debug, Serialize)]
pub struct Report {
    schema_version: u8,
    binary_arch: &'static str,
    service: State,
    pid: Option<u32>,
    scm_error: Option<u32>,
    // None means the OS capability query failed, not that sleep is unsupported.
    sleep_modes: Option<Vec<&'static str>>,
}

impl Report {
    pub fn new(
        observation: Result<WindowsServiceObservation, WindowsServiceObserverError>,
        sleep_modes: Option<Vec<&'static str>>,
    ) -> Self {
        let mut pid = None;
        let mut scm_error = None;
        let service = match observation {
            Ok(WindowsServiceObservation::Absent { .. }) => State::Absent,
            Ok(WindowsServiceObservation::Present { snapshot }) => match snapshot.scm_state {
                WindowsScmState::Running if snapshot.process_id.is_some_and(|id| id > 0) => {
                    pid = snapshot.process_id;
                    State::Running
                }
                WindowsScmState::Running | WindowsScmState::Unknown(_) => State::Unknown,
                WindowsScmState::Stopped => State::Stopped,
                WindowsScmState::Paused => State::Paused,
                WindowsScmState::StartPending
                | WindowsScmState::ContinuePending
                | WindowsScmState::PausePending
                | WindowsScmState::StopPending => State::Transition,
            },
            Err(WindowsServiceObserverError::Win32 { code, .. }) => {
                scm_error = Some(code);
                State::Unknown
            }
            Err(WindowsServiceObserverError::InvalidData { .. }) => State::Unknown,
        };
        Self {
            schema_version: 1,
            binary_arch: std::env::consts::ARCH,
            service,
            pid,
            scm_error,
            sleep_modes,
        }
    }

    pub fn title(&self, ru: bool) -> &'static str {
        match (&self.service, ru) {
            (State::Absent, true) => "Служба не установлена",
            (State::Absent, false) => "Service not installed",
            (State::Running, true) => "Служба запущена",
            (State::Running, false) => "Service running",
            (State::Stopped, true) => "Служба остановлена",
            (State::Stopped, false) => "Service stopped",
            (State::Paused, true) => "Служба приостановлена",
            (State::Paused, false) => "Service paused",
            (State::Transition, true) => "Служба меняет состояние",
            (State::Transition, false) => "Service changing state",
            (State::Unknown, true) => "Не удалось проверить службу",
            (State::Unknown, false) => "Service status unavailable",
        }
    }

    pub fn details(&self, ru: bool) -> String {
        let sleep = match &self.sleep_modes {
            None if ru => "нет данных".to_owned(),
            None => "unknown".to_owned(),
            Some(modes) if !modes.is_empty() => modes.join(", "),
            Some(_) if ru => "Windows не сообщает о доступных режимах".to_owned(),
            Some(_) => "no modes reported by Windows".to_owned(),
        };
        let name = slipstream_windows_adapter::service_lifecycle::WINDOWS_SERVICE_NAME;
        let mut lines = vec![format!("{name}  ·  {}", self.binary_arch)];
        if let Some(pid) = self.pid {
            lines.push(format!("PID  {pid}"));
        }
        if let Some(code) = self.scm_error {
            lines.push(format!("Win32  {code}"));
        }
        let label = if ru {
            "Режимы сна"
        } else {
            "Sleep modes"
        };
        lines.push(format!("{label}  ·  {sleep}"));
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slipstream_windows_adapter::service_observer::WindowsServiceSnapshot;

    fn snapshot(state: WindowsScmState, id: u32) -> Report {
        let snapshot = WindowsServiceSnapshot::from_scm("private-path".into(), state, id);
        Report::new(
            Ok(WindowsServiceObservation::Present { snapshot }),
            Some(vec!["S3"]),
        )
    }

    #[test]
    fn only_running_has_a_process() {
        let running = snapshot(WindowsScmState::Running, 17);
        assert_eq!(running.service, State::Running);
        assert_eq!(running.pid, Some(17));
        assert!(!serde_json::to_string(&running)
            .unwrap()
            .contains("private-path"));
        assert!(running.details(false).contains("S3"));
        for (raw, state) in [
            (WindowsScmState::Stopped, State::Stopped),
            (WindowsScmState::Paused, State::Paused),
            (WindowsScmState::StopPending, State::Transition),
            (WindowsScmState::StartPending, State::Transition),
            (WindowsScmState::Unknown(0), State::Unknown),
        ] {
            let r = snapshot(raw, 17);
            assert_eq!(r.service, state);
            assert_eq!(r.pid, None);
        }
        assert_eq!(
            snapshot(WindowsScmState::Running, 0).service,
            State::Unknown
        );
    }

    #[test]
    fn query_failures_do_not_mean_absence_or_unsupported_sleep() {
        let absent = Report::new(Ok(WindowsServiceObservation::absent()), Some(vec![]));
        let denied = Report::new(
            Err(WindowsServiceObserverError::Win32 {
                operation: "OpenServiceW",
                code: 5,
            }),
            None,
        );
        assert_eq!(absent.service, State::Absent);
        assert_eq!(denied.service, State::Unknown);
        assert_eq!(denied.scm_error, Some(5));
        assert_ne!(denied.title(true), absent.title(true));
        assert!(denied.details(true).contains("нет данных"));
        assert!(absent.details(false).contains("no modes"));
    }
}
