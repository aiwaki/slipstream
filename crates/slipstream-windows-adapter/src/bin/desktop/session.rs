//! The launch deadline only applies while waiting for the two specific
//! child processes to attach. Never start a second client on failure.
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Phase {
    WaitingForRoutes,
    WaitingForDiscord,
    Attached,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    Wait,
    Launch,
    Attached,
    Stop,
    Failed(&'static str),
}

impl Phase {
    pub(super) fn step(
        self,
        age: Duration,
        cancelled: bool,
        owner_alive: bool,
        client_alive: bool,
        marker: bool,
    ) -> Step {
        use Phase::*;
        // Either helper can observe a normal Discord exit first. The
        // controller always checks both exit codes after the stop signal.
        if cancelled || (self == Attached && !owner_alive) {
            return Step::Stop;
        }
        if self != WaitingForRoutes && !client_alive {
            return if self == Attached {
                Step::Stop
            } else {
                Step::Failed("Discord закрылся до подключения. Проверь установку Discord и запусти его снова через Slipstream.")
            };
        }
        if !owner_alive {
            return Step::Failed("Системный режим завершился. Проверь подключение, состояние Discord и наличие другого сетевого режима.");
        }
        match self {
            WaitingForRoutes if age >= Duration::from_secs(60) => {
                Step::Failed("Slipstream не успел подготовить сеть. Discord не запущен.")
            }
            WaitingForRoutes if marker => Step::Launch,
            WaitingForDiscord if age >= Duration::from_secs(90) => {
                Step::Failed("Не удалось подтвердить запуск Discord за 90 секунд.")
            }
            WaitingForDiscord if marker => Step::Attached,
            _ => Step::Wait,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Phase::*;
    use Step::*;
    const ZERO: Duration = Duration::ZERO;
    #[test]
    fn stop_and_death_win_over_readiness() {
        for phase in [WaitingForRoutes, WaitingForDiscord, Phase::Attached] {
            assert_eq!(phase.step(ZERO, true, true, true, true), Stop);
            let result = phase.step(ZERO, false, false, true, true);
            if phase == Phase::Attached {
                assert_eq!(result, Stop);
            } else {
                assert!(matches!(result, Failed(_)));
            }
        }
        assert!(matches!(
            WaitingForDiscord.step(ZERO, false, true, false, true),
            Failed(_)
        ));
        assert_eq!(Phase::Attached.step(ZERO, false, true, false, true), Stop);
    }
    #[test]
    fn ready_only_launches_once_and_a_long_call_is_not_a_trial() {
        assert_eq!(WaitingForRoutes.step(ZERO, false, true, false, false), Wait);
        assert_eq!(
            WaitingForRoutes.step(ZERO, false, true, false, true),
            Launch
        );
        assert_eq!(WaitingForDiscord.step(ZERO, false, true, true, false), Wait);
        assert_eq!(
            WaitingForDiscord.step(ZERO, false, true, true, true),
            Step::Attached
        );
        for seconds in [1, 299, 300, 301, 86_400] {
            assert_eq!(
                Phase::Attached.step(Duration::from_secs(seconds), false, true, true, true),
                Wait
            );
        }
    }
    #[test]
    fn a_late_marker_does_not_extend_startup() {
        for (phase, seconds) in [(WaitingForRoutes, 60), (WaitingForDiscord, 90)] {
            assert!(matches!(
                phase.step(Duration::from_secs(seconds), false, true, true, true),
                Failed(_)
            ));
        }
    }
}
