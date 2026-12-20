//! Only startup has a deadline. An independent IPv4 session must never
//! launch or wait for a Discord client.
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Mode {
    System,
    Geph,
    Discord,
}

impl Mode {
    pub(super) fn argument(self) -> &'static str {
        match self {
            Self::System => "--desktop-system",
            Self::Geph => "--desktop-geph-system",
            Self::Discord => "--desktop-discord-system",
        }
    }

    pub(super) fn ready_marker(self) -> &'static str {
        match self {
            Self::System | Self::Geph => "SystemReady",
            Self::Discord => "VoiceReady",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Phase {
    WaitingForRoutes(Mode),
    WaitingForDiscord,
    Attached(Mode),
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
        if cancelled || (matches!(self, Attached(_)) && !owner_alive) {
            return Step::Stop;
        }
        if !owner_alive {
            return Step::Failed("Системный режим завершился. Проверь подключение и наличие другого сетевого режима.");
        }
        match self {
            WaitingForRoutes(_) if age >= Duration::from_secs(60) => {
                Step::Failed("Slipstream не успел подготовить сеть за 60 секунд.")
            }
            WaitingForRoutes(Mode::System | Mode::Geph) if marker => Step::Attached,
            WaitingForRoutes(Mode::Discord) if marker => Step::Launch,
            WaitingForDiscord if !client_alive => Step::Failed("Не удалось подтвердить запуск Discord. Если он уже открыт, выйди через трей и запусти его снова через Slipstream."),
            WaitingForDiscord if age >= Duration::from_secs(90) => {
                Step::Failed("Не удалось подтвердить запуск Discord за 90 секунд.")
            }
            WaitingForDiscord if marker => Step::Attached,
            Attached(Mode::Discord) if !client_alive => Step::Stop,
            _ => Step::Wait,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Phase::*;
    use Step::{Failed, Launch, Stop, Wait};
    const ZERO: Duration = Duration::ZERO;
    #[test]
    fn stop_and_death_win_over_readiness() {
        for phase in [
            WaitingForRoutes(Mode::System),
            WaitingForRoutes(Mode::Geph),
            Attached(Mode::Geph),
            WaitingForRoutes(Mode::Discord),
            WaitingForDiscord,
            Attached(Mode::Discord),
            Attached(Mode::System),
        ] {
            assert_eq!(phase.step(ZERO, true, true, true, true), Stop);
            let result = phase.step(ZERO, false, false, true, true);
            if matches!(phase, Attached(_)) {
                assert_eq!(result, Stop);
            } else {
                assert!(matches!(result, Failed(_)));
            }
        }
        assert!(matches!(
            WaitingForDiscord.step(ZERO, false, true, false, true),
            Failed(_)
        ));
        assert_eq!(
            Attached(Mode::Discord).step(ZERO, false, true, false, true),
            Stop
        );
    }
    #[test]
    fn desktop_geph_waits_for_system_routes_and_never_starts_discord() {
        let mode = Mode::Geph;
        assert_eq!(mode.argument(), "--desktop-geph-system");
        assert_eq!(mode.ready_marker(), "SystemReady");
        let wait = WaitingForRoutes(mode);
        assert_eq!(wait.step(ZERO, false, true, false, false), Wait);
        assert_eq!(wait.step(ZERO, false, true, false, true), Step::Attached);
        assert!(matches!(
            wait.step(Duration::from_secs(60), false, true, false, true),
            Failed(_)
        ));
        assert_eq!(
            Attached(mode).step(Duration::from_secs(3600), false, true, false, true),
            Wait
        );
    }

    #[test]
    fn desktop_system_stays_active_without_a_discord_child() {
        let mode = Mode::System;
        assert_eq!(mode.argument(), "--desktop-system");
        assert_eq!(mode.ready_marker(), "SystemReady");
        assert_eq!(
            WaitingForRoutes(mode).step(ZERO, false, true, false, false),
            Wait
        );
        assert_eq!(
            WaitingForRoutes(mode).step(ZERO, false, true, false, true),
            Step::Attached
        );
        assert_eq!(
            Attached(mode).step(Duration::from_secs(86_400), false, true, false, false),
            Wait
        );
        assert_eq!(Attached(mode).step(ZERO, false, false, false, false), Stop);
    }
    #[test]
    fn ready_only_launches_once_and_a_long_call_is_not_a_trial() {
        assert_eq!(Mode::Discord.argument(), "--desktop-discord-system");
        assert_eq!(Mode::Discord.ready_marker(), "VoiceReady");
        assert_eq!(
            WaitingForRoutes(Mode::Discord).step(ZERO, false, true, false, false),
            Wait
        );
        assert_eq!(
            WaitingForRoutes(Mode::Discord).step(ZERO, false, true, false, true),
            Launch
        );
        assert_eq!(WaitingForDiscord.step(ZERO, false, true, true, false), Wait);
        assert_eq!(
            WaitingForDiscord.step(ZERO, false, true, true, true),
            Step::Attached
        );
        for seconds in [1, 299, 300, 301, 86_400] {
            assert_eq!(
                Attached(Mode::Discord).step(Duration::from_secs(seconds), false, true, true, true),
                Wait
            );
        }
    }
    #[test]
    fn a_late_marker_does_not_extend_startup() {
        for (phase, seconds) in [
            (WaitingForRoutes(Mode::Discord), 60),
            (WaitingForRoutes(Mode::System), 60),
            (WaitingForDiscord, 90),
        ] {
            assert!(matches!(
                phase.step(Duration::from_secs(seconds), false, true, true, true),
                Failed(_)
            ));
        }
    }
}
