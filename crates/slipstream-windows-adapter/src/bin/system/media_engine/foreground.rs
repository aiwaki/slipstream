//! Lifetime only. Neither a process name nor a parent PID grants media access.
use super::continuity::SESSION_WINDOW;
use std::io;
use std::time::Instant;

pub(crate) enum Client<T> {
    Waiting(Instant),
    Attached(T),
}

impl<T> Client<T> {
    pub(crate) fn waiting(announced: Instant) -> Self {
        Self::Waiting(announced + SESSION_WINDOW)
    }

    // Only the first pair can own the lifetime. Never adopt a replacement
    // after either side of the original launch has gone away.
    pub(crate) fn running(
        &mut self,
        now: Instant,
        find: impl FnOnce() -> io::Result<Option<T>>,
        alive: impl FnOnce(&T) -> io::Result<bool>,
    ) -> io::Result<bool> {
        if let Self::Waiting(deadline) = self {
            if now >= *deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "No paired Discord launch within 90 s. Start again with Open-Discord.cmd.",
                ));
            }
            let Some(pair) = find()? else {
                return Ok(true);
            };
            *self = Self::Attached(pair);
        }
        match self {
            Self::Attached(pair) => alive(pair),
            Self::Waiting(_) => unreachable!(),
        }
    }
}

#[cfg(not(test))]
pub(crate) use super::owner::{discord_pair, pair_alive};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn foreground_wait_is_bounded_even_if_the_client_never_starts() {
        let start = Instant::now();
        let mut session = Client::<u32>::waiting(start);
        let edge = start + SESSION_WINDOW;
        assert!(session
            .running(edge - Duration::from_millis(1), || Ok(None), |_| panic!())
            .unwrap());
        assert_eq!(
            session
                .running(edge, || panic!(), |_| panic!())
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(Client::<u32>::waiting(start)
            .running(start, || Err(io::Error::other("snapshot")), |_| panic!())
            .is_err());
    }

    #[test]
    fn foreground_ends_with_the_exact_launch_after_the_diagnostic_window() {
        let start = Instant::now();
        let mut session = Client::waiting(start);
        assert!(session
            .running(start, || Ok(Some((1, 2))), |_| Ok(true))
            .unwrap());
        let later = start + SESSION_WINDOW * 100;
        assert!(session
            .running(later, || panic!(), |pair| Ok(*pair == (1, 2)))
            .unwrap());
        assert!(!session.running(later, || panic!(), |_| Ok(false)).unwrap());
        assert!(session
            .running(later, || panic!(), |_| Err(io::Error::other("poll")))
            .is_err());
    }
}
