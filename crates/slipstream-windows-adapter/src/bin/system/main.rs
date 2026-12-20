//! Foreground system preview. No persistence, system proxy or DNS edits.
//! Separate internal x64 checks can temporarily own a signed driver.
#[cfg(all(windows, not(test), feature = "media-engine", target_arch = "x86_64"))]
#[path = "../desktop/companion.rs"]
mod companion;
#[cfg(any(windows, test))]
mod datagrams;
#[cfg(all(
    windows,
    target_arch = "x86_64",
    any(feature = "packet-check", feature = "media-engine"),
    not(test)
))]
mod driver;
#[cfg(all(
    windows,
    target_arch = "x86_64",
    any(feature = "packet-check", all(feature = "media-engine", not(test)))
))]
mod driver_stage;
#[cfg(all(feature = "media-engine", target_arch = "x86_64", any(windows, test)))]
#[path = "../desktop/lease.rs"]
mod lease;
#[cfg(any(windows, test))]
mod media_check;
#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
mod media_engine;
#[cfg(any(windows, test))]
mod media_save;
#[cfg(any(windows, test))]
mod media_series;
#[cfg(any(windows, test))]
use media_series::Probe;
#[cfg(all(
    feature = "packet-check",
    any(test, all(windows, target_arch = "x86_64"))
))]
mod packet_check;
#[cfg(any(windows, test))]
mod routes;
#[cfg(all(windows, not(test)))]
mod runtime;
#[cfg(any(windows, test))]
mod stack;
#[cfg(any(windows, test))]
mod tcp_open;
#[cfg(any(windows, test))]
mod tls;
#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
mod tray_gateway;
#[cfg(all(windows, not(test)))]
mod uplink;
#[cfg(any(windows, test))]
mod voice_protocol;
#[cfg(windows)]
mod wintun;

// Reuse the browser's policy, resolver, peer learning, Geph admission and
// record relay. No HTTP listener, browser launch or process management here.
#[cfg(all(windows, not(test)))]
#[allow(dead_code)]
#[path = "../preview/adaptive.rs"]
mod adaptive;
#[cfg(all(windows, not(test)))]
#[allow(dead_code)]
#[path = "../preview/connect.rs"]
mod connect;
#[cfg(all(windows, not(test)))]
#[allow(dead_code)]
#[path = "../preview/dns_tcp.rs"]
mod dns_tcp;
#[cfg(all(windows, not(test)))]
#[allow(dead_code)]
#[path = "../preview/geph.rs"]
mod geph;
#[cfg(windows)]
#[path = "../preview/ip_table.rs"]
mod ip_table;
#[cfg(all(
    windows,
    any(not(test), all(feature = "media-engine", target_arch = "x86_64"))
))]
#[allow(dead_code)]
#[path = "../preview/owner.rs"]
mod owner;
#[cfg(any(windows, test))]
#[allow(dead_code)]
#[path = "../preview/records.rs"]
mod records;
#[cfg(all(windows, not(test)))]
#[allow(dead_code)]
#[path = "../preview/relay.rs"]
mod relay;

#[cfg(all(windows, not(test)))]
const ADDRESS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 1);

#[cfg(any(windows, test))]
fn public_ip(ip: std::net::Ipv4Addr) -> bool {
    slipstream_windows_adapter::packet_egress::is_safe_public_destination(ip.into())
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Check,
    CheckDiscordMedia,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    CompareEngine(media_engine::Trial),
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    EngineOwner,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    EngineLifecycle,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    CheckDiscordIdle,
    CompareDiscordMedia,
    OrderedMedia(&'static [Probe]),
    #[cfg(all(
        feature = "packet-check",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    CheckDiscordPackets(&'static [Probe]),
    #[cfg(all(
        feature = "packet-check",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    CheckDriverConflicts,
    SaveDiscordMedia(media_save::Image),
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    TrialAdaptiveMedia {
        parallel: bool,
        gallery: bool,
    },
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    TrialAdaptiveDesktop(&'static [media_check::Site]),
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    TrialAdaptiveDiscord,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    TrialDiscordSession(OriginTrial),
    TrialDiscordMedia,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    TrialSystemVoice,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    TrialDiscordVoiceStart,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    DesktopSystem(lease::Key),
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    DesktopGephSystem(lease::Key, u32),
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    DesktopDiscordSystem(lease::Key),
    Trial,
    Start,
}

#[cfg(any(windows, test))]
impl Mode {
    // Only explicit system trials can install the bounded general IPv4 routes.
    // Time for the client to reconnect must not consume the whole call test.
    fn system_trial_seconds(&self) -> Option<u64> {
        match self {
            Self::Trial => Some(90),
            #[cfg(all(
                feature = "media-engine",
                any(test, all(windows, target_arch = "x86_64"))
            ))]
            Self::TrialSystemVoice | Self::TrialDiscordVoiceStart => Some(300),
            _ => None,
        }
    }
}

#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum OriginTrial {
    Ordinary,
    Gateway,
    Desktop,
    Foreground,
}

#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
impl Mode {
    #[cfg(target_arch = "x86_64")]
    fn desktop_key(&self) -> Option<lease::Key> {
        match self {
            Self::DesktopSystem(key)
            | Self::DesktopDiscordSystem(key)
            | Self::DesktopGephSystem(key, _) => Some(*key),
            _ => None,
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn voice_start(&self) -> bool {
        matches!(
            self,
            Self::TrialDiscordVoiceStart | Self::DesktopDiscordSystem(_)
        )
    }

    pub(crate) fn discord_session(&self) -> bool {
        matches!(self, Self::TrialDiscordSession(_))
    }

    #[cfg(target_arch = "x86_64")]
    fn tray_media(&self) -> bool {
        matches!(self, Self::DesktopDiscordSystem(_))
    }

    fn origin_trial(&self) -> OriginTrial {
        if let Self::TrialDiscordSession(origins) = self {
            *origins
        } else {
            OriginTrial::Ordinary
        }
    }

    fn desktop_sites(&self) -> Option<&'static [media_check::Site]> {
        use media_check::Site;
        match self {
            Self::TrialAdaptiveDesktop(sites) => Some(sites),
            Self::TrialAdaptiveDiscord | Self::TrialDiscordSession(_) => {
                Some(&[Site::Cdn, Site::Mirror])
            }
            _ => None,
        }
    }
}

#[cfg(any(windows, test))]
struct Options {
    mode: Mode,
    geph: Option<(u16, std::path::PathBuf)>,
}

#[cfg(any(windows, test))]
fn options(mut args: impl Iterator<Item = std::ffi::OsString>) -> std::io::Result<Options> {
    let usage = || {
        std::io::Error::other("Usage: --check | --check-discord-media | --compare-discord-media [--ab | --ba | --both-orders] | --save-discord-media PUBLIC_URL | --trial-discord-media | --trial 90 | --start [--geph-exe ABSOLUTE_PATH --geph-socks-port PORT]")
    };
    let mode = match args.next().as_deref().map(std::ffi::OsStr::to_str) {
        None | Some(Some("--check")) => Mode::Check,
        Some(Some("--check-discord-media")) => Mode::CheckDiscordMedia,
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--check-discord-idle")) => Mode::CheckDiscordIdle,
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--compare-discord-engine")) => {
            Mode::CompareEngine(media_engine::Trial::Original)
        }
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--compare-discord-flight")) => Mode::CompareEngine(media_engine::Trial::Flight),
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--media-engine-owner")) => Mode::EngineOwner,
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--media-engine-lifecycle")) => Mode::EngineLifecycle,
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some(
            flag @ ("--trial-adaptive-media"
            | "--trial-adaptive-parallel"
            | "--trial-adaptive-gallery"),
        )) => Mode::TrialAdaptiveMedia {
            parallel: flag != "--trial-adaptive-media",
            gallery: flag == "--trial-adaptive-gallery",
        },
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--trial-adaptive-desktop")) => {
            Mode::TrialAdaptiveDesktop(&[media_check::Site::Cdn])
        }
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--trial-adaptive-mirror")) => {
            Mode::TrialAdaptiveDesktop(&[media_check::Site::Mirror])
        }
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--trial-adaptive-pair")) => {
            Mode::TrialAdaptiveDesktop(&[media_check::Site::Cdn, media_check::Site::Mirror])
        }
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--trial-adaptive-discord")) => Mode::TrialAdaptiveDiscord,
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--trial-discord-session")) => Mode::TrialDiscordSession(OriginTrial::Ordinary),
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--trial-discord-gateway")) => Mode::TrialDiscordSession(OriginTrial::Gateway),
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--trial-discord-desktop")) => Mode::TrialDiscordSession(OriginTrial::Desktop),
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--start-discord-desktop")) => Mode::TrialDiscordSession(OriginTrial::Foreground),
        Some(Some("--trial-discord-media")) => Mode::TrialDiscordMedia,
        Some(Some("--compare-discord-media")) => {
            match args.next().as_deref().map(std::ffi::OsStr::to_str) {
                None => Mode::CompareDiscordMedia,
                Some(Some("--ab")) => Mode::OrderedMedia(&[Probe::Control, Probe::Relay]),
                Some(Some("--ba")) => Mode::OrderedMedia(&[Probe::Relay, Probe::Control]),
                // Keep one validated peer and route baseline for both pairs.
                Some(Some("--both-orders")) => Mode::OrderedMedia(&[
                    Probe::Control,
                    Probe::Relay,
                    Probe::Relay,
                    Probe::Control,
                ]),
                _ => return Err(usage()),
            }
        }
        #[cfg(all(
            feature = "packet-check",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--check-discord-packets")) => {
            Mode::CheckDiscordPackets(match args.next().as_deref().map(std::ffi::OsStr::to_str) {
                None => &[Probe::Reference],
                Some(Some("--abc")) => &[Probe::Control, Probe::Relay, Probe::Reference],
                Some(Some("--cba")) => &[Probe::Reference, Probe::Relay, Probe::Control],
                _ => return Err(usage()),
            })
        }
        #[cfg(all(
            feature = "packet-check",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--check-driver-conflicts")) => Mode::CheckDriverConflicts,
        Some(Some("--save-discord-media")) => Mode::SaveDiscordMedia(
            args.next()
                .and_then(|v| media_save::Image::parse(v.to_str()?))
                .ok_or_else(usage)?,
        ),
        Some(Some("--trial")) if args.next().as_deref() == Some(std::ffi::OsStr::new("90")) => {
            Mode::Trial
        }
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--trial-system-voice")) => Mode::TrialSystemVoice,
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        Some(Some("--trial-discord-voice-start")) => Mode::TrialDiscordVoiceStart,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        Some(Some(
            flag @ ("--desktop-system" | "--desktop-discord-system" | "--desktop-geph-system"),
        )) => {
            let key = args
                .next()
                .as_deref()
                .and_then(lease::Key::parse)
                .ok_or_else(usage)?;
            if flag == "--desktop-system" {
                Mode::DesktopSystem(key)
            } else if flag == "--desktop-geph-system" {
                let pid = args.next().ok_or_else(usage)?;
                let pid = pid.to_str().ok_or_else(usage)?;
                let id = pid.parse::<u32>().map_err(|_| usage())?;
                if id == 0 || pid != id.to_string() {
                    return Err(usage());
                }
                Mode::DesktopGephSystem(key, id)
            } else {
                Mode::DesktopDiscordSystem(key)
            }
        }
        Some(Some("--start")) => Mode::Start,
        _ => return Err(usage()),
    };
    let mut geph = None;
    if let Some(flag) = args.next() {
        if !matches!(mode, Mode::Check | Mode::Start) || flag != "--geph-exe" {
            return Err(usage());
        }
        let exe = std::path::PathBuf::from(args.next().ok_or_else(usage)?);
        if !exe.is_absolute()
            || args.next().as_deref() != Some(std::ffi::OsStr::new("--geph-socks-port"))
        {
            return Err(usage());
        }
        let port = args
            .next()
            .and_then(|a| a.to_str()?.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or_else(usage)?;
        if args.next().is_some() {
            return Err(usage());
        }
        geph = Some((port, exe));
    }
    Ok(Options { mode, geph })
}

// Label the verified native match separately from emulation. Neither
// the build name nor an RDP session identifies a physical machine.
#[cfg(any(windows, test))]
fn preflight_label(native: bool, arch: &str) -> &'static str {
    match (native, arch) {
        (true, "x86_64") => "Preflight passed. Native x64.",
        (true, "aarch64") => "Preflight passed. Native ARM64.",
        (false, "x86_64") => {
            "Emulated x64 on Windows ARM64. Diagnostics only. Use the ARM64 build for system mode."
        }
        _ => "Unrecognized Windows architecture.",
    }
}

#[test]
fn preflight_distinguishes_native_x64_from_emulation() {
    assert!(preflight_label(true, "x86_64").contains("Native x64"));
    assert!(preflight_label(true, "aarch64").contains("Native ARM64"));
    let emulated = preflight_label(false, "x86_64");
    assert!(emulated.contains("Emulated x64 on Windows ARM64"));
    assert!(!emulated.contains("Preflight passed"));
    assert!(!preflight_label(false, "aarch64").contains("Preflight passed"));
}

#[cfg(test)]
fn check_desktop_launch(flag: &str) {
    let parse = |s: &str| options(s.split_whitespace().map(Into::into));
    let launch = format!("{flag} 1234-0123456789abcdef0123456789abcdef");
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    {
        let desktop = parse(&launch).unwrap();
        let key = desktop.mode.desktop_key().unwrap();
        assert!(desktop.geph.is_none());
        assert!(!desktop.mode.discord_session());
        assert!(desktop.mode.desktop_sites().is_none());
        assert_eq!(
            desktop.mode.tray_media(),
            flag == "--desktop-discord-system"
        );
        assert!(!Mode::TrialDiscordVoiceStart.tray_media());
        assert!(!Mode::Start.tray_media());
        assert!(desktop.mode.system_trial_seconds().is_none());
        assert_eq!(desktop.mode.origin_trial(), Mode::Start.origin_trial());
        if flag == "--desktop-system" {
            assert_eq!(desktop.mode, Mode::DesktopSystem(key));
            assert!(!desktop.mode.voice_start());
        } else {
            assert_eq!(desktop.mode, Mode::DesktopDiscordSystem(key));
            assert!(desktop.mode.voice_start());
        }
    }
    #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
    assert!(parse(&launch).is_err());
    assert!(parse(flag).is_err());
    assert!(parse(&format!("{flag} 1234")).is_err());
    assert!(parse(&format!("{flag} --start")).is_err());
    for extra in [
        "--start",
        "--trial 90",
        "--trial-discord-voice-start",
        "--geph-exe C:\\test.exe --geph-socks-port 8080",
        "--desktop-system 1234-0123456789abcdef0123456789abcdef",
        "--desktop-discord-system 1234-0123456789abcdef0123456789abcdef",
    ] {
        assert!(parse(&format!("{launch} {extra}")).is_err());
        assert!(parse(&format!("{extra} {launch}")).is_err());
    }
}

#[test]
fn desktop_geph_requires_one_lease_and_canonical_child_pid_only() {
    let parse = |s: &str| options(s.split_whitespace().map(Into::into));
    let command = "--desktop-geph-system 1234-0123456789abcdef0123456789abcdef";
    let launch = format!("{command} 9876");
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    {
        let desktop = parse(&launch).unwrap();
        let key = desktop.mode.desktop_key().unwrap();
        assert_eq!(desktop.mode, Mode::DesktopGephSystem(key, 9876));
        assert!(desktop.geph.is_none());
        assert!(!desktop.mode.voice_start() && !desktop.mode.discord_session());
        assert!(desktop.mode.desktop_sites().is_none());
        assert!(desktop.mode.system_trial_seconds().is_none());
    }
    #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
    assert!(parse(&launch).is_err());
    for pid in [
        "",
        "+1",
        "0",
        "0123",
        "-1",
        "4294967296",
        "5 --start",
        "42 9954",
        "1 --geph-exe C:\\geph5-client.exe --geph-socks-port 9954",
    ] {
        assert!(parse(&format!("{command} {pid}")).is_err());
    }
    assert!(parse("--desktop-geph-system 9876").is_err());
    assert!(parse(&launch.replace("-geph-", "-")).is_err());
    assert!(parse(&launch.replace("-geph-", "-discord-")).is_err());
}

#[test]
fn desktop_system_requires_a_lease_and_never_arms_discord() {
    check_desktop_launch("--desktop-system");
}

#[test]
fn desktop_discord_requires_a_single_controller_lease_and_no_other_options() {
    check_desktop_launch("--desktop-discord-system");
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    {
        assert!(Mode::TrialDiscordVoiceStart.voice_start());
        assert!(Mode::TrialDiscordVoiceStart.desktop_key().is_none());
        assert!(!Mode::Start.voice_start());
        assert!(Mode::Start.desktop_key().is_none());
        assert!(!Mode::TrialSystemVoice.voice_start());
    }
}

#[cfg(test)]
#[test]
fn no_implicit_activation_or_unbounded_trial() {
    let parse = |s: &str| options(s.split_whitespace().map(Into::into));
    assert_eq!(parse("").unwrap().mode, Mode::Check);
    assert_eq!(parse("--check").unwrap().mode, Mode::Check);
    assert_eq!(
        parse("--check-discord-media").unwrap().mode,
        Mode::CheckDiscordMedia
    );
    let comparison = parse("--compare-discord-media").unwrap();
    assert_eq!(comparison.mode, Mode::CompareDiscordMedia);
    assert!(comparison.geph.is_none());
    assert_eq!(
        parse("--compare-discord-media --ab").unwrap().mode,
        Mode::OrderedMedia(&[Probe::Control, Probe::Relay])
    );
    assert_eq!(
        parse("--compare-discord-media --ba").unwrap().mode,
        Mode::OrderedMedia(&[Probe::Relay, Probe::Control])
    );
    let both = parse("--compare-discord-media --both-orders").unwrap();
    assert!(both.geph.is_none());
    assert_eq!(
        both.mode,
        Mode::OrderedMedia(&[Probe::Control, Probe::Relay, Probe::Relay, Probe::Control])
    );
    #[cfg(feature = "packet-check")]
    {
        assert_eq!(
            parse("--check-discord-packets").unwrap().mode,
            Mode::CheckDiscordPackets(&[Probe::Reference])
        );
        assert_eq!(
            parse("--check-discord-packets --abc").unwrap().mode,
            Mode::CheckDiscordPackets(&[Probe::Control, Probe::Relay, Probe::Reference])
        );
        assert_eq!(
            parse("--check-discord-packets --cba").unwrap().mode,
            Mode::CheckDiscordPackets(&[Probe::Reference, Probe::Relay, Probe::Control])
        );
        let inspection = parse("--check-driver-conflicts").unwrap();
        assert_eq!(inspection.mode, Mode::CheckDriverConflicts);
        assert!(inspection.geph.is_none());
    }
    #[cfg(not(feature = "packet-check"))]
    {
        assert!(parse("--check-discord-packets").is_err());
        assert!(parse("--check-discord-packets --abc").is_err());
        assert!(parse("--check-discord-packets --cba").is_err());
        assert!(parse("--check-driver-conflicts").is_err());
    }
    let trial = parse("--trial 90").unwrap();
    assert_eq!(trial.mode, Mode::Trial);
    assert_eq!(trial.mode.system_trial_seconds(), Some(90));
    assert_eq!(Mode::Start.system_trial_seconds(), None);
    assert_eq!(Mode::TrialDiscordMedia.system_trial_seconds(), None);
    #[cfg(feature = "media-engine")]
    {
        let voice = parse("--trial-system-voice").unwrap();
        assert_eq!(voice.mode.system_trial_seconds(), Some(300));
        assert!(voice.mode.desktop_sites().is_none());
        assert!(!voice.mode.discord_session());
        assert!(voice.geph.is_none());
        let start = parse("--trial-discord-voice-start").unwrap();
        assert_eq!(start.mode, Mode::TrialDiscordVoiceStart);
        assert_ne!(voice.mode, start.mode);
        assert_eq!(start.mode.system_trial_seconds(), Some(300));
        assert!(start.mode.desktop_sites().is_none() && start.geph.is_none());
    }
    #[cfg(not(feature = "media-engine"))]
    {
        assert!(parse("--trial-discord-voice-start").is_err());
    }
    #[cfg(not(feature = "media-engine"))]
    assert!(parse("--trial-system-voice").is_err());
    assert!(parse("--trial-system-voice 600").is_err());
    assert!(parse("--trial-discord-voice-start 600").is_err());
    assert!(parse("--trial-discord-voice-start --geph-exe /local --geph-socks-port 8080").is_err());
    assert!(parse("--trial-system-voice --geph-exe /local --geph-socks-port 8080").is_err());
    assert!(trial.geph.is_none());
    for flag in [
        "--compare-discord-engine",
        "--compare-discord-flight",
        "--trial-adaptive-media",
        "--trial-adaptive-parallel",
        "--trial-adaptive-gallery",
        "--trial-adaptive-desktop",
        "--trial-adaptive-mirror",
        "--trial-adaptive-pair",
        "--trial-adaptive-discord",
        "--trial-discord-session",
        "--trial-discord-gateway",
        "--trial-discord-desktop",
        "--start-discord-desktop",
        "--check-discord-idle",
        "--media-engine-owner",
        "--media-engine-lifecycle",
    ] {
        assert_eq!(parse(flag).is_ok(), cfg!(feature = "media-engine"));
        for extra in [
            "--start",
            "--geph-exe C:\\test.exe --geph-socks-port 8080",
            "https://example.com/",
            "--check",
        ] {
            assert!(parse(&format!("{flag} {extra}")).is_err());
        }
    }
    #[cfg(feature = "media-engine")]
    {
        let mode = parse("--trial-adaptive-discord").unwrap().mode;
        assert_eq!(mode, Mode::TrialAdaptiveDiscord);
        let idle = parse("--check-discord-idle").unwrap();
        assert_eq!(idle.mode, Mode::CheckDiscordIdle);
        assert!(idle.geph.is_none() && idle.mode.desktop_sites().is_none());
        assert!(!idle.mode.discord_session());
        let session = parse("--trial-discord-session").unwrap();
        assert_eq!(
            session.mode,
            Mode::TrialDiscordSession(OriginTrial::Ordinary)
        );
        assert!(session.geph.is_none());
        assert_eq!(session.mode.desktop_sites(), mode.desktop_sites());
        assert!(session.mode.discord_session());
        let gateway = parse("--trial-discord-gateway").unwrap();
        assert_eq!(gateway.mode.origin_trial(), OriginTrial::Gateway);
        let desktop = parse("--trial-discord-desktop").unwrap();
        assert_eq!(desktop.mode.origin_trial(), OriginTrial::Desktop);
        let foreground = parse("--start-discord-desktop").unwrap();
        assert_eq!(foreground.mode.origin_trial(), OriginTrial::Foreground);
        assert!(foreground.geph.is_none() && foreground.mode.discord_session());
        assert_eq!(
            foreground.mode.desktop_sites(),
            desktop.mode.desktop_sites()
        );
        assert!(parse("--start-discord-desktop --trial-discord-desktop").is_err());
        assert!(desktop.geph.is_none() && desktop.mode.discord_session());
        assert_eq!(desktop.mode.desktop_sites(), session.mode.desktop_sites());
        assert_eq!(Mode::Start.origin_trial(), OriginTrial::Ordinary);
        assert_eq!(mode.origin_trial(), OriginTrial::Ordinary);
        assert!(gateway.geph.is_none());
        assert!(gateway.mode.discord_session());
        assert_ne!(gateway.mode, session.mode);
        assert_eq!(gateway.mode.desktop_sites(), session.mode.desktop_sites());
        assert!(!mode.discord_session());
        let pair = parse("--trial-adaptive-pair").unwrap().mode;
        assert_ne!(mode, pair);
        assert!(!pair.discord_session());
        assert_eq!(mode.desktop_sites(), pair.desktop_sites());
        assert_eq!(
            mode.desktop_sites().unwrap(),
            &[media_check::Site::Cdn, media_check::Site::Mirror]
        );
        for regular in [
            Mode::Trial,
            Mode::Start,
            Mode::TrialDiscordMedia,
            Mode::Check,
        ] {
            assert!(regular.desktop_sites().is_none());
            assert!(!regular.discord_session());
        }
    }
    let media = parse("--trial-discord-media").unwrap();
    assert_eq!(media.mode, Mode::TrialDiscordMedia);
    assert!(media.geph.is_none());
    assert_eq!(parse("--start").unwrap().mode, Mode::Start);
    for args in [
        "--trial",
        "--trial 0",
        "--trial 900",
        "--trial 90 --start",
        "--trial-discord-session 90",
        "--trial-discord-gateway 90",
        "--trial-discord-gateway --trial-discord-gateway",
        "--trial-discord-gateway --trial-discord-session",
        "--trial-discord-session --trial-discord-gateway",
        "--trial-discord-gateway --trial-adaptive-discord",
        "--trial-adaptive-discord --trial-discord-gateway",
        "--start --trial-discord-gateway",
        "--check --trial-discord-gateway",
        "--trial-discord-session --trial-adaptive-discord",
        "--trial-adaptive-discord --trial-discord-session",
        "--start --trial-discord-session",
        "--trial-discord-media --start",
        "--trial-discord-media 90",
        "--trial-discord-media https://example.com/",
        "--trial-discord-media --geph-exe C:\\test.exe --geph-socks-port 8080",
        "--check --trial-discord-media",
        "--start --trial 90",
        "--check --start",
        "--check-driver-conflicts --start",
        "--check-driver-conflicts --check-discord-packets",
        "--compare-discord-media --abc",
        "--compare-discord-media --ab --ba",
        "--compare-discord-media --both-orders --ab",
        "--compare-discord-media --both-orders --start",
        "--compare-discord-media --both-orders --geph-exe ABS --geph-socks-port 8080",
        "--check-discord-packets --both-orders",
        "--compare-discord-media --ab --start",
        "--compare-discord-media --ba --geph-exe ABS --geph-socks-port 8080",
        "--check-discord-packets --ab",
        "--check-discord-packets --abc --cba",
        "--check-discord-packets --cba --start",
        "--check-discord-packets --abc 1.1.1.1",
        "--check-discord-packets --abc --geph-exe ABS --geph-socks-port 8080",
        "--check-driver-conflicts --geph-exe C:\\test.exe --geph-socks-port 8080",
        "--check-discord-packets --start",
        "--check-discord-packets --trial 90",
        "--check-discord-packets https://example.com/",
        "--check-discord-packets --geph-exe C:\\test.exe --geph-socks-port 8080",
        "--save-discord-media",
        "--save-discord-media https://cdn.discordapp.com/stickers/1.png --start",
        "--save-discord-media https://cdn.discordapp.com/stickers/1.png --geph-exe C:\\test.exe --geph-socks-port 8080",
        "--check-discord-media --start",
        "--check-discord-media https://example.com/",
        "--check-discord-media --geph-exe C:\\test.exe --geph-socks-port 8080",
        "--compare-discord-media --start",
        "--compare-discord-media --trial 90",
        "--compare-discord-media https://example.com/",
        "--compare-discord-media --geph-exe C:\\test.exe --geph-socks-port 8080",
        "--start --geph-exe relative --geph-socks-port 8080",
    ] {
        assert!(parse(args).is_err());
    }
}

// A signalled process handle can precede release of the image file.
// Retry only deletion of an owned file, never activation or a transfer.
#[cfg(any(
    all(test, feature = "packet-check"),
    all(
        windows,
        target_arch = "x86_64",
        any(feature = "packet-check", all(not(test), feature = "media-engine"))
    )
))]
fn release_image(mut remove: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    for delay in [20, 50, 100, 200, 400, 800] {
        match remove() {
            Err(error) if matches!(error.raw_os_error(), Some(5 | 32)) => {
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
            other => return other,
        }
    }
    remove()
}

fn main() -> std::io::Result<()> {
    #[cfg(all(windows, not(test)))]
    return runtime::run(options(std::env::args_os().skip(1))?);
    #[cfg(any(not(windows), test))]
    Err(std::io::Error::other("Requires native 64-bit Windows."))
}
