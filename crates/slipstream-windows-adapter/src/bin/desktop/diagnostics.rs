//! Read-only view for one live, attached Discord helper. Progress flags
//! describe observations, never readiness, route authority or call quality.
use std::io;

const UNAVAILABLE: &str = "данные недоступны";
type ReadMarker<'a> = dyn FnMut(&str) -> io::Result<bool> + 'a;

fn gateway(read: &mut ReadMarker<'_>) -> io::Result<(Option<&'static str>, String)> {
    const OPEN_ERROR: &str = "не удалось открыть или проверить TCP-соединение";
    // Later connections can finish first. Only the dedicated result
    // describes the original attempt, even if no relay started.
    let mut first = None;
    for (marker, message) in [
        ("GatewayFirstPaired", "клиент и адрес подтверждены"),
        (
            "GatewayFirstPairedOuter",
            "клиент и адрес подтверждены, видно внешнее имя",
        ),
        ("GatewayFirstUnverified", "имя не подтверждено"),
        ("GatewayFirstUnbound", "владелец сокета не подтверждён"),
        ("GatewayFirstDnsMiss", "адрес не подтверждён через DNS"),
        (
            "GatewayFirstBothMiss",
            "владелец сокета и адрес из DNS не подтверждены",
        ),
        ("GatewayFirstOpenError", OPEN_ERROR),
        ("GatewayFirstCancelled", "попытка отменена"),
        (
            "GatewayFirstControllerError",
            "не удалось проверить процесс трея",
        ),
    ] {
        if read(marker)? && first.replace(message).is_some() {
            return Ok((None, UNAVAILABLE.into()));
        }
    }
    let paired = read("GatewayPaired")?;
    let opened = read("GatewayOpen")?;
    let changed = read("GatewayChanged")?;
    let failed = read("GatewayFastFailure")?;
    let mut notes = Vec::new();
    for (marker, message) in [
        ("GatewayOpenError", OPEN_ERROR),
        ("GatewayUnverified", "не удалось проверить имя"),
        ("GatewayUnbound", "не подтверждён владелец сокета"),
        ("GatewayDnsMiss", "адрес не подтверждён через DNS"),
        ("GatewayPartialEof", "обрыв внутри записи TLS"),
        ("GatewayEmptyEof", "соединение закрыто без ответа"),
        ("GatewayAckStall", "задержка подтверждения TCP"),
        ("GatewayGap", "неполная запись TLS"),
        ("GatewayTimeout", "тайм-аут"),
        ("GatewayDelivery", "ошибка доставки в Discord"),
    ] {
        if read(marker)? {
            notes.push(message);
        }
    }
    let upload = read("GatewayUpload")?;
    let before = notes.len();
    for (marker, message) in [
        ("GatewayInputError", "ошибка чтения из Discord"),
        ("GatewayWriteError", "ошибка записи на сервер"),
        ("GatewayShutdownError", "ошибка завершения записи после FIN"),
    ] {
        if read(marker)? {
            notes.push(message);
        }
    }
    if upload && notes.len() == before {
        notes.push("ошибка передачи от Discord");
    }
    if read("GatewayReset")? {
        notes.push("сброс соединения");
    } else if read("GatewayRead")? {
        notes.push("ошибка чтения ответа");
    }
    if read("GatewayMarkerError")? || (changed || failed) && !paired {
        return Ok((None, UNAVAILABLE.into()));
    }
    let mut text = if paired {
        "клиент и адрес подтверждены"
    } else if opened {
        "было TCP-соединение, привязка к Discord пока не подтверждена"
    } else if first.is_some() || !notes.is_empty() {
        "начало передачи пока не подтверждено"
    } else {
        "пока нет данных о подключении"
    }
    .to_owned();
    if failed {
        text.push_str("\nБыл сбой при запуске.");
    }
    if changed {
        text.push_str("\nПри повторном подключении применена другая стратегия.");
    } else if failed {
        text.push_str(" Смена стратегии пока не зафиксирована.");
    }
    if !notes.is_empty() {
        text.push_str("\nЗа время попыток");
        for line in notes.chunks(2) {
            text.push_str("\n• ");
            text.push_str(&line.join(", "));
        }
    }
    Ok((first, text))
}

fn media(read: &mut ReadMarker<'_>) -> io::Result<String> {
    let mut hosts = Vec::new();
    for (host, name) in [("Cdn", "CDN"), ("Mirror", "зеркало")] {
        let mut routes = Vec::new();
        for route in ["Relay", "Flight", "Original"] {
            if read(&format!("{host}{route}"))? {
                routes.push(route);
            }
        }
        if !routes.is_empty() {
            hosts.push(format!("{name} ({})", routes.join(", ")));
        }
    }
    if read("MediaMarkerError")? {
        return Ok(UNAVAILABLE.into());
    }
    Ok(if hosts.is_empty() {
        "передача данных пока не зафиксирована".into()
    } else {
        format!("получены данные · {}", hosts.join(", "))
    })
}

const DISCOVERY: &[(&str, &str)] = &[
    ("UdpIdle", "нет данных"),
    (
        "UdpPrepared",
        "сокеты проверены, отправка ещё не подтверждена",
    ),
    ("UdpWaiting", "запрос отправлен, ждём ответ"),
    ("UdpExchanged", "ответ принят и поставлен в очередь"),
    ("UdpExpired", "за 30 с ответ не подтверждён"),
    ("UdpUnknown", "результат обмена неизвестен"),
];

const FLOW: &[(&str, &str)] = &[
    ("UdpFlowIdle", "нет данных"),
    ("UdpFlowQuiet", "отправки и приёма не видно"),
    ("UdpFlowSent", "только отправка"),
    ("UdpFlowQueued", "только приём в очередь"),
    (
        "UdpFlowDuplex",
        "отправка и приём в очередь на одном сокете",
    ),
    (
        "UdpFlowSplit",
        "отправка и приём в очередь на разных сокетах",
    ),
];

type State = (&'static str, &'static str);

fn recent_state(
    read: &mut ReadMarker<'_>,
    states: &[State],
    fault: &str,
) -> io::Result<Option<State>> {
    // Discovery and subsequent traffic have independent lifetimes. Require
    // exactly one stable state per group, even during marker replacement.
    let mut sample = || -> io::Result<Option<State>> {
        let mut seen = None;
        for &state in states {
            if read(state.0)? && seen.replace(state).is_some() {
                return Ok(None);
            }
        }
        Ok(if read(fault)? { None } else { seen })
    };
    let first = sample()?;
    Ok(match (first, sample()?) {
        (Some(a), Some(b)) if a == b => Some(a),
        _ => None,
    })
}

pub(super) fn describe(mut marker: impl FnMut(&str) -> io::Result<bool>) -> String {
    let (first, gateway) = gateway(&mut marker).unwrap_or_else(|_| (None, UNAVAILABLE.into()));
    let first = first.map_or_else(String::new, |result| {
        format!("Первое соединение Gateway · {result}\n")
    });
    let media = media(&mut marker).unwrap_or_else(|_| UNAVAILABLE.into());
    let discovery = recent_state(&mut marker, DISCOVERY, "UdpMarkerError")
        .ok()
        .flatten();
    let activity = recent_state(&mut marker, FLOW, "UdpFlowMarkerError")
        .ok()
        .flatten();
    let voice = discovery.map_or(UNAVAILABLE, |state| state.1);
    // The helper publishes two markers separately. A new, unconfirmed
    // pair cannot own the previous socket's activity. Idle after 40 s can.
    let flow = match (discovery, activity) {
        (_, Some(("UdpFlowIdle", text))) => text,
        (None | Some(("UdpIdle" | "UdpExchanged", _)), Some((_, text))) => text,
        _ => UNAVAILABLE,
    };
    format!(
        "{first}Gateway за сеанс · {gateway}\nМедиа за сеанс · {media}\n\
         Голос, последняя проверенная пара UDP за 40 с · {voice}\n\
         UDP после проверки, последние 10 с · {flow}\n\
         Вход, полную загрузку файлов и звук проверь в Discord."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(flags: &[&str]) -> String {
        describe(|name| Ok(flags.contains(&name)))
    }

    #[test]
    fn first_gateway_result_survives_opposite_session_outcomes() {
        for (marker, detail) in [
            ("GatewayFirstPaired", "клиент и адрес подтверждены"),
            ("GatewayFirstPairedOuter", "внешнее имя"),
            ("GatewayFirstUnverified", "имя не подтверждено"),
            ("GatewayFirstUnbound", "владелец сокета не подтверждён"),
            ("GatewayFirstDnsMiss", "через DNS"),
            ("GatewayFirstBothMiss", "владелец сокета и адрес из DNS"),
            ("GatewayFirstOpenError", "TCP-соединение"),
            ("GatewayFirstCancelled", "попытка отменена"),
            ("GatewayFirstControllerError", "проверить процесс трея"),
        ] {
            let text = snapshot(&[marker, "GatewayPaired", "GatewayDnsMiss", "GatewayChanged"]);
            let line = text.lines().next().unwrap();
            assert!(line.starts_with("Первое соединение Gateway") && line.contains(detail));
            assert!(text.contains("Gateway за сеанс · клиент и адрес подтверждены"));
            assert!(text.contains("применена другая стратегия"));
        }
        assert!(snapshot(&["GatewayPaired"]).starts_with("Gateway за сеанс"));
        let failed = snapshot(&["GatewayFirstOpenError"]);
        assert!(failed.contains("не удалось открыть или проверить TCP-соединение"));
        assert!(!failed.contains("пока нет данных о подключении"));
    }

    #[test]
    fn first_gateway_result_is_withheld_on_conflict_or_marker_failure() {
        for marker in ["GatewayFirstPaired", "GatewayMarkerError"] {
            let text = snapshot(&["GatewayFirstDnsMiss", marker, "GatewayPaired", "CdnFlight"]);
            assert!(!text.contains("Первое соединение"));
            assert!(text.starts_with("Gateway за сеанс · данные недоступны"));
            assert!(text.contains("CDN (Flight)"));
        }
    }

    #[test]
    fn gateway_upload_reports_only_observed_error_stages() {
        let legacy = snapshot(&["GatewayUpload"]);
        assert!(legacy.contains("ошибка передачи от Discord"));
        assert!(!legacy.contains("на сервер"));
        let input = snapshot(&["GatewayUpload", "GatewayInputError"]);
        assert!(input.contains("ошибка чтения из Discord"));
        assert!(!input.contains("на сервер"));
        let all = snapshot(&[
            "GatewayUpload",
            "GatewayInputError",
            "GatewayWriteError",
            "GatewayShutdownError",
        ]);
        assert!(all.contains("ошибка чтения из Discord"));
        assert!(all.contains("ошибка записи на сервер"));
        assert!(all.contains("после FIN"));
        assert!(!all.contains("ошибка передачи от Discord"));
    }

    #[test]
    fn attachment_and_tcp_open_are_not_paired_login() {
        let empty = snapshot(&["UdpIdle"]);
        assert!(empty.contains("пока нет данных о подключении"));
        assert!(empty.contains("за 40 с · нет данных"));
        let pending = snapshot(&[
            "GatewayOpen",
            "GatewayUnbound",
            "GatewayDnsMiss",
            "UdpWaiting",
        ]);
        assert!(pending.contains("привязка к Discord пока не подтверждена"));
        assert!(pending.contains("владелец сокета"));
        assert!(pending.contains("DNS"));
        assert!(pending.contains("ждём ответ"));
        assert!(!pending.contains("ответ принят"));
    }

    #[test]
    fn gateway_later_open_error_is_visible_alongside_first_admission() {
        let text = snapshot(&["GatewayFirstPaired", "GatewayPaired", "GatewayOpenError"]);
        assert!(text.starts_with("Первое соединение Gateway · клиент и адрес подтверждены"));
        assert!(text.contains("не удалось открыть или проверить TCP-соединение"));
        assert!(!text.contains("Был сбой при запуске"));
        let pending = snapshot(&["GatewayOpenError"]);
        assert!(!pending.contains("Первое соединение"));
        assert!(!pending.contains("пока нет данных"));
        assert!(pending.contains("не удалось открыть или проверить TCP-соединение"));
    }

    #[test]
    fn distinguishes_retry_from_verified_change_and_preserves_prior_failures() {
        let mut flags = vec!["GatewayPaired", "GatewayReset", "GatewayFastFailure"];
        assert!(snapshot(&flags).contains("Смена стратегии пока не зафиксирована"));
        flags.extend([
            "GatewayChanged",
            "GatewayUnbound",
            "CdnFlight",
            "MirrorRelay",
            "UdpExchanged",
        ]);
        let text = snapshot(&flags);
        for item in [
            "клиент и адрес подтверждены",
            "применена другая стратегия",
            "Был сбой при запуске",
            "сброс соединения",
            "владелец сокета",
            "CDN (Flight)",
            "зеркало (Relay)",
            "ответ принят",
            "проверь в Discord",
        ] {
            assert!(text.contains(item), "{item}");
        }
    }

    #[test]
    fn a_verified_socket_can_still_close_without_a_response() {
        let text = snapshot(&[
            "GatewayOpen",
            "GatewayPaired",
            "GatewayEmptyEof",
            "GatewayRead",
        ]);
        assert!(text.contains("соединение закрыто без ответа"));
        assert!(text.contains("ошибка чтения ответа"));
        assert!(!text.contains("применена другая стратегия"));

        let changed = snapshot(&["GatewayPaired", "GatewayEmptyEof", "GatewayChanged"]);
        assert!(changed.contains("соединение закрыто без ответа"));
        assert!(changed.contains("применена другая стратегия"));
        assert!(!changed.contains("Был сбой при запуске"));
    }

    #[test]
    fn faults_are_local_to_each_section_and_never_report_success() {
        for flags in [
            vec!["GatewayChanged", "CdnFlight", "MediaMarkerError"],
            vec![
                "GatewayPaired",
                "GatewayMarkerError",
                "MediaMarkerError",
                "UdpExpired",
                "UdpExchanged",
            ],
            vec![
                "GatewayMarkerError",
                "MediaMarkerError",
                "UdpExchanged",
                "UdpMarkerError",
            ],
        ] {
            assert_eq!(snapshot(&flags).matches(UNAVAILABLE).count(), 4);
        }
        let text = describe(|label| match label {
            "GatewayPaired" => Err(io::Error::other("private details")),
            _ => Ok(matches!(
                label,
                "MirrorOriginal" | "UdpExpired" | "UdpFlowIdle"
            )),
        });
        assert!(!text.contains("private details"));
        assert_eq!(text.matches(UNAVAILABLE).count(), 1);
        assert!(text.contains("зеркало (Original)"));
        assert!(text.contains("за 30 с ответ не подтверждён"));
    }

    #[test]
    fn replacing_an_exchanged_pair_during_a_read_discards_the_reply() {
        let mut first = true;
        let text = describe(|name| {
            let present = if first {
                name == "UdpExchanged"
            } else {
                name == "UdpPrepared"
            };
            if name == "UdpMarkerError" {
                first = false;
            }
            Ok(present)
        });
        assert!(text.contains(UNAVAILABLE));
        assert!(!text.contains("ответ принят"));
    }

    #[test]
    fn recent_udp_distinguishes_one_socket_from_split_directions_after_discovery() {
        for (marker, detail) in [
            ("UdpFlowIdle", "нет данных"),
            ("UdpFlowQuiet", "отправки и приёма не видно"),
            ("UdpFlowSent", "только отправка"),
            ("UdpFlowQueued", "только приём в очередь"),
            ("UdpFlowDuplex", "на одном сокете"),
            ("UdpFlowSplit", "на разных сокетах"),
        ] {
            let text = snapshot(&["UdpIdle", marker]);
            assert!(text.contains("за 40 с · нет данных"));
            let line = text
                .lines()
                .find(|line| line.contains("последние 10 с"))
                .unwrap();
            assert!(line.ends_with(detail));
            assert!(text.contains("звук проверь в Discord"));
        }
        let text = snapshot(&["UdpMarkerError", "UdpFlowSent"]);
        assert!(text.contains("за 40 с · данные недоступны"));
        assert!(text.contains("последние 10 с · только отправка"));
    }

    #[test]
    fn recent_udp_does_not_credit_a_new_waiting_pair_with_old_traffic() {
        for state in ["UdpWaiting", "UdpPrepared", "UdpExpired", "UdpUnknown"] {
            let text = snapshot(&[state, "UdpFlowDuplex"]);
            assert!(text.contains("последние 10 с · данные недоступны"));
            assert!(!text.contains("на одном сокете"));
        }
        assert!(snapshot(&["UdpIdle", "UdpFlowDuplex"]).contains("на одном сокете"));
    }

    #[test]
    fn recent_udp_rejects_missing_overlapping_faulty_or_changing_flow_only() {
        for flags in [
            vec!["UdpExchanged"],
            vec!["UdpExchanged", "UdpFlowDuplex", "UdpFlowSent"],
            vec!["UdpExchanged", "UdpFlowDuplex", "UdpFlowMarkerError"],
        ] {
            let text = snapshot(&flags);
            assert!(text.contains("ответ принят"));
            assert!(text.contains("последние 10 с · данные недоступны"));
        }
        for denied in [false, true] {
            let mut first = true;
            let text = describe(|name| match name {
                "UdpExchanged" => Ok(true),
                "UdpFlowDuplex" => Ok(first),
                "UdpFlowSent" => Ok(!first),
                "UdpFlowMarkerError" if denied => Err(io::Error::other("private details")),
                "UdpFlowMarkerError" => {
                    first = false;
                    Ok(false)
                }
                _ => Ok(false),
            });
            assert!(text.contains("ответ принят"));
            assert!(text.contains("последние 10 с · данные недоступны"));
            assert!(!text.contains("private details"));
        }
    }
}
