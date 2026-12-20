//! Read-only view for one live, attached Discord helper. Progress flags
//! describe observations, never readiness, route authority or call quality.
use std::io;

const UNAVAILABLE: &str = "данные недоступны";
type ReadMarker<'a> = dyn FnMut(&str) -> io::Result<bool> + 'a;

fn gateway(read: &mut ReadMarker<'_>) -> io::Result<(Option<&'static str>, String)> {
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
        ("GatewayFirstOpenError", "не удалось открыть TCP-соединение"),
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
    } else if first.is_some() {
        "начало передачи пока не подтверждено"
    } else {
        "пока нет данных о подключении"
    }
    .to_owned();
    if changed {
        text.push_str("\nПри повторном подключении применена другая стратегия.");
    } else if failed {
        text.push_str("\nБыл сбой при запуске. Смена стратегии пока не зафиксирована.");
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

fn recent_voice(read: &mut ReadMarker<'_>) -> io::Result<&'static str> {
    // The pair is replaced independently of the session. A transition
    // between reads must never leave the old success on screen.
    let mut sample = || -> io::Result<Option<&'static str>> {
        let mut seen = None;
        for (marker, message) in [
            ("UdpIdle", "нет данных"),
            (
                "UdpPrepared",
                "сокеты проверены, отправка ещё не подтверждена",
            ),
            ("UdpWaiting", "запрос отправлен, ждём ответ"),
            ("UdpExchanged", "ответ принят и поставлен в очередь"),
            ("UdpExpired", "за 30 с ответ не подтверждён"),
            ("UdpUnknown", "результат обмена неизвестен"),
        ] {
            if read(marker)? && seen.replace(message).is_some() {
                return Ok(None);
            }
        }
        Ok(if read("UdpMarkerError")? { None } else { seen })
    };
    let first = sample()?;
    Ok(match (first, sample()?) {
        (Some(a), Some(b)) if a == b => a,
        _ => UNAVAILABLE,
    })
}

pub(super) fn describe(mut marker: impl FnMut(&str) -> io::Result<bool>) -> String {
    let (first, gateway) = gateway(&mut marker).unwrap_or_else(|_| (None, UNAVAILABLE.into()));
    let first = first.map_or_else(String::new, |result| {
        format!("Первое соединение Gateway · {result}\n")
    });
    let media = media(&mut marker).unwrap_or_else(|_| UNAVAILABLE.into());
    let voice = recent_voice(&mut marker).unwrap_or(UNAVAILABLE);
    format!(
        "{first}Gateway за сеанс · {gateway}\nМедиа за сеанс · {media}\n\
         Голос, последняя проверенная пара UDP за 40 с · {voice}\n\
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
        assert!(failed.contains("не удалось открыть TCP-соединение"));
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
            assert_eq!(snapshot(&flags).matches(UNAVAILABLE).count(), 3);
        }
        let text = describe(|label| match label {
            "GatewayPaired" => Err(io::Error::other("private details")),
            _ => Ok(matches!(label, "MirrorOriginal" | "UdpExpired")),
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
}
