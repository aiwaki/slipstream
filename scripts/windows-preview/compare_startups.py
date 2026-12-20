"""Compare three local Windows Discord startup reports. Never read a renderer log."""

import json
from datetime import datetime
from pathlib import Path
import re
import sys


WATCH_SECONDS = 180
STAMP = "%Y-%m-%d %H:%M:%S"
SAMPLE = re.compile(
    r"Gateway sample (0|[1-9][0-9]{0,2}) "
    r"([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}) "
    r"(baseline|firstSeen)=(-|Gateway[A-Za-z]+(?:,Gateway[A-Za-z]+)*)"
)
FIRST = {"GatewayFirst" + k for k in (
    "Paired", "PairedOuter", "Unverified", "Unbound", "DnsMiss", "BothMiss",
    "OpenError", "Cancelled", "ControllerError",
)}
FLAGS = {"Gateway" + k for k in (
    "Open", "OpenError", "Paired", "Outer", "MarkerError", "Changed", "FastFailure",
    "Gap", "PartialEof", "EmptyEof", "Read", "Reset", "AckStall", "Upload",
    "InputError", "WriteError", "ShutdownError", "Timeout", "Delivery",
    "Unverified", "Unbound", "DnsMiss",
)}
TIMING = ("ToFirstConnectSeconds", "ClosedConnectionsSeconds",
          "BetweenAttemptsSeconds", "FinalConnectionSeconds")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_progress(lines, start, end):
    """Match the sparse observations to the final, cumulative snapshot."""
    require(isinstance(lines, list) and lines and all(isinstance(s, str) for s in lines),
            "invalid progress")
    session = re.match(r"^Discord session ([0-9A-F]{16}),", lines[0])
    require(session, "missing session")
    previous = -1
    before_open = None
    markers, seen = {}, {}
    for line in lines[1:]:
        require(not line.startswith("Discord session") and "unreadable=" not in line,
                "duplicate session or read error")
        if line.startswith("Gateway sample "):
            match = SAMPLE.fullmatch(line)
            require(match, "malformed Gateway sample")
            number, raw, kind, value = match.groups()
            number = int(number)
            stamp = datetime.strptime(raw, STAMP + ".%f")
            # The observer's window is specified to the second.
            require(start <= stamp and stamp.replace(microsecond=0) <= end, "foreign sample")
            require(previous < number <= WATCH_SECONDS, "repeated or unordered sample")
            if previous < 0:
                require(number == 0 and kind == "baseline", "missing watch baseline")
                baseline = stamp
            else:
                require(kind == "firstSeen" and stamp > last_stamp, "invalid sample order")
                # One sleep per tick. Allow for subsecond clock differences.
                require((stamp - baseline).total_seconds() > number - 1 and
                        (stamp - last_stamp).total_seconds() > number - previous - 1,
                        "short watch")
                require(value != "-" or number == WATCH_SECONDS, "empty intermediate sample")
            if number and "GatewayOpen" not in seen and "GatewayOpen" in value.split(","):
                # The last negative sample precedes the first positive one.
                # A delayed reader can wake up well after READY. Use the
                # previous observation and completed one-second sleeps only.
                before_open = max((last_stamp - start).total_seconds(),
                                  (baseline - start).total_seconds() + number - 2)
            previous, last_stamp = number, stamp
            if value != "-":
                for label in value.split(","):
                    require(label not in seen, "repeated Gateway observation")
                    # Observation time only. Flags already present on entry have no event time.
                    seen[label] = None if number == 0 else round((stamp - start).total_seconds(), 3)
            continue
        require(previous == WATCH_SECONDS, "interrupted watch")
        if line.startswith("Gateway"):
            status = re.fullmatch(r"(Gateway[A-Za-z]+)=(observed|not observed)", line)
            require(status and status[1] not in markers, "invalid or duplicate Gateway marker")
            markers[status[1]] = status[2]
    require(previous == WATCH_SECONDS, "missing watch end")
    require(set(markers) == FIRST | FLAGS, "missing or unexpected marker")
    require(set(seen) == {k for k, v in markers.items() if v == "observed"},
            "inconsistent Gateway snapshot")
    require("GatewayMarkerError" not in seen, "marker failure")
    return session[1], seen, before_open


def seconds(value, duration):
    require(type(value) in (float, int) and 0 <= value <= duration and int(value) == value,
            "invalid interval")
    return int(value)


def attempts(startup, duration):
    """Check individual intervals against the existing independent summary."""
    opens = startup["ConnectsBeforeReadiness"]
    closes = startup["ClosesBeforeReadiness"]
    ready = startup["FirstReadiness"]
    elapsed = startup["SecondsToReadiness"]
    timing = startup["Timing"]
    rows = startup["Attempts"]
    require(ready in (None, "READY", "RESUMED"), "unknown readiness")
    require((elapsed is None) == (ready is None), "missing readiness or time")
    if elapsed is not None:
        seconds(elapsed, duration)
    if rows is None:
        require(timing is None, "ambiguous attempts have timing")
        return None

    require(isinstance(rows, list) and len(rows) == opens, "wrong attempt count")
    result = []
    lost = gaps = last = 0
    for i, row in enumerate(rows):
        begin = seconds(row["StartSeconds"], duration)
        require(begin >= last, "overlapping attempts")
        if i:
            gaps += begin - last
        finish = row["EndSeconds"]
        kind = row["End"]
        require(kind in ("CLOSED", "READY", "RESUMED", "Unresolved"), "unknown end")
        if kind == "Unresolved":
            require(finish is None and not ready and i == opens - 1, "invalid pending attempt")
        else:
            last = seconds(finish, duration)
            require(last >= begin, "reversed attempt")
            if kind == "CLOSED":
                lost += last - begin
            else:
                require(i == opens - 1 and kind == ready and last == elapsed, "unexpected readiness")
        result.append(dict(start=begin, end=kind, seconds=None if finish is None else last - begin))

    require(sum(a["end"] == "CLOSED" for a in result) == closes, "wrong close count")
    if ready:
        require(result and result[-1]["end"] == ready, "missing final connection")
        require(isinstance(timing, dict) and set(timing) == set(TIMING), "invalid timing")
        require([seconds(timing[k], duration) for k in TIMING] ==
                [result[0]["start"], lost, gaps, result[-1]["seconds"]], "inconsistent timing")
        require(startup["Outcome"] == ("Recovered" if closes else "SingleConnect"), "wrong outcome")
    else:
        require(timing is None and startup["Outcome"] == "NoReadinessObserved", "wrong outcome")
    return result


def report(rows):
    require(len(rows) == 3, "need three launches")
    sessions = set()
    last, results = None, []
    build = rows[0]["Build"]
    payload_id = rows[0]["PayloadId"]
    require(re.fullmatch(r"[a-f0-9]{64}", payload_id), "invalid payload ID")
    require(type(build) is int and build >= 264, "unsupported report version")
    for row in rows:
        require(type(row["Build"]) is int and row["Build"] == build
                and row["PayloadId"] == payload_id and row["VerifiedFiles"] == 12,
                "wrong package")
        start, end = (datetime.strptime(row[k], STAMP) for k in ("From", "Through"))
        duration = int((end - start).total_seconds())
        require((last is None or start > last) and duration >= WATCH_SECONDS, "overlap or short window")
        last = end
        session, seen, before_open = read_progress(row["Progress"], start, end)
        require(session not in sessions, "reused session")
        sessions.add(session)
        first = FIRST.intersection(seen)
        require(len(first) <= 1, "ambiguous first result")
        verdict = next(iter(first), "unknown")
        if verdict == "GatewayFirstPairedOuter":
            require("GatewayOuter" in seen, "outer admission without outer marker")
        if verdict == "GatewayFirstOpenError":
            require("GatewayOpenError" in seen, "missing cumulative open error")
        faults = sorted(FLAGS.intersection(seen) - {"GatewayOpen", "GatewayPaired", "GatewayOuter"})
        s = row["Startup"]
        require(type(row["StartCovered"]) is bool, "missing coverage")
        counts = [s[k] for k in ("ConnectsBeforeReadiness", "ClosesBeforeReadiness",
                                  "ClosesAfterReadiness", "ConnectsAfterReadiness",
                                  "AdditionalReadinessEvents")]
        require(all(type(v) is int and v >= 0 for v in counts), "invalid event counts")
        sequence = attempts(s, duration)
        elapsed = s["SecondsToReadiness"]
        remaining = None if elapsed is None else duration - elapsed
        # A READY in the launch second could be from an earlier client.
        # Likewise the last negative sample must not postdate the READY second.
        time_consistent = elapsed is None or (
            elapsed > 0 and (before_open is None or before_open < elapsed + 1)
        )
        clean = (row["StartCovered"] and time_consistent and not faults and counts == [1, 0, 0, 0, 0]
                 and sequence is not None and s["FirstReadiness"] == "READY" and remaining > 0
                 and verdict in {"GatewayFirstPaired", "GatewayFirstPairedOuter"}
                 and {"GatewayOpen", "GatewayPaired"} <= seen.keys())
        results.append(dict(
            start_covered=row["StartCovered"], time_consistent=time_consistent,
            first=verdict, seconds_to_ready=elapsed,
            attempts=sequence, closed_before=counts[1], seconds_observed_after_ready=remaining,
            closed_seconds=s["Timing"]["ClosedConnectionsSeconds"] if s["Timing"] else None,
            strategy_switch="GatewayChanged" in seen, closed_after=counts[2], opens_after=counts[3],
            additional_readiness=counts[4], other_gateway_markers=faults,
            baseline=sorted(k for k, t in seen.items() if t is None),
            first_seen_seconds={k: t for k, t in seen.items() if t is not None}, clean_start=clean,
        ))
    return dict(build=build, payload_id=payload_id, launches=results, clean=sum(r["clean_start"] for r in results))


def main(paths):
    try:
        require(len(paths) == 3, "need three launches")
        data = report([json.loads(Path(p).read_text(encoding="utf-8-sig")) for p in paths])
    except (ValueError, TypeError, KeyError, IndexError, OSError, RecursionError):
        print("Incomplete evidence: expected three valid chronological startup reports.")
        return 2
    print(json.dumps(data, indent=2))
    if not all(r["start_covered"] and r["time_consistent"] for r in data["launches"]):
        return 2
    return 0 if data["clean"] == 3 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
