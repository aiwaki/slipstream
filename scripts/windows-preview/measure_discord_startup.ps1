#Requires -Version 5.1
# Pipe one ordered launch from select_discord_gateway.ps1. Do not pass raw logs.
# Keep the first READY/RESUMED separate from any later loss of connectivity.
[CmdletBinding(PositionalBinding=$false)]
param(
    [Parameter(Mandatory)][string]$FromLocal,
    [Parameter(Mandatory)][string]$ThroughLocal,
    [switch]$IncludeAttempts,
    [Parameter(ValueFromPipeline)][AllowEmptyString()][string]$Line
)
begin {
    $format = 'yyyy-MM-dd HH:mm:ss'
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $start = [datetime]::ParseExact($FromLocal, $format, $culture)
    $end = [datetime]::ParseExact($ThroughLocal, $format, $culture)
    if ($end -lt $start) { throw 'End precedes start of Discord observation.' }
    $previous = $start
    $opens = $closed = $later = $laterOpens = $repeats = 0
    $connected = $false
    $alternating = $true
    $initial = $lost = $gaps = 0
    $timing = $null
    $first = $seconds = $null
    if ($IncludeAttempts) { $attempts = [System.Collections.Generic.List[object]]::new() }
}
process {
    if ($Line -cnotmatch '\A([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) (CONNECTED|CLOSED|READY|RESUMED)\z') {
        throw 'Expected only projected Gateway events.'
    }
    $time = [datetime]::MinValue
    if (![datetime]::TryParseExact($Matches[1], $format, $culture,
            [Globalization.DateTimeStyles]::None, [ref]$time) -or
            $time -lt $previous -or $time -gt $end) {
        throw 'Gateway events are unordered or outside the observation.'
    }
    $elapsed = ($time - $previous).TotalSeconds
    $previous = $time
    $kind = $Matches[2]
    if ($IncludeAttempts -and !$first -and $alternating) {
        $offset = [long]($time - $start).TotalSeconds
        if ($kind -eq 'CONNECTED') {
            $attempts.Add([pscustomobject]@{
                StartSeconds = $offset
                EndSeconds = $null
                End = 'Unresolved'
            })
        } elseif ($connected) {
            $attempt = $attempts[$attempts.Count - 1]
            $attempt.EndSeconds = $offset
            $attempt.End = $kind
        }
    }
    if ($first) {
        # Count observations, not inferred reconnects. A log need not
        # contain the matching close for a later CONNECTED or RESUMED.
        if ($kind -eq 'CLOSED') { $later++ }
        elseif ($kind -eq 'CONNECTED') { $laterOpens++ }
        else { $repeats++ }
    } elseif ($kind -eq 'CONNECTED') {
        if ($connected) { $alternating = $false }
        if ($opens -eq 0) { $initial = $elapsed } else { $gaps += $elapsed }
        $opens++
        $connected = $true
    } elseif ($kind -eq 'CLOSED') {
        if (!$connected) { $alternating = $false }
        $lost += $elapsed
        $closed++
        $connected = $false
    } else {
        $first = $kind
        $seconds = ($time - $start).TotalSeconds
        # Without socket IDs only alternating events define timing intervals.
        # A gap includes reconnect work up to the next CONNECTED log entry.
        if ($alternating -and $connected) {
            $timing = [pscustomobject]@{
                ToFirstConnectSeconds = $initial
                ClosedConnectionsSeconds = $lost
                BetweenAttemptsSeconds = $gaps
                FinalConnectionSeconds = $elapsed
            }
        }
    }
}
end {
    $outcome = if (!$first) { 'NoReadinessObserved' }
        elseif (!$connected) { 'MissingConnect' }
        elseif ($closed) { 'Recovered' }
        elseif ($opens -gt 1) { 'MultipleConnects' }
        else { 'SingleConnect' }
    $result = [ordered]@{
        Outcome = $outcome
        FirstReadiness = $first
        SecondsToReadiness = $seconds
        ConnectsBeforeReadiness = $opens
        ClosesBeforeReadiness = $closed
        ClosesAfterReadiness = $later
        ConnectsAfterReadiness = $laterOpens
        AdditionalReadinessEvents = $repeats
        Timing = $timing
    }
    if ($IncludeAttempts) {
        # A missing CONNECTED before readiness makes the entire sequence ambiguous.
        $result['Attempts'] = $null
        if ($alternating -and (!$first -or $connected)) {
            $result['Attempts'] = $attempts.ToArray()
        }
    }
    [pscustomobject]$result
}
