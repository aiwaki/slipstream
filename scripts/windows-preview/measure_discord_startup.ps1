#Requires -Version 5.1
# Pipe one ordered launch from select_discord_gateway.ps1. Do not pass raw logs.
# Keep the first READY/RESUMED separate from any later loss of connectivity.
[CmdletBinding(PositionalBinding=$false)]
param(
    [Parameter(Mandatory)][string]$FromLocal,
    [Parameter(Mandatory)][string]$ThroughLocal,
    [Parameter(ValueFromPipeline)][AllowEmptyString()][string]$Line
)
begin {
    $format = 'yyyy-MM-dd HH:mm:ss'
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $start = [datetime]::ParseExact($FromLocal, $format, $culture)
    $end = [datetime]::ParseExact($ThroughLocal, $format, $culture)
    if ($end -lt $start) { throw 'End precedes start of Discord observation.' }
    $previous = $start
    $opens = $closed = $later = 0
    $connected = $false
    $first = $seconds = $null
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
    $previous = $time
    $kind = $Matches[2]
    if ($first) {
        if ($kind -eq 'CLOSED') { $later++ }
    } elseif ($kind -eq 'CONNECTED') {
        $opens++
        $connected = $true
    } elseif ($kind -eq 'CLOSED') {
        $closed++
        $connected = $false
    } else {
        $first = $kind
        $seconds = ($time - $start).TotalSeconds
    }
}
end {
    $outcome = if (!$first) { 'NoReadinessObserved' }
        elseif (!$connected) { 'MissingConnect' }
        elseif ($closed) { 'Recovered' }
        elseif ($opens -gt 1) { 'MultipleConnects' }
        else { 'SingleConnect' }
    [pscustomobject]@{
        Outcome = $outcome
        FirstReadiness = $first
        SecondsToReadiness = $seconds
        ConnectsBeforeReadiness = $opens
        ClosesBeforeReadiness = $closed
        ClosesAfterReadiness = $later
    }
}
