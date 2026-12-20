#Requires -Version 5.1
# Use the PC's local log time, to the second, at both ends of the interval.
# Input stays on the PC. Only a validated timestamp and a status may leave.
[CmdletBinding(PositionalBinding=$false)]
param(
    [Parameter(Mandatory)][string]$FromLocal,
    [Parameter(Mandatory)][string]$ThroughLocal,
    [ref]$StartCovered,
    [Parameter(ValueFromPipeline)][AllowEmptyString()][string]$Line
)
begin {
    $needStart = $PSBoundParameters.ContainsKey('StartCovered')
    if ($needStart) { $StartCovered.Value = $false }
    $format = 'yyyy-MM-dd HH:mm:ss'
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $start = [datetime]::ParseExact($FromLocal, $format, $culture)
    $end = [datetime]::ParseExact($ThroughLocal, $format, $culture)
    if ($end -lt $start) { throw 'End precedes start of Discord observation.' }
    # Match the renderer's component and event fields, not quotes or a
    # previous socket state mentioned later in a diagnostic message.
    $stamp = '(?<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:[.,]\d+)?'
    $level = '(?:\[(?:trace|debug|verbose|info|log|warn|warning|error|fatal)\][ \t]*)?'
    $pattern = '^\[?' + $stamp + '(?:\][ \t]*|[ \t]+)' + $level +
        '\[GatewaySocket\][ \t]*(?:\[(?<event>CONNECTED|READY|RESUMED|CLOSED)\]|' +
        '(?:(?:Web)?Socket[ \t]+)?(?<event>CLOSED)\b)'
    if ($needStart) {
        # Require a complete timestamp and component. A level on its own
        # cannot double as the component when the message contains a quote.
        $record = '^(?:\[' + $stamp + '\][ \t]*|' + $stamp + '[ \t]+)(?>' + $level +
            ')\[[^\s\[\]][^\[\]\r\n]*\]'
    }
}
process {
    if ($needStart -and $Line -match $record) {
        $time = [datetime]::MinValue
        if ([datetime]::TryParseExact($Matches.time, $format, $culture,
                [Globalization.DateTimeStyles]::None, [ref]$time)) {
            # The launch time is truncated to seconds. A record in that
            # second cannot prove the log predates the launch.
            $StartCovered.Value = $time -lt $start
            $needStart = $false
        }
    }
    if ($Line -match $pattern) {
        $time = [datetime]::MinValue
        if ([datetime]::TryParseExact($Matches.time, $format, $culture,
                [Globalization.DateTimeStyles]::None, [ref]$time) -and
            $start -le $time -and $time -le $end) {
            $time.ToString($format, $culture) + ' ' + $Matches.event.ToUpperInvariant()
        }
    }
}
