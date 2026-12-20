#Requires -Version 5.1
# Use the PC's local log time, to the second, at both ends of the interval.
# Input stays on the PC. Only a validated timestamp and a status may leave.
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
    # Match the renderer's component and event fields, not quotes or a
    # previous socket state mentioned later in a diagnostic message.
    $pattern = '^\[?(?<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:[.,]\d+)?(?:\][ \t]*|[ \t]+)' +
        '(?:\[(?:trace|debug|verbose|info|log|warn|warning|error|fatal)\][ \t]*)?' +
        '\[GatewaySocket\][ \t]*(?:\[(?<event>CONNECTED|READY|RESUMED|CLOSED)\]|' +
        '(?:(?:Web)?Socket[ \t]+)?(?<event>CLOSED)\b)'
}
process {
    if ($Line -match $pattern) {
        $time = [datetime]::MinValue
        if ([datetime]::TryParseExact($Matches.time, $format, $culture,
                [Globalization.DateTimeStyles]::None, [ref]$time) -and
            $start -le $time -and $time -le $end) {
            $time.ToString($format, $culture) + ' ' + $Matches.event.ToUpperInvariant()
        }
    }
}
