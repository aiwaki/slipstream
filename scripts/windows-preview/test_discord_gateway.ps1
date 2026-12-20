#Requires -Version 5.1
# Synthetic input only. No Discord installation, network or administrator needed.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$filter = Join-Path $PSScriptRoot 'select_discord_gateway.ps1'
$lines = @(
    '2026-12-09 00:00:01 [GatewaySocket] [READY]'
    '2026-12-15 00:00:02 [GatewaySocket] Websocket closed'
    '2026-12-15 23:59:58 [GatewaySocket] [CONNECTED]'
    '[2026-12-15 23:59:59.999] [info] [GatewaySocket] [CONNECTED] omit this'
    '2026-12-16 00:00:00.000 [info] [GatewaySocket] [READY] omit this'
    ''
    '00:00:01 [GatewaySocket] [READY]'
    '2026-12-16 00:00:01Z [GatewaySocket] [READY]'
    '2026-02-30 00:00:01 [GatewaySocket] [READY]'
    '2026-12-16 00:00:01 [Other] Gateway already connected'
    '2026-12-16 00:00:01 [GatewaySocket] [NOT_READY]'
    '2026-12-16 00:00:01 [GatewaySocket] [resumed]'
    '2026-12-16 00:00:02 [GatewaySocket] Socket closed omit this'
    '2026-12-16 00:00:03 [GatewaySocket] [CONNECTED]'
)
$start = '2026-12-15 23:59:59'
$end = '2026-12-16 00:00:02'
$actual = @($lines | & $filter -FromLocal $start -ThroughLocal $end)
$expected = @(
    '2026-12-15 23:59:59 CONNECTED'
    '2026-12-16 00:00:00 READY'
    '2026-12-16 00:00:01 RESUMED'
    '2026-12-16 00:00:02 CLOSED'
)
if (($actual -join '|') -cne ($expected -join '|')) { throw 'Wrong gateway event projection.' }

# A short log rotated before the first read can hide the failed attempt.
# The surviving CONNECTED/READY pair alone cannot establish a clean launch.
$retry = @(
    '2026-12-16 00:00:01 [GatewaySocket] [CONNECTED]'
    '2026-12-16 00:00:02 [GatewaySocket] [READY]'
)
$covered = $true
$actual = @($retry | & $filter -FromLocal $start -ThroughLocal $end -StartCovered ([ref]$covered))
if ($covered -or ($actual -join '|') -cne '2026-12-16 00:00:01 CONNECTED|2026-12-16 00:00:02 READY') {
    throw 'A rotated log must still project events without proving launch coverage.'
}
$attempt = @(
    '[2026-12-15 23:59:58.999] [info] [Other] private'
    '2026-12-15 23:59:59 [GatewaySocket] [CONNECTED]'
    '2026-12-16 00:00:00 [GatewaySocket] CLOSED 1006 private'
)
$actual = @(($attempt + $retry) | & $filter -FromLocal $start -ThroughLocal $end -StartCovered ([ref]$covered))
if (!$covered -or ($actual -join '|') -cne
    '2026-12-15 23:59:59 CONNECTED|2026-12-16 00:00:00 CLOSED|2026-12-16 00:00:01 CONNECTED|2026-12-16 00:00:02 READY') {
    throw 'The preceding renderer record must establish coverage and preserve both attempts.'
}
$invalid = @(
    'cached: [2026-12-15 23:59:58] [Other] private'
    '2026-02-30 23:59:58 [Other] private'
    '[2026-12-15 23:59:58 [Other] private'
    '2026-12-15 23:59:58 [info] quoted [Other] private'
)
foreach ($first in '2026-12-15 23:59:59 [Other] same second',
    '[2026-12-15 23:59:59.001] [debug] [Other] same second',
    '2026-12-16 00:00:03 [Other] after interval') {
    $covered = $true
    ($invalid + $first + $attempt) | & $filter -FromLocal $start -ThroughLocal $end -StartCovered ([ref]$covered) | Out-Null
    if ($covered) { throw 'Only the first valid renderer time can prove coverage, strictly before launch.' }
}
($invalid + '2026-12-15 23:59:58,900 [Renderer] private') |
    & $filter -FromLocal $start -ThroughLocal $end -StartCovered ([ref]$covered) | Out-Null
if (!$covered) { throw 'Valid plain timestamps after malformed input must count.' }
@() | & $filter -FromLocal $start -ThroughLocal $end -StartCovered ([ref]$covered) | Out-Null
if ($covered) { throw 'Empty input cannot prove coverage.' }

# The 237 replay uses bracketed statuses. The desktop observer also sees
# plain close messages. An event quoted by another component is not a login.
$noise = @(
    '2026-12-16 00:00:00 [Other] cached: [GatewaySocket] [READY]'
    '2026-12-16 00:00:00 [info] [Other] [GatewaySocket] [RESUMED]'
    '2026-12-16 00:00:00 [GatewaySocket] [NOT_READY] socket not closed'
    '2026-12-16 00:00:00 [GatewaySocket] [DEBUG] previous state: CLOSED'
    '2026-12-16 00:00:00 [GatewaySocket] Websocket closedown'
)
$unexpected = @($noise | & $filter -FromLocal $start -ThroughLocal $end)
if ($unexpected.Count) { throw 'Diagnostic text projected as a Gateway event.' }
$closes = @(
    '2026-12-16 00:00:00 [GatewaySocket] [CLOSED] private'
    '2026-12-16 00:00:00 [GatewaySocket] CLOSED 1006 private'
    '[2026-12-16 00:00:00.123] [warn]  [GatewaySocket] WebSocket closed: 1006'
)
$actual = @($closes | & $filter -FromLocal $start -ThroughLocal $end)
if ($actual.Count -ne $closes.Count -or @($actual -cne '2026-12-16 00:00:00 CLOSED').Count) {
    throw 'Gateway closure format lost or private text retained.'
}
$rejected = $false
try { $lines | & $filter -FromLocal $end -ThroughLocal $start | Out-Null }
catch { $rejected = $_.Exception.Message -like 'End precedes start*' }
if (!$rejected) { throw 'An inverted interval must be rejected.' }
Write-Output 'Discord gateway date, interval and status checks passed.'
