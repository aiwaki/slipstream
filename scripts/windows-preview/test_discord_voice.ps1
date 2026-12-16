#Requires -Version 5.1
# Synthetic records only. No account, admin access or live traffic.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$filter = Join-Path $PSScriptRoot 'select_discord_voice.ps1'
$start = '2026-12-15 23:59:59'
$end = '2026-12-16 00:00:02'
$attempt = 'TryConnect: 192.0.2.23:50012 with ssrc: 4294967295'
$resolve = '[OnAddressIPResolved]: 192.0.2.23:50012'
$timeout = 'ConnectionAttemptFinished: failed with error: [OnConnectAttemptTimedOut] Connection timed out 3 times.'
$before = '[2026-12-15 23:59:59.367] [1234]'
$after = '[2026-12-16 00:00:00.001] [5678]'
$echoLine = "$after (udp_socket.cpp:696): Sending echo"
$lines = @(
    "$before (socket_client.cpp:71): $attempt"
    "$before (udp_socket.cpp:116): $attempt"
    "$after (udp_socket.cpp:913): $resolve"
    $echoLine
    $echoLine
    "$after (udp_socket.cpp:447): $timeout"
    '[2026-12-16 00:00:01.000] [5678] (socket_client.cpp:368): OnConnectionComplete, succeeded: 0'
    '[2026-12-16 00:00:02.999] [5678] (socket_client.cpp:368): OnConnectionComplete, succeeded: 1'
)
$actual = @($lines | & $filter -FromLocal $start -ThroughLocal $end)
$expected = @(
    '2026-12-15 23:59:59 UDP_TRY_CONNECT'
    '2026-12-16 00:00:00 UDP_ADDRESS_RESOLVED'
    '2026-12-16 00:00:00 UDP_SENDING_ECHO'
    '2026-12-16 00:00:00 UDP_SENDING_ECHO'
    '2026-12-16 00:00:00 UDP_TIMEOUT'
    '2026-12-16 00:00:01 SOCKET_FAILED'
    '2026-12-16 00:00:02 SOCKET_SUCCEEDED'
)
if (($actual -join '|') -cne ($expected -join '|')) { throw 'Wrong voice event projection.' }

$bad = @(
    ''
    '[2026-12-15 23:59:58.999] [4] (udp_socket.cpp:696): Sending echo'
    '[2026-12-16 00:00:03.000] [4] (udp_socket.cpp:696): Sending echo'
    '[2026-12-15 23:59:59.367Z] [4] (udp_socket.cpp:696): Sending echo'
    '[2026-12-15 23:59:60.367] [4] (udp_socket.cpp:696): Sending echo'
    "$after (other.cpp:696): Sending echo"
    "$after (socket_client.cpp:696): Sending echo"
    "$after (udp_socket.cpp:368): OnConnectionComplete, succeeded: 1"
    "$after (socket_client.cpp:368): OnConnectionComplete, succeeded: 10"
    "$after (udp_socket.cpp:116): TryConnect: 192.0.2.23:50012 with ssrc: 4294967296"
    "$after (udp_socket.cpp:913): [OnAddressIPResolved]: 192.0.2.256:50012"
    "$after (udp_socket.cpp:913): [OnAddressIPResolved]: 192.0.2.23:0"
    "$after (udp_socket.cpp:913): [OnAddressIPResolved]: 192.0.2.23:65536"
    "$after (udp_socket.cpp:116): $attempt Sending echo"
    "$after (udp_socket.cpp:913): $resolve private"
    "$after (udp_socket.cpp:447): $timeout OnConnectionComplete, succeeded: 1"
    "$after (udp_socket.cpp:696): client said Sending echo"
    "private $echoLine"
    "$echoLine private"
    "$echoLine`n"
    "$echoLine`r`n$echoLine"
    "$echoLine`0"
)
$actual = @($bad | & $filter -FromLocal $start -ThroughLocal $end)
if ($actual.Count) { throw 'Unexpected event for malformed or untrusted input.' }

foreach ($from in @('2026-12-16 00:00:03', '2026-02-30 00:00:00')) {
    $rejected = $false
    try { $lines | & $filter -FromLocal $from -ThroughLocal $end | Out-Null }
    catch { $rejected = $_.Exception.Message -match '^(End precedes start|Expected local dates)' }
    if (!$rejected) { throw 'An inverted or invalid interval must be rejected.' }
}
# Different local sockets and stream identifiers may still retry the
# same server. Only a valid resolved IP:port can change the destination.
$retry = @(
    "$before (udp_socket.cpp:116): $attempt"
    "$after (udp_socket.cpp:913): $resolve"
    $echoLine
    $echoLine
    $echoLine
    "$after (udp_socket.cpp:447): $timeout"
    "$after (socket_client.cpp:368): OnConnectionComplete, succeeded: 0"
)
$series = $retry * 21
$counts = $series | & $filter -FromLocal $start -ThroughLocal $end -Summary
if ($counts.UDP_TRY_CONNECT -ne 21 -or $counts.UDP_ADDRESS_RESOLVED -ne 21 -or
    $counts.UDP_SENDING_ECHO -ne 63 -or $counts.UDP_TIMEOUT -ne 21 -or
    $counts.SOCKET_FAILED -ne 21 -or $counts.SOCKET_SUCCEEDED -ne 0 -or
    $counts.DestinationChanges -ne 0) { throw 'Wrong repeated-server summary.' }

$changes = @(
    "$after (udp_socket.cpp:913): $resolve"
    "$after (udp_socket.cpp:913): [OnAddressIPResolved]: 192.0.2.23:50013"
    "$after (udp_socket.cpp:913): [OnAddressIPResolved]: 192.0.2.24:50013"
    "$after (udp_socket.cpp:913): $resolve"
    "$after (socket_client.cpp:368): OnConnectionComplete, succeeded: 1"
)
$counts = ($bad + $changes) | & $filter -FromLocal $start -ThroughLocal $end -Summary
if ($counts.DestinationChanges -ne 3 -or $counts.UDP_ADDRESS_RESOLVED -ne 4 -or
    $counts.SOCKET_SUCCEEDED -ne 1 -or $counts.UDP_TIMEOUT -ne 0 -or
    ($counts | ConvertTo-Json -Compress) -match '192[.]|5001[23]|private') {
    throw 'Wrong destination transitions or unexpected private output.'
}
$empty = $bad | & $filter -FromLocal $start -ThroughLocal $end -Summary
if ($empty.UDP_ADDRESS_RESOLVED -ne 0 -or $empty.DestinationChanges -ne 0) {
    throw 'Missing events are not evidence of a stable server.'
}

# Shadow process discovery to test the idle guard even on a developer PC.
& {
    function Get-Process { [CmdletBinding()]param([string]$Name) }
    $rejected = $false
    try { & (Join-Path $PSScriptRoot 'measure_discord_voice_ports.ps1') -Seconds 1 | Out-Null }
    catch { $rejected = $_.Exception.Message -like 'Expected one active pair*' }
    if (!$rejected) { throw 'A missing launcher must prevent port sampling.' }
}
Write-Output 'Discord voice timestamps, event projection, rejected input and idle checks passed.'
