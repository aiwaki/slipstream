#Requires -Version 5.1
# Pipe native Discord voice log lines here on the PC. Match only known
# IPv4 event shapes. The inclusive local window is rounded to seconds.
# Sending an echo does not prove delivery, and socket success is not audio.
[CmdletBinding(PositionalBinding=$false)]
param(
    [Parameter(Mandatory)][string]$FromLocal,
    [Parameter(Mandatory)][string]$ThroughLocal,
    [switch]$Summary,
    [Parameter(ValueFromPipeline)][AllowEmptyString()][string]$Line
)
begin {
    $format = 'yyyy-MM-dd HH:mm:ss'
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $style = [Globalization.DateTimeStyles]::None
    $start = $end = [datetime]::MinValue
    if (![datetime]::TryParseExact($FromLocal, $format, $culture, $style, [ref]$start) -or
        ![datetime]::TryParseExact($ThroughLocal, $format, $culture, $style, [ref]$end)) {
        throw 'Expected local dates in yyyy-MM-dd HH:mm:ss format.'
    }
    if ($end -lt $start) { throw 'End precedes start of Discord observation.' }

    # One chronological native log. Keep only the previous destination in
    # memory. A transition is not a unique server count or a region change.
    if ($Summary) {
        $previousPeer = $null
        $counts = [ordered]@{
            UDP_TRY_CONNECT = 0
            UDP_ADDRESS_RESOLVED = 0
            UDP_SENDING_ECHO = 0
            UDP_TIMEOUT = 0
            SOCKET_FAILED = 0
            SOCKET_SUCCEEDED = 0
            DestinationChanges = 0
        }
    }

    $prefix = '\A\[(?<time>[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})\.[0-9]{3}\] ' +
        '\[[0-9]{1,10}\] \((?<source>udp_socket|socket_client)\.cpp:[1-9][0-9]{0,6}\): (?<body>[ -~]+)\z'
    $octet = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
    $peer = '(?:' + $octet + '\.){3}' + $octet + ':(?<port>[1-9][0-9]{0,4})'
    $connect = '\ATryConnect: ' + $peer + ' with ssrc: (?<ssrc>[0-9]{1,10})\z'
    $resolved = '\A\[OnAddressIPResolved\]: ' + $peer + '\z'
    $timeout = 'ConnectionAttemptFinished: failed with error: [OnConnectAttemptTimedOut] Connection timed out 3 times.'
}
process {
    if ($Line -and $Line.Length -le 256 -and $Line -cmatch $prefix) {
        $time = [datetime]::MinValue
        $source = $Matches.source
        $body = $Matches.body
        if ([datetime]::TryParseExact($Matches.time, $format, $culture, $style, [ref]$time) -and
            $start -le $time -and $time -le $end) {
            $kind = $null
            if ($source -ceq 'udp_socket') {
                if ($body -cmatch $connect -and [int]$Matches.port -le 65535 -and
                    [long]$Matches.ssrc -le [uint32]::MaxValue) {
                    $kind = 'UDP_TRY_CONNECT'
                } elseif ($body -cmatch $resolved -and [int]$Matches.port -le 65535) {
                    $kind = 'UDP_ADDRESS_RESOLVED'
                    if ($Summary) {
                        if ($null -ne $previousPeer -and $previousPeer -cne $body) {
                            $counts.DestinationChanges++
                        }
                        $previousPeer = $body
                    }
                } elseif ($body -ceq 'Sending echo') {
                    $kind = 'UDP_SENDING_ECHO'
                } elseif ($body -ceq $timeout) {
                    $kind = 'UDP_TIMEOUT'
                }
            } elseif ($body -ceq 'OnConnectionComplete, succeeded: 0') {
                $kind = 'SOCKET_FAILED'
            } elseif ($body -ceq 'OnConnectionComplete, succeeded: 1') {
                $kind = 'SOCKET_SUCCEEDED'
            }
            if ($kind) {
                if ($Summary) { $counts[$kind]++ }
                else { $time.ToString($format, $culture) + ' ' + $kind }
            }
        }
    }
}
end {
    if ($Summary) { [pscustomobject]$counts }
}
