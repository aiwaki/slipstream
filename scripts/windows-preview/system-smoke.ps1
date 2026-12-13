# Run in a Windows test VM. Default is read-only. -Trial temporarily changes routes.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
    [switch]$Trial,
    [switch]$DiscordMedia
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Requires Windows.' }
if ($DiscordMedia -and !$Trial) { throw 'Use -DiscordMedia only with -Trial.' }
$folder = (Get-Item -LiteralPath $Directory).FullName
$exe = Join-Path $folder 'slipstream-windows-system.exe'
if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $ExpectedSha256) {
    throw 'Unexpected system executable.'
}
& $exe --check
if ($LASTEXITCODE -ne 0) { throw 'Preflight failed.' }
if (!$Trial) { return }

function Test-SlipstreamDiscordMedia {
    # Public fixtures only. Do not fetch a private attachment, inherit curl
    # options from the user profile or follow a redirect to another host.
    Add-Type -AssemblyName System.Drawing
    $stickerPath = 'stickers/749054660769218631.json'
    foreach ($case in 'embed/avatars/0.png','embed/avatars/1.png','compressed','identity') {
        $asset = if ($case.EndsWith('.png')) { $case } else { $stickerPath }
        # Exercise ordinary content negotiation AND the larger plain response.
        # Parsing the full animation is required in either case.
        # A scalar string splatted in Windows PowerShell becomes individual characters.
        $encoding = @('--compressed')
        if ($case -eq 'identity') { $encoding = @('-H', 'Accept-Encoding: identity') }
        $file = [IO.Path]::GetTempFileName()
        try {
            $meta = & curl.exe -q -4 -sS @encoding --max-time 10 --max-filesize 1048576 -o $file --write-out '%{http_code} %{local_ip} %{content_type}' "https://cdn.discordapp.com/$asset"
            if ($LASTEXITCODE -ne 0 -or $meta -notmatch '^200 192\.0\.2\.1 ') {
                throw "Missing $asset ($case) via preview (curl exit $LASTEXITCODE)."
            }
            if ($asset.EndsWith('.png')) {
                $bytes = [IO.File]::ReadAllBytes($file)
                if ($meta -notmatch ' image/png\b' -or $bytes.Length -lt 32 -or
                    [BitConverter]::ToString($bytes, 0, 8) -ne '89-50-4E-47-0D-0A-1A-0A' -or
                    [BitConverter]::ToString($bytes, $bytes.Length - 12) -ne '00-00-00-00-49-45-4E-44-AE-42-60-82') {
                    throw "Incomplete PNG for $asset."
                }
                $bitmap = [Drawing.Bitmap]::new($file)
                try {
                    if ($bitmap.Width -lt 1 -or $bitmap.Height -lt 1) { throw 'Invalid dimensions.' }
                    $null = $bitmap.GetPixel($bitmap.Width - 1, $bitmap.Height - 1)
                    "Decoded $asset via preview ($($bitmap.Width)x$($bitmap.Height))"
                } finally { $bitmap.Dispose() }
            } else {
                $sticker = [IO.File]::ReadAllText($file) | ConvertFrom-Json
                if ($meta -notmatch ' application/json\b' -or !$sticker.layers -or $sticker.op -le $sticker.ip) {
                    throw 'Missing animation layers or frames.'
                }
                "Parsed public Discord sticker via preview ($case)"
            }
        } finally { Remove-Item -LiteralPath $file -Force }
    }
}

function Read-SlipstreamBaseline {
    $routes = Get-NetRoute -AddressFamily IPv4 | ForEach-Object {
        '{0}|{1}|{2}|{3}' -f $_.ifIndex, $_.DestinationPrefix, $_.NextHop, $_.RouteMetric
    } | Sort-Object
    $dns = Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object {
        '{0}|{1}' -f $_.InterfaceIndex, ($_.ServerAddresses -join ',')
    } | Sort-Object
    $proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
        Select-Object ProxyEnable, ProxyServer, AutoConfigURL
    [pscustomobject]@{
        Routes = $routes -join ';'
        Dns = $dns -join ';'
        Proxy = $proxy | ConvertTo-Json -Compress
        Adapters = @(Get-NetAdapter -IncludeHidden | Where-Object Name -like 'Slipstream-*').Count
    }
}

function Test-SlipstreamUdp([Net.IPAddress]$Address) {
    $udp = New-Object Net.Sockets.UdpClient
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $udp.Client.ReceiveTimeout = 4000
        $udp.Connect($Address, 3478)
        if ($udp.Client.LocalEndPoint.Address.ToString() -ne '192.0.2.1') {
            throw 'STUN did not take the preview route.'
        }
        # Binding request with a fresh 96-bit transaction ID. Discard mapped addresses.
        $request = New-Object byte[] 20
        $rng.GetBytes($request)
        [array]::Copy([byte[]](0, 1, 0, 0, 33, 18, 164, 66), 0, $request, 0, 8)
        if ($udp.Send($request, $request.Length) -ne 20) { throw 'Short STUN send.' }
        $peer = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        $reply = $udp.Receive([ref]$peer)
        if ($reply.Length -lt 20 -or $reply[0] -ne 1 -or $reply[1] -ne 1 -or
            ($reply[2] * 256 + $reply[3]) -ne ($reply.Length - 20) -or
            [BitConverter]::ToString($request, 4, 16) -ne [BitConverter]::ToString($reply, 4, 16)) {
            throw 'Unexpected STUN reply.'
        }
        'UDP binding response via preview'
    } finally {
        $udp.Dispose()
        $rng.Dispose()
    }
}

$stun = [Net.Dns]::GetHostAddresses('stun.cloudflare.com.') |
    Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
if (!$stun) { throw 'STUN name did not resolve.' }
$before = Read-SlipstreamBaseline
if ($before.Adapters -or (Get-Process slipstream-windows-system -ErrorAction SilentlyContinue)) {
    throw 'A preview is already running.'
}
$process = Start-Process -Verb RunAs -FilePath $exe -WorkingDirectory $folder -ArgumentList '--trial','90' -PassThru
try {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $lastCount = 0
    do {
        if ($process.HasExited -or $timer.Elapsed.TotalSeconds -gt 30) { throw 'Preview not ready.' }
        Start-Sleep -Milliseconds 500
        $routes = @(Get-NetRoute -AddressFamily IPv4 | Where-Object InterfaceAlias -like 'Slipstream-*')
        $active = $routes.Count -gt 0 -and $routes.Count -eq $lastCount
        $lastCount = $routes.Count
    } until ($active)
    Test-SlipstreamUdp $stun
    $result = & curl.exe -q -4 -sS --max-time 10 -o NUL --write-out '%{http_code} %{local_ip} %{size_download}' https://example.com/
    if ($LASTEXITCODE -ne 0 -or $result -notmatch '^200 192\.0\.2\.1 [1-9]\d*$') {
        throw 'Missing HTTPS response via preview.'
    }
    'HTTPS 200 via preview'
    if ($DiscordMedia) { Test-SlipstreamDiscordMedia }
    $delay = [Math]::Max(0, 35000 - [int]$timer.ElapsedMilliseconds)
    if ($process.WaitForExit($delay)) { throw 'Preview stopped early.' }
    Test-SlipstreamUdp $stun
} finally {
    # Never terminate the client mid-cleanup, even on a failed public check.
    if (!$process.WaitForExit(115000)) { throw 'Preview did not stop in time.' }
    $after = Read-SlipstreamBaseline
    foreach ($field in 'Routes','Dns','Proxy','Adapters') {
        if ($before.$field -cne $after.$field) { throw "Baseline mismatch in $field." }
    }
    if ($process.ExitCode -ne 0) { throw 'Preview exited with an error.' }
    'Original IPv4 routes, IPv4 DNS servers, proxy settings and adapter count confirmed'
}
