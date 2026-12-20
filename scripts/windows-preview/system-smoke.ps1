# -RunningDesktop checks an existing session without starting a second
# owner, elevating, changing routes or stopping anything. -Trial is VM-only.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
    [switch]$Trial,
    [switch]$RunningDesktop,
    [switch]$DiscordPair,
    [switch]$DiscordPairProgress,
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedTraySha256,
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedPreviewSha256,
    [switch]$RequireOver300s,
    [switch]$DiscordMedia,
    [switch]$DiscordEdge,
    [switch]$DiscordThumbnails,
    [switch]$DiscordComparison,
    [switch]$DiscordStandalone,
    [ValidateRange(0,240)][int]$GatewayWatchSeconds = 0
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Requires Windows.' }
if ($RunningDesktop -and ($Trial -or $DiscordComparison -or $DiscordStandalone)) {
    throw 'Check a running desktop session separately from trials and comparisons.'
}
if ($DiscordPair -and (!$RunningDesktop -or !$ExpectedTraySha256 -or !$ExpectedPreviewSha256)) {
    throw '-DiscordPair requires -RunningDesktop, -ExpectedTraySha256 and -ExpectedPreviewSha256.'
}
if ($DiscordPairProgress -and (!$DiscordPair -or $DiscordMedia -or $DiscordEdge -or $DiscordThumbnails)) {
    throw 'Read -DiscordPairProgress with -DiscordPair separately from browser or download checks.'
}
if ($GatewayWatchSeconds -and !$DiscordPairProgress) {
    throw '-GatewayWatchSeconds requires -DiscordPairProgress.'
}
if (!$DiscordPair -and ($ExpectedTraySha256 -or $ExpectedPreviewSha256 -or $RequireOver300s)) {
    throw 'The additional hashes and age check require -DiscordPair.'
}
if ($DiscordStandalone -and ($Trial -or $DiscordComparison)) {
    throw 'Run -DiscordStandalone by itself, outside any routing trial.'
}
if ($DiscordComparison -and $Trial) { throw 'Run the comparison outside any routing trial.' }
if (($DiscordMedia -or $DiscordEdge -or $DiscordThumbnails) -and !($Trial -or $RunningDesktop)) {
    throw 'Discord checks require -Trial or -RunningDesktop.'
}
if ($DiscordThumbnails -and ($DiscordMedia -or $DiscordEdge)) {
    throw 'Run -DiscordThumbnails in its own check.'
}
$folder = (Get-Item -LiteralPath $Directory).FullName
$exe = Join-Path $folder 'slipstream-windows-system.exe'
if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $ExpectedSha256) {
    throw 'Unexpected system executable.'
}
if (!$RunningDesktop) {
    & $exe --check
    if ($LASTEXITCODE -ne 0) { throw 'Preflight failed.' }
}

# Public Cheerful Choco animation. A small avatar and compressed Wave can
# both succeed while this 25-frame APNG ends mid-transfer after HTTP 200.
$packSticker = 'stickers/781291131828699156.png'

function Get-SlipstreamReferenceState {
    # Flowseal's installer records a profile label. Never run its batch
    # files, inspect service arguments, or print an arbitrary registry value.
    try { $service = Get-Service -Name zapret -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') { return 'absent' }
        return 'unknown'
    }
    try {
        $name = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\zapret' `
            -Name 'zapret-discord-youtube' -ErrorAction Stop
    } catch { $name = $null }
    if ($name -isnot [string] -or $name -notmatch '\Ageneral(?:-bf)?( \([a-z0-9 _-]{1,40}\))?(\.bat)?\z') {
        $name = 'unknown'
    }
    return "$($service.Status) profile=$name"
}

function Get-SlipstreamMediaBaseline {
    # The reference can run outside its service. Read only the names and
    # status needed for this check, never process arguments or registry data.
    $snapshot = foreach ($name in 'zapret','WinDivert','WinDivert14') {
        $class = if ($name -eq 'zapret') { 'Win32_Service' } else { 'Win32_SystemDriver' }
        $matchesFound = @(Get-CimInstance -ClassName $class -Filter "Name='$name'" `
            -Property State -ErrorAction Stop)
        if ($matchesFound.Count -eq 0) { "$name absent" }
        elseif ($matchesFound.Count -eq 1 -and $matchesFound[0].State -eq 'Stopped') { "$name stopped" }
        else { throw "Cannot isolate the media check. $name is active or its state is unknown." }
    }
    $external = @(Get-CimInstance -ClassName Win32_Process `
        -Filter "Name='winws.exe' OR Name='winws2.exe'" -Property Name -ErrorAction Stop)
    if ($external.Count) { throw 'Cannot isolate the media check. A reference process is running.' }
    return ($snapshot -join ', ')
}

function Test-SlipstreamStandaloneMedia {
    # Exactly one request through the packaged gateway. A direct download
    # need not succeed on the affected connection.
    $PSNativeCommandUseErrorActionPreference = $false
    $before = Get-SlipstreamMediaBaseline
    try {
        $lines = @(& $exe --check-discord-media 2>&1)
        $result = $LASTEXITCODE
    } finally {
        # Windows PowerShell may raise on native stderr before returning an exit code.
        $after = Get-SlipstreamMediaBaseline
    }
    if ($before -cne $after) { throw 'Service state changed during the standalone check.' }
    $lines | Write-Output
    $expected = 'Discord CDN: complete public sticker, 471047 bytes, SHA-256 verified. Local relay only.'
    if ($result -ne 0 -or $lines.Count -ne 2 -or
        $lines[0] -cnotmatch '^Preflight passed\. Native (x64|ARM64)\. [0-9]+ IPv4 prefixes, Geph false\. No routes changed\.$' -or
        $lines[1] -cne $expected) {
        throw 'A single complete sticker on a native local relay was not verified.'
    }
    "Before and after the sticker request, $before, no winws or winws2 process."
}

if ($DiscordStandalone) {
    Test-SlipstreamStandaloneMedia
    return
}

if ($DiscordComparison) {
    # Compare one ordinary download and one local relay download. Different
    # TLS clients and possibly different peers. Neither changes routing.
    # Check both exit codes explicitly even with PowerShell 7 native errors enabled.
    $PSNativeCommandUseErrorActionPreference = $false
    $before = Get-SlipstreamReferenceState
    Write-Output "zapret service before: $before"
    $file = [IO.Path]::GetTempFileName()
    try {
        $http = & "$env:SystemRoot\System32\curl.exe" -q -4 -s --noproxy '*' `
            --max-time 15 --max-filesize 1048576 --header 'Accept-Encoding: identity' `
            --output $file --write-out '%{http_code}' "https://cdn.discordapp.com/$packSticker"
        $rc = $LASTEXITCODE
        $bytes = (Get-Item -LiteralPath $file).Length
        $verified = $rc -eq 0 -and $http -eq '200' -and $bytes -eq 471047 -and
            (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -eq
            '3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c'
        Write-Output "Windows curl: HTTP $http, bytes=$bytes, verified=$verified, exit=$rc"
    } finally { Remove-Item -LiteralPath $file -Force }
    & $exe --check-discord-media
    $result = $LASTEXITCODE
    $after = Get-SlipstreamReferenceState
    Write-Output "zapret service after: $after"
    if ($before -ne $after) { throw 'Service state changed during the comparison.' }
    if ($result -ne 0) { throw 'Slipstream did not verify the entire sticker.' }
    if (!$verified) { throw 'Windows curl did not verify the entire sticker.' }
    return
}
if (!$Trial -and !$RunningDesktop) { return }

function Test-SlipstreamDiscordMedia {
    # Public fixtures only. Do not fetch a private attachment, inherit curl
    # options from the user profile or follow a redirect to another host.
    Add-Type -AssemblyName System.Drawing
    $stickerPath = 'stickers/749054660769218631.json'
    $failures = @()
    $stickerHash = $null
    foreach ($case in 'embed/avatars/0.png','embed/avatars/1.png','compressed','identity','cdn.discordapp.com','media.discordapp.net') {
        $pack = $case -in 'cdn.discordapp.com','media.discordapp.net'
        $server = if ($pack) { $case } else { 'cdn.discordapp.com' }
        $asset = if ($pack) { $packSticker } elseif ($case.EndsWith('.png')) { $case } else { $stickerPath }
        # Exercise ordinary content negotiation AND the larger plain response.
        # Parsing the full animation is required in either case.
        # A scalar string splatted in Windows PowerShell becomes individual characters.
        $encoding = @('--compressed')
        if ($case -eq 'identity') { $encoding = @('-H', 'Accept-Encoding: identity') }
        $file = [IO.Path]::GetTempFileName()
        $headers = "$file.headers"
        try {
            $meta = & curl.exe -q -4 -sS --noproxy '*' @encoding --max-time 10 --max-filesize 1048576 -D $headers -o $file --write-out '%{http_code} %{local_ip} %{content_type}' "https://$server/$asset"
            if ($LASTEXITCODE -ne 0 -or $meta -notmatch '^200 192\.0\.2\.1 ') {
                $length = (Get-Item -LiteralPath $file).Length
                throw "Incomplete download via preview (curl exit $LASTEXITCODE, $length bytes)."
            }
            if ($asset.EndsWith('.png')) {
                $bytes = [IO.File]::ReadAllBytes($file)
                if ($meta -notmatch ' image/png\b' -or $bytes.Length -lt 32 -or
                    [BitConverter]::ToString($bytes, 0, 8) -ne '89-50-4E-47-0D-0A-1A-0A' -or
                    [BitConverter]::ToString($bytes, $bytes.Length - 12) -ne '00-00-00-00-49-45-4E-44-AE-42-60-82') {
                    throw "Incomplete PNG for $asset."
                }
                $expectedSide = 256
                if ($asset -eq $packSticker) {
                    $expectedSide = 320
                    # GDI+ can decode the first frame even if later frames are missing.
                    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne
                        '3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c') {
                        throw 'Unexpected animation bytes. Verify the public APNG fixture.'
                    }
                }
                $bitmap = [Drawing.Bitmap]::new($file)
                try {
                    if ($bitmap.Width -ne $expectedSide -or $bitmap.Height -ne $expectedSide) { throw 'Invalid dimensions.' }
                    $null = $bitmap.GetPixel($bitmap.Width - 1, $bitmap.Height - 1)
                    "Decoded $server/$asset via preview ($($bitmap.Width)x$($bitmap.Height))"
                } finally { $bitmap.Dispose() }
            } else {
                $compressed = [bool](Select-String -LiteralPath $headers -Pattern '^Content-Encoding:\s*(gzip|deflate|br|zstd)\s*$' -Quiet)
                if ($compressed -ne ($case -eq 'compressed')) { throw 'Unexpected sticker encoding.' }
                $sticker = [IO.File]::ReadAllText($file) | ConvertFrom-Json
                if ($meta -notmatch ' application/json\b' -or !$sticker.layers -or $sticker.op -le $sticker.ip) {
                    throw 'Missing animation layers or frames.'
                }
                $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
                if ($stickerHash -and $stickerHash -ne $hash) { throw 'Decoded sticker bodies differ.' }
                $stickerHash = $hash
                "Parsed public Discord sticker via preview ($case, $((Get-Item -LiteralPath $file).Length) decoded bytes)"
            }
        } catch {
            # A missing avatar must not hide a second, independent sticker failure.
            $failures += "$case - $($_.Exception.Message)"
        } finally {
            Remove-Item -LiteralPath $file -Force
            if (Test-Path -LiteralPath $headers) { Remove-Item -LiteralPath $headers -Force }
        }
    }
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
}

function Invoke-SlipstreamEdgeFixture {
    param([string]$Html, [switch]$DisableHttp2)
    # Check what a new browser profile actually renders. Independent of the
    # curl source-address check above. No proxy override, private URLs or logs.
    $edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
    if (!(Test-Path -LiteralPath $edge)) { throw 'Microsoft Edge is missing.' }
    $root = Join-Path ([IO.Path]::GetTempPath()) ('Slipstream-Edge-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $root
    try {
        $page = Join-Path $root 'media.html'
        [IO.File]::WriteAllText($page, $Html)
        $options = @("--user-data-dir=""$root\profile""", '--no-first-run', '--no-default-browser-check',
            '--disable-background-mode', '--disable-background-networking', '--disable-sync',
            '--headless=new', '--dump-dom', '--timeout=13000')
        if ($DisableHttp2) { $options += '--disable-http2' }
        $options += ([Uri]::new($page)).AbsoluteUri
        $start = [Diagnostics.ProcessStartInfo]::new($edge, ($options -join ' '))
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $browser = [Diagnostics.Process]::Start($start)
        try {
            $output = $browser.StandardOutput.ReadToEndAsync()
            $diagnostics = $browser.StandardError.ReadToEndAsync()
            if (!$browser.WaitForExit(22000)) { throw 'Edge media check timed out.' }
            $streams = [Threading.Tasks.Task[]]@($output, $diagnostics)
            if ($browser.ExitCode -ne 0 -or ![Threading.Tasks.Task]::WaitAll($streams, 2000)) {
                throw "Edge did not finish its DOM dump (exit $($browser.ExitCode))."
            }
            return $output.Result
        } finally {
            try {
                if (!$browser.HasExited) {
                    $browser.Kill()
                    if (!$browser.WaitForExit(2000)) { throw 'Temporary Edge process did not exit.' }
                }
            } finally { $browser.Dispose() }
        }
    } finally {
        # Edge can hold the fresh profile open briefly while its helpers exit.
        for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $root); $i++) {
            Remove-Item -LiteralPath $root -Force -Recurse -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $root) { Start-Sleep -Milliseconds 150 }
        }
        if (Test-Path -LiteralPath $root) { throw 'Temporary Edge profile cleanup failed.' }
    }
}

function Test-SlipstreamDiscordEdge {
    $html = '<body data-wave="pending">'
    foreach ($n in 0,1,2) {
        $html += "<img src='https://cdn.discordapp.com/embed/avatars/$n.png' onload='this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight'>"
    }
    # Keep one set of results per origin. Media does not serve the avatar fixtures.
    $origins = [ordered]@{ cdn = 'cdn.discordapp.com'; media = 'media.discordapp.net' }
    foreach ($key in $origins.Keys) {
        $html += "<img id='$key' data-src='https://$($origins[$key])/$packSticker' onload='this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight'>"
    }
    $html += @'
<script>
const proof = document.body.dataset;
async function digest(data) {
    const hash = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(hash), x => x.toString(16).padStart(2, "0")).join("");
}
async function asset(url, size) {
    const reply = await fetch(url, {credentials:"omit", redirect:"error"});
    if (reply.status !== 200) throw Error("HTTP status");
    const bytes = new Uint8Array(await reply.arrayBuffer());
    if (bytes.length !== size) throw Error("length");
    return bytes;
}
async function wave() {
    const bytes = await asset("https://cdn.discordapp.com/stickers/749054660769218631.json", 173015);
    const animation = JSON.parse(new TextDecoder().decode(bytes));
    if (animation.layers.length && animation.op > animation.ip) proof.wave = await digest(bytes);
}
async function sticker(id) {
    const pack = document.getElementById(id);
    const bytes = await asset(pack.dataset.src, 471047);
    // The displayed image, file hash and decoded frames share one response.
    pack.src = URL.createObjectURL(new Blob([bytes], {type:"image/png"}));
    pack.dataset.apng = await digest(bytes);
    const decoder = new ImageDecoder({type:"image/png", data:bytes, preferAnimation:true});
    try {
        await decoder.tracks.ready;
        await decoder.completed;
        const track = decoder.tracks.selectedTrack;
        if (!track.animated || track.frameCount !== 25) return;
        const canvas = document.createElement("canvas");
        canvas.width = canvas.height = 320;
        const ctx = canvas.getContext("2d", {willReadFrequently:true});
        ctx.globalCompositeOperation = "copy";
        const alpha = new Uint8Array(25 * 320 * 320);
        let cursor = 0;
        for (let frameIndex = 0; frameIndex < 25; ++frameIndex) {
            const {image, complete} = await decoder.decode({frameIndex, completeFramesOnly:true});
            try {
                if (!complete || image.displayWidth !== 320 || image.displayHeight !== 320) return;
                ctx.drawImage(image, 0, 0);
            } finally { image.close(); }
            const rgba = ctx.getImageData(0, 0, 320, 320).data;
            for (let i = 3; i < rgba.length; i += 4) alpha[cursor++] = rgba[i];
        }
        pack.dataset.frames = await digest(alpha);
    } finally { decoder.close(); }
}
// Keep --dump-dom waiting for asynchronous decodes without another HTTP request.
const barrier = new Image();
const deadline = performance.now() + 12500;
let pending = true, step = 0;
function tick() {
    if (pending && performance.now() < deadline) {
        barrier.src = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==#" + (++step);
    }
}
barrier.onload = tick;
tick();
Promise.allSettled([wave(), sticker("cdn"), sticker("media")]).then(() => { pending = false; });
</script>
'@
    $dom = Invoke-SlipstreamEdgeFixture -Html $html
    $images = [regex]::Matches($dom, 'alt="256x256"').Count
    $wave = $dom.Contains('<body data-wave="de893a35a69a958d7b16e0fcd253001bcfab8f9e81bcf8559181b63be1a909d8"')
    $ok = $images -eq 3 -and $wave
    $details = foreach ($key in $origins.Keys) {
        $tag = [regex]::Match($dom, ('<img id="' + $key + '"[^>]*>')).Value
        $apng = $tag.Contains(' data-apng="3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c"')
        $frames = $tag.Contains(' data-frames="0248073b647fc6c9e44fb7aba5d7832e228118e553a9e11a434fe8a57ab90811"')
        $rendered = $tag.Contains(' alt="320x320"')
        $ok = $ok -and $rendered -and $apng -and $frames
        "$($origins[$key]) rendered=$rendered APNG=$apng frames=$frames"
    }
    if (!$ok) { throw "Edge decoded $images/3 avatars, Wave=$wave. $($details -join ', ')." }
    'Edge decoded 3/3 avatars. Verified APNG (320x320, 25 frames) on both hosts and Wave (173015 bytes) by SHA-256.'
}

function Test-SlipstreamDiscordThumbnails {
    # One page per fresh profile, all twelve requests eligible at once.
    # The switch is a diagnostic comparison, not a change to the user's Edge.
    $stickers = @(
        '781291131828699156', '781291442961383434', '781291606493495306',
        '781321379546398740', '781321702805340200', '781321874650562560',
        '781321970301796372', '781322427820277791', '781322566060343296',
        '781322673527193620', '781322765641973770', '781322967127818240'
    )
    $html = '<body>'
    foreach ($id in $stickers) {
        $html += "<img alt='pending' src='https://cdn.discordapp.com/stickers/$id.webp?size=160' onload='this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight' onerror='this.alt=&quot;failed&quot;'>"
    }
    $failures = @()
    foreach ($mode in 'default','--disable-http2') {
        try {
            $dom = Invoke-SlipstreamEdgeFixture -Html $html -DisableHttp2:($mode -eq '--disable-http2')
            $decoded = [regex]::Matches($dom, 'alt="160x160"').Count
            $wrongSize = [regex]::Matches($dom, 'alt="\d+x\d+"').Count - $decoded
            $failed = [regex]::Matches($dom, 'alt="failed"').Count
            $pending = [regex]::Matches($dom, 'alt="pending"').Count
            "Edge thumbnails ($mode) decoded $decoded/12, wrong size $wrongSize, errors $failed, pending $pending."
            if ($decoded -ne 12 -or $wrongSize -or $failed -or $pending) {
                throw 'Expected all twelve 160x160 images.'
            }
        } catch {
            # Always collect both results. A better second run cannot excuse a failure.
            $failures += "Edge thumbnails ($mode) - $($_.Exception.Message)"
        }
    }
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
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

function Assert-SlipstreamDesktop {
    param([string]$Folder, [string]$ExpectedSha256, [string]$Previous, [ref]$SystemId)
    $tray = @(Get-Process -Name 'slipstream-windows-desktop' -ErrorAction SilentlyContinue)
    $owner = @(Get-Process -Name 'slipstream-windows-system' -ErrorAction SilentlyContinue)
    if ($tray.Count -ne 1 -or $owner.Count -ne 1) { throw 'Expected a single desktop and system helper.' }
    $tray = $tray[0]
    $owner = $owner[0]
    $image = Join-Path $Folder 'slipstream-windows-system.exe'
    if ($tray.SessionId -le 0 -or $owner.SessionId -ne $tray.SessionId -or
        $tray.Path -ne (Join-Path $Folder 'slipstream-windows-desktop.exe') -or
        $owner.Path -ne $image -or (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ne $ExpectedSha256) {
        throw 'Cannot confirm the installed desktop and system helper in the same interactive session.'
    }
    $stamp = '{0}:{1}/{2}:{3}' -f $tray.Id, $tray.StartTime.Ticks, $owner.Id, $owner.StartTime.Ticks
    if ($DiscordPair) {
        # A client process alone cannot establish the route. Keep the
        # standalone verdict separate from a check with another client up.
        if (Get-CimInstance -ClassName Win32_Process -Filter "Name='geph5-client.exe'" -Property Name -ErrorAction Stop) {
            throw 'Cannot isolate the Discord check while a Geph client is running.'
        }
        $preview = @(Get-Process -Name 'slipstream-windows-preview' -ErrorAction SilentlyContinue)
        if ($preview.Count -ne 1 -or $preview[0].SessionId -ne $tray.SessionId -or
            $preview[0].Path -ne (Join-Path $Folder 'slipstream-windows-preview.exe')) {
            throw 'Expected one installed Discord helper in the desktop session.'
        }
        $preview = $preview[0]
        if ($RequireOver300s -and ($owner.StartTime.ToUniversalTime() -ge [datetime]::UtcNow.AddSeconds(-300) -or
            $preview.StartTime.ToUniversalTime() -ge [datetime]::UtcNow.AddSeconds(-300))) {
            throw 'Both Discord helpers must already have been running for over 300 seconds.'
        }
        try {
            if ((Get-FileHash -LiteralPath $tray.Path -Algorithm SHA256).Hash -ne $ExpectedTraySha256 -or
                (Get-FileHash -LiteralPath $preview.Path -Algorithm SHA256).Hash -ne $ExpectedPreviewSha256) {
                throw 'Unexpected desktop build.'
            }
            # Query only the verified helper images. Keep the shared lease in memory only.
            $lease = $null
            foreach ($role in 'system','client') {
                $helper = if ($role -eq 'system') { $owner } else { $preview }
                $filter = 'ProcessId={0} AND SessionId={1} AND ExecutablePath="{2}"' -f
                    $helper.Id, $tray.SessionId, $helper.Path.Replace('\', '\\')
                $row = @(Get-CimInstance -ClassName Win32_Process -Filter $filter -Property CommandLine -ErrorAction Stop)
                $pattern = '\A(?:"[^"]+"|\S+)\s+--desktop-discord-' + $role + '\s+(' + $tray.Id + '-(?!0{32}\z)[0-9a-f]{32})\z'
                if ($row.Count -ne 1 -or $row[0].CommandLine -cnotmatch $pattern -or
                    ($lease -and $Matches[1] -cne $lease)) { throw 'Unexpected Discord session.' }
                $lease = $Matches[1]
            }
        } catch { throw 'Cannot verify the desktop build and paired Discord helpers.' }
        if ($preview.HasExited) { throw 'Discord helper exited during the check.' }
        $stamp += '/{0}:{1}' -f $preview.Id, $preview.StartTime.Ticks
    }
    if ($tray.HasExited -or $owner.HasExited -or ($Previous -and $stamp -cne $Previous)) {
        throw 'The desktop session ended or changed during the check.'
    }
    if ($PSBoundParameters.ContainsKey('SystemId')) { $SystemId.Value = $owner.Id }
    return $stamp
}

function Read-SlipstreamProgressFlag {
    param([string]$Name)
    # Never create, own or wait on a marker. A denied read is not a missing flag.
    try {
        $rights = [Security.AccessControl.MutexRights]::Synchronize
        $marker = if ($PSVersionTable.PSEdition -eq 'Desktop') {
            [Threading.Mutex]::OpenExisting($Name, $rights)
        } else {
            [Threading.MutexAcl]::OpenExisting($Name, $rights)
        }
        $marker.Dispose()
        return 'observed'
    } catch [Threading.WaitHandleCannotBeOpenedException] {
        return 'not observed'
    } catch {
        return 'unavailable'
    }
}

function Read-SlipstreamUdpSnapshot {
    param([int]$SystemId, [switch]$Flow)
    # Discovery and recent traffic change independently. For each family
    # accept only one state, stable over two complete reads.
    $prefix = "Global\Slipstream-VoiceProgress-$SystemId-Udp"
    if ($Flow) {
        $prefix += 'Flow'
        $states = 'Idle','Quiet','Sent','Queued','Duplex','Split'
    } else {
        $states = 'Idle','Prepared','Waiting','Exchanged','Expired','Unknown'
    }
    $previous = $null
    foreach ($pass in 1,2) {
        $current = $null
        foreach ($state in $states) {
            $flag = Read-SlipstreamProgressFlag "$prefix$state"
            if ($flag -eq 'not observed') { continue }
            if ($flag -ne 'observed' -or $current) { return 'unavailable' }
            $current = $state
        }
        if ((Read-SlipstreamProgressFlag ($prefix + 'MarkerError')) -ne 'not observed' -or
            !$current -or ($pass -eq 2 -and $current -ne $previous)) { return 'unavailable' }
        $previous = $current
    }
    return $previous
}

function Read-SlipstreamDiscordProgress {
    param([ValidateRange(0,240)][int]$WatchSeconds = 0)
    # Unlike a standalone test, this snapshot is useful while the session's
    # driver is live. It makes no claim about isolation or complete responses.
    $systemId = 0
    $initial = Assert-SlipstreamDesktop $folder $ExpectedSha256 -SystemId ([ref]$systemId)
    $index = Get-SlipstreamDesktopIndex
    # This result belongs to the first attempt, which may finish after a retry.
    # Older helpers publish none of these markers.
    $firstGateway = @(
        'GatewayFirstPaired','GatewayFirstPairedOuter','GatewayFirstUnverified','GatewayFirstUnbound'
        'GatewayFirstDnsMiss','GatewayFirstBothMiss','GatewayFirstOpenError','GatewayFirstCancelled'
        'GatewayFirstControllerError'
    )
    $firstResult = $null
    $gateway = $firstGateway + @(
        'GatewayOpen','GatewayOpenError','GatewayPaired','GatewayGap','GatewayPartialEof','GatewayEmptyEof','GatewayRead'
        'GatewayReset','GatewayAckStall','GatewayUpload','GatewayInputError','GatewayWriteError'
        'GatewayShutdownError','GatewayTimeout','GatewayDelivery'
        'GatewayOuter','GatewayUnverified','GatewayUnbound','GatewayDnsMiss'
        'GatewayFastFailure','GatewayChanged','GatewayMarkerError'
    )
    $all = @('CdnRelay','CdnFlight','CdnOriginal','MirrorRelay','MirrorFlight','MirrorOriginal') +
        $gateway + @('CheckedFour','PreparedFour','Limited','MediaMarkerError')
    # Timestamp a group only after reading it. Ordering within a sample
    # is unknown. Do not publish anything until the identity recheck.
    $seen = @{}
    $unreadable = @{}
    $timeline = for ($sample = 0; $sample -le $WatchSeconds; $sample++) {
        if ($sample) { Start-Sleep -Seconds 1 }
        $labels = if ($sample -eq $WatchSeconds) { $all } else { $gateway }
        $fresh = @()
        $errors = @()
        $rows = foreach ($label in $labels) {
            $state = Read-SlipstreamProgressFlag "Global\Slipstream-VoiceProgress-$systemId-$label"
            if ($label -in $firstGateway -and $state -ne 'not observed') {
                if ($state -ne 'observed' -or ($firstResult -and $label -ne $firstResult)) {
                    throw 'Cannot verify a unique first Gateway result.'
                }
                $firstResult = $label
            }
            if ($label -eq 'GatewayMarkerError' -and $state -ne 'not observed') {
                throw 'Cannot verify Gateway markers.'
            }
            if ($WatchSeconds -and $label -in $gateway) {
                if ($state -eq 'observed' -and !$seen[$label]) {
                    $seen[$label] = $true
                    $fresh += $label
                } elseif ($state -eq 'unavailable' -and !$unreadable[$label]) {
                    $unreadable[$label] = $true
                    $errors += $label
                } elseif ($state -eq 'not observed' -and $seen[$label]) {
                    throw 'A cumulative Gateway marker disappeared.'
                }
            }
            "$label=$state"
        }
        if ($WatchSeconds -and (!$sample -or $fresh.Count -or $errors.Count -or $sample -eq $WatchSeconds)) {
            $stamp = [datetime]::Now.ToString('yyyy-MM-dd HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
            $kind = if ($sample) { 'firstSeen' } else { 'baseline' }
            $note = if ($errors.Count) { " unreadable=$($errors -join ',')" } else { '' }
            $value = if ($fresh.Count) { $fresh -join ',' } else { '-' }
            "Gateway sample $sample $stamp $kind=$value$note"
        }
    }
    $udpFlow = Read-SlipstreamUdpSnapshot $systemId -Flow
    $udp = Read-SlipstreamUdpSnapshot $systemId
    # Each marker may be stable while the helper is replacing the pair.
    # Idle can also mean that discovery aged out during a long call.
    if ($udp -in 'Prepared','Waiting','Expired','Unknown' -and $udpFlow -ne 'Idle') {
        $udpFlow = 'unavailable'
    }
    $null = Assert-SlipstreamDesktop $folder $ExpectedSha256 $initial
    if ($index -ne (Get-SlipstreamDesktopIndex)) { throw 'Slipstream IPv4 adapter changed during the check.' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $tag = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($initial)), 0, 8).Replace('-', '') }
    finally { $sha.Dispose() }
    "Discord session $tag, cumulative markers. Delivery, rendering, audio and isolation are unverified."
    if ($WatchSeconds) { $timeline }
    $rows
    "UdpFlow10s=$udpFlow"
    "UdpLatestPair=$udp"
}

function Test-SlipstreamTraffic {
    $failures = @()
    try { Test-SlipstreamUdp $stun } catch { $failures += $_.Exception.Message }
    try {
        $result = & curl.exe -q -4 -sS --noproxy '*' --max-time 10 -o NUL --write-out '%{http_code} %{local_ip} %{size_download}' https://example.com/
        if ($LASTEXITCODE -ne 0 -or $result -notmatch '^200 192\.0\.2\.1 [1-9]\d*$') {
            throw 'Missing HTTPS response via preview.'
        }
        'HTTPS 200 via preview'
    } catch { $failures += $_.Exception.Message }
    if ($DiscordThumbnails) {
        try { Test-SlipstreamDiscordThumbnails } catch { $failures += $_.Exception.Message }
    }
    if ($DiscordEdge) {
        try { Test-SlipstreamDiscordEdge } catch { $failures += $_.Exception.Message }
    }
    if ($DiscordMedia) {
        try { Test-SlipstreamDiscordMedia } catch { $failures += $_.Exception.Message }
    }
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
}

function Get-SlipstreamDesktopIndex {
    $links = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '192.0.2.1' -ErrorAction SilentlyContinue)
    if ($links.Count -ne 1 -or $links[0].InterfaceAlias -notlike 'Slipstream-*' -or $links[0].InterfaceIndex -le 0) {
        throw 'The installed desktop has no active Slipstream IPv4 adapter.'
    }
    $links[0].InterfaceIndex
}

function Test-SlipstreamRunningDesktop {
    $initial = Assert-SlipstreamDesktop $folder $ExpectedSha256
    $baseline = Get-SlipstreamMediaBaseline
    $index = Get-SlipstreamDesktopIndex
    try { Test-SlipstreamTraffic } finally {
        $null = Assert-SlipstreamDesktop $folder $ExpectedSha256 $initial
        if ($index -ne (Get-SlipstreamDesktopIndex)) { throw 'Slipstream IPv4 adapter changed during the check.' }
        if ($baseline -cne (Get-SlipstreamMediaBaseline)) { throw 'Reference service state changed.' }
    }
    'Traffic checks passed with the same desktop session still running.'
}

if ($DiscordPairProgress) {
    Read-SlipstreamDiscordProgress -WatchSeconds $GatewayWatchSeconds
    return
}
$stun = [Net.Dns]::GetHostAddresses('stun.cloudflare.com.') |
    Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
if (!$stun) { throw 'STUN name did not resolve.' }
if ($RunningDesktop) {
    Test-SlipstreamRunningDesktop
    return
}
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
    Test-SlipstreamTraffic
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
