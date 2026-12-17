#Requires -Version 5.1
# Run once from the internal x64 bundle directory. The trial owns its cleanup.
param(
    [switch]$PinCurrentAnswer, [switch]$MediaMirror, [switch]$BothSites, [switch]$TwoProfiles,
    [switch]$WindowsCurl, [switch]$WindowsGallery, [switch]$PreviewGallery, [string]$ExpectedPreviewSha256,
    [switch]$RepeatPreview, [switch]$DiscordApplication, [switch]$DiscordSession, [switch]$SessionEdge, [switch]$DiscordDesktop,
    [switch]$ScopedGallery
)
$ErrorActionPreference = 'Stop'

function Get-AdaptiveProfileCount {
    param(
        [switch]$PinCurrentAnswer, [switch]$MediaMirror, [switch]$BothSites, [switch]$TwoProfiles,
        [switch]$WindowsCurl, [switch]$WindowsGallery, [switch]$PreviewGallery, [string]$ExpectedPreviewSha256,
        [switch]$RepeatPreview, [switch]$DiscordApplication, [switch]$DiscordSession, [switch]$SessionEdge, [switch]$DiscordDesktop,
        [switch]$ScopedGallery
    )
    if ($ScopedGallery -and (!$PreviewGallery -or $DiscordSession)) {
        throw 'Use -ScopedGallery only with -PreviewGallery outside a Discord session.'
    }
    if ($DiscordDesktop -and (!$DiscordSession -or $PinCurrentAnswer -or !($SessionEdge -xor $PreviewGallery))) {
        throw 'Use -DiscordDesktop with -DiscordSession, ordinary Windows DNS and exactly one of -SessionEdge or -PreviewGallery.'
    }
    if ($SessionEdge -and !$DiscordSession) { throw 'Use -SessionEdge only with -DiscordSession.' }
    if ($DiscordSession -and (!$BothSites -or !$WindowsCurl -or !$DiscordApplication)) {
        throw 'Use -DiscordSession only with -BothSites -WindowsCurl -DiscordApplication.'
    }
    if ($DiscordApplication -and (!$BothSites -or !$WindowsCurl)) {
        throw 'Use -DiscordApplication only with -BothSites -WindowsCurl.'
    }
    if ($RepeatPreview -and !$PreviewGallery) { throw '-RepeatPreview requires -PreviewGallery.' }
    if ($PreviewGallery) {
        if (!$BothSites -or $PinCurrentAnswer -or $MediaMirror -or $TwoProfiles -or $WindowsGallery -or
            $SessionEdge -or ($WindowsCurl -and !$DiscordSession) -or ($DiscordSession -and $RepeatPreview)) {
            throw 'Use -PreviewGallery only with -BothSites and ordinary Windows DNS.'
        }
        if ($ExpectedPreviewSha256 -cnotmatch '\A[0-9a-fA-F]{64}\z') {
            throw '-PreviewGallery requires -ExpectedPreviewSha256 with 64 hexadecimal digits.'
        }
    } elseif ($PSBoundParameters.ContainsKey('ExpectedPreviewSha256')) {
        throw '-ExpectedPreviewSha256 requires -PreviewGallery.'
    }
    if ($BothSites -and $MediaMirror) { throw 'Choose either -BothSites or -MediaMirror.' }
    if ($TwoProfiles -and !$BothSites) { throw '-TwoProfiles requires -BothSites.' }
    if ($WindowsGallery -and (!$BothSites -or $PinCurrentAnswer -or $TwoProfiles -or $WindowsCurl)) {
        throw 'Use -WindowsGallery only with -BothSites and ordinary Windows DNS.'
    }
    if ($WindowsCurl -and (!$BothSites -or ($PinCurrentAnswer -and !$SessionEdge) -or $TwoProfiles -or $MediaMirror)) {
        throw 'Use -WindowsCurl only with -BothSites and ordinary Windows DNS.'
    }
    # Every round or cold profile requires one full animation per site.
    if ($SessionEdge -or ($DiscordSession -and $PreviewGallery)) { return 7 } # Five native pairs and one pair per clean profile.
    if ($DiscordSession) { return 5 } # Two more pairs after the first proofs expire.
    if ($DiscordApplication) { return 3 } # One parallel gallery and two sequential pairs.
    if ($TwoProfiles -or $WindowsCurl -or $RepeatPreview) { return 2 }
    return 1
}
$profileCount = Get-AdaptiveProfileCount @PSBoundParameters
$exe = Get-Item -LiteralPath '.\slipstream-windows-system.exe'
if ($WindowsCurl -or $WindowsGallery) {
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (!(Test-Path -LiteralPath $curl -PathType Leaf)) { throw 'Windows curl is missing.' }
}
if ($SessionEdge -or !($WindowsCurl -or $WindowsGallery -or $PreviewGallery)) {
    $edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
    if (!(Test-Path -LiteralPath $edge -PathType Leaf)) { throw 'Microsoft Edge is missing.' }
}

# The media mirror serves stickers but does not support embed avatars.
$cdn = 'cdn.discordapp.com'
$mirror = 'media.discordapp.net'

function Assert-PreviewHash {
    param([string]$Expected, [string]$Actual)
    if ($Expected -cnotmatch '\A[0-9a-fA-F]{64}\z' -or $Actual -ine $Expected) {
        throw 'Unexpected slipstream-windows-preview.exe SHA-256.'
    }
}

function Get-PreviewGalleryProof {
    param([int]$ExitCode, [string]$Output, [string]$Diagnostics = '')
    if ($ExitCode -ne 0) {
        # Never echo partial matches or any other browser diagnostics.
        $message = "Preview gallery exited with code $ExitCode."
        $count = '(0|[1-9][0-9]{0,19})'
        [uint64]$value = 0
        if ($Output -cmatch "\Apaired_gallery=(?:true|false) system_media=$count local=$count geph=$count exit_ok=(?:true|false)(?:\r?\n)?\z" -and
            [uint64]::TryParse($Matches[1], [ref]$value) -and [uint64]::TryParse($Matches[2], [ref]$value) -and
            [uint64]::TryParse($Matches[3], [ref]$value)) {
            $message += " $($Output.TrimEnd())"
        }
        $pack = '(?:load|error|timeout|abort|pending|unknown)'
        # A scoped gallery can render fully without both exact handoffs.
        # Report this only as a failure detail, never as a passing proof.
        if ($Diagnostics -cmatch "\Agallery_state cdn=(?:[0-9]|1[0-6])/16 pack=$pack mirror=(?:[0-9]|1[0-3])/13 pack=$pack(?:\r?\n)?\z" -or
            $Diagnostics -cmatch '\Agallery_render verified=true (?:cdn_handoff=false mirror_handoff=(?:true|false)|cdn_handoff=true mirror_handoff=false)(?:\r?\n)?\z') {
            $message += " $($Diagnostics.TrimEnd())"
        }
        throw $message
    }
    [uint64]$connections = 0
    if ($Output -cnotmatch '\Apaired_gallery=true system_media=([1-9][0-9]{0,19}) local=\1 geph=0 exit_ok=true(?:\r?\n)?\z' -or
        ![uint64]::TryParse($Matches[1], [ref]$connections) -or $connections -lt 2) {
        throw 'Missing or invalid preview gallery summary.'
    }
    $dials = ''
    if ($Diagnostics -cmatch '\Agallery_dials requests=[0-9]{1,20} candidates=[0-9]{1,20}(?:\r?\n)?\z') {
        $dials = $Diagnostics.TrimEnd()
    }
    return [pscustomobject]@{ Connections = $connections; Summary = $Output.TrimEnd(); Dials = $dials }
}

function New-PreviewGalleryStart {
    param([string]$Bundle, [switch]$ScopedGallery)
    $path = Join-Path $Bundle 'slipstream-windows-preview.exe'
    $argument = if ($ScopedGallery) { '--check-discord-scoped-gallery' } else { '--check-discord-gallery' }
    $start = [Diagnostics.ProcessStartInfo]::new($path, $argument)
    $start.WorkingDirectory = $Bundle
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    return $start
}

function Invoke-PreviewGalleryTest {
    param([Diagnostics.ProcessStartInfo]$Start)
    # Explicit pipes and process lifetime also work for a GUI-subsystem binary.
    $child = [Diagnostics.Process]::Start($Start)
    try {
        $output = $child.StandardOutput.ReadToEndAsync()
        $diagnostics = $child.StandardError.ReadToEndAsync()
        if (!$child.WaitForExit(30000)) { throw 'Preview gallery timed out.' }
        if (!$output.Wait(1000) -or !$diagnostics.Wait(1000)) { throw 'Preview gallery output did not close.' }
        return [pscustomobject]@{ ExitCode = $child.ExitCode; Output = $output.Result; Diagnostics = $diagnostics.Result }
    } finally {
        try {
            if (!$child.HasExited) {
                $child.Kill()
                if (!$child.WaitForExit(2000)) { throw 'Preview gallery did not exit after timeout.' }
            }
        } finally {
            $child.Dispose()
        }
    }
}

function Invoke-PreviewGallerySeries {
    param($Owner, [int]$Count, [Diagnostics.ProcessStartInfo]$Start)
    [uint64]$total = 0
    for ($round = 1; $round -le $Count; $round++) {
        if ($round -gt 1) {
            if ($Owner.WaitForExit(6000)) { throw 'Adaptive desktop exited during the preview gallery pause.' }
            Write-Host 'Desktop browser gallery idle 6000 ms'
        }
        if ($Owner.HasExited) { throw 'Adaptive desktop exited before preview gallery startup.' }
        $run = Invoke-PreviewGalleryTest $Start
        if ($Owner.HasExited) { throw 'Adaptive desktop exited before the preview gallery finished.' }
        $proof = Get-PreviewGalleryProof $run.ExitCode $run.Output $run.Diagnostics
        $total += $proof.Connections
        $label = if ($Count -gt 1) { " $round/$Count" } else { '' }
        Write-Host "Desktop browser gallery$label rc=$($run.ExitCode) $($proof.Summary)"
        if ($proof.Dials) { Write-Host "Desktop browser gallery$label $($proof.Dials)" }
    }
    return $total
}

function Invoke-PreviewSession {
    param($Owner, $SinceReady, [Diagnostics.ProcessStartInfo]$Start)
    # The same clock and proof-expiry interval as the ordinary Edge comparison.
    # Each fresh client process returns its own validated connection count.
    $counts = @(Invoke-DiscordSessionRepeat $Owner $SinceReady {
        param($phase)
        Write-Host "Desktop client session $phase at $($SinceReady.ElapsedMilliseconds) ms"
        Invoke-PreviewGallerySeries $Owner 1 $Start
    })
    if ($counts.Count -ne 2 -or $counts[0] -lt 2 -or $counts[1] -lt 2) {
        throw 'Missing one of the two preview client proofs.'
    }
    return [uint64]$counts[0] + [uint64]$counts[1]
}

function Assert-PreviewOwner {
    param([uint64]$Connections, [string]$Report)
    if ($Connections -lt 2 -or $Report -cne "Adaptive desktop TCP $Connections local $Connections Discord $Connections Geph 0 relay errors 0") {
        throw 'Preview gallery and system TCP counts do not match or a relay failed.'
    }
}

# The ready address is not a per-site selection. Only use the two verified
# preferences reported by this run, checked against their own DNS answers.
function Get-PairedDnsRules {
    param([string[]]$Preferred, [string[]]$CdnAnswers, [string[]]$MirrorAnswers, [hashtable]$Winners = @{})
    $pins = @{}
    foreach ($line in $Preferred) {
        if ($line -cnotmatch '\AAdaptive desktop preferred (CDN|Mirror) ([0-9]{1,3}(?:\.[0-9]{1,3}){3})\z') {
            throw 'Invalid preferred media address report.'
        }
        $site = $Matches[1]
        $ip = $Matches[2]
        [Net.IPAddress]$parsed = $null
        if ($pins.ContainsKey($site) -or ![Net.IPAddress]::TryParse($ip, [ref]$parsed) -or
            $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
            $parsed.IPAddressToString -cne $ip) {
            throw "Duplicate or invalid preferred $site IPv4."
        }
        $pins[$site] = $ip
    }
    if ($pins.Count -ne 2) { throw 'Expected one preferred IPv4 for each media site.' }
    if ($CdnAnswers -cnotcontains $pins.CDN) { throw 'Preferred CDN IPv4 missing from current CDN DNS answers.' }
    if ($MirrorAnswers -cnotcontains $pins.Mirror) { throw 'Preferred Mirror IPv4 missing from current Mirror DNS answers.' }
    $Winners.CDN = $pins.CDN
    $Winners.Mirror = $pins.Mirror
    return "MAP $cdn $($pins.CDN), MAP $mirror $($pins.Mirror)"
}

function Assert-PreferredDelivery {
    param([string[]]$Lines, [hashtable]$Winners, [int]$Minimum)
    foreach ($site in 'CDN', 'Mirror') {
        $ip = $Winners[$site]
        if (!$ip) { throw "No validated preferred $site IPv4." }
        $prefix = "Adaptive desktop peer $site $ip "
        $rows = @($Lines -clike "$prefix*")
        $pattern = '\A' + [regex]::Escape($prefix) + '([0-9]+)\z'
        if ($rows.Count -ne 1 -or $rows[0] -cnotmatch $pattern -or [uint64]$Matches[1] -lt $Minimum) {
            throw "Missing or insufficient delivery on the preferred $site IPv4."
        }
    }
}

# Standalone package fixtures. The offline helper checks every pin against
# media_check.rs and media_check/gallery.rs in the Windows CI checkout.
function Get-WindowsGallery {
    $rows = @'
embed/avatars/0.png 1268 2b4a9c8f3fc1e08227a34e42518a289c6b1229bec46b32bd44e32a1038447d3b
embed/avatars/1.png 1324 ca0dad323eee0d24eb0d75846e3d57fbf76750d8d0f4485a9f68e0fc4498e7d6
embed/avatars/2.png 1325 9a013cd568e05ca7eabd6169ca0fbbfaec75ce60e434a9e0e6e5060e54061ec1
stickers/781291131828699156.webp?size=160 6114 6fbd12b31be4e4493abc3461c8c0ffc3b673f8b3a9453ac1dbb1c85a36565a99
stickers/781291442961383434.webp?size=160 4730 b6ba14fab37c9b0b299fb9848ceab47c320fd646c13c0d8dcec84feefe98f877
stickers/781291606493495306.webp?size=160 4864 42a869dfcd74230e9c39a5133f57bacce498289e83e39bbcb5a27f482e134ceb
stickers/781321379546398740.webp?size=160 7146 2df9a86784826e48d46dd46a19c73fa7901944e249c2d74591b932203886f61e
stickers/781321702805340200.webp?size=160 4480 afd65e0656e624f2ed93e4357e9f72a37a3fa0dd9a01a9764b22041f66e1e46c
stickers/781321874650562560.webp?size=160 3256 8bd2c3bd419d5f106a8cc90cfdd95032bc2605ef1a6a014faa54742f1c76574a
stickers/781321970301796372.webp?size=160 6922 6d1efdb20870f0700b797c9c15f2d0f3ffd336255c207e15b96b20cb0d11d0c8
stickers/781322427820277791.webp?size=160 8040 5d94a4db2cb1cb30e2c8581f1644dc5f4ad615e0141b4d0a962ddb8210460584
stickers/781322566060343296.webp?size=160 4498 8491a38ec6329959d2a41df7cf9080408adefff6a292d4c7db5b7b426a9ae2b7
stickers/781322673527193620.webp?size=160 8488 fa7cb1dfcc093fe984b69dadea08959b05afecb7786e494c7b61d88601dfcb11
stickers/781322765641973770.webp?size=160 7336 7a5167b2f0f8c1c7197063ac9845f52a5a03c0cc1e73a4d4aca21667b878f07b
stickers/781322967127818240.webp?size=160 7116 14000d4491c9e865aa7105dfc4e5769484fa7f9af8993e2246fb6dfd0f84c552
'@
    foreach ($row in $rows -split '\r?\n') {
        $path, $size, $sha = $row.Split(' ')
        [pscustomobject]@{ Url = "https://$cdn/$path"; Size = [int]$size; Sha = $sha }
    }
    foreach ($site in $cdn,$mirror) {
        [pscustomobject]@{
            Url = "https://$site/stickers/781291131828699156.png"
            Size = 471047
            Sha = '3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c'
        }
    }
}

function Test-GalleryAsset {
    param($Asset, [string[]]$Rows, [long]$Length, [string]$Sha)
    # Parallel completions are unordered. Match the exact URL including the
    # query string and require a successful curl transfer for this file.
    $prefix = $Asset.Url + ' '
    $meta = @($Rows | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) })
    $mime = if ($Asset.Url.EndsWith('.png')) { 'image/png' } else { 'image/webp' }
    return ($meta.Count -eq 1 -and ($meta[0] -split ';', 2)[0] -ceq "$($Asset.Url) 0 200 192.0.2.1 $mime" -and
        $Length -eq $Asset.Size -and $Sha -eq $Asset.Sha)
}

function Invoke-WindowsGallery([Diagnostics.Process]$Owner) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $gallery = @(Get-WindowsGallery)
    if ($gallery.Count -ne 17) { throw 'Expected seventeen public gallery assets.' }
    $options = @('-q', '-4', '-sS', '--parallel', '--parallel-max', '17', '--noproxy', '*',
        '-H', '"Accept-Encoding: identity"', '--max-time', '15', '--max-filesize', '1048576',
        '--write-out', '"%{url_effective} %{exitcode} %{http_code} %{local_ip} %{content_type}\n"')
    for ($i = 0; $i -lt $gallery.Count; $i++) {
        $options += '-o', "$i.body", $gallery[$i].Url
    }
    $root = Join-Path ([IO.Path]::GetTempPath()) ('Slipstream-Gallery-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $root
    try {
        $start = [Diagnostics.ProcessStartInfo]::new($curl, ($options -join ' '))
        $start.WorkingDirectory = $root
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        if ($Owner.HasExited) { throw 'Native window expired before gallery startup.' }
        $transfer = [Diagnostics.Process]::Start($start)
        try {
            $output = $transfer.StandardOutput.ReadToEndAsync()
            $diagnostics = $transfer.StandardError.ReadToEndAsync()
            if (!$transfer.WaitForExit(20000)) { throw 'Windows curl gallery timed out.' }
            if ($Owner.HasExited -or !$output.Wait(1000) -or !$diagnostics.Wait(1000)) {
                throw 'Windows curl gallery did not finish in the trial window.'
            }
            $rows = $output.Result.TrimEnd() -split '\r?\n'
            $code = $transfer.ExitCode
        } finally {
            if (!$transfer.HasExited) {
                $transfer.Kill()
                [void]$transfer.WaitForExit(2000)
            }
            $transfer.Dispose()
        }
        $verified = 0
        for ($i = 0; $i -lt $gallery.Count; $i++) {
            $item = $gallery[$i]
            $file = Join-Path $root "$i.body"
            if (!(Test-Path -LiteralPath $file -PathType Leaf)) {
                Write-Host "Desktop native gallery missing $($item.Url)"
                continue
            }
            $bytes = (Get-Item -LiteralPath $file).Length
            $sha = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
            if (Test-GalleryAsset $item $rows $bytes $sha) {
                $verified++
            } else {
                Write-Host "Desktop native gallery failed $($item.Url) $bytes bytes"
            }
        }
        Write-Host "Desktop native gallery $verified/17 HTTP 200 on 192.0.2.1, MIME, size and SHA-256 verified, curl=$code"
        if ($verified -ne 17 -or $rows.Count -ne 17 -or $code -ne 0 -or
            $Owner.HasExited -or $clock.ElapsedMilliseconds -ge 25000) {
            throw 'Windows curl did not verify the full gallery in the trial window.'
        }
    } finally {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}

function Assert-WaveTransfer {
    param([string]$Mode, [string]$Meta, [long]$Decoded, [string[]]$Encodings, [string]$Digest)
    if ($Meta -notmatch '^200 192\.0\.2\.1 application/json(?:;[^\r\n]*)? ([0-9]+)$' -or $Decoded -ne 173015) {
        throw 'Wave source or length mismatch.'
    }
    $wire = [long]$Matches[1]
    if ($Mode -ceq 'compressed') {
        if ($wire -le 0 -or $wire -ge $Decoded -or $Encodings.Count -ne 1 -or
            $Encodings[0] -notmatch '^Content-Encoding:\s*(gzip|deflate|br|zstd)\s*$') {
            throw 'Wave not compressed.'
        }
    } elseif ($Mode -cne 'identity' -or $Encodings.Count -ne 0 -or $wire -ne $Decoded) {
        throw 'Wave identity transfer mismatch.'
    }
    if ($Digest -ne 'DE893A35A69A958D7B16E0FCD253001BCFAB8F9E81BCF8559181B63BE1A909D8') {
        throw 'Wave digest mismatch.'
    }
}

function Invoke-WaveTest([Diagnostics.Process]$Owner) {
    foreach ($case in 'compressed','identity') {
        if ($Owner.HasExited) { throw 'Adapter stopped before Wave.' }
        $file = [IO.Path]::GetTempFileName()
        $headers = "$file.headers"
        try {
            $encoding = @('--compressed')
            if ($case -eq 'identity') { $encoding = @('-H','Accept-Encoding: identity') }
            $meta = & $curl -q -4 -sS --noproxy '*' @encoding --max-time 6 --max-filesize 1048576 -D $headers -o $file --write-out '%{http_code} %{local_ip} %{content_type} %{size_download}' 'https://cdn.discordapp.com/stickers/749054660769218631.json'
            $code = $LASTEXITCODE
            $bytes = (Get-Item -LiteralPath $file).Length
            Write-Host "Desktop native Wave $case $meta decoded=$bytes curl=$code"
            if ($code -ne 0 -or $Owner.HasExited) { throw 'Wave client failed or adapter stopped.' }
            $enc = @(Get-Content -LiteralPath $headers | Where-Object { $_ -match '^Content-Encoding:' })
            $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
            Assert-WaveTransfer $case $meta $bytes $enc $digest
            $doc = [IO.File]::ReadAllText($file) | ConvertFrom-Json
            if ($doc.layers.Count -ne 2 -or $doc.ip -ne 0 -or $doc.op -ne 120) { throw 'Unexpected Wave animation.' }
            Write-Host "Desktop native Wave $case layers=$($doc.layers.Count) from=$($doc.ip) to=$($doc.op) sha=$digest"
        } finally {
            Remove-Item -LiteralPath $file -Force
            if (Test-Path -LiteralPath $headers) { Remove-Item -LiteralPath $headers -Force }
        }
    }
    Write-Host 'Desktop native Wave both formats verified'
}

function Invoke-OrdinaryWindows([Diagnostics.Process]$Owner) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($round in 1,2) {
        foreach ($site in $cdn,$mirror) {
            if ($Owner.HasExited -or $clock.ElapsedMilliseconds -gt 19000) { throw 'Native window expired' }
            $file = [IO.Path]::GetTempFileName()
            try {
                $meta = & $curl -q -4 -sS --noproxy '*' -H 'Accept-Encoding: identity' `
                    --max-time 5 --max-filesize 1048576 -o $file `
                    --write-out '%{http_code} %{local_ip} %{content_type}' "https://$site/stickers/781291131828699156.png"
                $code = $LASTEXITCODE
                $bytes = (Get-Item -LiteralPath $file).Length
                Write-Host "Desktop native $round $site $meta $bytes bytes curl=$code"
                if ($code -ne 0 -or $meta -cnotmatch '^200 192\.0\.2\.1 image/png\b' -or
                    $bytes -ne 471047 -or $Owner.HasExited) { throw 'Native transfer failed' }
                if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne
                    '3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c') {
                    throw 'Native hash mismatch'
                }
            } finally { Remove-Item -LiteralPath $file -Force }
        }
        Write-Host "Desktop native pair $round SHA-256 verified"
    }
}

function Assert-DiscordApplicationTransfer {
    param([string]$Site, [string]$Meta, [string]$Body)
    if ($Site -ceq 'gateway' -and $Meta -ceq '404 192.0.2.1') { return }
    if ($Site -cne 'login' -or $Meta -cne '200 192.0.2.1') {
        throw 'Unexpected Discord application HTTP status or source.'
    }
    # Validate the public discovery document only. Never dial its reply or open a session.
    try {
        if ($Body -cnotmatch '\A\s*\{') { throw 'Expected a JSON object.' }
        $doc = ConvertFrom-Json -InputObject $Body -ErrorAction Stop
        if ($doc.url -isnot [string] -or $doc.url -cnotmatch '\Awss://gateway\.discord\.gg/?\z') {
            throw 'Unexpected gateway URL.'
        }
    } catch { throw 'Invalid Discord gateway discovery response.' }
}

function Invoke-DiscordApplicationTest([Diagnostics.Process]$Owner) {
    foreach ($site in 'login','gateway') {
        $url = if ($site -ceq 'login') { 'https://discord.com/api/v10/gateway' } else { 'https://gateway.discord.gg/' }
        $file = [IO.Path]::GetTempFileName()
        try {
            if ($Owner.HasExited) { throw 'Adapter stopped before Discord application check.' }
            $meta = & $curl -q -4 -sS --noproxy '*' --interface '192.0.2.1' -H 'Accept-Encoding: identity' `
                --max-time 5 --max-filesize 65536 -o $file --write-out '%{http_code} %{local_ip}' $url
            if ($LASTEXITCODE -ne 0 -or $Owner.HasExited) { throw "Discord application check failed for $site." }
            Assert-DiscordApplicationTransfer $site $meta ([IO.File]::ReadAllText($file))
            Write-Host "Desktop native Discord $site $meta verified"
        } finally { Remove-Item -LiteralPath $file -Force }
    }
}

function Assert-DiscordCatalog {
    param([string]$Meta, [string]$Body)
    if ($Meta -cne '200 192.0.2.1') { throw 'Unexpected Discord catalog status or source.' }
    # A top-level array can be unwrapped by ConvertFrom-Json in Windows PowerShell.
    if ($Body -cnotmatch '\A\s*\{') { throw 'Invalid Discord catalog object.' }
    try { $catalog = ConvertFrom-Json -InputObject $Body -ErrorAction Stop }
    catch { throw 'Invalid Discord catalog JSON.' }
    if (!$catalog.PSObject.Properties['sticker_packs'] -or $catalog.sticker_packs -isnot [array]) {
        throw 'Invalid Discord catalog packs.'
    }
    foreach ($pack in $catalog.sticker_packs) {
        if ($null -eq $pack -or !$pack.PSObject.Properties['stickers'] -or $pack.stickers -isnot [array]) { continue }
        foreach ($sticker in $pack.stickers) {
            if ($null -ne $sticker -and $sticker.PSObject.Properties['id'] -and
                $sticker.id -is [string] -and $sticker.id -ceq '749054660769218631') { return }
        }
    }
    throw 'Missing public Wave sticker in Discord catalog.'
}

function Invoke-DiscordCatalog {
    param([Diagnostics.Process]$Owner, [ValidateSet('compressed','identity')][string]$Mode)
    if ($Owner.HasExited) { throw 'Adapter stopped before Discord catalog.' }
    $file = [IO.Path]::GetTempFileName()
    try {
        $encoding = @('--compressed')
        if ($Mode -eq 'identity') { $encoding = @('-H','Accept-Encoding: identity') }
        $meta = & $curl -q -4 -sS --noproxy '*' --interface '192.0.2.1' @encoding `
            --max-time 6 --max-filesize 4194304 -o $file --write-out '%{http_code} %{local_ip}|%{size_download}|%{time_total}' `
            'https://discord.com/api/v10/sticker-packs'
        $result = $LASTEXITCODE
        $bytes = (Get-Item -LiteralPath $file).Length
        $status, $download, $seconds = ([string]$meta).Split('|')
        $http = $status.Split(' ')[0]
        Write-Host "Discord catalog $Mode curl=$result http=$http downloaded=$download decoded=$bytes seconds=$seconds"
        if ($result -ne 0 -or $Owner.HasExited) { throw "Discord catalog $Mode transfer failed." }
        if ($bytes -gt 4194304) { throw 'Decoded Discord catalog exceeds 4 MiB.' }
        Assert-DiscordCatalog $status ([IO.File]::ReadAllText($file))
        Write-Host "Desktop native catalog $Mode verified bytes=$bytes"
    } finally { Remove-Item -LiteralPath $file -Force }
}

function Invoke-DiscordSessionRepeat {
    param($Owner, $SinceReady, [scriptblock]$Gallery)
    $repeatAt = 40000
    if ($Gallery -and !$Owner.HasExited) {
        if ($SinceReady.ElapsedMilliseconds -ge 40000) { throw 'First Edge gallery started too late.' }
        & $Gallery 'first'
        $finished = [int]$SinceReady.ElapsedMilliseconds
        if ($finished -ge 40000) { throw 'First Edge gallery finished too late.' }
        # A late first render must not put the two profiles back-to-back.
        # Offer the second cold profile the first request after the 26 s
        # refresh threshold, before the second round of native downloads.
        $repeatAt = [Math]::Max(40000, $finished + 27000)
        Write-Host "Edge first complete at $finished ms, repeat due at $repeatAt ms"
    }
    while (!$Owner.HasExited) {
        $delay = $repeatAt - [int]$SinceReady.ElapsedMilliseconds
        if ($delay -le 0) {
            Write-Host "Discord session repeat at $($SinceReady.ElapsedMilliseconds) ms after readiness"
            if ($Gallery) {
                & $Gallery 'late'
                if ($Owner.HasExited) { break }
            }
            Invoke-OrdinaryWindows $Owner
            return
        }
        if ($Owner.WaitForExit($delay)) { break }
    }
    throw 'Discord session exited before the repeat.'
}

function Assert-WindowsCurlOwner {
    param([string]$Report, [string]$Diagnostics, [switch]$DiscordApplication, [switch]$DiscordSession,
        [switch]$SessionEdge, [switch]$DiscordDesktop, [uint64]$PreviewConnections)
    $hasPreview = $PSBoundParameters.ContainsKey('PreviewConnections')
    if ($DiscordDesktop -and !$SessionEdge -and !$hasPreview) {
        throw 'Desktop check requires both Edge profiles or both preview galleries.'
    }
    if ($hasPreview -and (!$DiscordSession -or $SessionEdge -or $PreviewConnections -lt 4)) {
        throw 'Invalid preview connection count or mode.'
    }
    if ($SessionEdge -and !$DiscordSession) { throw 'Edge comparison requires the session.' }
    if ($DiscordSession -and !$DiscordApplication) { throw 'Discord session requires both application origins.' }
    if (!$DiscordApplication) {
        if ($Report -cne 'Adaptive desktop TCP 6 local 6 Discord 6 Geph 0 relay errors 0') {
            throw 'Expected six independent local Windows curl connections.'
        }
        return
    }
    if ($Report -cnotmatch '\AAdaptive desktop TCP ([1-9][0-9]*) local ([1-9][0-9]*) Discord \2 Geph 0 relay errors 0\z' -or
        [uint64]$Matches[2] -lt 8 -or [uint64]$Matches[1] -lt [uint64]$Matches[2]) {
        throw 'Unexpected Discord application connection totals.'
    }
    $discordTotal = [uint64]$Matches[2]
    $origins = @($Diagnostics -split '\r?\n' | Where-Object { $_ -clike 'Discord ordinary connections*' })
    if ($origins.Count -ne 1 -or $origins[0] -cnotmatch '\ADiscord ordinary connections login ([1-9][0-9]*) gateway ([1-9][0-9]*)\z') {
        throw 'Expected one Discord origin report with both connections.'
    }
    # Login and gateway connections are already included in the Discord total.
    # The parallel gallery needs at least one additional connection per name.
    $ordinary = [uint64]$Matches[1] + [uint64]$Matches[2]
    if ($DiscordSession) {
        if ([uint64]$Matches[1] -lt 3) {
            throw 'Expected discovery and two catalog connections on discord.com.'
        }
        # Do not let the desktop client or its updater satisfy a gallery
        # minimum. Count every non-media connection once, including handoffs.
        $updates = @($Diagnostics -split '\r?\n' | Where-Object { $_ -clike 'Discord updater opens*' })
        if ($updates.Count -or $DiscordDesktop) {
            if ($updates.Count -ne 1 -or $updates[0] -cnotmatch '\ADiscord updater opens ([0-9]+) delivery [0-9]+\z') {
                throw 'Expected one Discord updater report.'
            }
            $ordinary += [uint64]$Matches[1]
        }
        if ($DiscordDesktop) {
            $gateway = @($Diagnostics -split '\r?\n' | Where-Object { $_ -clike 'Discord gateway diagnostic*' })
            $login = @($Diagnostics -split '\r?\n' | Where-Object { $_ -clike 'Discord login diagnostic*' })
            if ($gateway.Count -ne 1 -or $gateway[0] -cne 'Discord gateway diagnostic handoffs 1' -or
                $login.Count -ne 1 -or $login[0] -cnotmatch '\ADiscord login diagnostic handoffs ([1-8]) upstream failures 0\z') {
                throw 'Expected one live gateway and successful login handoffs.'
            }
            $ordinary += 1 + [uint64]$Matches[1]
            $delivered = @($Diagnostics -split '\r?\n' | Where-Object { $_ -clike 'Discord origin handoff bytes*' })
            if ($delivered.Count -ne 1 -or $delivered[0] -cnotmatch '\ADiscord origin handoff bytes login [1-9][0-9]* gateway [1-9][0-9]*\z') {
                throw 'Expected response bytes for both Discord handoffs.'
            }
        }
        if ($discordTotal -lt (12 + $ordinary)) {
            throw 'Expected at least twelve independent media connections in addition to both origins.'
        }
        if ($PreviewConnections -and $discordTotal -lt (12 + $ordinary + $PreviewConnections)) {
            throw 'Expected all preview connections in addition to native and origin connections.'
        }
        # A cold profile may reuse one HTTP/2 connection across names.
        if ($SessionEdge -and $discordTotal -lt (14 + $ordinary)) {
            throw 'Expected two more media connections for the cold Edge profiles.'
        }
        $fresh = @($Diagnostics -split '\r?\n' | Where-Object { $_ -clike 'Discord session fresh proofs*' })
        if ($fresh.Count -ne 1 -or $fresh[0] -cnotmatch '\ADiscord session fresh proofs CDN [1-9][0-9]* Mirror [1-9][0-9]*\z') {
            throw 'Expected one Discord session report with fresh proofs for both sites.'
        }
    } elseif ($discordTotal -lt (8 + $ordinary)) {
        throw 'Expected at least eight independent media connections in addition to both origins.'
    }
}

if ($DiscordDesktop) {
    $trial = '--trial-discord-desktop'
} elseif ($DiscordSession) {
    $trial = '--trial-discord-session'
} elseif ($DiscordApplication) {
    $trial = '--trial-adaptive-discord'
} elseif ($BothSites) {
    $trial = '--trial-adaptive-pair'
} elseif ($MediaMirror) {
    $assetHost = $mirror
    $trial = '--trial-adaptive-mirror'
    $expectedAvatars = 0
} else {
    $assetHost = $cdn
    $trial = '--trial-adaptive-desktop'
    $expectedAvatars = 3
}

# Same public sticker order as system-smoke.ps1, all on one page.
$stickers = @(
    '781291131828699156', '781291442961383434', '781291606493495306',
    '781321379546398740', '781321702805340200', '781321874650562560',
    '781321970301796372', '781322427820277791', '781322566060343296',
    '781322673527193620', '781322765641973770', '781322967127818240'
)
function New-SiteImages {
    param([string]$SiteHost, [int]$AvatarCount, [string]$PackId)
    $measure = 'onload="this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight" onerror="this.alt=&quot;failed&quot;"'
    $images = ''
    for ($n = 0; $n -lt $AvatarCount; $n++) {
        $images += "<img data-kind='avatar' $measure src='https://$SiteHost/embed/avatars/$n.png'>"
    }
    foreach ($id in $stickers) {
        $images += "<img data-kind='thumbnail' $measure src='https://$SiteHost/stickers/$id.webp?size=160'>"
    }
    return $images + "<img data-kind='pack' $measure id='$PackId' data-src='https://$SiteHost/stickers/781291131828699156.png'>"
}

if ($BothSites) {
    # Keep both sets of results in the top-level DOM captured by --dump-dom.
    $html = '<!doctype html><body><section id="CDN" data-proof="pending">'
    $html += New-SiteImages $cdn 3 'cdn-pack'
    $html += '</section><section id="Mirror" data-proof="pending">'
    $html += New-SiteImages $mirror 0 'mirror-pack'
    $html += '</section>'
} else {
    $html = '<!doctype html><body data-proof="pending">'
    $html += New-SiteImages $assetHost $expectedAvatars 'pack'
}
$html += @'
<script>
async function verifyAnimation(bytes, result) {
    result.frames = "pending";
    const decoder = new ImageDecoder({type:"image/png", data:bytes, preferAnimation:true});
    try {
        await decoder.tracks.ready;
        await decoder.completed;
        const track = decoder.tracks.selectedTrack;
        if (!track.animated || track.frameCount !== 25) { result.frames = "track"; return; }
        const canvas = document.createElement("canvas");
        canvas.width = canvas.height = 320;
        const ctx = canvas.getContext("2d", {willReadFrequently:true});
        ctx.globalCompositeOperation = "copy";
        const alpha = new Uint8Array(25 * 320 * 320);
        let cursor = 0;
        for (let i=0; i<25; ++i) {
            const {image,complete} = await decoder.decode({frameIndex:i, completeFramesOnly:true});
            try {
                if (!complete || image.displayWidth !== 320 || image.displayHeight !== 320) {
                    result.frames = "incomplete";
                    return;
                }
                ctx.drawImage(image, 0, 0);
                const rgba = ctx.getImageData(0,0,320,320).data;
                for(let j=3;j<rgba.length;j+=4) alpha[cursor++] = rgba[j];
                result.frames = "decoded-" + (i+1);
            } finally { image.close(); }
        }
        const hash = await crypto.subtle.digest("SHA-256", alpha);
        const hex = Array.from(new Uint8Array(hash), b=>b.toString(16).padStart(2,"0")).join("");
        result.frames = hex === "0248073b647fc6c9e44fb7aba5d7832e228118e553a9e11a434fe8a57ab90811" ?
            "verified-25" : "mismatch";
    } finally { decoder.close(); }
}

// --dump-dom takes its snapshot at load. In paired mode this barrier
// also covers the two concurrent XHRs, without re-requesting any media.
function untilDecoded(task, paired = false) {
    let pending = true;
    let steps = 0;
    const deadline = performance.now() + 12500;
    const barrier = new Image();
    const tick = () => {
        if (pending && (paired ? performance.now() < deadline : steps < 4096)) {
            barrier.src = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==#" + (++steps);
        }
    };
    barrier.onload = tick;
    tick();
    task.finally(() => { pending = false; });
}

// XHR can clear status and responseText on error. Preserve only the
// furthest stage, observed status and largest download progress event.
// These are browser observations, never inputs to the image proof.
function observePack(png, pack) {
    let phase = "waiting", status = 0, loaded = 0;
    function sample(event) {
        if (png.readyState >= 2 && png.status) status = png.status;
        if (Number.isSafeInteger(event.loaded)) loaded = Math.max(loaded, event.loaded);
        if (png.readyState === 3 || loaded > 0) phase = "body";
        else if (status && phase === "waiting") phase = "headers";
        pack.dataset.peak = phase + "-" + status + "-" + loaded;
    }
    for (const name of ["loadstart", "readystatechange", "progress", "loadend"]) {
        png.addEventListener(name, sample);
    }
}

// A partial APNG may fire onload. Both proofs must use the rendered bytes.
async function verifyPack(png, pack, proof) {
    proof.proof = "http-" + png.status + "-bytes-" + png.responseText.length;
    if (png.status !== 200 || png.responseText.length !== 471047) return;
    // The APNG is byte-identical on both origins. A final response from
    // another URL cannot establish delivery from the requested endpoint.
    if (png.responseURL !== pack.dataset.src) {
        proof.proof = "unexpected-source";
        return;
    }
    const bytes = Uint8Array.from(png.responseText, c => c.charCodeAt(0));
    const end = [0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130];
    if (end.every((byte, i) => byte === bytes[bytes.length - end.length + i])) {
        proof.proof = "hash-pending";
        const fullHash = crypto.subtle.digest("SHA-256", bytes).then(hash => {
            const hex = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
            proof.proof = hex === "3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c"
                ? "verified" : "hash-mismatch";
        });
        const checked = Promise.all([fullHash,verifyAnimation(bytes,proof)]).catch(() => {proof.frames = "error";});
        pack.src = URL.createObjectURL(new Blob([bytes], {type:"image/png"}));
        return checked;
    }
}

const sites = document.querySelectorAll("section[data-proof]");
if (sites.length) {
    const transfers = Array.from(sites, async site => {
        const pack = site.querySelector("img[data-src]");
        const png = new XMLHttpRequest();
        png.open("GET", pack.dataset.src, true);
        png.overrideMimeType("text/plain; charset=x-user-defined");
        png.timeout = 12000;
        observePack(png, pack);
        // A status of zero alone cannot distinguish a timeout from an error.
        for (const event of ["load", "error", "timeout", "abort"]) {
            png.addEventListener(event, () => { pack.dataset.transfer = event; });
        }
        await new Promise(resolve => { png.onloadend = resolve; png.send(); });
        return verifyPack(png, pack, site.dataset);
    });
    untilDecoded(Promise.allSettled(transfers), true);
} else {
    const pack = document.getElementById("pack");
    const png = new XMLHttpRequest();
    png.open("GET", pack.dataset.src, false);
    png.overrideMimeType("text/plain; charset=x-user-defined");
    observePack(png, pack);
    try { png.send(); pack.dataset.transfer = "load"; }
    catch (error) { pack.dataset.transfer = "error"; throw error; }
    untilDecoded(verifyPack(png, pack, document.body.dataset));
}
</script></body>
'@

# Project the fixed fixture DOM to counts only. An image error can be
# either a transfer or a decode failure. The APNG has its own XHR and
# frame evidence, and gets a blob source only after the body checks.
function Get-EdgeImageSummary {
    param([string]$Dom, [string]$Kind, [string]$Dimensions, [int]$Expected)
    $pending = $failed = $wrongSize = $noSource = 0
    $source = if ($Kind -ceq 'pack') { ' src="blob:[^"]+"' } else { ' src="[^"]+"' }
    $images = [regex]::Matches($Dom, ('<img data-kind="' + $Kind + '" [^>]*>'))
    foreach ($image in $images) {
        $alt = [regex]::Match($image.Value, ' alt="([^"]*)"').Groups[1].Value
        if ($image.Value -cnotmatch $source) { $noSource++ }
        elseif ($alt -ceq 'failed') { $failed++ }
        elseif (!$alt) { $pending++ }
        elseif ($alt -cne $Dimensions) { $wrongSize++ }
    }
    $decoded = $images.Count - $pending - $failed - $wrongSize - $noSource
    return @{
        Decoded = $decoded
        Complete = ($images.Count -eq $Expected -and $decoded -eq $Expected)
        Report = "$Kind seen=$($images.Count)/$Expected pending=$pending error=$failed wrong-size=$wrongSize no-source=$noSource"
    }
}

function Test-SiteDom {
    param([string]$Dom, [int]$AvatarCount, [string]$Site = '')
    $tag = '<body'
    $prefix = 'Edge'
    if ($Site) {
        $prefix += " $Site"
        $tag = '<section id="' + $Site + '"'
        $Dom = [regex]::Match($Dom, ('(?s)' + $tag + ' [^>]*>.*?</section>')).Value
    }
    $avatars = Get-EdgeImageSummary $Dom avatar '256x256' $AvatarCount
    $thumbs = Get-EdgeImageSummary $Dom thumbnail '160x160' 12
    $pack = Get-EdgeImageSummary $Dom pack '320x320' 1
    $transfer = [regex]::Match($Dom, '<img data-kind="pack" [^>]*data-transfer="(load|error|timeout|abort)"').Groups[1].Value
    if (!$transfer) { $transfer = 'unobserved' }
    $proof = [regex]::Match($Dom, ($tag + ' data-proof="([a-z0-9-]+)"')).Groups[1].Value
    $frames = [regex]::Match($Dom, ($tag + ' [^>]*data-frames="([a-z0-9-]+)"')).Groups[1].Value
    Write-Host "$prefix APNG frame alpha $frames"
    $avatarReport = if ($AvatarCount) { "avatars $($avatars.Decoded)/3, " } else { '' }
    Write-Host "$prefix decoded ${avatarReport}thumbnails $($thumbs.Decoded)/12, APNG $($pack.Decoded)/1, SHA-256 $proof."
    $passed = ($avatars.Complete -and $thumbs.Complete -and $pack.Complete -and
        $transfer -ceq 'load' -and $proof -ceq 'verified' -and $frames -ceq 'verified-25')
    if (!$passed) {
        if ($AvatarCount -or !$avatars.Complete) { Write-Host "$prefix $($avatars.Report)" }
        Write-Host "$prefix $($thumbs.Report)"
        $peak = [regex]::Match($Dom, '<img data-kind="pack"[^>]* data-peak="((?:waiting|headers|body)-[0-9]{1,3}-[0-9]{1,16})"').Groups[1].Value
        if (!$peak) { $peak = 'unknown' }
        Write-Host "$prefix $($pack.Report) xhr=$transfer peak=$peak"
    }
    return $passed
}

function Invoke-AdaptiveEdge([string]$Peer, [Diagnostics.Process]$Owner, [string[]]$Preferred, [hashtable]$Winners, [int]$Profiles) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    if ($BothSites) {
        $first = [Net.Dns]::GetHostAddressesAsync($cdn)
        $second = [Net.Dns]::GetHostAddressesAsync($mirror)
        if (![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($first, $second), 3000)) {
            throw 'Timed out checking the two media DNS answers.'
        }
        if ($first.Result.IPAddressToString -cnotcontains $Peer -and $second.Result.IPAddressToString -cnotcontains $Peer) {
            throw 'Reported IPv4 missing from both media DNS answers.'
        }
        if ($PinCurrentAnswer) {
            $rules = Get-PairedDnsRules $Preferred $first.Result.IPAddressToString $second.Result.IPAddressToString $Winners
        }
    } else {
        $lookup = [Net.Dns]::GetHostAddressesAsync($assetHost)
        if (!$lookup.Wait(3000) -or $lookup.Result.IPAddressToString -cnotcontains $Peer) {
            throw 'Reported CDN IPv4 missing from current system DNS.'
        }
    }
    $root = Join-Path ([IO.Path]::GetTempPath()) ('Slipstream-Edge-' + [guid]::NewGuid().ToString('N'))
    $runs = @()
    $null = New-Item -ItemType Directory -Path $root
    try {
        $page = Join-Path $root 'media.html'
        [IO.File]::WriteAllText($page, $html)
        $options = @('--no-first-run', '--no-default-browser-check',
            '--disable-background-mode', '--disable-background-networking', '--disable-sync',
            '--headless=new', '--dump-dom', '--timeout=13000')
        if ($PinCurrentAnswer) {
            if (!$BothSites) { $rules = "MAP $assetHost $Peer" }
            $options += "--host-resolver-rules=""$rules"""
        }
        $options += ([Uri]::new($page)).AbsoluteUri
        # Launch both cold profiles before waiting for either. DNS, browser
        # startup and output collection must fit the owner's 26-second window.
        $deadline = [Math]::Min(25000, 22000 + [int]$clock.ElapsedMilliseconds)
        for ($index = 1; $index -le $Profiles; $index++) {
            Write-Host "Edge DNS pin $([bool]$PinCurrentAnswer)"
            $arguments = @("--user-data-dir=""$root\profile-$index""") + $options
            $start = [Diagnostics.ProcessStartInfo]::new($edge, ($arguments -join ' '))
            $start.UseShellExecute = $false
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            if ($Owner.HasExited) { throw 'Adaptive desktop exited before Edge startup.' }
            if ($clock.ElapsedMilliseconds -ge $deadline) { throw 'Edge startup timed out.' }
            $run = [pscustomobject]@{ Browser = $null; Output = $null; Diagnostics = $null }
            $run.Browser = [Diagnostics.Process]::Start($start)
            $runs += $run
            $run.Output = $run.Browser.StandardOutput.ReadToEndAsync()
            $run.Diagnostics = $run.Browser.StandardError.ReadToEndAsync()
        }
        $failures = @()
        foreach ($run in $runs) {
            $browser = $run.Browser
            $remaining = [Math]::Max(0, $deadline - [int]$clock.ElapsedMilliseconds)
            if (!$browser.WaitForExit($remaining)) {
                $failures += 'Edge media check timed out.'
                continue
            }
            if ($Owner.HasExited) { throw 'Adaptive desktop exited before Edge finished.' }
            $remaining = [Math]::Max(0, $deadline - [int]$clock.ElapsedMilliseconds)
            $streams = [Threading.Tasks.Task[]]@($run.Output, $run.Diagnostics)
            if ($browser.ExitCode -ne 0 -or ![Threading.Tasks.Task]::WaitAll($streams, $remaining)) {
                $failures += "Edge did not finish its DOM dump (exit $($browser.ExitCode))."
                continue
            }
            $dom = $run.Output.Result
            if ($BothSites) {
                $cdnOk = Test-SiteDom $dom 3 'CDN'
                $mirrorOk = Test-SiteDom $dom 0 'Mirror'
                if (!$cdnOk -or !$mirrorOk) { $failures += 'Edge did not verify both public media galleries.' }
            } elseif (!(Test-SiteDom $dom $expectedAvatars)) {
                throw "Edge did not verify all $($expectedAvatars + 13) public images."
            }
        }
        if ($failures.Count) { throw ($failures -join ' ') }
    } finally {
        # Only the disposable browser processes are ours to terminate.
        $stillRunning = $false
        foreach ($run in $runs) {
            $browser = $run.Browser
            try {
                if (!$browser.HasExited) {
                    $browser.Kill()
                    if (!$browser.WaitForExit(2000)) { $stillRunning = $true }
                }
            } catch {
                if (!$browser.HasExited) { $stillRunning = $true }
            } finally {
                $browser.Dispose()
            }
        }
        # Helpers may briefly retain files in this unique profile after browser exit.
        for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $root); $i++) {
            Remove-Item -LiteralPath $root -Force -Recurse -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $root) { Start-Sleep -Milliseconds 150 }
        }
        if ($stillRunning -or (Test-Path -LiteralPath $root)) { throw 'Temporary Edge profile cleanup failed.' }
    }
}

$start = [Diagnostics.ProcessStartInfo]::new($exe.FullName, $trial)
$start.WorkingDirectory = $exe.DirectoryName
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$pending = $null
$tail = $null
$preferred = @()
$winners = @{}
$client = $previewFile = $previewConnections = $null
try {
    if ($PreviewGallery) {
        # The release binary is fixed beside the owner. Hold the same file
        # open read-only from verification until the trial has finished.
        $previewStart = New-PreviewGalleryStart $exe.DirectoryName -ScopedGallery:$ScopedGallery
        $preview = Get-Item -LiteralPath $previewStart.FileName
        if ($preview.PSIsContainer -or ($preview.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Expected a regular slipstream-windows-preview.exe in the bundle.'
        }
        $previewFile = [IO.File]::OpenRead($preview.FullName)
        Assert-PreviewHash $ExpectedPreviewSha256 (Get-FileHash -InputStream $previewFile -Algorithm SHA256).Hash
    }
    $client = [Diagnostics.Process]::Start($start)
    $errors = $client.StandardError.ReadToEndAsync()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        do {
            $pending = $client.StandardOutput.ReadLineAsync()
            $remaining = 60000 - [int]$timer.ElapsedMilliseconds
            if ($remaining -le 0 -or !$pending.Wait($remaining)) {
                throw 'Adaptive desktop readiness timed out.'
            }
            $line = $pending.Result
            $pending = $null
            if ($null -eq $line) { throw 'Adaptive desktop exited before readiness.' }
            if ($BothSites -and $PinCurrentAnswer -and $line -like 'Adaptive desktop preferred*') {
                $preferred += $line
            }
            Write-Host $line
        } until ($line -cmatch '^Adaptive desktop ready ([0-9]{1,3}(?:\.[0-9]{1,3}){3})$')
        if ($DiscordSession) { $sinceReady = [Diagnostics.Stopwatch]::StartNew() }
        $peer = $Matches[1]
        $tail = $client.StandardOutput.ReadToEndAsync()
        if ($PreviewGallery -and !$DiscordSession) {
            $previewConnections = Invoke-PreviewGallerySeries $client $profileCount $previewStart
        } elseif ($WindowsGallery) {
            Invoke-WindowsGallery $client
        } elseif ($WindowsCurl) {
            Invoke-WaveTest $client
            Invoke-OrdinaryWindows $client
            if ($DiscordApplication) {
                Invoke-DiscordApplicationTest $client
                Invoke-WindowsGallery $client
                if ($DiscordSession) {
                    Invoke-DiscordCatalog $client compressed
                    $gallery = if ($SessionEdge) {
                        {
                            param($phase)
                            Write-Host "Edge session $phase at $($sinceReady.ElapsedMilliseconds) ms"
                            Invoke-AdaptiveEdge $peer $client $preferred $winners 1
                        }
                    }
                    if ($PreviewGallery) {
                        $previewConnections = Invoke-PreviewSession $client $sinceReady $previewStart
                    } else {
                        Invoke-DiscordSessionRepeat $client $sinceReady $gallery
                    }
                    Invoke-DiscordCatalog $client identity
                }
            }
        } else {
            Invoke-AdaptiveEdge $peer $client $preferred $winners $profileCount
        }
    } catch {
        Write-Host "Adaptive desktop smoke failed. $($_.Exception.Message)"
        throw
    } finally {
        # Even on a readiness or browser failure, let the owner close the adapter.
        # Finish any pending read before starting a second read on the same pipe.
        if ($null -ne $pending) {
            if (!$pending.Wait(45000)) { throw 'Adaptive desktop stdout did not close.' }
            if ($pending.Result) { Write-Host $pending.Result }
        }
        if ($null -eq $tail) { $tail = $client.StandardOutput.ReadToEndAsync() }
        # Only the private session can spend up to 150 s after shutdown
        # observing a disabled link with no address, routes or traffic.
        $exitTimeout = if ($DiscordSession) { 250000 } else { 60000 }
        if (!$client.WaitForExit($exitTimeout)) { throw 'Adaptive desktop did not exit. Check adapter cleanup.' }
        if (!$tail.Wait(5000) -or !$errors.Wait(5000)) { throw 'Adaptive desktop output did not close.' }
        if ($tail.Result) { Write-Host $tail.Result.TrimEnd() }
        if ($errors.Result) { Write-Host $errors.Result.TrimEnd() }
        if ($client.ExitCode -ne 0) { throw "Adaptive desktop exited with code $($client.ExitCode)." }
        $lines = $tail.Result -split '\r?\n'
        if ($lines -cnotcontains 'Adapter removed. Original IPv4 routes verified.') {
            throw 'Missing adapter and route cleanup confirmation.'
        }
        $reports = @($lines -clike 'Adaptive desktop TCP *')
        if ($reports.Count -ne 1 -or $reports[0] -cnotmatch '^Adaptive desktop TCP ([0-9]+) local ([0-9]+) Discord ([0-9]+) Geph 0 relay errors [0-9]+$') {
            throw 'Missing or invalid local-only adaptive desktop report.'
        }
        $discord = [uint64]$Matches[3]
        if ($discord -lt 1 -or [uint64]$Matches[1] -lt $discord -or [uint64]$Matches[2] -lt $discord) {
            throw 'Unexpected adaptive desktop connection counts.'
        }
        if ($WindowsCurl) {
            $extra = @{}
            if ($PreviewGallery) { $extra.PreviewConnections = $previewConnections }
            Assert-WindowsCurlOwner $reports[0] $errors.Result -DiscordApplication:$DiscordApplication -DiscordSession:$DiscordSession -SessionEdge:$SessionEdge -DiscordDesktop:$DiscordDesktop @extra
        }
        if ($PreviewGallery -and !$DiscordSession -and $null -ne $previewConnections) {
            Assert-PreviewOwner $previewConnections $reports[0]
        }
        if ($BothSites) {
            if ($PinCurrentAnswer -and ($lines -like 'Adaptive desktop preferred*')) {
                throw 'Unexpected preferred media address after readiness.'
            }
            if ($reports[0] -cnotmatch ' relay errors 0$') { throw 'Paired test reported relay errors.' }
            $minimum = 471047 * $profileCount
            foreach ($site in 'CDN', 'Mirror') {
                $delivery = @($lines -clike "Adaptive desktop delivery $site *")
                if ($delivery.Count -ne 1 -or $delivery[0] -cnotmatch "^Adaptive desktop delivery $site ([0-9]+)$" -or
                    [uint64]$Matches[1] -lt $minimum) {
                    throw "Missing or insufficient adaptive desktop delivery for $site."
                }
            }
            if ($PinCurrentAnswer) {
                # Only Edge receives pins. Curl can independently pick the same
                # addresses, so these are session totals, never process attribution.
                $pinnedMinimum = if ($SessionEdge) { 2 * 471047 } else { $minimum }
                Assert-PreferredDelivery $lines $winners $pinnedMinimum
            }
        }
    }
} finally {
    if ($null -ne $client) { $client.Dispose() }
    if ($null -ne $previewFile) { $previewFile.Dispose() }
}
