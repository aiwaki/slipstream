# Offline by default. -PublicEdge runs just the browser fixture directly,
# before any adapter trial, using a disposable profile and public assets.
param([switch]$PublicEdge)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$file = Join-Path $PSScriptRoot 'system-smoke.ps1'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
$packSticker = 'stickers/781291131828699156.png'
# AST body extraction omits parameters declared outside the function body.
# Exercise the real bindings even on a machine without Edge.
foreach ($name in 'Invoke-SlipstreamEdgeFixture','Test-SlipstreamDiscordEdge') {
    $definition = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq $name
    }, $false)
    if (!$definition -or $definition.Parameters) { throw "Declare $name parameters inside the extracted body." }
    Set-Item -Path "Function:$name" -Value $definition.Body.GetScriptBlock()
}
$fixture = Get-Command Invoke-SlipstreamEdgeFixture -CommandType Function
if (!$fixture.Parameters.ContainsKey('Html') -or !$fixture.Parameters.ContainsKey('DisableHttp2')) {
    throw 'Edge fixture lost its parameters.'
}
if ($PublicEdge) {
    Test-SlipstreamDiscordEdge
    return
}

$function = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Test-SlipstreamDiscordThumbnails'
}, $false)
$check = $function.Body.GetScriptBlock()

function Invoke-SlipstreamEdgeFixture([string]$Html, [switch]$DisableHttp2) {
    $calls.Add([bool]$DisableHttp2)
    $ids = [regex]::Matches($Html, "src='https://cdn\.discordapp\.com/stickers/(\d{18})\.webp\?size=160'") |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
    if (@($ids).Count -ne 12) { throw 'Expected twelve distinct public thumbnails.' }
    if ($DisableHttp2) { return $comparison }
    if ($normal -eq 'timeout') { throw 'Simulated timeout.' }
    return $normal
}

$valid = '<img alt="160x160">' * 12
$partial = '<img alt="160x160">' * 9 + '<img alt="pending"><img alt="failed"><img alt="160x80">'
foreach ($case in 'complete','partial','comparison','timeout') {
    $calls = [Collections.Generic.List[bool]]::new()
    $normal = $comparison = $valid
    if ($case -eq 'partial') { $normal = $partial }
    if ($case -eq 'comparison') { $comparison = $partial }
    if ($case -eq 'timeout') { $normal = 'timeout' }
    $failed = $false
    $lines = [Collections.Generic.List[string]]::new()
    try { & $check | ForEach-Object { $lines.Add($_) } }
    catch { $failed = $true }
    if (($calls -join ',') -ne 'False,True') { throw "Missing or reordered Edge runs for $case." }
    if ($failed -ne ($case -ne 'complete')) { throw "Incorrect verdict for $case." }
    if ($case -eq 'partial' -and $lines[0] -notlike '*decoded 9/12, wrong size 1, errors 1, pending 1*') {
        throw 'Missing per-mode counters.'
    }
}
'Offline Edge thumbnail comparisons passed.'

function Invoke-SlipstreamEdgeFixture([string]$Html, [switch]$DisableHttp2) {
    if ($DisableHttp2) { throw 'Unexpected Edge options.' }
    foreach ($server in 'cdn.discordapp.com','media.discordapp.net') {
        if (!$Html.Contains("https://$server/$packSticker")) { throw "Missing $server in Edge fixture." }
    }
    return $edgeDom
}
$waveHash = 'de893a35a69a958d7b16e0fcd253001bcfab8f9e81bcf8559181b63be1a909d8'
$fileHash = '3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c'
$frameHash = '0248073b647fc6c9e44fb7aba5d7832e228118e553a9e11a434fe8a57ab90811'
$avatars = '<img alt="256x256">' * 3
$complete = '<body data-wave="{0}">' -f $waveHash
$cdn = '<img id="cdn" data-apng="{0}" data-frames="{1}" src="blob:test" alt="320x320">' -f $fileHash,$frameHash
$media = $cdn.Replace('id="cdn"', 'id="media"')
foreach ($case in 'complete','poster','corrupt','frames','pending','wave','dimensions','avatar',
                  'cdnOnly','mediaOnly','duplicate','mediaCorrupt','mediaPoster','mediaPending','splitProof') {
    $edgeDom = $complete + $avatars + $cdn + $media
    switch ($case) {
        'poster' { $edgeDom = $complete + $avatars + '<img id="cdn" alt="320x320">' + $media }
        # Flipping one bit halfway through the APNG can leave all 25 alpha planes intact.
        'corrupt' { $edgeDom = $edgeDom.Replace($fileHash, '7cb2b89fab2a72bb46f3b5f3b979caf7dc825e0494b364c716c1020b16bd41f7') }
        'frames' { $edgeDom = $edgeDom.Replace($frameHash, $fileHash) }
        'pending' { $edgeDom = $edgeDom.Replace($frameHash, 'pending') }
        'wave' { $edgeDom = $edgeDom.Replace($waveHash, $fileHash) }
        'dimensions' { $edgeDom = $edgeDom.Replace('320x320', '320x319') }
        'avatar' { $edgeDom = $edgeDom.Replace('256x256', 'pending') }
        'cdnOnly' { $edgeDom = $complete + $avatars + $cdn }
        'mediaOnly' { $edgeDom = $complete + $avatars + $media }
        'duplicate' { $edgeDom = $complete + $avatars + $cdn + $cdn }
        'mediaCorrupt' { $edgeDom = $complete + $avatars + $cdn + $media.Replace($fileHash, $frameHash) }
        'mediaPoster' { $edgeDom = $complete + $avatars + $cdn + $media.Replace($frameHash, 'pending') }
        'mediaPending' { $edgeDom = $complete + $avatars + $cdn + $media.Replace('320x320', 'pending') }
        'splitProof' { $edgeDom = $complete + $avatars + $cdn.Replace($fileHash, 'pending') + $media.Replace($frameHash, 'pending') }
    }
    $failed = $false
    try { $null = Test-SlipstreamDiscordEdge } catch { $failed = $true }
    if ($failed -ne ($case -ne 'complete')) { throw "Incorrect Discord Edge verdict for $case." }
}
'Offline Edge file and frame checks passed for both Discord hosts.'

# A failed first origin must not suppress the second request or its result.
function Test-MediaOrigins {
    $definition = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Test-SlipstreamDiscordMedia'
    }, $false)
    $urls = [Collections.Generic.List[string]]::new()
    $LASTEXITCODE = 18
    function curl.exe {
        $urls.Add($args[-1])
        '200 192.0.2.1 image/png'
    }
    $errorText = ''
    try { $null = & $definition.Body.GetScriptBlock() }
    catch { $errorText = $_.Exception.Message }
    foreach ($server in 'cdn.discordapp.com','media.discordapp.net') {
        if (@($urls | Where-Object { $_ -eq "https://$server/$packSticker" }).Count -ne 1 -or
            !$errorText.Contains("$server - Incomplete download via preview")) {
            throw "Missing independent sticker download failure for $server."
        }
    }
}
Test-MediaOrigins
'Offline partial download checks passed for both Discord hosts.'

$reference = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Get-SlipstreamReferenceState'
}, $false).Body.GetScriptBlock()
function Get-Service { [pscustomobject]@{ Status = 'Running' } }
function Get-ItemPropertyValue {
    if ($null -eq $profileValue) { throw 'unavailable' }
    return $profileValue
}
$labels = @('general', 'general (ALT11)', 'general (ALT 2).bat', 'General-BF (ALT2).bat', 'General-BF (FAKE TLS AUTO ALT3)')
$invalid = @('C:\private\general.bat', 'C:\private\General-BF.bat', 'general-other', "general`n", $null)
foreach ($profileValue in ($labels + $invalid)) {
    $expected = if ($profileValue -in $labels) {
        $profileValue
    } else { 'unknown' }
    if ((& $reference) -ne "Running profile=$expected") { throw 'Unexpected reference label.' }
}
'Offline service profile checks passed.'

# Run the real standalone check with an in-memory client and CIM responses.
foreach ($name in 'Get-SlipstreamMediaBaseline','Test-SlipstreamStandaloneMedia') {
    $definition = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq $name
    }, $false)
    Set-Item -Path "Function:$name" -Value $definition.Body.GetScriptBlock()
}
function Get-CimInstance {
    param($ClassName, $Filter, $Property, $ErrorAction)
    if ($ErrorAction -ne 'Stop') { throw 'Query must fail on errors.' }
    if ($calls.Count -gt 0) { $state = $endState } else { $state = $startState }
    if ($state -eq 'denied') { throw 'Access denied.' }
    switch ($ClassName) {
        'Win32_Service' {
            $snapshots.Add($calls.Count)
            if ($Filter -ne "Name='zapret'" -or $Property -ne 'State') { throw 'Unexpected service query.' }
            if ($state -ne 'absent') { [pscustomobject]@{ State = $state } }
        }
        'Win32_SystemDriver' {
            if ($Property -ne 'State') { throw 'Unexpected driver property.' }
            switch ($Filter) {
                "Name='WinDivert'" { if ($case -eq 'driver') { [pscustomobject]@{ State = 'Running' } } }
                "Name='WinDivert14'" {
                    $driverState = if ($calls.Count) { $endDriver14 } else { $startDriver14 }
                    if ($driverState -ne 'absent') { [pscustomobject]@{ State = $driverState } }
                }
                default { throw 'Unexpected driver query.' }
            }
        }
        'Win32_Process' {
            if ($Filter -ne "Name='winws.exe' OR Name='winws2.exe'" -or $Property -ne 'Name') {
                throw 'Unexpected process query.'
            }
            if ($processName -and $calls.Count -eq $processAt) {
                [pscustomobject]@{ Name = $processName }
            }
        }
        default { throw 'Unexpected query.' }
    }
}
$exe = {
    if ($args.Count -ne 1 -or $args[0] -ne '--check-discord-media') { throw 'Unexpected command.' }
    $calls.Add($args[0])
    if ($case -eq 'throws') { throw 'Simulated native error.' }
    $label
    if ($receipt) { $receipt }
}
foreach ($case in 'absent','stopped','active','pending','unknown','denied','driver','winws','winws2',
                  'driver14','driver14Late','driver14Changed',
                  'late','changed','postDenied','nonzero','partial','missing','emulated','geph','arm64','throws') {
    $calls = [Collections.Generic.List[string]]::new()
    $snapshots = [Collections.Generic.List[int]]::new()
    $startState = $endState = 'Stopped'
    $startDriver14 = $endDriver14 = 'absent'
    $processName = $null
    $processAt = 0
    $LASTEXITCODE = 0
    $label = 'Preflight passed. Native x64. 8 IPv4 prefixes, Geph false. No routes changed.'
    $receipt = 'Discord CDN: complete public sticker, 471047 bytes, SHA-256 verified. Local relay only.'
    switch ($case) {
        'absent' { $startState = $endState = 'absent' }
        'stopped' { $startDriver14 = $endDriver14 = 'Stopped' }
        'driver14' { $startDriver14 = 'Running' }
        'driver14Late' { $endDriver14 = 'Running' }
        'driver14Changed' { $startDriver14 = 'Stopped' }
        'active' { $startState = 'Running' }
        'pending' { $startState = 'Stop Pending' }
        'unknown' { $startState = 'Unknown' }
        'denied' { $startState = 'denied' }
        'winws' { $processName = 'winws.exe' }
        'winws2' { $processName = 'winws2.exe' }
        'late' { $processName = 'winws.exe'; $processAt = 1 }
        'changed' { $endState = 'absent' }
        'postDenied' { $endState = 'denied' }
        'nonzero' { $LASTEXITCODE = 1 }
        'partial' { $receipt = 'Incomplete Discord sticker: 23634/471047 bytes' }
        'missing' { $receipt = $null }
        'emulated' { $label = 'Emulated x64 on Windows ARM64. Diagnostics only.' }
        'arm64' { $label = $label.Replace('Native x64', 'Native ARM64') }
        'geph' { $label = $label.Replace('Geph false', 'Geph true') }
    }
    $failed = $false
    try { $null = Test-SlipstreamStandaloneMedia } catch { $failed = $true }
    $blocked = $case -in 'active','pending','unknown','denied','driver','driver14','winws','winws2'
    if ($failed -ne ($case -notin 'absent','stopped','arm64') -or $calls.Count -ne [int](!$blocked)) {
        throw "Unexpected standalone result for $case. Failed=$failed, media invocations=$($calls.Count)."
    }
    if (!$blocked -and $case -ne 'postDenied' -and ($snapshots -join ',') -ne '0,1') {
        throw "Missing or out-of-order service checks for $case."
    }
}
'Offline standalone sticker checks passed.'

function Test-DesktopIdentity {
    $definition = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Assert-SlipstreamDesktop'
    }, $false)
    if (!$definition -or $definition.Parameters) { throw 'Expected desktop check with in-body parameters.' }
    Set-Item -Path Function:Assert-SlipstreamDesktop -Value $definition.Body.GetScriptBlock()

    $dir = Join-Path $PSScriptRoot 'desktop fixture'
    $systemPath = Join-Path $dir 'slipstream-windows-system.exe'
    $trayPath = Join-Path $dir 'slipstream-windows-desktop.exe'
    $previewPath = Join-Path $dir 'slipstream-windows-preview.exe'
    $digest = 'a' * 64
    $ExpectedTraySha256 = 'c' * 64
    $ExpectedPreviewSha256 = 'd' * 64
    $start = [datetime]::UtcNow.AddSeconds(-600)
    function Get-Process($Name, $ErrorAction) {
        switch ($Name) {
            'slipstream-windows-desktop' { $mockTray }
            'slipstream-windows-system' { $mockSystem }
            'slipstream-windows-preview' { $mockPreview }
            default { throw 'Unexpected desktop process query.' }
        }
    }
    function Get-FileHash($LiteralPath, $Algorithm) {
        if ($Algorithm -ne 'SHA256') { throw 'Unexpected desktop hash query.' }
        if ($LiteralPath -eq $systemPath) { return [pscustomobject]@{ Hash = $actualHash } }
        if ($DiscordPair -and $LiteralPath -eq $trayPath) { return [pscustomobject]@{ Hash = $trayHash } }
        if ($DiscordPair -and $LiteralPath -eq $previewPath) { return [pscustomobject]@{ Hash = $previewHash } }
        throw 'Unexpected desktop hash path.'
    }
    function Get-CimInstance($ClassName, $Filter, $Property, $ErrorAction) {
        if ($DiscordPair -and $ClassName -eq 'Win32_Process' -and $Property -eq 'Name' -and
            $Filter -eq "Name='geph5-client.exe'") {
            if ($case -eq 'pairGeph') { [pscustomobject]@{ Name = 'geph5-client.exe' } }
            return
        }
        if (!$DiscordPair -or $ClassName -ne 'Win32_Process' -or $Property -ne 'CommandLine') {
            throw 'Unexpected helper query.'
        }
        $role = if ($Filter -ceq ('ProcessId=456 AND SessionId=2 AND ExecutablePath="{0}"' -f $systemPath.Replace('\','\\'))) {
            'system'
        } elseif ($Filter -ceq ('ProcessId=789 AND SessionId=2 AND ExecutablePath="{0}"' -f $previewPath.Replace('\','\\'))) {
            'client'
        } else { throw 'Unscoped helper query.' }
        $lease = '123-' + ('a' * 32)
        if ($case -eq 'pairOther' -and $role -eq 'client') { $lease = '123-' + ('b' * 32) }
        if ($case -eq 'pairParent') { $lease = '999-' + ('a' * 32) }
        if ($case -eq 'pairZero') { $lease = '123-' + ('0' * 32) }
        $flag = "--desktop-discord-$role"
        if ($case -eq 'pairMode' -and $role -eq 'system') { $flag = '--desktop-system' }
        if ($case -eq 'pairDenied') { throw 'private path and lease' }
        [pscustomobject]@{ CommandLine = '"desktop fixture.exe" {0} {1}' -f $flag, $lease }
    }
    foreach ($case in 'first','same','trayPath','systemPath','hash','session','background','twoTrays','twoSystems',
                      'missing','exited','newPid','reusedPid','pair','pairNoAge','pairMissing','pairTwo','pairSession',
                      'pairPath','pairTrayHash','pairPreviewHash','pairExit','pairChanged','pairYoung','pairSystemYoung',
                      'pairMode','pairParent','pairOther','pairZero','pairDenied','pairGeph') {
        $DiscordPair = $case.StartsWith('pair')
        $RequireOver300s = $DiscordPair -and $case -ne 'pairNoAge'
        $valid = $case -in 'first','same','pair','pairNoAge'
        $mockTray = [pscustomobject]@{
            Id = 123; SessionId = 2; StartTime = $start; HasExited = $false
            Path = $trayPath
        }
        $mockSystem = [pscustomobject]@{
            Id = 456; SessionId = 2; StartTime = $start.AddSeconds(1); HasExited = $false; Path = $systemPath
        }
        $actualHash = $digest
        $trayHash = $ExpectedTraySha256
        $previewHash = $ExpectedPreviewSha256
        $mockPreview = [pscustomobject]@{
            Id = 789; SessionId = 2; StartTime = $start.AddSeconds(2); HasExited = $false; Path = $previewPath
        }
        if ($case -in 'pairNoAge','pairYoung') { $mockPreview.StartTime = [datetime]::UtcNow }
        if ($case -eq 'pairSystemYoung') { $mockSystem.StartTime = [datetime]::UtcNow }
        $key = "123:$($mockTray.StartTime.Ticks)/456:$($mockSystem.StartTime.Ticks)"
        if ($DiscordPair) { $key += "/789:$($mockPreview.StartTime.Ticks)" }
        $previousKey = if ($case -eq 'first') { '' } else { $key }
        switch ($case) {
            'trayPath' { $mockTray.Path = Join-Path $PSScriptRoot 'slipstream-windows-desktop.exe' }
            'systemPath' { $mockSystem.Path = Join-Path $PSScriptRoot 'slipstream-windows-system.exe' }
            'hash' { $actualHash = 'b' * 64 }
            'session' { $mockSystem.SessionId++ }
            'background' { $mockTray.SessionId = $mockSystem.SessionId = 0 }
            'twoTrays' { $mockTray = @($mockTray, $mockTray) }
            'twoSystems' { $mockSystem = @($mockSystem, $mockSystem) }
            'missing' { $mockSystem = $null }
            'exited' { $mockTray.HasExited = $true }
            'newPid' { $mockTray.Id++ }
            'reusedPid' { $mockSystem.StartTime = $mockSystem.StartTime.AddSeconds(1) }
            'pairMissing' { $mockPreview = $null }
            'pairTwo' { $mockPreview = @($mockPreview, $mockPreview) }
            'pairSession' { $mockPreview.SessionId++ }
            'pairPath' { $mockPreview.Path = $systemPath }
            'pairTrayHash' { $trayHash = $digest }
            'pairPreviewHash' { $previewHash = $digest }
            'pairExit' { $mockPreview.HasExited = $true }
            'pairChanged' { $mockPreview.StartTime = $mockPreview.StartTime.AddSeconds(1) }
        }
        $failed = $false
        $systemId = 0
        try { $identity = Assert-SlipstreamDesktop -Folder $dir -ExpectedSha256 $digest -Previous $previousKey -SystemId ([ref]$systemId) }
        catch {
            if ($valid -or $_.Exception.Message -like '*private path*') { throw }
            $failed = $true
        }
        if ($valid) {
            if ($identity -isnot [string] -or $identity -ne $key -or $systemId -ne $mockSystem.Id) { throw "Invalid desktop identity for $case." }
        } elseif (!$failed) { throw "Accepted unexpected desktop identity for $case." }
        elseif ($systemId) { throw "Unexpected system owner published for $case." }
    }
}
Test-DesktopIdentity
'Offline desktop identity checks passed.'

function Test-RunningDesktop {
    foreach ($name in 'Test-SlipstreamRunningDesktop','Test-SlipstreamTraffic','Get-SlipstreamDesktopIndex',
                      'Read-SlipstreamDiscordProgress','Read-SlipstreamUdpSnapshot','Read-SlipstreamProgressFlag') {
        $definition = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq $name
        }, $false)
        Set-Item -Path "Function:$name" -Value $definition.Body.GetScriptBlock()
    }
    $folder = 'fixture'
    $ExpectedSha256 = 'a' * 64
    $DiscordEdge = $DiscordMedia = $true
    $DiscordThumbnails = $false
    $stun = 'fixture'
    $LASTEXITCODE = 0
    function Assert-SlipstreamDesktop($Path, $Hash, $Previous, [ref]$SystemId) {
        if ($Previous) {
            $calls.Add('final')
            if ($Previous -ne 'first' -or $case -eq 'changed') { throw 'Changed session.' }
        } else {
            $calls.Add('initial')
            if ($PSBoundParameters.ContainsKey('SystemId')) { $SystemId.Value = 456 }
        }
        'first'
    }
    function Get-SlipstreamMediaBaseline {
        if ($case -eq 'reference' -and $calls.Contains('final')) { return 'changed' }
        return 'original'
    }
    function Get-NetIPAddress {
        if ($case -eq 'noLink' -or ($case -eq 'lostLink' -and $calls.Contains('final'))) { return }
        $index = if ($case -eq 'otherLink' -and $calls.Contains('final')) { 8 } else { 7 }
        [pscustomobject]@{ InterfaceAlias = 'Slipstream-fixture'; InterfaceIndex = $index }
    }
    function Test-SlipstreamUdp { $calls.Add('udp'); if ($case -eq 'udp') { throw 'Simulated timeout.' } }
    function curl.exe {
        $calls.Add('https')
        if ($case -eq 'direct') { return '200 192.0.2.9 500' }
        return '200 192.0.2.1 500'
    }
    function Test-SlipstreamDiscordEdge { $calls.Add('edge') }
    function Test-SlipstreamDiscordMedia { $calls.Add('media'); if ($case -eq 'media') { throw 'Truncated.' } }
    foreach ($case in 'complete','noLink','lostLink','otherLink','changed','reference','direct','udp','media') {
        $calls = [Collections.Generic.List[string]]::new()
        $failed = $false
        try { $null = Test-SlipstreamRunningDesktop } catch {
            if ($case -eq 'complete') { throw }
            $failed = $true
        }
        $expected = if ($case -eq 'noLink') { 'initial' } else { 'initial,udp,https,edge,media,final' }
        if ($failed -ne ($case -ne 'complete') -or ($calls -join ',') -ne $expected) {
            throw "Incorrect running session check for $case ($calls)."
        }
    }
    if ($env:OS -eq 'Windows_NT') {
        $name = 'Local\Slipstream-Offline-' + [guid]::NewGuid().ToString('N')
        $marker = [Threading.Mutex]::new($false, $name)
        try {
            if ((Read-SlipstreamProgressFlag $name) -ne 'observed') { throw 'Cannot read a live marker.' }
        } finally { $marker.Dispose() }
        if ((Read-SlipstreamProgressFlag $name) -ne 'not observed') { throw 'Missing or leaked marker misreported.' }
    }

    function Read-SlipstreamProgressFlag($Name) {
        $prefix = 'Global\Slipstream-VoiceProgress-456-'
        if (!$Name.StartsWith($prefix)) { throw 'Wrong owner.' }
        $label = $Name.Substring($prefix.Length)
        $calls.Add($label)
        if ($case -eq 'rejoining' -and $label -eq 'UdpWaiting') { return 'observed' }
        if ($case -eq 'rejoining' -and $label -eq 'UdpExchanged') { return 'not observed' }
        if ($label -in 'CdnFlight','GatewayOpen','GatewayRead','GatewayReset','UdpExchanged','UdpFlowDuplex') { return 'observed' }
        if ($label -in 'MirrorRelay','GatewayDelivery') { return 'unavailable' }
        return 'not observed'
    }
    # The fixture session stamp 'first' must appear only as its short SHA-256 tag.
    $header = 'Discord session A7937B64B8CAA58F, cumulative markers. Delivery, rendering, audio and isolation are unverified.'
    $expectedRows = @(
        'CdnRelay=not observed','CdnFlight=observed','CdnOriginal=not observed'
        'MirrorRelay=unavailable','MirrorFlight=not observed','MirrorOriginal=not observed'
        'GatewayFirstPaired=not observed','GatewayFirstPairedOuter=not observed','GatewayFirstUnverified=not observed'
        'GatewayFirstUnbound=not observed','GatewayFirstDnsMiss=not observed','GatewayFirstBothMiss=not observed'
        'GatewayFirstOpenError=not observed','GatewayFirstCancelled=not observed','GatewayFirstControllerError=not observed'
        'GatewayOpen=observed','GatewayOpenError=not observed','GatewayPaired=not observed'
        'GatewayGap=not observed','GatewayPartialEof=not observed'
        'GatewayEmptyEof=not observed','GatewayRead=observed','GatewayReset=observed'
        'GatewayAckStall=not observed','GatewayUpload=not observed','GatewayInputError=not observed'
        'GatewayWriteError=not observed','GatewayShutdownError=not observed','GatewayTimeout=not observed','GatewayDelivery=unavailable'
        'GatewayOuter=not observed','GatewayUnverified=not observed','GatewayUnbound=not observed','GatewayDnsMiss=not observed'
        'GatewayFastFailure=not observed','GatewayChanged=not observed','GatewayMarkerError=not observed'
        'CheckedFour=not observed','PreparedFour=not observed','Limited=not observed','MediaMarkerError=not observed'
    )
    $udpReads = 'UdpIdle,UdpPrepared,UdpWaiting,UdpExchanged,UdpExpired,UdpUnknown,UdpMarkerError'
    $flowReads = 'UdpFlowIdle,UdpFlowQuiet,UdpFlowSent,UdpFlowQueued,UdpFlowDuplex,UdpFlowSplit,UdpFlowMarkerError'
    $reads = (($expectedRows -replace '=.*$', '') -join ',') + ",$flowReads,$flowReads,$udpReads,$udpReads"
    $expectedLines = @($header) + $expectedRows + 'UdpFlow10s=Duplex' + 'UdpLatestPair=Exchanged'
    foreach ($case in 'complete','noLink','lostLink','otherLink','changed') {
        $calls = [Collections.Generic.List[string]]::new()
        $lines = [Collections.Generic.List[string]]::new()
        $failed = $false
        try { Read-SlipstreamDiscordProgress | ForEach-Object { $lines.Add($_) } }
        catch {
            if ($case -eq 'complete') { throw }
            $failed = $true
        }
        $expected = if ($case -eq 'noLink') { 'initial' } else { "initial,$reads,final" }
        if ($failed -ne ($case -ne 'complete') -or ($calls -join ',') -cne $expected) {
            throw "Incorrect paired observation for $case ($calls)."
        }
        if ($failed -and $lines.Count) { throw 'Published markers from a changed session.' }
        if (!$failed -and ($lines.Count -ne $expectedLines.Count -or
            ($lines -join '|') -cne ($expectedLines -join '|'))) {
            throw 'Unexpected paired progress output.'
        }
    }

    $case = 'rejoining'
    $calls = [Collections.Generic.List[string]]::new()
    $lines = @(Read-SlipstreamDiscordProgress)
    if ($lines[-2] -cne 'UdpFlow10s=unavailable' -or $lines[-1] -cne 'UdpLatestPair=Waiting') {
        throw 'Reported old activity for a new unconfirmed pair.'
    }

    # The first attempt's result may arrive after a later connection is admitted.
    # A clock tick stands in for one second on the runner.
    function Start-Sleep([int]$Seconds) {
        if ($Seconds -ne 1) { throw 'Unexpected sampling interval.' }
        $ticks.Add($Seconds)
    }
    function Read-SlipstreamProgressFlag($Name) {
        if ($Name -notlike '*-456-*') { throw 'Watched the wrong process.' }
        if ($Name.EndsWith('-GatewayFirstPaired') -and $case -eq 'conflict') { return 'observed' }
        if ($Name.EndsWith('-GatewayFirstUnbound') -and $case -eq 'denied') { return 'unavailable' }
        if ($Name.EndsWith('-GatewayMarkerError') -and $case -eq 'markerError' -and $ticks.Count -eq 2) { return 'observed' }
        if ($Name.EndsWith('-GatewayFirstDnsMiss') -and $ticks.Count -eq 2) { return 'observed' }
        if ($Name -match '-Gateway(Upload|InputError|WriteError|ShutdownError)$' -and $ticks.Count -eq 2) { return 'observed' }
        if ($Name.EndsWith('-GatewayDnsMiss') -and ($case -ne 'lostMarker' -or !$ticks.Count)) { return 'observed' }
        if ($Name.EndsWith('-GatewayReset')) { return 'unavailable' }
        if ($Name.EndsWith('-GatewayPaired') -and $ticks.Count -ge 1) { return 'observed' }
        if ($Name.EndsWith('-GatewayOpenError') -and $ticks.Count -eq 2) { return 'observed' }
        if ($Name.EndsWith('-GatewayChanged') -and $ticks.Count -eq 2) { return 'observed' }
        # Older helpers publish discovery only.
        if ($Name.EndsWith('-UdpExchanged')) { return 'observed' }
        return 'not observed'
    }
    foreach ($case in 'complete','changed','otherLink','lostMarker','conflict','denied','markerError') {
        $calls = [Collections.Generic.List[string]]::new()
        $ticks = [Collections.Generic.List[int]]::new()
        $lines = [Collections.Generic.List[string]]::new()
        $failed = $false
        try { Read-SlipstreamDiscordProgress -WatchSeconds 2 | ForEach-Object { $lines.Add($_) } }
        catch {
            if ($case -eq 'complete') { throw }
            $failed = $true
        }
        if ($case -ne 'complete') {
            if (!$failed -or $lines.Count) { throw "Published an invalid timeline for $case." }
            continue
        }
        $events = @($lines -cmatch '^Gateway sample ')
        if ($ticks.Count -ne 2 -or $events.Count -ne 3 -or
            $events[0] -cnotmatch '^Gateway sample 0 \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} baseline=GatewayDnsMiss unreadable=GatewayReset$' -or
            $events[1] -cnotmatch '^Gateway sample 1 .+ firstSeen=GatewayPaired$' -or
            $events[2] -cnotmatch '^Gateway sample 2 .+ firstSeen=GatewayFirstDnsMiss,GatewayOpenError,GatewayUpload,GatewayInputError,GatewayWriteError,GatewayShutdownError,GatewayChanged$' -or
            $lines -cnotcontains 'GatewayFirstOpenError=not observed' -or $lines -cnotcontains 'GatewayOpenError=observed' -or
            $lines -cnotcontains 'GatewayFirstDnsMiss=observed' -or $lines -cnotcontains 'GatewayFirstPaired=not observed' -or
            $lines -cnotcontains 'GatewayChanged=observed' -or
            $lines[-2] -cne 'UdpFlow10s=unavailable' -or $lines[-1] -cne 'UdpLatestPair=Exchanged') {
            throw 'Unexpected Gateway observation sequence.'
        }
    }

    # A missing state (including an older helper) is different from Idle.
    # The reader must not retain an earlier reply across a transition.
    function Read-SlipstreamProgressFlag($Name) {
        $prefix = 'Global\Slipstream-VoiceProgress-456-Udp'
        if ($isFlow) { $prefix += 'Flow' }
        if (!$Name.StartsWith($prefix)) { throw 'Wrong UDP snapshot owner.' }
        $label = $Name.Substring($prefix.Length)
        if ($label -eq 'Idle') { $calls.Add('pass') }
        $flags = $snapshots[$calls.Count - 1]
        if ($flags[$label]) { return $flags[$label] }
        return 'not observed'
    }
    foreach ($isFlow in $false,$true) {
        if ($isFlow) {
            $states = 'Idle','Quiet','Sent','Queued','Duplex','Split'
            $stable = 'Duplex'
            $changed = 'Sent'
        } else {
            $states = 'Idle','Prepared','Waiting','Exchanged','Expired','Unknown'
            $stable = 'Exchanged'
            $changed = 'Waiting'
        }
        foreach ($value in $states) {
            $calls.Clear()
            $snapshots = @(@{ $value = 'observed' }, @{ $value = 'observed' })
            if ((Read-SlipstreamUdpSnapshot 456 -Flow:$isFlow) -cne $value -or $calls.Count -ne 2) {
                throw "Incorrect UDP observation for $value (Flow=$isFlow)."
            }
        }
        $valid = @{ $stable = 'observed' }
        foreach ($invalid in @{}, @{ $changed = 'observed' },
            @{ $stable = 'observed'; $changed = 'observed' },
            @{ $stable = 'observed'; Idle = 'unavailable' },
            @{ $stable = 'observed'; MarkerError = 'observed' },
            @{ $stable = 'observed'; MarkerError = 'unavailable' }) {
            $calls.Clear()
            $snapshots = @($valid, $invalid)
            if ((Read-SlipstreamUdpSnapshot 456 -Flow:$isFlow) -cne 'unavailable') {
                throw "Accepted an incomplete or changing UDP observation (Flow=$isFlow)."
            }
        }
        $calls.Clear()
        $snapshots = @(@{}, @{})
        if ((Read-SlipstreamUdpSnapshot 456 -Flow:$isFlow) -cne 'unavailable') {
            throw "Guessed a state for an older helper (Flow=$isFlow)."
        }
    }
}
Test-RunningDesktop
'Offline running desktop traffic and paired progress checks passed.'

function Test-DiscordStartup {
    $select = Join-Path $PSScriptRoot 'select_discord_gateway.ps1'
    $measure = Join-Path $PSScriptRoot 'measure_discord_startup.ps1'
    $interval = @{ FromLocal = '2026-12-19 23:59:55'; ThroughLocal = '2026-12-20 00:01:07' }
    # Same intervals as the second slow startup on 237, across midnight.
    $events = @(
        '2026-12-19 23:59:54 [GatewaySocket] [READY]'
        '2026-12-19 23:59:59 [GatewaySocket] [CONNECTED]'
        '2026-12-20 00:00:50 [GatewaySocket] closed 1006'
        '2026-12-20 00:00:52 [GatewaySocket] [CONNECTED]'
        '2026-12-20 00:00:58 [GatewaySocket] closed 1006'
        '2026-12-20 00:01:07 [GatewaySocket] [CONNECTED]'
        '2026-12-20 00:01:07 [GatewaySocket] [READY] omit this'
        '2026-12-20 00:01:07 [GatewaySocket] closed'
    )
    $answer = $events | & $select @interval | & $measure @interval
    if ($answer.Outcome -ne 'Recovered' -or $answer.FirstReadiness -ne 'READY' -or
        $answer.SecondsToReadiness -ne 72 -or $answer.ConnectsBeforeReadiness -ne 3 -or
        $answer.ClosesBeforeReadiness -ne 2 -or $answer.ClosesAfterReadiness -ne 1 -or
        ($answer | ConvertTo-Json) -match 'omit this') { throw 'Incorrect startup recovery or redaction.' }
    $timing = $answer.Timing
    if ($timing.ToFirstConnectSeconds -ne 4 -or $timing.ClosedConnectionsSeconds -ne 57 -or
        $timing.BetweenAttemptsSeconds -ne 11 -or $timing.FinalConnectionSeconds -ne 0) {
        throw 'Incorrect startup time split across midnight.'
    }
    if ($answer.PSObject.Properties['Attempts']) { throw 'Attempt reporting must be opt-in.' }
    $report = $events | & $select @interval | & $measure @interval -IncludeAttempts
    $attempts = $report.Attempts
    if ($attempts -isnot [array] -or $attempts.Count -ne 3 -or
        $attempts[0].StartSeconds -isnot [long] -or $attempts[0].EndSeconds -isnot [long] -or
        ($attempts.StartSeconds -join ',') -ne '4,57,72' -or
        ($attempts.EndSeconds -join ',') -ne '55,63,72' -or
        ($attempts.End -join ',') -cne 'CLOSED,CLOSED,READY' -or
        ($report.Timing | ConvertTo-Json) -ne ($timing | ConvertTo-Json) -or
        ($report | ConvertTo-Json -Depth 4) -match 'omit this|2026-') {
        throw 'Expected 51, 6 and 0 second attempts without raw events.'
    }
    $events = @(
        '2026-12-19 23:59:56 CONNECTED'
        '2026-12-19 23:59:58 RESUMED'
        '2026-12-20 00:00:00 CLOSED'
    )
    $timing = ($events | & $measure @interval).Timing
    if ($timing.ToFirstConnectSeconds -ne 1 -or $timing.ClosedConnectionsSeconds -ne 0 -or
        $timing.BetweenAttemptsSeconds -ne 0 -or $timing.FinalConnectionSeconds -ne 2) {
        throw 'A later close changed the first connection timing.'
    }
    $single = ($events | & $measure @interval -IncludeAttempts).Attempts
    if ($single -isnot [array] -or $single.Count -ne 1 -or $single[0].StartSeconds -ne 1 -or
        $single[0].EndSeconds -ne 3 -or $single[0].End -cne 'RESUMED') {
        throw 'A single resumed attempt must stay an array and end at first readiness.'
    }
    $pending = @(
        '2026-12-19 23:59:56 CONNECTED'
        '2026-12-19 23:59:58 CLOSED'
        '2026-12-20 00:00:00 CONNECTED'
    ) | & $measure @interval -IncludeAttempts
    if ($pending.Attempts.Count -ne 2 -or $pending.Attempts[0].End -cne 'CLOSED' -or
        $pending.Attempts[0].EndSeconds -ne 3 -or $pending.Attempts[1].StartSeconds -ne 5 -or
        $pending.Attempts[1].End -cne 'Unresolved' -or $null -ne $pending.Attempts[1].EndSeconds -or
        $null -ne $pending.Timing) {
        throw 'An open attempt must not be assigned a synthetic end.'
    }
    # A missing CLOSED line must not hide a second connection or resume.
    foreach ($case in @(
        @{ Later = @(); Opens = 0; Repeats = 0 }
        @{ Later = @('CONNECTED'); Opens = 1; Repeats = 0 }
        @{ Later = @('RESUMED'); Opens = 0; Repeats = 1 }
        @{ Later = @('CONNECTED','RESUMED','CONNECTED','READY'); Opens = 2; Repeats = 2 }
    )) {
        $rows = @('CONNECTED','READY') + $case.Later
        $answer = $rows | ForEach-Object { "$($interval.FromLocal) [GatewaySocket] [$_] private" } |
            & $select @interval | & $measure @interval
        if ($answer.Outcome -ne 'SingleConnect' -or $answer.FirstReadiness -ne 'READY' -or
            $answer.ConnectsBeforeReadiness -ne 1 -or $answer.SecondsToReadiness -ne 0 -or
            $answer.ClosesAfterReadiness -ne 0 -or $answer.ConnectsAfterReadiness -ne $case.Opens -or
            $answer.AdditionalReadinessEvents -ne $case.Repeats -or
            ($answer | ConvertTo-Json) -match 'private') {
            throw 'Lost later Gateway events or changed the first startup result.'
        }
    }
    foreach ($case in @(
        @{ Input = @(); Result = 'NoReadinessObserved'; Attempts = 0 }
        @{ Input = @('CONNECTED','CLOSED'); Result = 'NoReadinessObserved'; Attempts = 1 }
        @{ Input = @('CONNECTED','CONNECTED'); Result = 'NoReadinessObserved'; Attempts = $null }
        @{ Input = @('CLOSED'); Result = 'NoReadinessObserved'; Attempts = $null }
        @{ Input = @('READY'); Result = 'MissingConnect' }
        @{ Input = @('CONNECTED','CLOSED','READY'); Result = 'MissingConnect' }
        @{ Input = @('CONNECTED','CONNECTED','READY'); Result = 'MultipleConnects' }
        @{ Input = @('CLOSED','CONNECTED','READY'); Result = 'Recovered' }
        @{ Input = @('CONNECTED','CLOSED','CLOSED','CONNECTED','READY'); Result = 'Recovered' }
        @{ Input = @('CONNECTED','CONNECTED','CLOSED','CONNECTED','READY'); Result = 'Recovered' }
        @{ Input = @('CONNECTED','RESUMED','CLOSED','CONNECTED','READY'); Result = 'SingleConnect' }
    )) {
        $result = $case.Input | ForEach-Object { "$($interval.FromLocal) $_" } | & $measure @interval -IncludeAttempts
        if ($result.Outcome -ne $case.Result) { throw 'Uncertain startup classified incorrectly.' }
        if ($case.Result -eq 'NoReadinessObserved' -and $null -ne $case.Attempts) {
            if ($result.Attempts -isnot [array] -or $result.Attempts.Count -ne $case.Attempts) {
                throw 'Expected empty or closed attempts without readiness.'
            }
        } elseif ($case.Result -ne 'SingleConnect' -and $null -ne $result.Attempts) {
            throw 'Assigned attempts to an ambiguous startup.'
        }
        if ($case.Result -ne 'SingleConnect' -and $null -ne $result.Timing) {
            throw 'Assigned durations to an incomplete or ambiguous sequence.'
        }
        if ($case.Result -eq 'NoReadinessObserved' -and $null -ne $result.SecondsToReadiness) {
            throw 'Missing readiness received a timestamp.'
        }
        if ($case.Result -eq 'SingleConnect' -and ($result.SecondsToReadiness -ne 0 -or
            $result.FirstReadiness -ne 'RESUMED' -or $result.ClosesAfterReadiness -ne 1 -or
            $result.ConnectsAfterReadiness -ne 1 -or $result.AdditionalReadinessEvents -ne 1)) {
            throw 'A later event replaced the initial resume.'
        }
    }
    foreach ($bad in '2026-12-19 23:59:56 READY','2026-12-20 00:01:08 READY',
            '2026-12-19 23:59:59 READY omit this','2026-12-19 23:59:59 [GatewaySocket] [READY]') {
        $rejected = $false
        try { @('2026-12-19 23:59:58 CONNECTED', $bad) | & $measure @interval | Out-Null }
        catch { $rejected = $_.Exception.Message -like 'Gateway events*' -or $_.Exception.Message -like 'Expected only*' }
        if (!$rejected) { throw 'Bad input accepted or echoed.' }
    }
}
Test-DiscordStartup
'Offline Gateway startup checks passed.'
