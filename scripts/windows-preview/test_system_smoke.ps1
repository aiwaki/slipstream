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
    if ($DisableHttp2 -or !$Html.Contains($packSticker)) { throw 'Unexpected Edge fixture.' }
    return $edgeDom
}
$waveHash = 'de893a35a69a958d7b16e0fcd253001bcfab8f9e81bcf8559181b63be1a909d8'
$fileHash = '3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c'
$frameHash = '0248073b647fc6c9e44fb7aba5d7832e228118e553a9e11a434fe8a57ab90811'
$images = '<img alt="256x256">' * 3 + '<img id="pack" src="blob:test" alt="320x320">'
$complete = '<body data-wave="{0}" data-apng="{1}" data-frames="{2}">' -f $waveHash,$fileHash,$frameHash
foreach ($case in 'complete','poster','corrupt','frames','pending','wave','dimensions','avatar') {
    $edgeDom = $complete + $images
    switch ($case) {
        'poster' { $edgeDom = '<body id="wave-173015">' + $images }
        # Flipping one bit halfway through the APNG can leave all 25 alpha planes intact.
        'corrupt' { $edgeDom = $edgeDom.Replace($fileHash, '7cb2b89fab2a72bb46f3b5f3b979caf7dc825e0494b364c716c1020b16bd41f7') }
        'frames' { $edgeDom = $edgeDom.Replace($frameHash, $fileHash) }
        'pending' { $edgeDom = $edgeDom.Replace($frameHash, 'pending') }
        'wave' { $edgeDom = $edgeDom.Replace($waveHash, $fileHash) }
        'dimensions' { $edgeDom = $edgeDom.Replace('320x320', '320x319') }
        'avatar' { $edgeDom = $edgeDom.Replace('256x256', 'pending') }
    }
    $failed = $false
    try { $null = Test-SlipstreamDiscordEdge } catch { $failed = $true }
    if ($failed -ne ($case -ne 'complete')) { throw "Incorrect Discord Edge verdict for $case." }
}
'Offline Edge file and frame checks passed.'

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
    $digest = 'a' * 64
    $start = [datetime]::new(2026, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    function Get-Process($Name, $ErrorAction) {
        switch ($Name) {
            'slipstream-windows-desktop' { $mockTray }
            'slipstream-windows-system' { $mockSystem }
            default { throw 'Unexpected desktop process query.' }
        }
    }
    function Get-FileHash($LiteralPath, $Algorithm) {
        if ($Algorithm -ne 'SHA256' -or ($LiteralPath -ne $systemPath -and $case -ne 'systemPath')) { throw 'Unexpected desktop hash query.' }
        [pscustomobject]@{ Hash = $actualHash }
    }
    foreach ($case in 'first','same','trayPath','systemPath','hash','session','background','twoTrays','twoSystems',
                      'missing','exited','newPid','reusedPid') {
        $mockTray = [pscustomobject]@{
            Id = 123; SessionId = 2; StartTime = $start; HasExited = $false
            Path = Join-Path $dir 'slipstream-windows-desktop.exe'
        }
        $mockSystem = [pscustomobject]@{
            Id = 456; SessionId = 2; StartTime = $start.AddSeconds(1); HasExited = $false; Path = $systemPath
        }
        $actualHash = $digest
        $key = "123:$($mockTray.StartTime.Ticks)/456:$($mockSystem.StartTime.Ticks)"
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
        }
        $failed = $false
        try { $identity = Assert-SlipstreamDesktop -Folder $dir -ExpectedSha256 $digest -Previous $previousKey }
        catch {
            if ($case -in 'first','same') { throw }
            $failed = $true
        }
        if ($case -in 'first','same') {
            if ($identity -isnot [string] -or $identity -ne $key) { throw "Invalid desktop identity for $case." }
        } elseif (!$failed) { throw "Accepted unexpected desktop identity for $case." }
    }
}
Test-DesktopIdentity
'Offline desktop identity checks passed.'

function Test-RunningDesktop {
    foreach ($name in 'Test-SlipstreamRunningDesktop','Test-SlipstreamTraffic') {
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
    function Assert-SlipstreamDesktop($Path, $Hash, $Previous) {
        if ($Previous) {
            $calls.Add('final')
            if ($Previous -ne 'first' -or $case -eq 'changed') { throw 'Changed session.' }
        } else { $calls.Add('initial') }
        'first'
    }
    function Get-SlipstreamMediaBaseline {
        if ($case -eq 'reference' -and $calls.Contains('final')) { return 'changed' }
        return 'original'
    }
    function Get-NetIPAddress {
        if ($case -ne 'noLink') { [pscustomobject]@{ InterfaceAlias = 'Slipstream-fixture' } }
    }
    function Test-SlipstreamUdp { $calls.Add('udp'); if ($case -eq 'udp') { throw 'Simulated timeout.' } }
    function curl.exe {
        $calls.Add('https')
        if ($case -eq 'direct') { return '200 192.0.2.9 500' }
        return '200 192.0.2.1 500'
    }
    function Test-SlipstreamDiscordEdge { $calls.Add('edge') }
    function Test-SlipstreamDiscordMedia { $calls.Add('media'); if ($case -eq 'media') { throw 'Truncated.' } }
    foreach ($case in 'complete','noLink','changed','reference','direct','udp','media') {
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
}
Test-RunningDesktop
'Offline running desktop traffic checks passed.'
