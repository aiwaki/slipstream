#Requires -Version 5.1
# Load only validation and sequencing helpers. No browser, client or DNS.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$file = Join-Path $PSScriptRoot 'test_adaptive_edge.ps1'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
foreach ($name in 'Get-AdaptiveProfileCount', 'Get-PairedDnsRules', 'Assert-PreferredDelivery',
    'Get-WindowsGallery', 'Test-GalleryAsset', 'Assert-PreviewHash', 'New-PreviewGalleryStart', 'Get-PreviewGalleryProof', 'Assert-PreviewOwner', 'Invoke-PreviewSession',
    'Assert-WaveTransfer', 'Assert-DiscordApplicationTransfer', 'Assert-WindowsCurlOwner', 'Invoke-PreviewGallerySeries',
    'Invoke-DiscordSessionRepeat', 'Assert-DiscordCatalog', 'New-SiteImages', 'Get-EdgeImageSummary', 'Test-SiteDom') {
    $definition = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $false)
    if (!$definition) { throw "Missing helper $name" }
    if ($definition.Parameters) { throw "Declare $name parameters inside the extracted body." }
    Set-Item -Path "Function:$name" -Value $definition.Body.GetScriptBlock()
}

function Assert-Rejected([scriptblock]$Check, [string]$Expected) {
    try { $null = & $Check } catch {
        if ($_.Exception.Message -notlike $Expected) { throw }
        return
    }
    throw "Expected rejection matching $Expected"
}

if ((Get-AdaptiveProfileCount) -ne 1 -or
    (Get-AdaptiveProfileCount -MediaMirror -PinCurrentAnswer) -ne 1 -or
    (Get-AdaptiveProfileCount -BothSites) -ne 1 -or
    (Get-AdaptiveProfileCount -BothSites -PinCurrentAnswer) -ne 1 -or
    (Get-AdaptiveProfileCount -BothSites -TwoProfiles) -ne 2 -or
    (Get-AdaptiveProfileCount -BothSites -TwoProfiles -PinCurrentAnswer) -ne 2 -or
    (Get-AdaptiveProfileCount -BothSites -WindowsGallery) -ne 1 -or
    (Get-AdaptiveProfileCount -BothSites -WindowsCurl) -ne 2 -or
    (Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordApplication) -ne 3 -or
    (Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordApplication -DiscordSession) -ne 5 -or
    (Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordApplication -DiscordSession -SessionEdge) -ne 7 -or
    (Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordApplication -DiscordSession -SessionEdge -PinCurrentAnswer) -ne 7) {
    throw 'Wrong delivery threshold multiplier.'
}
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordApplication -SessionEdge } 'Use -SessionEdge*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordApplication -DiscordSession -PinCurrentAnswer } 'Use -WindowsCurl*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordApplication -DiscordSession -SessionEdge -TwoProfiles } 'Use -WindowsCurl*'
Assert-Rejected { Get-AdaptiveProfileCount -TwoProfiles } '-TwoProfiles requires*'
Assert-Rejected { Get-AdaptiveProfileCount -WindowsCurl } 'Use -WindowsCurl*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -TwoProfiles } 'Use -WindowsCurl*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -PinCurrentAnswer } 'Use -WindowsCurl*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -MediaMirror } 'Choose either*'
Assert-Rejected { Get-AdaptiveProfileCount -WindowsGallery } 'Use -WindowsGallery*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsGallery -WindowsCurl } 'Use -WindowsGallery*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsGallery -TwoProfiles } 'Use -WindowsGallery*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsGallery -PinCurrentAnswer } 'Use -WindowsGallery*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsGallery -MediaMirror } 'Choose either*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -DiscordApplication } 'Use -DiscordApplication*'
Assert-Rejected { Get-AdaptiveProfileCount -WindowsCurl -DiscordApplication } 'Use -DiscordApplication*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordApplication -PinCurrentAnswer } 'Use -WindowsCurl*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordSession } 'Use -DiscordSession*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -DiscordApplication -DiscordSession } 'Use -DiscordSession*'
Assert-Rejected { Get-AdaptiveProfileCount -WindowsCurl -DiscordApplication -DiscordSession } 'Use -DiscordSession*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -DiscordApplication -DiscordSession -TwoProfiles } 'Use -WindowsCurl*'

$discovery = '{"url":"wss://gateway.discord.gg"}'
Assert-DiscordApplicationTransfer login '200 192.0.2.1' $discovery
Assert-DiscordApplicationTransfer login '200 192.0.2.1' '{"url":"wss://gateway.discord.gg/"}'
Assert-DiscordApplicationTransfer gateway '404 192.0.2.1' ''
foreach ($bad in '{}','{','[{"url":"wss://gateway.discord.gg"}]','{"url":["wss://gateway.discord.gg"]}',
    '{"url":"wss://gateway.discord.gg.invalid"}','{"url":"https://gateway.discord.gg"}') {
    Assert-Rejected { Assert-DiscordApplicationTransfer login '200 192.0.2.1' $bad } 'Invalid Discord gateway*'
}
Assert-Rejected { Assert-DiscordApplicationTransfer login '200 192.0.2.2' $discovery } 'Unexpected Discord application HTTP*'
Assert-Rejected { Assert-DiscordApplicationTransfer login '302 192.0.2.1' $discovery } 'Unexpected Discord application HTTP*'
Assert-Rejected { Assert-DiscordApplicationTransfer gateway '200 192.0.2.1' '' } 'Unexpected Discord application HTTP*'
Assert-Rejected { Assert-DiscordApplicationTransfer gateway '404 192.0.2.2' '' } 'Unexpected Discord application HTTP*'

$catalog = '{"sticker_packs":[{"stickers":[{"id":"749054660769218631"}]}]}'
Assert-DiscordCatalog '200 192.0.2.1' $catalog
Assert-DiscordCatalog '200 192.0.2.1' '{"sticker_packs":[{},{"stickers":[null,{"id":"other"},{"id":"749054660769218631"}]}]}'
Assert-Rejected { Assert-DiscordCatalog '200 192.0.2.2' $catalog } 'Unexpected Discord catalog status*'
Assert-Rejected { Assert-DiscordCatalog '206 192.0.2.1' $catalog } 'Unexpected Discord catalog status*'
foreach ($bad in '{', '{}', "[$catalog]", '{"sticker_packs":{"stickers":[{"id":"749054660769218631"}]}}') {
    Assert-Rejected { Assert-DiscordCatalog '200 192.0.2.1' $bad } 'Invalid Discord catalog*'
}
foreach ($bad in '{"sticker_packs":[]}', '{"sticker_packs":[{"stickers":{"id":"749054660769218631"}}]}',
    '{"sticker_packs":[{"stickers":[{"id":749054660769218631}]}]}', $catalog.Replace('631','632')) {
    Assert-Rejected { Assert-DiscordCatalog '200 192.0.2.1' $bad } 'Missing public Wave*'
}

$six = 'Adaptive desktop TCP 6 local 6 Discord 6 Geph 0 relay errors 0'
$eight = $six.Replace('6','8')
$origins = 'Discord ordinary connections login 1 gateway 1'
Assert-WindowsCurlOwner $six ''
Assert-Rejected { Assert-WindowsCurlOwner $eight $origins } 'Expected six*'
Assert-WindowsCurlOwner $eight.Replace('8','10') $origins -DiscordApplication
Assert-WindowsCurlOwner 'Adaptive desktop TCP 15 local 13 Discord 13 Geph 0 relay errors 0' `
    "other`r`nDiscord ordinary connections login 3 gateway 2`r`n" -DiscordApplication
foreach ($report in $eight, $eight.Replace('8','10'), $eight.Replace('8','12')) {
    Assert-Rejected {
        Assert-WindowsCurlOwner $report 'Discord ordinary connections login 3 gateway 2' -DiscordApplication
    } 'Expected at least eight independent media*'
}
foreach ($bad in $six, $eight.Replace('TCP 8','TCP 7'), $eight.Replace('Discord 8','Discord 7'),
    $eight.Replace('Geph 0','Geph 1'), $eight.Replace('errors 0','errors 1')) {
    Assert-Rejected { Assert-WindowsCurlOwner $bad $origins -DiscordApplication } 'Unexpected Discord application connection*'
}
foreach ($bad in '', "$origins`n$origins", $origins.Replace('login 1','login 0'), $origins.Replace('gateway 1','gateway 0')) {
    Assert-Rejected { Assert-WindowsCurlOwner $eight $bad -DiscordApplication } 'Expected one Discord origin*'
}

$sessionArgs = @{ DiscordApplication = $true; DiscordSession = $true }
$sixteen = $eight.Replace('8','16')
$sessionOrigins = 'Discord ordinary connections login 3 gateway 1'
$fresh = 'Discord session fresh proofs CDN 1 Mirror 2'
Assert-WindowsCurlOwner $sixteen "$sessionOrigins`r`n$fresh`r`n" @sessionArgs
Assert-WindowsCurlOwner 'Adaptive desktop TCP 20 local 17 Discord 17 Geph 0 relay errors 0' `
    "$fresh`nDiscord ordinary connections login 3 gateway 2" @sessionArgs
Assert-Rejected { Assert-WindowsCurlOwner $sixteen "$fresh`nDiscord ordinary connections login 2 gateway 2" @sessionArgs } 'Expected discovery and two catalog*'
Assert-Rejected { Assert-WindowsCurlOwner $sixteen "$fresh`nDiscord ordinary connections login 3 gateway 2" @sessionArgs } 'Expected at least twelve*'
Assert-WindowsCurlOwner $eight.Replace('8','18') "$sessionOrigins`n$fresh" @sessionArgs -SessionEdge
Assert-Rejected { Assert-WindowsCurlOwner $eight.Replace('8','17') "$sessionOrigins`n$fresh" @sessionArgs -SessionEdge } 'Expected two more*'
$desktopArgs = @{DiscordApplication=$true; DiscordSession=$true; SessionEdge=$true; DiscordDesktop=$true}
$desktopProof = @($sessionOrigins, $fresh, 'Discord updater opens 2 delivery 13132',
    'Discord gateway diagnostic handoffs 1', 'Discord login diagnostic handoffs 2 upstream failures 0',
    'Discord origin handoff bytes login 442 gateway 853') -join [Environment]::NewLine
$desktopTotals = 'Adaptive desktop TCP 23 local 23 Discord 23 Geph 0 relay errors 0'
Assert-WindowsCurlOwner $desktopTotals $desktopProof @desktopArgs
Assert-Rejected { Assert-WindowsCurlOwner $desktopTotals.Replace('23','22') $desktopProof @desktopArgs } 'Expected two more*'
Assert-Rejected { Assert-WindowsCurlOwner $desktopTotals $desktopProof.Replace('opens 2','opens x') @desktopArgs } 'Expected one Discord updater*'
foreach ($bad in @($desktopProof.Replace('handoffs 2','handoffs 9'), $desktopProof.Replace('failures 0','failures 1'),
    $desktopProof.Replace('handoffs 1','handoffs 0'), ($desktopProof+[Environment]::NewLine+'Discord gateway diagnostic handoffs 1'))) {
    Assert-Rejected { Assert-WindowsCurlOwner $desktopTotals $bad @desktopArgs } 'Expected one live gateway*'
}
foreach ($bad in @($desktopProof.Replace('login 442','login 0'), $desktopProof.Replace('gateway 853','gateway 0'),
    $desktopProof.Replace('origin handoff bytes','other bytes'), ($desktopProof+[Environment]::NewLine+'Discord origin handoff bytes login 1 gateway 1'))) {
    Assert-Rejected { Assert-WindowsCurlOwner $desktopTotals $bad @desktopArgs } 'Expected response bytes*'
}
Assert-Rejected { Get-AdaptiveProfileCount -DiscordDesktop } 'Use -DiscordDesktop*'
Assert-Rejected { Get-AdaptiveProfileCount -DiscordDesktop -SessionEdge -PinCurrentAnswer } 'Use -DiscordDesktop*'
Assert-Rejected { Assert-WindowsCurlOwner $sixteen $fresh @sessionArgs } 'Expected one Discord origin*'
foreach ($bad in '', "$fresh`n$fresh", $fresh.Replace('CDN 1','CDN 0'), $fresh.Replace('Mirror 2','Mirror 0'),
    $fresh.Replace('CDN 1','CDN -1'), "$fresh extra") {
    Assert-Rejected { Assert-WindowsCurlOwner $sixteen "$sessionOrigins`n$bad" @sessionArgs } 'Expected one Discord session*'
}

# Both encodings must prove the same full animation on the adapter.
$wave = 'de893a35a69a958d7b16e0fcd253001bcfab8f9e81bcf8559181b63be1a909d8'
$identity = '200 192.0.2.1 application/json 173015'
$compressed = '200 192.0.2.1 application/json; charset=utf-8 19035'
$gzip = @('content-encoding: gzip')
Assert-WaveTransfer identity $identity 173015 @() $wave
Assert-WaveTransfer compressed $compressed 173015 $gzip $wave
Assert-Rejected { Assert-WaveTransfer identity $identity 24354 @() $wave } 'Wave source*'
Assert-Rejected { Assert-WaveTransfer identity ($identity.Replace('192.0.2.1','192.0.2.2')) 173015 @() $wave } 'Wave source*'
Assert-Rejected { Assert-WaveTransfer identity ($identity.Replace('200 ','206 ')) 173015 @() $wave } 'Wave source*'
Assert-Rejected { Assert-WaveTransfer identity $identity 173015 $gzip $wave } 'Wave identity*'
Assert-Rejected { Assert-WaveTransfer identity $compressed 173015 @() $wave } 'Wave identity*'
Assert-Rejected { Assert-WaveTransfer compressed $compressed 173015 @() $wave } 'Wave not compressed.'
Assert-Rejected { Assert-WaveTransfer compressed $compressed 173015 ($gzip + $gzip) $wave } 'Wave not compressed.'
Assert-Rejected { Assert-WaveTransfer compressed $identity 173015 $gzip $wave } 'Wave not compressed.'
Assert-Rejected { Assert-WaveTransfer compressed $compressed 173015 $gzip ('a' * 64) } 'Wave digest*'

# Only the fixed, hash-checked release binary may drive the preview gallery.
$digest = 'ab' * 32
$previewArgs = @{ BothSites = $true; PreviewGallery = $true; ExpectedPreviewSha256 = $digest }
if ((Get-AdaptiveProfileCount @previewArgs) -ne 1) { throw 'Wrong preview gallery delivery threshold.' }
if ((Get-AdaptiveProfileCount @previewArgs -RepeatPreview) -ne 2) { throw 'Expected two complete gallery transfers per site.' }
if ((Get-AdaptiveProfileCount @previewArgs -ScopedGallery) -ne 1 -or
    (Get-AdaptiveProfileCount @previewArgs -ScopedGallery -RepeatPreview) -ne 2) {
    throw 'Scoped preview requires one full transfer per site and profile.'
}
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -ScopedGallery } 'Use -ScopedGallery*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -PreviewGallery -ScopedGallery } '*requires -ExpectedPreviewSha256*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -RepeatPreview } '*requires -PreviewGallery*'
Assert-Rejected { Get-AdaptiveProfileCount -PreviewGallery -RepeatPreview } 'Use -PreviewGallery*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -PreviewGallery -RepeatPreview } '*requires -ExpectedPreviewSha256*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -PreviewGallery } '*requires -ExpectedPreviewSha256*'
$hashArgs = @{ ExpectedPreviewSha256 = 'z' * 64 }
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -PreviewGallery @hashArgs } '*requires -ExpectedPreviewSha256*'
$hashArgs.ExpectedPreviewSha256 = $digest
Assert-Rejected { Get-AdaptiveProfileCount -PreviewGallery @hashArgs } 'Use -PreviewGallery*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites @hashArgs } '*requires -PreviewGallery*'
foreach ($option in 'PinCurrentAnswer', 'MediaMirror', 'TwoProfiles', 'WindowsCurl', 'WindowsGallery') {
    $conflict = $previewArgs.Clone()
    $conflict[$option] = $true
    Assert-Rejected { Get-AdaptiveProfileCount @conflict } 'Use -PreviewGallery*'
    Assert-Rejected { Get-AdaptiveProfileCount @conflict -RepeatPreview } 'Use -PreviewGallery*'
    Assert-Rejected { Get-AdaptiveProfileCount @conflict -ScopedGallery } 'Use -PreviewGallery*'
}
$previewSession = $previewArgs.Clone()
$previewSession.WindowsCurl = $true
$previewSession.DiscordApplication = $true
$previewSession.DiscordSession = $true
Assert-Rejected { Get-AdaptiveProfileCount @previewSession -ScopedGallery } 'Use -ScopedGallery*'
Assert-Rejected { Get-AdaptiveProfileCount @previewSession -ScopedGallery -DiscordDesktop } 'Use -ScopedGallery*'
if ((Get-AdaptiveProfileCount @previewSession) -ne 7) { throw 'Expected five native pairs and two client galleries.' }
if ((Get-AdaptiveProfileCount @previewSession -DiscordDesktop) -ne 7 -or
    (Get-AdaptiveProfileCount @desktopArgs -BothSites -WindowsCurl) -ne 7) {
    throw 'Desktop check requires five native pairs and two fresh galleries.'
}
Assert-Rejected { Get-AdaptiveProfileCount @previewArgs -DiscordDesktop } 'Use -DiscordDesktop*'
Assert-Rejected { Get-AdaptiveProfileCount @previewSession -DiscordDesktop -PinCurrentAnswer } 'Use -DiscordDesktop*'
Assert-Rejected { Get-AdaptiveProfileCount @previewSession -DiscordDesktop -SessionEdge } 'Use -DiscordDesktop*'
Assert-Rejected { Get-AdaptiveProfileCount @previewSession -DiscordDesktop -RepeatPreview } 'Use -PreviewGallery*'
foreach ($hash in '', ('z' * 64)) {
    $invalid = $previewSession.Clone()
    $invalid.ExpectedPreviewSha256 = $hash
    Assert-Rejected { Get-AdaptiveProfileCount @invalid -DiscordDesktop } '*requires -ExpectedPreviewSha256*'
}
foreach ($option in 'PinCurrentAnswer', 'MediaMirror', 'TwoProfiles', 'WindowsGallery', 'SessionEdge', 'RepeatPreview') {
    $conflict = $previewSession.Clone()
    $conflict[$option] = $true
    Assert-Rejected { Get-AdaptiveProfileCount @conflict } 'Use -PreviewGallery*'
}
$report = 'Adaptive desktop TCP 42 local 42 Discord 42 Geph 0 relay errors 0'
$diagnostics = "$sessionOrigins`n$fresh"
Assert-WindowsCurlOwner $report $diagnostics @sessionArgs -PreviewConnections 26
Assert-Rejected { Assert-WindowsCurlOwner $report $diagnostics @sessionArgs -PreviewConnections 27 } 'Expected all preview*'
Assert-Rejected { Assert-WindowsCurlOwner $report $diagnostics @sessionArgs -PreviewConnections 3 } 'Invalid preview*'
Assert-Rejected { Assert-WindowsCurlOwner $report $diagnostics -PreviewConnections 26 } 'Invalid preview*'
Assert-Rejected { Assert-WindowsCurlOwner $report $diagnostics @sessionArgs -PreviewConnections 26 -SessionEdge } 'Invalid preview*'
# Nine non-media connections, twelve native media and 14 + 12 from the two preview processes.
$desktopPreviewTotals = $desktopTotals.Replace('23','47')
Assert-WindowsCurlOwner $desktopPreviewTotals $desktopProof @sessionArgs -DiscordDesktop -PreviewConnections 26
Assert-Rejected { Assert-WindowsCurlOwner $desktopPreviewTotals $desktopProof @sessionArgs -DiscordDesktop } 'Desktop check requires*'
Assert-Rejected { Assert-WindowsCurlOwner $desktopPreviewTotals $desktopProof @desktopArgs -PreviewConnections 26 } 'Invalid preview*'
Assert-Rejected { Assert-WindowsCurlOwner $desktopPreviewTotals $desktopProof @sessionArgs -DiscordDesktop -PreviewConnections 3 } 'Invalid preview*'
Assert-Rejected { Assert-WindowsCurlOwner $desktopPreviewTotals.Replace('47','46') $desktopProof @sessionArgs -DiscordDesktop -PreviewConnections 26 } 'Expected all preview*'
Assert-Rejected { Assert-WindowsCurlOwner $desktopPreviewTotals $desktopProof.Replace('gateway 853','gateway 0') @sessionArgs -DiscordDesktop -PreviewConnections 26 } 'Expected response bytes*'
Assert-PreviewHash $digest $digest.ToUpperInvariant()
Assert-Rejected { Assert-PreviewHash $digest ('ac' * 32) } 'Unexpected * SHA-256.'
Assert-Rejected { Assert-PreviewHash '' '' } 'Unexpected * SHA-256.'

$previewStart = New-PreviewGalleryStart $PSScriptRoot
if ($previewStart.FileName -cne (Join-Path $PSScriptRoot 'slipstream-windows-preview.exe') -or
    $previewStart.Arguments -cne '--check-discord-gallery' -or $previewStart.WorkingDirectory -cne $PSScriptRoot -or
    $previewStart.UseShellExecute -or !$previewStart.CreateNoWindow -or
    !$previewStart.RedirectStandardOutput -or !$previewStart.RedirectStandardError) {
    throw 'Expected the isolated release gallery check with both pipes redirected.'
}
$scopedStart = New-PreviewGalleryStart $PSScriptRoot -ScopedGallery
if ($scopedStart.Arguments -cne '--check-discord-scoped-gallery' -or
    $scopedStart.FileName -cne $previewStart.FileName -or $scopedStart.WorkingDirectory -cne $PSScriptRoot -or
    $scopedStart.UseShellExecute -or !$scopedStart.CreateNoWindow -or
    !$scopedStart.RedirectStandardOutput -or !$scopedStart.RedirectStandardError) {
    throw 'Expected the scoped gallery check with the same executable and isolation.'
}
$summary = 'paired_gallery=true system_media=14 local=14 geph=0 exit_ok=true'
foreach ($ending in '', "`n", "`r`n") {
    $proof = Get-PreviewGalleryProof 0 ($summary + $ending)
    if ($proof.Connections -ne 14 -or $proof.Summary -cne $summary) { throw 'Wrong preview gallery proof.' }
}
if ((Get-PreviewGalleryProof 0 $summary.Replace('14','2')).Connections -ne 2) {
    throw 'Rejected the minimum number of connections.'
}
$dials = 'gallery_dials requests=14 candidates=28'
if ((Get-PreviewGalleryProof 0 $summary $dials).Dials -cne $dials) {
    throw 'Missing dial counts.'
}
foreach ($bad in "$dials extra", "$dials`n$dials", $dials.Replace('14', '-1')) {
    if ((Get-PreviewGalleryProof 0 $summary $bad).Dials) { throw 'Unexpected dial output.' }
}
$failurePrefix = 'Preview gallery exited with code 1.'
$negative = 'paired_gallery=false system_media=14 local=13 geph=1 exit_ok=false'
$state = 'gallery_state cdn=15/16 pack=timeout mirror=13/13 pack=load'
$noHandoff = 'paired_gallery=false system_media=0 local=14 geph=0 exit_ok=true'
$render = 'gallery_render verified=true cdn_handoff=false mirror_handoff=false'
$partial = 'gallery_state cdn=2/16 pack=error mirror=2/13 pack=error'
Assert-Rejected { Get-PreviewGalleryProof 1 $noHandoff $partial } "$failurePrefix $noHandoff $partial"
foreach ($detail in $render, $render.Replace('cdn_handoff=false','cdn_handoff=true'), $render.Replace('mirror_handoff=false','mirror_handoff=true')) {
    Assert-Rejected { Get-PreviewGalleryProof 1 $noHandoff $detail } "$failurePrefix $noHandoff $detail"
}
Assert-Rejected { Get-PreviewGalleryProof 0 $noHandoff $render } 'Missing or invalid preview gallery summary.'
foreach ($bad in "$render`nextra", "prefix`n$render", "$render`n$render", $render.Replace('false','true'), $render.Replace('true','false')) {
    Assert-Rejected { Get-PreviewGalleryProof 1 $noHandoff $bad } "$failurePrefix $noHandoff"
}
Assert-Rejected { Get-PreviewGalleryProof 1 $summary } "$failurePrefix $summary"
Assert-Rejected { Get-PreviewGalleryProof 1 "$negative`r`n" "$state`n" } "$failurePrefix $negative $state"
Assert-Rejected { Get-PreviewGalleryProof 0 $negative $state } 'Missing or invalid preview gallery summary.'
foreach ($valid in 'gallery_state cdn=0/16 pack=error mirror=0/13 pack=abort',
    'gallery_state cdn=16/16 pack=pending mirror=9/13 pack=unknown') {
    Assert-Rejected { Get-PreviewGalleryProof 1 '' $valid } "$failurePrefix $valid"
}
foreach ($bad in "$negative`nextra", "prefix`n$negative", "$negative`n$negative", $negative.Replace('false','False'),
    $negative.Replace('14','18446744073709551616'), $negative.Replace('local=13','local=-1'), $negative.Replace('geph=1','geph=x')) {
    Assert-Rejected { Get-PreviewGalleryProof 1 $bad $state } "$failurePrefix $state"
}
foreach ($bad in "$state`nextra", "prefix`n$state", "$state`n$state", "$state`n`n", $state.Replace('15/16','17/16'),
    $state.Replace('13/13','14/13'), $state.Replace('13/13','13/16'), $state.Replace('load','LOAD'), $state.Replace('timeout','other')) {
    Assert-Rejected { Get-PreviewGalleryProof 1 $negative $bad } "$failurePrefix $negative"
}
Assert-Rejected { Get-PreviewGalleryProof 1 'untrusted stdout' 'untrusted stderr' } $failurePrefix
foreach ($bad in '', "$summary`n$summary", "$summary`n`n", "prefix`n$summary", "$summary`ntest result: ok.",
    "$summary ", $summary.Replace('14','0'), $summary.Replace('14','1'), $summary.Replace('14','02'),
    $summary.Replace('14','18446744073709551616'), $summary.Replace('local=14','local=13'),
    $summary.Replace('geph=0','geph=1'), $summary.Replace('exit_ok=true','exit_ok=false'),
    $summary.Replace('paired_gallery=true','paired_gallery=false'), $summary.Replace('true','True')) {
    Assert-Rejected { Get-PreviewGalleryProof 0 $bad } 'Missing or invalid*'
}
$owner = 'Adaptive desktop TCP 14 local 14 Discord 14 Geph 0 relay errors 0'
Assert-PreviewOwner $proof.Connections $owner
Assert-Rejected { Assert-PreviewOwner 1 $owner.Replace('14','1') } 'Preview gallery and system TCP*'
foreach ($bad in $owner.Replace('TCP 14','TCP 15'), $owner.Replace('local 14','local 13'),
    $owner.Replace('Discord 14','Discord 13'), $owner.Replace('14','15'),
    $owner.Replace('Geph 0','Geph 1'), $owner.Replace('errors 0','errors 1')) {
    Assert-Rejected { Assert-PreviewOwner $proof.Connections $bad } 'Preview gallery and system TCP*'
}
'Offline preview gallery hash, results and owner checks passed.'

# Only generated categories and counts are reported. Neither source
# addresses nor content of failed images belongs in a diagnostic.
$stickers = 1..12
$fixture = (New-SiteImages 'fixture.invalid' 3 'cdn-pack').Replace("'", '"')
if ((Get-EdgeImageSummary $fixture avatar '256x256' 3).Report -cne 'avatar seen=3/3 pending=3 error=0 wrong-size=0 no-source=0' -or
    (Get-EdgeImageSummary $fixture thumbnail '160x160' 12).Report -cne 'thumbnail seen=12/12 pending=12 error=0 wrong-size=0 no-source=0' -or
    (Get-EdgeImageSummary $fixture pack '320x320' 1).Report -cne 'pack seen=1/1 pending=0 error=0 wrong-size=0 no-source=1') {
    throw 'Wrong initial Edge image categories.'
}
$partial = '<img data-kind="thumbnail" src="private" alt="failed"><img data-kind="thumbnail" src="private">' +
    '<img data-kind="thumbnail" src="private" alt="32x32"><img data-kind="thumbnail" src="private" alt="160x160">'
if ((Get-EdgeImageSummary $partial thumbnail '160x160' 12).Report -cne 'thumbnail seen=4/12 pending=1 error=1 wrong-size=1 no-source=0') {
    throw 'Mixed Edge image failures were not separated.'
}
$good = '<section id="Mirror" data-proof="verified" data-frames="verified-25">' +
    ('<img data-kind="thumbnail" src="private" alt="160x160">' * 12) +
    '<img data-kind="pack" data-transfer="load" src="blob:private" alt="320x320"></section>'
if (!(Test-SiteDom $good 0 Mirror 6>$null)) { throw 'Complete Mirror proof rejected.' }
foreach ($bad in $good.Replace('verified-25','incomplete'), $good.Replace('proof="verified"','proof="hash-mismatch"'),
    $good.Replace('160x160','failed'), $good.Replace('320x320','')) {
    if (Test-SiteDom $bad 0 Mirror 6>$null) { throw 'Incomplete Mirror proof accepted.' }
}
# Total dimensions can be right while an unrelated image supplies
# the only matching size. Check each kind and require a completed XHR.
$swapped = $good.Replace('kind="pack"', 'kind="thumbnail"')
$misplaced = $good.Replace('kind="thumbnail"', 'kind="avatar"')
foreach ($bad in $swapped, $misplaced, $good.Replace('transfer="load"','transfer="error"'),
         $good.Replace('src="blob:private"','data-src="private"'),
         $good.Replace('blob:private','https://example.invalid/static.png'),
         $good.Replace('blob:private','blob:'),
         $good.Replace('src="private"','data-src="private"')) {
    if (Test-SiteDom $bad 0 Mirror 6>$null) { throw 'Accepted incorrect image kind, source or transfer.' }
}
foreach ($transferEvent in 'timeout','error','abort','load','unexpected') {
    $expected = if ($transferEvent -ceq 'unexpected') { 'unobserved' } else { $transferEvent }
    $dom = '<section id="CDN" data-proof="pending">' + $partial +
        '<img data-kind="pack" data-src="private" data-transfer="' + $transferEvent + '"></section>' + $good
    $messages = @(Test-SiteDom $dom 3 CDN 6>&1)
    if ($messages[-1] -ne $false -or ($messages -join ' ') -cmatch 'private|Mirror' -or
        ($messages -join ' ') -cnotmatch "Edge CDN pack seen=1/1 pending=0 error=0 wrong-size=0 no-source=1 xhr=$expected ") {
        throw 'Wrong Edge transfer event or leaked another site or image data.'
    }
}
# On timeout the final status and responseText may both be empty.
# Keep a prior observation, but never treat it as verified delivery.
foreach ($entry in @(
    @('body-200-23601','body-200-23601'),
    @('headers-200-0','headers-200-0'),
    @('waiting-0-0','waiting-0-0'),
    @('body-200-0-private','unknown')
)) {
    $dom = $good.Replace('data-transfer="load"', ('data-transfer="timeout" data-peak="' + $entry[0] + '"'))
    $messages = @(Test-SiteDom $dom 0 Mirror 6>&1)
    if ($messages[-1] -ne $false -or ($messages -join ' ') -cmatch 'private' -or
        ($messages -join ' ') -cnotmatch ('xhr=timeout peak=' + $entry[1] + ' ')) {
        throw 'Incorrect XHR progress or successful verdict on a timeout.'
    }
}
'Offline Edge gallery diagnostics and proof checks passed.'

# The executable launcher is deliberately not loaded from the trial.
# Simulate distinct socket counts and a process exit during each phase.
function New-TestOwner([string]$Failure = '') {
    $fake = [pscustomobject]@{
        HasExited = ($Failure -eq 'before')
        Failure = $Failure
        ElapsedMilliseconds = 0
        Starts = 0
        Steps = @()
    }
    $fake | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {
        param([int]$Delay)
        $this.Steps += "wait $Delay"
        $this.ElapsedMilliseconds += $Delay
        $this.HasExited = $this.Failure -eq 'pause'
        return $this.HasExited
    }
    return $fake
}
function Invoke-PreviewGalleryTest {
    param([Diagnostics.ProcessStartInfo]$Start)
    if ($Start -ne $previewStart) { throw 'Wrong release gallery process settings.' }
    $model.Starts++
    $model.Steps += "run $($model.Starts)"
    $line = if ($model.Starts -eq 1) { $summary } else { $summary.Replace('14','12') }
    if ($model.Failure -eq "bad$($model.Starts)") { $line = $line.Replace('local=', 'missing=') }
    if ($model.Failure -eq "close$($model.Starts)") { $model.HasExited = $true }
    if ($model.Failure -eq 'nonzero') {
        return [pscustomobject]@{ ExitCode = 1; Output = $negative; Diagnostics = $state }
    }
    return [pscustomobject]@{ ExitCode = 0; Output = "$line`r`n"; Diagnostics = '' }
}
$model = New-TestOwner 'nonzero'
Assert-Rejected { Invoke-PreviewGallerySeries $model 2 $previewStart 6>$null } "$failurePrefix $negative $state"
if ($model.Starts -ne 1) { throw 'Repeated preview after a nonzero gallery exit.' }
$model = New-TestOwner
$total = Invoke-PreviewGallerySeries $model 1 $previewStart 6>$null
if ($total -ne 14 -or ($model.Steps -join ',') -cne 'run 1') { throw 'Single preview changed.' }
$model = New-TestOwner
$total = Invoke-PreviewGallerySeries $model 2 $previewStart 6>$null
if ($total -ne 26 -or ($model.Steps -join ',') -cne 'run 1,wait 6000,run 2') {
    throw 'Wrong preview order, delay or connection total.'
}
Assert-PreviewOwner $total $owner.Replace('14','26')
Assert-Rejected { Assert-PreviewOwner $total $owner } 'Preview gallery and system TCP*'
foreach ($failure in 'before','bad1','close1','pause','bad2','close2') {
    $model = New-TestOwner $failure
    $expected = if ($failure -like 'bad*') { 'Missing or invalid preview*' } else { 'Adaptive desktop exited*' }
    Assert-Rejected { Invoke-PreviewGallerySeries $model 2 $previewStart 6>$null } $expected
    $starts = if ($failure -eq 'before') { 0 } elseif ($failure -like '*2') { 2 } else { 1 }
    if ($model.Starts -ne $starts) { throw "Unexpected preview launch count on $failure." }
}
'Offline repeat preview checks passed.'

# Model the monotonic clock and owner together. The first gallery consumes
# part of the 40 seconds. An owner exit must prevent all repeat requests.
function Invoke-OrdinaryWindows($Owner) { $Owner.Steps += 'repeat' }
$model = New-TestOwner
$model.ElapsedMilliseconds = 13000
$total = Invoke-PreviewSession $model $model $previewStart 6>$null
if ($total -ne 26 -or ($model.Steps -join ',') -cne 'run 1,wait 27000,run 2,repeat') {
    throw 'Unexpected gallery order or connection total across proof expiry.'
}
foreach ($failure in 'bad1','bad2') {
    $model = New-TestOwner $failure
    $model.ElapsedMilliseconds = 13000
    Assert-Rejected { Invoke-PreviewSession $model $model $previewStart 6>$null } 'Missing or invalid preview*'
    if ($model.Steps -contains 'repeat') { throw 'Repeated after a bad client proof.' }
}
foreach ($elapsed in 13000,40000,43000) {
    $model = New-TestOwner
    $model.ElapsedMilliseconds = $elapsed
    Invoke-DiscordSessionRepeat $model $model 6>$null
    $expected = if ($elapsed -lt 40000) { 'wait 27000,repeat' } else { 'repeat' }
    if (($model.Steps -join ',') -cne $expected) { throw "Unexpected session repeat at $elapsed ms." }
}
foreach ($failure in 'before','pause') {
    $model = New-TestOwner $failure
    Assert-Rejected { Invoke-DiscordSessionRepeat $model $model 6>$null } 'Discord session exited*'
    if ($model.Steps -contains 'repeat') { throw 'Session repeated after owner exit.' }
}
$gallery = { param($phase) $model.Steps += $phase }
$model = New-TestOwner ''
$model.ElapsedMilliseconds = 13000
Invoke-DiscordSessionRepeat $model $model $gallery 6>$null
if (($model.Steps -join ',') -cne 'first,wait 27000,late,repeat') { throw 'Expected a cold gallery on each side of the refresh.' }
$model = New-TestOwner ''
$model.ElapsedMilliseconds = 13000
Invoke-DiscordSessionRepeat $model $model {
    param($phase)
    $model.Steps += $phase
    if ($phase -eq 'first') { $model.ElapsedMilliseconds = 21000 }
} 6>$null
if ($model.ElapsedMilliseconds -ne 48000 -or ($model.Steps -join ',') -cne 'first,wait 27000,late,repeat') {
    throw 'A slower first gallery must still have a full refresh interval.'
}
$model = New-TestOwner ''
$model.ElapsedMilliseconds = 40000
Assert-Rejected { Invoke-DiscordSessionRepeat $model $model $gallery 6>$null } 'First Edge gallery*'
$model = New-TestOwner ''
$model.ElapsedMilliseconds = 13000
Assert-Rejected { Invoke-DiscordSessionRepeat $model $model { throw 'Gallery failed.' } 6>$null } 'Gallery failed*'
if ($model.Steps -contains 'repeat') { throw 'Unexpected repeat after failed gallery.' }
$model = New-TestOwner ''
$model.ElapsedMilliseconds = 13000
Assert-Rejected {
    Invoke-DiscordSessionRepeat $model $model { $model.ElapsedMilliseconds = 40000 } 6>$null
} 'First Edge gallery finished too late*'
foreach ($boundary in 'first', 'late') {
    $model = New-TestOwner ''
    $model.ElapsedMilliseconds = 13000
    Assert-Rejected {
        Invoke-DiscordSessionRepeat $model $model {
            param($phase)
            $model.Steps += $phase
            if ($phase -eq $boundary) { $model.HasExited = $true }
        } 6>$null
    } 'Discord session exited*'
    if ($model.Steps[-1] -ne $boundary) { throw 'Work continued after session owner exited.' }
}
'Offline Discord session checks passed.'

$cdn = 'cdn.discordapp.com'
$mirror = 'media.discordapp.net'
$a = '192.0.2.1'
$b = '192.0.2.2'
$pair = @("Adaptive desktop preferred Mirror $b", "Adaptive desktop preferred CDN $a")
$pins = @{}
if ((Get-PairedDnsRules $pair $a $b $pins) -cne "MAP $cdn $a, MAP $mirror $b") { throw 'Wrong rules' }
Assert-Rejected { Get-PairedDnsRules $pair $b $a } 'Preferred CDN IPv4 missing*'
Assert-Rejected { Get-PairedDnsRules $pair $a $a } 'Preferred Mirror IPv4 missing*'
Assert-Rejected { Get-PairedDnsRules ($pair + $pair[1]) $a $b } 'Duplicate or invalid*'
Assert-Rejected { Get-PairedDnsRules @($pair[0]) $a $b } 'Expected one preferred*'
foreach ($ip in '192.0.2.999', '192.0.2.01', '::1', '192.0.2.1, MAP * 192.0.2.2') {
    $bad = @($pair[0], "Adaptive desktop preferred CDN $ip")
    Assert-Rejected { Get-PairedDnsRules $bad $ip $b } '*invalid*'
}

foreach ($minimum in 471047,942094) {
    $rows = @("Adaptive desktop peer CDN $a $minimum", "Adaptive desktop peer Mirror $b $minimum")
    Assert-PreferredDelivery ($rows + "Adaptive desktop peer CDN $b 10") $pins $minimum
    Assert-Rejected { Assert-PreferredDelivery ($rows + $rows[0]) $pins $minimum } '*preferred CDN IPv4*'
    $wrong = @($rows[0], "Adaptive desktop peer Mirror $a $minimum")
    Assert-Rejected { Assert-PreferredDelivery $wrong $pins $minimum } '*preferred Mirror IPv4*'
    $short = @($rows[0], "Adaptive desktop peer Mirror $b $($minimum - 1)")
    Assert-Rejected { Assert-PreferredDelivery $short $pins $minimum } '*preferred Mirror IPv4*'
}
'Adaptive desktop mode, DNS preference and delivery checks passed.'

# The target machine receives the standalone script, not the Rust checkout.
# Check all embedded URLs, lengths and hashes against the source in CI.
$system = Join-Path $PSScriptRoot '../../crates/slipstream-windows-adapter/src/bin/system'
$media = [IO.File]::ReadAllText((Join-Path $system 'media_check.rs'))
$source = [IO.File]::ReadAllText((Join-Path $system 'media_check/gallery.rs'))
$gallery = @(Get-WindowsGallery)
$assets = [regex]::Matches($source, 'asset!\(\s+"([^"]+)",\s+([0-9_]+),\s+"([a-f0-9]{64})"')
if ($assets.Count -ne 14 -or $gallery.Count -ne 17 -or
    @($gallery.Url | Sort-Object -Unique).Count -ne 17 -or
    !$source.Contains('..super::AVATAR') -or !$source.Contains('Host: cdn.discordapp.com\r\n')) {
    throw 'Unexpected public gallery layout.'
}
for ($i = 0; $i -lt $assets.Count; $i++) {
    $match = $assets[$i].Groups
    $entry = $gallery[$i + 1]
    if ($entry.Url -cne "https://$cdn/$($match[1].Value)" -or
        $entry.Size -ne [int]$match[2].Value.Replace('_', '') -or $entry.Sha -cne $match[3].Value) {
        throw "Gallery pin differs from Rust at $($entry.Url)."
    }
}
function Assert-BasePin($Item, $Name, $SizeName) {
    $block = [regex]::Match($media, "(?s)const ${Name}: Asset<'static> = Asset \{(.*?)\};").Groups[1].Value
    $size = [regex]::Match($media, "const ${SizeName}: usize = ([0-9_]+);").Groups[1].Value.Replace('_', '')
    $uri = [Uri]$Item.Url
    if ($Item.Url -cne "https://$cdn$($uri.PathAndQuery)" -or
        !$block.Contains("GET $($uri.PathAndQuery) HTTP/1.1\r\nHost: $cdn\r\n") -or
        !$block.Contains("size: $SizeName,") -or $Item.Size -ne [int]$size -or
        !$block.Contains('sha: "' + $Item.Sha + '"')) {
        throw "Gallery pin differs from Rust $Name."
    }
}
Assert-BasePin $gallery[0] 'AVATAR' 'AVATAR_SIZE'
Assert-BasePin $gallery[15] 'STICKER' 'SIZE'
$path = ([Uri]$gallery[15].Url).PathAndQuery
if ($gallery[16].Url -cne "https://$mirror$path" -or $gallery[16].Size -ne $gallery[15].Size -or
    $gallery[16].Sha -cne $gallery[15].Sha -or !$media.Contains("GET $path HTTP/1.1\r\nHost: $mirror\r\n") -or
    !$media.Contains('..STICKER')) { throw 'Mirror APNG pin differs from Rust.' }

# Completion order is independent of request order. Each URL must pass once.
$rows = @($gallery | ForEach-Object {
    $mime = if ($_.Url.Contains('.webp?')) { 'image/webp' } else { 'image/png' }
    "$($_.Url) 0 200 192.0.2.1 $mime"
})
[array]::Reverse($rows)
foreach ($entry in $gallery) {
    if (!(Test-GalleryAsset $entry $rows $entry.Size $entry.Sha.ToUpperInvariant())) {
        throw "Rejected a complete public image $($entry.Url)."
    }
}
$item = $gallery[3]
$ok = "$($item.Url) 0 200 192.0.2.1 image/webp"
foreach ($bad in '1 200 192.0.2.1 image/webp','0 206 192.0.2.1 image/webp',
    '0 200 192.0.2.2 image/webp','0 200 192.0.2.1 image/png') {
    if (Test-GalleryAsset $item "$($item.Url) $bad" $item.Size $item.Sha) { throw 'Accepted bad curl metadata.' }
}
if ((Test-GalleryAsset $item @($ok, $ok) $item.Size $item.Sha) -or
    (Test-GalleryAsset $item $ok.Replace('size=160','size=80') $item.Size $item.Sha) -or
    (Test-GalleryAsset $item $ok ($item.Size - 1) $item.Sha) -or
    (Test-GalleryAsset $item $ok $item.Size $gallery[4].Sha)) {
    throw 'Accepted a duplicate, wrong URL, truncation or changed digest.'
}
'Windows gallery checks passed for all 17 Rust fixtures.'
