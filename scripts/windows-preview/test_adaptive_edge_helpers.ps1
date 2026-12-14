#Requires -Version 5.1
# Parse the trial but load only pure functions. No browser, client or DNS.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$file = Join-Path $PSScriptRoot 'test_adaptive_edge.ps1'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
foreach ($name in 'Get-AdaptiveProfileCount', 'Get-PairedDnsRules', 'Assert-PreferredDelivery',
    'Get-WindowsGallery', 'Test-GalleryAsset') {
    $definition = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $false)
    if (!$definition) { throw "Missing helper $name" }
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
    (Get-AdaptiveProfileCount -BothSites -WindowsCurl) -ne 2) {
    throw 'Wrong delivery threshold multiplier.'
}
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
