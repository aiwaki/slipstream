#Requires -Version 5.1
# Parse the trial but load only pure functions. No browser, client or DNS.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$file = Join-Path $PSScriptRoot 'test_adaptive_edge.ps1'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
foreach ($name in 'Get-AdaptiveProfileCount', 'Get-PairedDnsRules', 'Assert-PreferredDelivery') {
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
    (Get-AdaptiveProfileCount -BothSites -WindowsCurl) -ne 2) {
    throw 'Wrong delivery threshold multiplier.'
}
Assert-Rejected { Get-AdaptiveProfileCount -TwoProfiles } '-TwoProfiles requires*'
Assert-Rejected { Get-AdaptiveProfileCount -WindowsCurl } 'Use -WindowsCurl*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -TwoProfiles } 'Use -WindowsCurl*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -PinCurrentAnswer } 'Use -WindowsCurl*'
Assert-Rejected { Get-AdaptiveProfileCount -BothSites -WindowsCurl -MediaMirror } 'Choose either*'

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
