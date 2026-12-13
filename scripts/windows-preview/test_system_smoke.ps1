# Offline PowerShell checks. Load individual functions only. No browser,
# adapter, elevation, filesystem mutation or network access is required.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$file = Join-Path $PSScriptRoot 'system-smoke.ps1'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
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
