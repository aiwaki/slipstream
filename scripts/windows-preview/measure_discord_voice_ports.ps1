#Requires -Version 5.1
# One bounded sample during the paired launch. UDP tables have no remote
# address on Windows. Compare timestamps with select_discord_voice.ps1.
[CmdletBinding(PositionalBinding=$false)]
param([ValidateRange(1,180)][int]$Seconds = 45)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$preview = @(Get-Process -Name slipstream-windows-preview -ErrorAction SilentlyContinue)
$system = @(Get-Process -Name slipstream-windows-system -ErrorAction SilentlyContinue)
if ($preview.Count -ne 1 -or $system.Count -ne 1 -or !$preview[0].Path -or !$system[0].Path -or
    (Split-Path $system[0].Path) -ne (Split-Path $preview[0].Path)) {
    throw 'Expected one active pair from the same Slipstream kit.'
}
$root = @(Get-CimInstance Win32_Process -Filter "Name='Discord.exe'" |
    Where-Object { $_.ParentProcessId -eq $preview[0].Id })
if ($root.Count -ne 1) { throw 'Expected the Discord child of the preview launcher.' }
$client = Get-Process -Id $root[0].ProcessId
$image = $client.Path
if (!$image -or $image -ne $root[0].ExecutablePath -or $client.StartTime -lt $preview[0].StartTime -or
    $image -notmatch '^[A-Za-z]:\\Users\\[^\\]+\\AppData\\Local\\Discord\\app-[0-9]+\.[0-9]+\.[0-9]+\\Discord\.exe$') {
    throw 'Could not identify the installed stable Discord client.'
}
$signature = Get-AuthenticodeSignature -LiteralPath $image
if ($signature.Status -ne 'Valid' -or
    $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -cne 'Discord Inc.') {
    throw 'Unexpected Discord signature.'
}

# Keep the original process handles. The first snapshot may include
# background ports that predate the call. Only timestamp later additions.
# No socket identifiers, packet data or remote addresses leave.
$owners = @($preview[0], $system[0], $client)
foreach ($owner in $owners) { $null = $owner.Handle }
$seen = @{}
$firstSeen = [Collections.Generic.List[string]]::new()
$initial = $peak = $samples = 0
$start = Get-Date
$timer = [Diagnostics.Stopwatch]::StartNew()
while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
    $ids = @(Get-Process Discord -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -eq $image -and $_.SessionId -eq $client.SessionId -and $_.StartTime -ge $client.StartTime
    } | ForEach-Object { $_.Id })
    $ports = @(Get-NetUDPEndpoint | Where-Object { $ids -contains $_.OwningProcess } |
        ForEach-Object { $_.LocalPort } | Sort-Object -Unique)
    foreach ($owner in $owners) {
        if ($owner.HasExited) { throw 'Paired launch ended during the sample.' }
    }
    if (!$samples) { $initial = $ports.Count }
    $samples++
    $peak = [Math]::Max($peak, $ports.Count)
    foreach ($port in $ports) {
        if (!$seen.ContainsKey($port)) {
            $seen[$port] = $true
            if ($samples -gt 1) { $firstSeen.Add((Get-Date -Format 'HH:mm:ss.fff')) }
        }
    }
    Start-Sleep -Milliseconds 500
}
[pscustomobject]@{
    FromLocal = $start.ToString('yyyy-MM-dd HH:mm:ss')
    ThroughLocal = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Samples = $samples
    InitialLocalPorts = $initial
    DistinctLocalPorts = $seen.Count
    PeakSimultaneousPorts = $peak
    AdditionalPortTimes = $firstSeen.ToArray()
}
