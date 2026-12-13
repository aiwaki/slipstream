# Run only on a clean Windows test account. The preview itself is never launched.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SetupPath,
    [Parameter(Mandatory)][string]$ReleaseDir
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Requires Windows.' }

$product = 'Slipstream Browser Preview'
$setup = (Get-Item -LiteralPath $SetupPath).FullName
$folder = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) $product
$link = Join-Path ([Environment]::GetFolderPath('Programs')) "$product.lnk"
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SlipstreamBrowserPreview'
$client = 'slipstream-windows-preview.exe'
$status = 'slipstream-windows-status.exe'
$remove = Join-Path $folder 'Uninstall.exe'
$sentinel = Join-Path $folder 'preserve-this.txt'
$token = [guid]::NewGuid().ToString('N')
$override = Join-Path ([IO.Path]::GetTempPath()) "unused-$token"
$hashes = @{}
foreach ($name in @($client, $status)) {
    $hashes[$name] = (Get-FileHash -LiteralPath (Join-Path $ReleaseDir $name)).Hash
}
foreach ($path in @($folder, $link, $key, $override)) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to touch existing path $path." }
}

function Invoke-SilentSetup([int]$Expected) {
    $process = Start-Process -FilePath $setup -ArgumentList "/S /D=$override" -PassThru
    if (-not $process.WaitForExit(30000)) { throw 'Silent setup timed out.' }
    if ($process.ExitCode -ne $Expected) {
        throw "Expected setup exit $Expected, got $($process.ExitCode)."
    }
    if (Test-Path -LiteralPath $override) { throw 'Setup followed /D.' }
}

function Assert-PreviewInstalled {
    foreach ($name in $hashes.Keys) {
        $actual = (Get-FileHash -LiteralPath (Join-Path $folder $name)).Hash
        if ($actual -ne $hashes[$name]) { throw "Unexpected $name payload." }
    }
    if (-not (Test-Path -LiteralPath $remove -PathType Leaf)) { throw 'Missing uninstaller.' }
    $entry = Get-ItemProperty -LiteralPath $key
    if ($entry.DisplayName -ne $product -or $entry.InstallLocation -ne $folder -or
        $entry.UninstallString -ne ('"{0}"' -f $remove) -or
        $entry.QuietUninstallString -ne ('"{0}" /S' -f $remove) -or
        -not $entry.FilesID -or -not $entry.LinkID) {
        throw 'Wrong per-user uninstall registration.'
    }
    if (-not (Test-Path -LiteralPath $link -PathType Leaf)) { throw 'Missing shortcut.' }
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
    if ($shortcut.TargetPath -ne (Join-Path $folder $client) -or $shortcut.Arguments) {
        throw 'The Start menu shortcut must open the preview without arguments.'
    }
    if (Get-Process -Name 'slipstream-windows-preview','slipstream-windows-status' -ErrorAction SilentlyContinue) {
        throw 'Unexpected running preview or diagnostic tool.'
    }
    if (Test-Path -LiteralPath (Join-Path $folder '.setup')) { throw 'Staging directory leaked.' }
}

function Assert-Sentinel {
    if ([IO.File]::ReadAllText($sentinel) -cne $token) { throw 'Foreign file changed.' }
}

# No adoption of an unrelated install folder, even with an explicit /D.
New-Item -Path $folder -ItemType Directory | Out-Null
[IO.File]::WriteAllText($sentinel, $token)
try {
    Invoke-SilentSetup 2
    Assert-Sentinel
    foreach ($path in @($key, $link, $remove)) {
        if (Test-Path -LiteralPath $path) { throw "Unexpected change to $path." }
    }
} finally {
    Assert-Sentinel
    [IO.File]::Delete($sentinel)
    [IO.Directory]::Delete($folder, $false)
}

Invoke-SilentSetup 0
try {
    Assert-PreviewInstalled
    [IO.File]::WriteAllText($sentinel, $token)
    $oldID = (Get-ItemProperty -LiteralPath $key).FilesID
    $lock = [IO.File]::Open((Join-Path $folder $status), 'Open', 'Read', 'None')
    try {
        Invoke-SilentSetup 2
    } finally {
        $lock.Dispose()
    }
    Assert-PreviewInstalled
    if ((Get-ItemProperty -LiteralPath $key).FilesID -ne $oldID) {
        throw 'Busy setup partially replaced the installation.'
    }
    Invoke-SilentSetup 0
    Assert-PreviewInstalled
    if ((Get-ItemProperty -LiteralPath $key).FilesID -eq $oldID) {
        throw 'Setup returned success without replacing the previous files.'
    }
    Assert-Sentinel
} finally {
    # NSIS starts a temporary copy. Check the actual result after the launcher exits.
    $process = Start-Process -FilePath $remove -ArgumentList '/S' -PassThru
    if (-not $process.WaitForExit(30000)) { throw 'Uninstall launcher timed out.' }
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $paths = @($remove, $link, $key, (Join-Path $folder $client), (Join-Path $folder $status))
    do {
        $remaining = @($paths | Where-Object { Test-Path -LiteralPath $_ })
        if (-not $remaining.Count) { break }
        Start-Sleep -Milliseconds 150
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($remaining.Count) { throw "Uninstall left $remaining." }
}
Assert-Sentinel
[IO.File]::Delete($sentinel)
[IO.Directory]::Delete($folder, $false)
Write-Output 'Browser preview installation, locked-file refusal, reinstall and uninstall passed.'
