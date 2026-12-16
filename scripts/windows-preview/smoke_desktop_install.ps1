#Requires -Version 7.0
# Disposable GitHub-hosted Windows x64 only. Exercise the installed read-only
# package check, never the interactive tray, system owner, Discord or drivers.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Installer)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -cne 'X64' -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() -cne 'X64') {
    throw 'This check requires a disposable GitHub-hosted Windows x64 runner.'
}

$product = 'Slipstream Desktop Private'
$folder = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) $product
$link = Join-Path ([Environment]::GetFolderPath('Programs')) "$product.lnk"
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SlipstreamDesktopPrivate'
$tray = Join-Path $folder 'slipstream-windows-desktop.exe'
$remove = Join-Path $folder 'Uninstall.exe'
$mutexName = 'Local\Slipstream-Desktop-x64'
$setup = Get-Item -LiteralPath $Installer
if ($setup.PSIsContainer -or $setup.Name -cne 'Slipstream-Desktop-Private-x64-setup.exe' -or
    ($setup.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Expected the private x64 desktop installer.'
}

function Assert-DesktopIdle {
    $run = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run')
    if ($null -ne $run) {
        try {
            if ($run.GetValueNames() -contains 'SlipstreamDesktop') {
                throw 'An unexpected desktop startup entry exists.'
            }
        } finally { $run.Dispose() }
    }
    if (Get-Process -Name 'slipstream-windows-desktop','slipstream-windows-system','slipstream-windows-preview' -ErrorAction SilentlyContinue) {
        throw 'Unexpected desktop component running.'
    }
}

function Invoke-CheckedProgram([string]$File, [string]$Argument, [int]$Expected) {
    $process = Start-Process -FilePath $File -ArgumentList $Argument -PassThru
    try {
        if (-not $process.WaitForExit(30000)) { throw "$File timed out." }
        if ($process.ExitCode -ne $Expected) {
            throw "$File expected exit $Expected, got $($process.ExitCode)."
        }
    } finally { $process.Dispose() }
}

function Assert-DesktopInstalled {
    $entry = Get-ItemProperty -LiteralPath $key
    if ($entry.DisplayName -ne $product -or $entry.InstallLocation -ne $folder -or
        $entry.UninstallString -ne ('"{0}"' -f $remove) -or
        $entry.QuietUninstallString -ne ('"{0}" /S' -f $remove) -or
        -not $entry.FilesID -or -not $entry.LinkID) {
        throw 'Unexpected per-user uninstall registration.'
    }
    $expected = @('slipstream-windows-desktop.exe', 'slipstream-windows-system.exe',
        'slipstream-windows-preview.exe', 'Uninstall.exe', 'wintun.dll', 'wintun-0.14.1.zip',
        'LICENSE.txt', 'SLIPSTREAM-LICENSE.txt', 'THIRD_PARTY_NOTICES.md', 'zapret-LICENSE.txt')
    $actual = @(Get-ChildItem -LiteralPath $folder -Force)
    if (($actual | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }) -or
        (Compare-Object -ReferenceObject $expected -DifferenceObject $actual.Name)) {
        throw 'Unexpected installed files, directory or link.'
    }
    if (-not (Test-Path -LiteralPath $link -PathType Leaf)) { throw 'Missing Start menu shortcut.' }
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
    if ($shortcut.TargetPath -ne $tray -or $shortcut.Arguments) { throw 'Wrong desktop shortcut.' }
    Invoke-CheckedProgram $tray '--check-desktop' 0
    Assert-DesktopIdle
}

$paths = @($folder, $link, $key)
foreach ($path in $paths) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to touch existing path $path." }
}
Assert-DesktopIdle
Invoke-CheckedProgram $setup.FullName '/S' 0
try {
    Assert-DesktopInstalled
    $oldID = (Get-ItemProperty -LiteralPath $key).FilesID
    $created = $false
    $mutex = [Threading.Mutex]::new($false, $mutexName, [ref]$created)
    try {
        if (-not $created) { throw 'Desktop mutex already exists.' }
        Invoke-CheckedProgram $setup.FullName '/S' 2
    } finally { $mutex.Dispose() }
    if ((Get-ItemProperty -LiteralPath $key).FilesID -cne $oldID) {
        throw 'Busy setup changed the existing files.'
    }
    # An unreadable helper must fail verification before any interactive launch.
    $lock = [IO.File]::Open((Join-Path $folder 'slipstream-windows-preview.exe'), 'Open', 'Read', 'None')
    try {
        Invoke-CheckedProgram $tray '--check-desktop' 1
    } finally { $lock.Dispose() }
    Assert-DesktopInstalled
    Invoke-CheckedProgram $setup.FullName '/S' 0
    Assert-DesktopInstalled
    if ((Get-ItemProperty -LiteralPath $key).FilesID -ceq $oldID) {
        throw 'Reinstallation did not replace the files.'
    }
} finally {
    # NSIS uninstalls from a temporary copy. The first process exiting
    # successfully does not prove that the private tree has disappeared.
    Invoke-CheckedProgram $remove '/S' 0
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $remaining = @($paths | Where-Object { Test-Path -LiteralPath $_ })
        if (-not $remaining.Count) { break }
        Start-Sleep -Milliseconds 150
    } while ($clock.Elapsed.TotalSeconds -lt 30)
    if ($remaining.Count) { throw "Uninstall left $remaining." }
    Assert-DesktopIdle
}
Write-Output 'Desktop install, package checks, busy refusal, reinstall and cleanup passed.'
