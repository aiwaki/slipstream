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
$driverDir = Join-Path $folder 'media-driver'
$driverPins = @{
    'WinDivert.dll' = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
    'WinDivert64.sys' = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
    'LICENSE' = '14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628'
}
$mutexName = 'Local\Slipstream-Desktop-x64'
$runPath = 'Software\Microsoft\Windows\CurrentVersion\Run'
$runName = 'SlipstreamDesktop'
$setup = Get-Item -LiteralPath $Installer
if ($setup.PSIsContainer -or $setup.Name -cne 'Slipstream-Desktop-Private-x64-setup.exe' -or
    ($setup.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Expected the private x64 desktop installer.'
}

function Assert-DesktopIdle($Login) {
    $run = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($runPath)
    try {
        $present = $null -ne $run -and $run.GetValueNames() -contains $runName
        if ($present -ne ($null -ne $Login)) { throw 'Unexpected desktop startup entry state.' }
        if ($present -and ($run.GetValueKind($runName) -ne $Login.Kind -or
            $run.GetValue($runName, $null, 'DoNotExpandEnvironmentNames') -cne $Login.Command)) {
            throw 'Desktop startup entry was changed.'
        }
    } finally { if ($null -ne $run) { $run.Dispose() } }
    if (Get-Process -Name 'slipstream-windows-desktop','slipstream-windows-system','slipstream-windows-preview' -ErrorAction SilentlyContinue) {
        throw 'Unexpected desktop component running.'
    }
}

function Set-TestLogin($Login, [switch]$Remove) {
    $run = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($runPath)
    try {
        if ($Remove) {
            # Never clean up anything except the exact fixture we inserted.
            if ($run.GetValueNames() -contains $runName -and
                $run.GetValueKind($runName) -eq $Login.Kind -and
                $run.GetValue($runName, $null, 'DoNotExpandEnvironmentNames') -ceq $Login.Command) {
                $run.DeleteValue($runName)
            }
        } else {
            if ($run.GetValueNames() -contains $runName) { throw 'Refusing to overwrite startup entry.' }
            $run.SetValue($runName, $Login.Command, $Login.Kind)
        }
    } finally { $run.Dispose() }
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

function Assert-DriverFiles([string]$Directory) {
    $item = Get-Item -LiteralPath $Directory -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Missing or redirected media driver directory.'
    }
    $files = @(Get-ChildItem -LiteralPath $Directory -Force)
    if ($files.Count -ne $driverPins.Count -or
        ($files | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }) -or
        (Compare-Object @($driverPins.Keys) $files.Name -CaseSensitive)) {
        throw 'Unexpected media driver files.'
    }
    foreach ($file in $files) {
        if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $driverPins[$file.Name]) {
            throw 'Unexpected media driver file hash.'
        }
    }
}

function Assert-DesktopInstalled($Login) {
    $entry = Get-ItemProperty -LiteralPath $key
    if ($entry.DisplayName -ne $product -or $entry.InstallLocation -ne $folder -or
        $entry.UninstallString -ne ('"{0}"' -f $remove) -or
        $entry.QuietUninstallString -ne ('"{0}" /S' -f $remove) -or
        -not $entry.FilesID -or -not $entry.LinkID) {
        throw 'Unexpected per-user uninstall registration.'
    }
    $expected = @('slipstream-windows-desktop.exe', 'slipstream-windows-system.exe',
        'slipstream-windows-preview.exe', 'Uninstall.exe', 'wintun.dll', 'wintun-0.14.1.zip',
        'LICENSE.txt', 'SLIPSTREAM-LICENSE.txt', 'THIRD_PARTY_NOTICES.md', 'zapret-LICENSE.txt', 'media-driver')
    $actual = @(Get-ChildItem -LiteralPath $folder -Force)
    if (($actual | Where-Object { ($_.PSIsContainer -and $_.Name -cne 'media-driver') -or
            ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }) -or
        (Compare-Object -ReferenceObject $expected -DifferenceObject $actual.Name -CaseSensitive)) {
        throw 'Unexpected installed files, directory or link.'
    }
    Assert-DriverFiles $driverDir
    if (-not (Test-Path -LiteralPath $link -PathType Leaf)) { throw 'Missing Start menu shortcut.' }
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
    if ($shortcut.TargetPath -ne $tray -or $shortcut.Arguments) { throw 'Wrong desktop shortcut.' }
    Invoke-CheckedProgram $tray '--check-desktop' 0
    Assert-DesktopIdle $Login
}

function Invoke-UninstallerCopy([int]$Expected) {
    # Run a copy synchronously. _?= must be the last argument, unquoted even
    # with spaces. Otherwise NSIS reports the bootstrapper's exit code only.
    $probe = Join-Path $scratch 'probe-uninstall.exe'
    Copy-Item -LiteralPath $remove -Destination $probe -Force
    Invoke-CheckedProgram $probe "/S _?=$folder" $Expected
}

function Assert-RefusedUninstall($Login) {
    $oldID = (Get-ItemProperty -LiteralPath $key).FilesID
    Invoke-UninstallerCopy 2
    if ((Get-ItemProperty -LiteralPath $key).FilesID -cne $oldID) {
        throw 'Refused uninstall changed the existing files.'
    }
    Assert-DesktopInstalled $Login
}

function Install-ReadOnlyTestCopy {
    # Give only this test uninstaller a KEY_QUERY_VALUE handle instead of
    # KEY_QUERY_VALUE | KEY_SET_VALUE. The OS rejects the real deletion.
    # Do not change any key ACL or add a runtime test switch to the product.
    $source = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'desktop.nsi') -Raw
    $test = $source.Replace('i 0x103, *p .r1', 'i 0x101, *p .r1')
    if ($source -ceq $test) { throw 'Missing Run key access in desktop installer.' }
    Set-Content -LiteralPath (Join-Path $scratch 'desktop.nsi') -Value $test -Encoding utf8
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../../app-tauri/src-tauri/icons/icon.ico') -Destination $scratch
    Get-ChildItem -LiteralPath $folder -File | Where-Object Name -ne 'Uninstall.exe' | Copy-Item -Destination $scratch
    Copy-Item -LiteralPath $driverDir -Destination $scratch -Recurse
    Push-Location $scratch
    try {
        & makensis.exe /NOCONFIG /WX /V2 /DVERSION=0.0.1 /INPUTCHARSET UTF8 desktop.nsi
        if ($LASTEXITCODE) { throw 'Failed to build the read-only Run fixture.' }
        Invoke-CheckedProgram (Join-Path $scratch $setup.Name) '/S' 0
    } finally { Pop-Location }
}

function Test-BusyDesktop($Login) {
    $oldID = (Get-ItemProperty -LiteralPath $key).FilesID
    $created = $false
    $mutex = [Threading.Mutex]::new($false, $mutexName, [ref]$created)
    try {
        if (-not $created) { throw 'Desktop mutex already exists.' }
        Invoke-CheckedProgram $setup.FullName '/S' 2
        Assert-RefusedUninstall $Login
    } finally { $mutex.Dispose() }
    if ((Get-ItemProperty -LiteralPath $key).FilesID -cne $oldID) {
        throw 'Busy setup changed the existing files.'
    }
    $lock = [IO.File]::Open((Join-Path $driverDir 'WinDivert64.sys'), 'Open', 'Read', 'None')
    try {
        Invoke-CheckedProgram $setup.FullName '/S' 2
        Invoke-UninstallerCopy 2
    } finally { $lock.Dispose() }
    if ((Get-ItemProperty -LiteralPath $key).FilesID -cne $oldID) {
        throw 'Busy media driver changed the existing files.'
    }
    # An unreadable helper must fail verification before any interactive launch.
    $lock = [IO.File]::Open((Join-Path $folder 'slipstream-windows-preview.exe'), 'Open', 'Read', 'None')
    try {
        Invoke-CheckedProgram $tray '--check-desktop' 1
    } finally { $lock.Dispose() }
    Assert-DesktopInstalled $Login
}

function Test-LegacyLayoutUpgrade($Login) {
    # Model the pre-media layout using only the disposable installation.
    # Preserve the first eight and last two identities, including the leading '|'.
    $fullID = (Get-ItemProperty -LiteralPath $key).FilesID
    $parts = $fullID.Split('|')
    if ($parts.Count -ne 14 -or $parts[0]) { throw 'Unexpected desktop identity format.' }
    $legacyID = ($parts[0..8] + $parts[12..13]) -join '|'
    $backup = Join-Path $folder ([guid]::NewGuid())
    Set-ItemProperty -LiteralPath $key -Name FilesID -Value $legacyID
    try {
        # A pre-existing directory outside the recorded file set is a conflict.
        Invoke-CheckedProgram $setup.FullName '/S' 2
        Assert-DriverFiles $driverDir
        [IO.Directory]::Move($driverDir, $backup)
        Invoke-CheckedProgram $setup.FullName '/S' 0
    } finally {
        if ((Get-ItemProperty -LiteralPath $key).FilesID -ceq $legacyID) {
            if (Test-Path -LiteralPath $backup) { [IO.Directory]::Move($backup, $driverDir) }
            Set-ItemProperty -LiteralPath $key -Name FilesID -Value $fullID
        }
    }
    # The installer must leave unrelated files in the tree untouched.
    Assert-DriverFiles $backup
    foreach ($name in $driverPins.Keys) { Remove-Item -LiteralPath (Join-Path $backup $name) }
    [IO.Directory]::Delete($backup)
    Assert-DesktopInstalled $Login
}

function Remove-Desktop($ExpectedLogin, [bool]$Direct) {
    # NSIS uninstalls from a temporary copy. The first process exiting
    # successfully does not prove that the private tree has disappeared.
    if ($Direct) { Invoke-UninstallerCopy 0 }
    else { Invoke-CheckedProgram $remove '/S' 0 }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $remaining = @($paths | Where-Object { Test-Path -LiteralPath $_ })
        [Threading.Mutex]$held = $null
        $busy = [Threading.Mutex]::TryOpenExisting($mutexName, [ref]$held)
        if ($busy) { $held.Dispose() }
        if (-not $remaining.Count -and -not $busy) { break }
        Start-Sleep -Milliseconds 150
    } while ($clock.Elapsed.TotalSeconds -lt 30)
    if ($remaining.Count) { throw "Uninstall left $remaining." }
    if ($busy) { throw 'Uninstaller did not release its mutex.' }
    Assert-DesktopIdle $ExpectedLogin
}

$paths = @($folder, $link, $key)
foreach ($path in $paths) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to touch existing path $path." }
}
Assert-DesktopIdle
$scratch = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid()))).FullName
$command = '"{0}" --login' -f $tray
$owned = @{ Command = $command; Kind = [Microsoft.Win32.RegistryValueKind]::String }
$other = @{ Command = $command.Replace('--login', '--LOGIN'); Kind = $owned.Kind }
$expand = @{ Command = $command; Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString }
try {
    # Keep a complete ordinary /S install and removal with no Run value.
    Invoke-CheckedProgram $setup.FullName '/S' 0
    try { Assert-DesktopInstalled } finally { Remove-Desktop $null $false }
    foreach ($fixture in @($owned, $other, $expand)) {
        $isOwn = [object]::ReferenceEquals($fixture, $owned)
        $expected = if ($isOwn) { $null } else { $fixture }
        if (-not $isOwn) { Set-TestLogin $fixture }
        try {
            Invoke-CheckedProgram $setup.FullName '/S' 0
            try {
                Assert-DesktopInstalled $expected
                if ($isOwn) {
                    Set-TestLogin $fixture
                    Test-LegacyLayoutUpgrade $fixture
                    Test-BusyDesktop $fixture
                    Install-ReadOnlyTestCopy
                }
                try {
                    $oldID = (Get-ItemProperty -LiteralPath $key).FilesID
                    if ($isOwn) {
                        Assert-DesktopInstalled $fixture
                        Assert-RefusedUninstall $fixture
                    }
                } finally {
                    # Replace the read-only fixture even if a rollback assertion fails.
                    Invoke-CheckedProgram $setup.FullName '/S' 0
                }
                Assert-DesktopInstalled $fixture
                if ((Get-ItemProperty -LiteralPath $key).FilesID -ceq $oldID) {
                    throw 'Reinstallation did not replace the files.'
                }
            } finally { Remove-Desktop $expected $isOwn }
        } finally { Set-TestLogin $fixture -Remove }
        Assert-DesktopIdle
    }
} finally { Remove-Item -LiteralPath $scratch -Recurse -Force }
Write-Output 'Desktop install, package checks, busy refusal, startup ownership, rollback and cleanup passed.'
