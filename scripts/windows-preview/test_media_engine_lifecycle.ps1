# The lifecycle command opens a false filter only. Never start a tunnel or issue a media request.
#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:SLIPSTREAM_WINDOWS_DISPOSABLE_CI -cne '1' -or
    $env:MEDIA_RUNNER -ne 'github-hosted' -or !$IsWindows -or
    [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne 'X64' -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() -ne 'X64') {
    throw 'Only run on a disposable GitHub-hosted Windows x64 runner'
}

# Service deletion can precede device unload, so check the device independently.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class MediaDevice {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string name, StringBuilder target, int length);
    public static bool Exists(string name) {
        if (QueryDosDevice(name, new StringBuilder(512), 512) != 0) return true;
        int code = Marshal.GetLastWin32Error();
        if (code != 2) throw new Win32Exception(code);
        return false;
    }
}
'@

function Get-MediaResidue {
    foreach ($name in 'WinDivert', 'WinDivert14') {
        & sc.exe query $name | Out-Null
        if ($LASTEXITCODE -ne 1060) { "service $name (sc.exe exit $LASTEXITCODE)" }
        if ([MediaDevice]::Exists($name)) { "device $name" }
    }
    Get-CimInstance Win32_Process -Filter "Name='slipstream-windows-system.exe'" -OperationTimeoutSec 3 |
        ForEach-Object { "process $($_.ProcessId)" }
    Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -Filter 'SlipstreamCheck-*' |
        ForEach-Object { "staging directory $($_.Name)" }
}

function Assert-MediaCleanup {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $remaining = @(Get-MediaResidue)
        if (!$remaining.Count) { return }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt 20)
    throw "Media driver cleanup failed — $($remaining -join ', ')"
}

function Invoke-MediaLifecycle([string]$Exe, [switch]$Terminate) {
    $start = [Diagnostics.ProcessStartInfo]::new($Exe, '--media-engine-lifecycle')
    $start.WorkingDirectory = Split-Path -Parent $Exe
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $client = [Diagnostics.Process]::Start($start)
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            $line = $client.StandardOutput.ReadLineAsync()
            $timeout = 20000 - [int]$timer.ElapsedMilliseconds
            if ($timeout -le 0 -or !$line.Wait($timeout)) { throw 'Timed out before readiness' }
            if ($null -eq $line.Result) { throw 'Client exited before readiness' }
            Write-Host $line.Result
        } until ($line.Result -ceq 'MEDIA_ENGINE_READY')
        if ($client.HasExited -or ![MediaDevice]::Exists('WinDivert')) {
            throw 'Lifecycle marker without a live client and device'
        }
        # The owner must see EOF and finish by itself. Never kill its process tree.
        if ($Terminate) { $client.Kill($false) }
        if (!$client.WaitForExit(15000)) { throw 'Timed out waiting for the client' }
        if (($Terminate -and $client.ExitCode -eq 0) -or (!$Terminate -and $client.ExitCode -ne 0)) {
            throw "Unexpected lifecycle exit $($client.ExitCode) (terminate=$Terminate)"
        }
    } finally {
        if (!$client.HasExited) { $client.Kill($false); [void]$client.WaitForExit(5000) }
        $client.Dispose()
        Assert-MediaCleanup
    }
    Write-Host "Verified driver, owner and staging cleanup (terminate=$Terminate)"
}

$adapter = 'crates/slipstream-windows-adapter'
cargo test --release --locked --manifest-path "$adapter/Cargo.toml" --features media-engine --bin slipstream-windows-system
if ($LASTEXITCODE) { throw "Media tests failed ($LASTEXITCODE)" }

cargo build --release --locked --manifest-path "$adapter/Cargo.toml" --features media-engine --bin slipstream-windows-system
if ($LASTEXITCODE) { throw "Cargo build failed ($LASTEXITCODE)" }

$root = Join-Path $env:RUNNER_TEMP "media-engine-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $root | Out-Null
$wintun = Join-Path $root 'wintun-0.14.1.zip'
$windivert = Join-Path $root 'WinDivert-2.2.2-A.zip'
$package = Join-Path $root 'package'
Invoke-WebRequest -TimeoutSec 60 -OutFile $wintun -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip'
Invoke-WebRequest -TimeoutSec 60 -OutFile $windivert -Uri 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip'
python scripts/windows-preview/prepare_media_engine.py --exe "$adapter/target/release/slipstream-windows-system.exe" `
    --wintun $wintun --windivert $windivert --out $package
if ($LASTEXITCODE) { throw "Package preparation failed ($LASTEXITCODE)" }

$baseline = @(Get-MediaResidue)
if ($baseline.Count) { throw "Runner is not clean — $($baseline -join ', ')" }
$exe = Join-Path $package 'slipstream-windows-system.exe'
Invoke-MediaLifecycle -Exe $exe
Invoke-MediaLifecycle -Exe $exe -Terminate

# Reuse this run's pinned archive. Desktop packaging verifies it again.
if ($env:GITHUB_ENV) { "DESKTOP_WINTUN_ARCHIVE=$wintun" >> $env:GITHUB_ENV }

# GitHub's pwsh wrapper otherwise propagates the expected sc.exe error 1060.
exit 0
