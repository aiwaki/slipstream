@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "errorlevel="
set "SlipstreamVoiceRoot=%~dp0"
echo Slipstream - temporary Discord voice trial. Open as a regular user.
echo Windows will ask to start the system component. IPv4 routing changes for up to 5 minutes.
echo Waiting for routing before Discord checks for updates. Keep both windows open.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command ^
 "$ErrorActionPreference='Stop';" ^
 "$user=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent());" ^
 "if($user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Double-click Open-Discord.cmd without administrator rights.'};" ^
 "if(Get-Process Discord,slipstream-windows-preview,slipstream-windows-system -ErrorAction SilentlyContinue){throw 'Quit Discord from the tray and wait for the previous trial to finish.'};" ^
 "$root=$env:SlipstreamVoiceRoot; $system=Join-Path $root 'slipstream-windows-system.exe'; $client=Join-Path $root 'slipstream-windows-preview.exe';" ^
 "if((Get-FileHash -LiteralPath $system -Algorithm SHA256).Hash -ne '@SYSTEM_SHA256@' -or (Get-FileHash -LiteralPath $client -Algorithm SHA256).Hash -ne '@PREVIEW_SHA256@'){throw 'Unexpected Slipstream files. Extract a fresh kit.'};" ^
 "$owner=Start-Process -FilePath $system -ArgumentList '--trial-discord-voice-start' -WorkingDirectory $root -Verb RunAs -PassThru;" ^
 "$name='Local\Slipstream-VoiceReady-'+$owner.Id; $timer=[Diagnostics.Stopwatch]::StartNew();" ^
 "while(!$owner.HasExited -and $timer.Elapsed.TotalSeconds -lt 60){" ^
 "try{$marker=[Threading.Mutex]::OpenExisting($name,[Security.AccessControl.MutexRights]::Synchronize)}" ^
 "catch [Threading.WaitHandleCannotBeOpenedException]{Start-Sleep -Milliseconds 200; continue};" ^
 "$marker.Dispose(); if(!$owner.HasExited){exit 0}; break};" ^
 "throw 'Slipstream did not become ready. Wait for cleanup before retrying.'"
if not "%errorlevel%"=="0" (
  echo Discord was not started.
  pause
  exit /b 1
)
endlocal
