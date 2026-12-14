#Requires -Version 5.1
# Run once from the internal x64 bundle directory. The trial owns its cleanup.
$ErrorActionPreference = 'Stop'
$exe = Get-Item -LiteralPath '.\slipstream-windows-system.exe'
$edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
if (!(Test-Path -LiteralPath $edge -PathType Leaf)) { throw 'Microsoft Edge is missing.' }

# Same public images and order as system-smoke.ps1, all on one page.
$stickers = @(
    '781291131828699156', '781291442961383434', '781291606493495306',
    '781321379546398740', '781321702805340200', '781321874650562560',
    '781321970301796372', '781322427820277791', '781322566060343296',
    '781322673527193620', '781322765641973770', '781322967127818240'
)
$html = '<!doctype html><body data-proof="pending">'
$measure = 'onload="this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight" onerror="this.alt=&quot;failed&quot;"'
foreach ($n in 0,1,2) {
    $html += "<img $measure src='https://cdn.discordapp.com/embed/avatars/$n.png'>"
}
foreach ($id in $stickers) {
    $html += "<img $measure src='https://cdn.discordapp.com/stickers/$id.webp?size=160'>"
}
$html += "<img $measure id='pack'>"
$html += @'
<script>
// Keep the load event behind this one XHR. A partial APNG may fire onload.
const png = new XMLHttpRequest();
png.open("GET", "https://cdn.discordapp.com/stickers/781291131828699156.png", false);
png.overrideMimeType("text/plain; charset=x-user-defined");
png.send();
const proof = document.body.dataset;
proof.proof = "http-" + png.status + "-bytes-" + png.responseText.length;
if (png.status === 200 && png.responseText.length === 471047) {
    const bytes = Uint8Array.from(png.responseText, c => c.charCodeAt(0));
    const end = [0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130];
    if (end.every((byte, i) => byte === bytes[bytes.length - end.length + i])) {
        proof.proof = "hash-pending";
        crypto.subtle.digest("SHA-256", bytes).then(hash => {
            const hex = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
            proof.proof = hex === "3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c"
                ? "verified" : "hash-mismatch";
        });
        document.getElementById("pack").src = URL.createObjectURL(new Blob([bytes], {type:"image/png"}));
    }
}
</script></body>
'@

function Invoke-AdaptiveEdge([string]$Peer, [Diagnostics.Process]$Owner) {
    $lookup = [Net.Dns]::GetHostAddressesAsync('cdn.discordapp.com')
    if (!$lookup.Wait(3000) -or $lookup.Result.IPAddressToString -cnotcontains $Peer) {
        throw 'Reported CDN IPv4 missing from current system DNS.'
    }
    $root = Join-Path ([IO.Path]::GetTempPath()) ('Slipstream-Edge-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $root
    try {
        $page = Join-Path $root 'media.html'
        [IO.File]::WriteAllText($page, $html)
        $options = @("--user-data-dir=""$root\profile""", '--no-first-run', '--no-default-browser-check',
            '--disable-background-mode', '--disable-background-networking', '--disable-sync',
            '--headless=new', '--dump-dom', '--timeout=13000',
            "--host-resolver-rules=""MAP cdn.discordapp.com $Peer""", ([Uri]::new($page)).AbsoluteUri)
        $start = [Diagnostics.ProcessStartInfo]::new($edge, ($options -join ' '))
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        if ($Owner.HasExited) { throw 'Adaptive desktop exited before Edge startup.' }
        $browser = [Diagnostics.Process]::Start($start)
        try {
            $output = $browser.StandardOutput.ReadToEndAsync()
            $diagnostics = $browser.StandardError.ReadToEndAsync()
            if (!$browser.WaitForExit(22000)) {
                $browser.Kill()
                [void]$browser.WaitForExit(2000)
                throw 'Edge media check timed out.'
            }
            if ($Owner.HasExited) { throw 'Adaptive desktop exited before Edge finished.' }
            if ($browser.ExitCode -ne 0 -or !$output.Wait(2000) -or !$diagnostics.Wait(2000)) {
                throw "Edge did not finish its DOM dump (exit $($browser.ExitCode))."
            }
            $dom = $output.Result
            $avatars = [regex]::Matches($dom, 'alt="256x256"').Count
            $thumbs = [regex]::Matches($dom, 'alt="160x160"').Count
            $pack = [regex]::Matches($dom, 'alt="320x320"').Count
            $proof = [regex]::Match($dom, '<body data-proof="([a-z0-9-]+)"').Groups[1].Value
            Write-Host "Edge decoded avatars $avatars/3, thumbnails $thumbs/12, APNG $pack/1, SHA-256 $proof."
            if ($avatars -ne 3 -or $thumbs -ne 12 -or $pack -ne 1 -or $proof -cne 'verified') {
                throw 'Edge did not verify all 16 public images.'
            }
        } finally {
            $browser.Dispose()
        }
    } finally {
        # Helpers may briefly retain files in this unique profile after browser exit.
        for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $root); $i++) {
            Remove-Item -LiteralPath $root -Force -Recurse -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $root) { Start-Sleep -Milliseconds 150 }
        }
        if (Test-Path -LiteralPath $root) { throw 'Temporary Edge profile cleanup failed.' }
    }
}

$start = [Diagnostics.ProcessStartInfo]::new($exe.FullName, '--trial-adaptive-desktop')
$start.WorkingDirectory = $exe.DirectoryName
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$pending = $null
$tail = $null
$client = [Diagnostics.Process]::Start($start)
try {
    $errors = $client.StandardError.ReadToEndAsync()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        do {
            $pending = $client.StandardOutput.ReadLineAsync()
            $remaining = 60000 - [int]$timer.ElapsedMilliseconds
            if ($remaining -le 0 -or !$pending.Wait($remaining)) {
                throw 'Adaptive desktop readiness timed out.'
            }
            $line = $pending.Result
            $pending = $null
            if ($null -eq $line) { throw 'Adaptive desktop exited before readiness.' }
            Write-Host $line
        } until ($line -cmatch '^Adaptive desktop ready ([0-9]{1,3}(?:\.[0-9]{1,3}){3})$')
        $peer = $Matches[1]
        $tail = $client.StandardOutput.ReadToEndAsync()
        Invoke-AdaptiveEdge $peer $client
    } catch {
        Write-Host "Adaptive desktop smoke failed. $($_.Exception.Message)"
        throw
    } finally {
        # Even on a readiness or browser failure, let the owner close the adapter.
        # Finish any pending read before starting a second read on the same pipe.
        if ($null -ne $pending) {
            if (!$pending.Wait(45000)) { throw 'Adaptive desktop stdout did not close.' }
            if ($pending.Result) { Write-Host $pending.Result }
        }
        if ($null -eq $tail) { $tail = $client.StandardOutput.ReadToEndAsync() }
        if (!$client.WaitForExit(60000)) { throw 'Adaptive desktop did not exit. Check adapter cleanup.' }
        if (!$tail.Wait(5000) -or !$errors.Wait(5000)) { throw 'Adaptive desktop output did not close.' }
        if ($tail.Result) { Write-Host $tail.Result.TrimEnd() }
        if ($errors.Result) { Write-Host $errors.Result.TrimEnd() }
        if ($client.ExitCode -ne 0) { throw "Adaptive desktop exited with code $($client.ExitCode)." }
        $lines = $tail.Result -split '\r?\n'
        if ($lines -cnotcontains 'Adapter removed. Original IPv4 routes verified.') {
            throw 'Missing adapter and route cleanup confirmation.'
        }
        $reports = @($lines -clike 'Adaptive desktop TCP *')
        if ($reports.Count -ne 1 -or $reports[0] -cnotmatch '^Adaptive desktop TCP ([0-9]+) local ([0-9]+) Discord ([0-9]+) Geph 0 relay errors [0-9]+$') {
            throw 'Missing or invalid local-only adaptive desktop report.'
        }
        $discord = [uint64]$Matches[3]
        if ($discord -lt 1 -or [uint64]$Matches[1] -lt $discord -or [uint64]$Matches[2] -lt $discord) {
            throw 'Unexpected adaptive desktop connection counts.'
        }
    }
} finally {
    $client.Dispose()
}
