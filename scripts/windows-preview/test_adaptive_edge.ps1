#Requires -Version 5.1
# Run once from the internal x64 bundle directory. The trial owns its cleanup.
param([switch]$PinCurrentAnswer, [switch]$MediaMirror)
$ErrorActionPreference = 'Stop'
$exe = Get-Item -LiteralPath '.\slipstream-windows-system.exe'
$edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
if (!(Test-Path -LiteralPath $edge -PathType Leaf)) { throw 'Microsoft Edge is missing.' }

# The media mirror serves stickers but does not support embed avatars.
if ($MediaMirror) {
    $assetHost = 'media.discordapp.net'
    $trial = '--trial-adaptive-mirror'
    $expectedAvatars = 0
} else {
    $assetHost = 'cdn.discordapp.com'
    $trial = '--trial-adaptive-desktop'
    $expectedAvatars = 3
}

# Same public sticker order as system-smoke.ps1, all on one page.
$stickers = @(
    '781291131828699156', '781291442961383434', '781291606493495306',
    '781321379546398740', '781321702805340200', '781321874650562560',
    '781321970301796372', '781322427820277791', '781322566060343296',
    '781322673527193620', '781322765641973770', '781322967127818240'
)
$html = '<!doctype html><body data-proof="pending">'
$measure = 'onload="this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight" onerror="this.alt=&quot;failed&quot;"'
for ($n = 0; $n -lt $expectedAvatars; $n++) {
    $html += "<img $measure src='https://$assetHost/embed/avatars/$n.png'>"
}
foreach ($id in $stickers) {
    $html += "<img $measure src='https://$assetHost/stickers/$id.webp?size=160'>"
}
$html += "<img $measure id='pack' data-src='https://$assetHost/stickers/781291131828699156.png'>"
$html += @'
<script>
async function verifyAnimation(bytes) {
    const result = document.body.dataset;
    result.frames = "pending";
    const decoder = new ImageDecoder({type:"image/png", data:bytes, preferAnimation:true});
    try {
        await decoder.tracks.ready;
        await decoder.completed;
        const track = decoder.tracks.selectedTrack;
        if (!track.animated || track.frameCount !== 25) { result.frames = "track"; return; }
        const canvas = document.createElement("canvas");
        canvas.width = canvas.height = 320;
        const ctx = canvas.getContext("2d", {willReadFrequently:true});
        ctx.globalCompositeOperation = "copy";
        const alpha = new Uint8Array(25 * 320 * 320);
        let cursor = 0;
        for (let i=0; i<25; ++i) {
            const {image,complete} = await decoder.decode({frameIndex:i, completeFramesOnly:true});
            try {
                if (!complete || image.displayWidth !== 320 || image.displayHeight !== 320) {
                    result.frames = "incomplete";
                    return;
                }
                ctx.drawImage(image, 0, 0);
                const rgba = ctx.getImageData(0,0,320,320).data;
                for(let j=3;j<rgba.length;j+=4) alpha[cursor++] = rgba[j];
                result.frames = "decoded-" + (i+1);
            } finally { image.close(); }
        }
        const hash = await crypto.subtle.digest("SHA-256", alpha);
        const hex = Array.from(new Uint8Array(hash), b=>b.toString(16).padStart(2,"0")).join("");
        result.frames = hex === "0248073b647fc6c9e44fb7aba5d7832e228118e553a9e11a434fe8a57ab90811" ?
            "verified-25" : "mismatch";
    } finally { decoder.close(); }
}

// --dump-dom takes its snapshot at load. Keep the document loading
// only while the browser is decoding, without re-requesting any media.
function untilDecoded(task) {
    let pending = true;
    let steps = 0;
    const barrier = new Image();
    const tick = () => {
        if (pending && ++steps <= 4096) barrier.src = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==#" + steps;
    };
    barrier.onload = tick;
    tick();
    task.finally(() => { pending = false; });
}

// Keep the load event behind this one XHR. A partial APNG may fire onload.
const png = new XMLHttpRequest();
png.open("GET", document.getElementById("pack").dataset.src, false);
png.overrideMimeType("text/plain; charset=x-user-defined");
png.send();
const proof = document.body.dataset;
proof.proof = "http-" + png.status + "-bytes-" + png.responseText.length;
if (png.status === 200 && png.responseText.length === 471047) {
    const bytes = Uint8Array.from(png.responseText, c => c.charCodeAt(0));
    const end = [0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130];
    if (end.every((byte, i) => byte === bytes[bytes.length - end.length + i])) {
        proof.proof = "hash-pending";
        const fullHash = crypto.subtle.digest("SHA-256", bytes).then(hash => {
            const hex = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
            proof.proof = hex === "3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c"
                ? "verified" : "hash-mismatch";
        });
        untilDecoded(Promise.all([fullHash,verifyAnimation(bytes)]).catch(() => {proof.frames = "error";}));
        document.getElementById("pack").src = URL.createObjectURL(new Blob([bytes], {type:"image/png"}));
    }
}
</script></body>
'@

function Invoke-AdaptiveEdge([string]$Peer, [Diagnostics.Process]$Owner) {
    $lookup = [Net.Dns]::GetHostAddressesAsync($assetHost)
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
            '--headless=new', '--dump-dom', '--timeout=13000')
        if ($PinCurrentAnswer) { $options += "--host-resolver-rules=""MAP $assetHost $Peer""" }
        Write-Host "Edge DNS pin $([bool]$PinCurrentAnswer)"
        $options += ([Uri]::new($page)).AbsoluteUri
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
            $frames = [regex]::Match($dom, '<body [^>]*data-frames="([a-z0-9-]+)"').Groups[1].Value
            Write-Host "Edge APNG frame alpha $frames"
            $avatarReport = if ($MediaMirror) { '' } else { "avatars $avatars/3, " }
            Write-Host "Edge decoded ${avatarReport}thumbnails $thumbs/12, APNG $pack/1, SHA-256 $proof."
            if ($avatars -ne $expectedAvatars -or $thumbs -ne 12 -or $pack -ne 1 -or $proof -cne 'verified' -or $frames -cne 'verified-25') {
                throw "Edge did not verify all $($expectedAvatars + 13) public images."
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

$start = [Diagnostics.ProcessStartInfo]::new($exe.FullName, $trial)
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
