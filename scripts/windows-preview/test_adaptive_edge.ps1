#Requires -Version 5.1
# Run once from the internal x64 bundle directory. The trial owns its cleanup.
param([switch]$PinCurrentAnswer, [switch]$MediaMirror, [switch]$BothSites, [switch]$TwoProfiles, [switch]$WindowsCurl)
$ErrorActionPreference = 'Stop'

function Get-AdaptiveProfileCount {
    param([switch]$PinCurrentAnswer, [switch]$MediaMirror, [switch]$BothSites, [switch]$TwoProfiles, [switch]$WindowsCurl)
    if ($BothSites -and $MediaMirror) { throw 'Choose either -BothSites or -MediaMirror.' }
    if ($TwoProfiles -and !$BothSites) { throw '-TwoProfiles requires -BothSites.' }
    if ($WindowsCurl -and (!$BothSites -or $PinCurrentAnswer -or $TwoProfiles -or $MediaMirror)) {
        throw 'Use -WindowsCurl only with -BothSites and ordinary Windows DNS.'
    }
    # Two sequential curl rounds and two concurrent Edge profiles both
    # require delivery of two full animations per site.
    if ($TwoProfiles -or $WindowsCurl) { return 2 }
    return 1
}
$profileCount = Get-AdaptiveProfileCount @PSBoundParameters
$exe = Get-Item -LiteralPath '.\slipstream-windows-system.exe'
if ($WindowsCurl) {
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (!(Test-Path -LiteralPath $curl -PathType Leaf)) { throw 'Windows curl is missing.' }
} else {
    $edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
    if (!(Test-Path -LiteralPath $edge -PathType Leaf)) { throw 'Microsoft Edge is missing.' }
}

# The media mirror serves stickers but does not support embed avatars.
$cdn = 'cdn.discordapp.com'
$mirror = 'media.discordapp.net'

# The ready address is not a per-site selection. Only use the two verified
# preferences reported by this run, checked against their own DNS answers.
function Get-PairedDnsRules {
    param([string[]]$Preferred, [string[]]$CdnAnswers, [string[]]$MirrorAnswers, [hashtable]$Winners = @{})
    $pins = @{}
    foreach ($line in $Preferred) {
        if ($line -cnotmatch '\AAdaptive desktop preferred (CDN|Mirror) ([0-9]{1,3}(?:\.[0-9]{1,3}){3})\z') {
            throw 'Invalid preferred media address report.'
        }
        $site = $Matches[1]
        $ip = $Matches[2]
        [Net.IPAddress]$parsed = $null
        if ($pins.ContainsKey($site) -or ![Net.IPAddress]::TryParse($ip, [ref]$parsed) -or
            $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
            $parsed.IPAddressToString -cne $ip) {
            throw "Duplicate or invalid preferred $site IPv4."
        }
        $pins[$site] = $ip
    }
    if ($pins.Count -ne 2) { throw 'Expected one preferred IPv4 for each media site.' }
    if ($CdnAnswers -cnotcontains $pins.CDN) { throw 'Preferred CDN IPv4 missing from current CDN DNS answers.' }
    if ($MirrorAnswers -cnotcontains $pins.Mirror) { throw 'Preferred Mirror IPv4 missing from current Mirror DNS answers.' }
    $Winners.CDN = $pins.CDN
    $Winners.Mirror = $pins.Mirror
    return "MAP $cdn $($pins.CDN), MAP $mirror $($pins.Mirror)"
}

function Assert-PreferredDelivery {
    param([string[]]$Lines, [hashtable]$Winners, [int]$Minimum)
    foreach ($site in 'CDN', 'Mirror') {
        $ip = $Winners[$site]
        if (!$ip) { throw "No validated preferred $site IPv4." }
        $prefix = "Adaptive desktop peer $site $ip "
        $rows = @($Lines -clike "$prefix*")
        $pattern = '\A' + [regex]::Escape($prefix) + '([0-9]+)\z'
        if ($rows.Count -ne 1 -or $rows[0] -cnotmatch $pattern -or [uint64]$Matches[1] -lt $Minimum) {
            throw "Missing or insufficient delivery on the preferred $site IPv4."
        }
    }
}

function Invoke-OrdinaryWindows([Diagnostics.Process]$Owner) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($round in 1,2) {
        foreach ($site in $cdn,$mirror) {
            if ($Owner.HasExited -or $clock.ElapsedMilliseconds -gt 19000) { throw 'Native window expired' }
            $file = [IO.Path]::GetTempFileName()
            try {
                $meta = & $curl -q -4 -sS --noproxy '*' -H 'Accept-Encoding: identity' `
                    --max-time 5 --max-filesize 1048576 -o $file `
                    --write-out '%{http_code} %{local_ip} %{content_type}' "https://$site/stickers/781291131828699156.png"
                $code = $LASTEXITCODE
                $bytes = (Get-Item -LiteralPath $file).Length
                Write-Host "Desktop native $round $site $meta $bytes bytes curl=$code"
                if ($code -ne 0 -or $meta -cnotmatch '^200 192\.0\.2\.1 image/png\b' -or
                    $bytes -ne 471047 -or $Owner.HasExited) { throw 'Native transfer failed' }
                if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne
                    '3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c') {
                    throw 'Native hash mismatch'
                }
            } finally { Remove-Item -LiteralPath $file -Force }
        }
        Write-Host "Desktop native pair $round SHA-256 verified"
    }
}

if ($BothSites) {
    $trial = '--trial-adaptive-pair'
} elseif ($MediaMirror) {
    $assetHost = $mirror
    $trial = '--trial-adaptive-mirror'
    $expectedAvatars = 0
} else {
    $assetHost = $cdn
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
function New-SiteImages([string]$SiteHost, [int]$AvatarCount, [string]$PackId) {
    $measure = 'onload="this.alt=this.naturalWidth+&quot;x&quot;+this.naturalHeight" onerror="this.alt=&quot;failed&quot;"'
    $images = ''
    for ($n = 0; $n -lt $AvatarCount; $n++) {
        $images += "<img $measure src='https://$SiteHost/embed/avatars/$n.png'>"
    }
    foreach ($id in $stickers) {
        $images += "<img $measure src='https://$SiteHost/stickers/$id.webp?size=160'>"
    }
    return $images + "<img $measure id='$PackId' data-src='https://$SiteHost/stickers/781291131828699156.png'>"
}

if ($BothSites) {
    # Keep both sets of results in the top-level DOM captured by --dump-dom.
    $html = '<!doctype html><body><section id="CDN" data-proof="pending">'
    $html += New-SiteImages $cdn 3 'cdn-pack'
    $html += '</section><section id="Mirror" data-proof="pending">'
    $html += New-SiteImages $mirror 0 'mirror-pack'
    $html += '</section>'
} else {
    $html = '<!doctype html><body data-proof="pending">'
    $html += New-SiteImages $assetHost $expectedAvatars 'pack'
}
$html += @'
<script>
async function verifyAnimation(bytes, result) {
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

// --dump-dom takes its snapshot at load. In paired mode this barrier
// also covers the two concurrent XHRs, without re-requesting any media.
function untilDecoded(task, paired = false) {
    let pending = true;
    let steps = 0;
    const deadline = performance.now() + 12500;
    const barrier = new Image();
    const tick = () => {
        if (pending && (paired ? performance.now() < deadline : steps < 4096)) {
            barrier.src = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==#" + (++steps);
        }
    };
    barrier.onload = tick;
    tick();
    task.finally(() => { pending = false; });
}

// A partial APNG may fire onload. Both proofs must use the rendered bytes.
async function verifyPack(png, pack, proof) {
    proof.proof = "http-" + png.status + "-bytes-" + png.responseText.length;
    if (png.status !== 200 || png.responseText.length !== 471047) return;
    const bytes = Uint8Array.from(png.responseText, c => c.charCodeAt(0));
    const end = [0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130];
    if (end.every((byte, i) => byte === bytes[bytes.length - end.length + i])) {
        proof.proof = "hash-pending";
        const fullHash = crypto.subtle.digest("SHA-256", bytes).then(hash => {
            const hex = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
            proof.proof = hex === "3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c"
                ? "verified" : "hash-mismatch";
        });
        const checked = Promise.all([fullHash,verifyAnimation(bytes,proof)]).catch(() => {proof.frames = "error";});
        pack.src = URL.createObjectURL(new Blob([bytes], {type:"image/png"}));
        return checked;
    }
}

const sites = document.querySelectorAll("section[data-proof]");
if (sites.length) {
    const transfers = Array.from(sites, async site => {
        const pack = site.querySelector("img[data-src]");
        const png = new XMLHttpRequest();
        png.open("GET", pack.dataset.src, true);
        png.overrideMimeType("text/plain; charset=x-user-defined");
        png.timeout = 12000;
        await new Promise(resolve => { png.onloadend = resolve; png.send(); });
        return verifyPack(png, pack, site.dataset);
    });
    untilDecoded(Promise.allSettled(transfers), true);
} else {
    const pack = document.getElementById("pack");
    const png = new XMLHttpRequest();
    png.open("GET", pack.dataset.src, false);
    png.overrideMimeType("text/plain; charset=x-user-defined");
    png.send();
    untilDecoded(verifyPack(png, pack, document.body.dataset));
}
</script></body>
'@

function Test-SiteDom([string]$Dom, [int]$AvatarCount, [string]$Site = '') {
    $tag = '<body'
    $prefix = 'Edge'
    if ($Site) {
        $prefix += " $Site"
        $tag = '<section id="' + $Site + '"'
        $Dom = [regex]::Match($Dom, ('(?s)' + $tag + ' [^>]*>.*?</section>')).Value
    }
    $avatars = [regex]::Matches($Dom, 'alt="256x256"').Count
    $thumbs = [regex]::Matches($Dom, 'alt="160x160"').Count
    $pack = [regex]::Matches($Dom, 'alt="320x320"').Count
    $proof = [regex]::Match($Dom, ($tag + ' data-proof="([a-z0-9-]+)"')).Groups[1].Value
    $frames = [regex]::Match($Dom, ($tag + ' [^>]*data-frames="([a-z0-9-]+)"')).Groups[1].Value
    Write-Host "$prefix APNG frame alpha $frames"
    $avatarReport = if ($AvatarCount) { "avatars $avatars/3, " } else { '' }
    Write-Host "$prefix decoded ${avatarReport}thumbnails $thumbs/12, APNG $pack/1, SHA-256 $proof."
    return ($avatars -eq $AvatarCount -and $thumbs -eq 12 -and $pack -eq 1 -and
        $proof -ceq 'verified' -and $frames -ceq 'verified-25')
}

function Invoke-AdaptiveEdge([string]$Peer, [Diagnostics.Process]$Owner, [string[]]$Preferred, [hashtable]$Winners) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    if ($BothSites) {
        $first = [Net.Dns]::GetHostAddressesAsync($cdn)
        $second = [Net.Dns]::GetHostAddressesAsync($mirror)
        if (![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($first, $second), 3000)) {
            throw 'Timed out checking the two media DNS answers.'
        }
        if ($first.Result.IPAddressToString -cnotcontains $Peer -and $second.Result.IPAddressToString -cnotcontains $Peer) {
            throw 'Reported IPv4 missing from both media DNS answers.'
        }
        if ($PinCurrentAnswer) {
            $rules = Get-PairedDnsRules $Preferred $first.Result.IPAddressToString $second.Result.IPAddressToString $Winners
        }
    } else {
        $lookup = [Net.Dns]::GetHostAddressesAsync($assetHost)
        if (!$lookup.Wait(3000) -or $lookup.Result.IPAddressToString -cnotcontains $Peer) {
            throw 'Reported CDN IPv4 missing from current system DNS.'
        }
    }
    $root = Join-Path ([IO.Path]::GetTempPath()) ('Slipstream-Edge-' + [guid]::NewGuid().ToString('N'))
    $runs = @()
    $null = New-Item -ItemType Directory -Path $root
    try {
        $page = Join-Path $root 'media.html'
        [IO.File]::WriteAllText($page, $html)
        $options = @('--no-first-run', '--no-default-browser-check',
            '--disable-background-mode', '--disable-background-networking', '--disable-sync',
            '--headless=new', '--dump-dom', '--timeout=13000')
        if ($PinCurrentAnswer) {
            if (!$BothSites) { $rules = "MAP $assetHost $Peer" }
            $options += "--host-resolver-rules=""$rules"""
        }
        $options += ([Uri]::new($page)).AbsoluteUri
        # Launch both cold profiles before waiting for either. DNS, browser
        # startup and output collection must fit the owner's 26-second window.
        $deadline = [Math]::Min(25000, 22000 + [int]$clock.ElapsedMilliseconds)
        for ($index = 1; $index -le $profileCount; $index++) {
            Write-Host "Edge DNS pin $([bool]$PinCurrentAnswer)"
            $arguments = @("--user-data-dir=""$root\profile-$index""") + $options
            $start = [Diagnostics.ProcessStartInfo]::new($edge, ($arguments -join ' '))
            $start.UseShellExecute = $false
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            if ($Owner.HasExited) { throw 'Adaptive desktop exited before Edge startup.' }
            if ($clock.ElapsedMilliseconds -ge $deadline) { throw 'Edge startup timed out.' }
            $run = [pscustomobject]@{ Browser = $null; Output = $null; Diagnostics = $null }
            $run.Browser = [Diagnostics.Process]::Start($start)
            $runs += $run
            $run.Output = $run.Browser.StandardOutput.ReadToEndAsync()
            $run.Diagnostics = $run.Browser.StandardError.ReadToEndAsync()
        }
        $failures = @()
        foreach ($run in $runs) {
            $browser = $run.Browser
            $remaining = [Math]::Max(0, $deadline - [int]$clock.ElapsedMilliseconds)
            if (!$browser.WaitForExit($remaining)) {
                $failures += 'Edge media check timed out.'
                continue
            }
            if ($Owner.HasExited) { throw 'Adaptive desktop exited before Edge finished.' }
            $remaining = [Math]::Max(0, $deadline - [int]$clock.ElapsedMilliseconds)
            $streams = [Threading.Tasks.Task[]]@($run.Output, $run.Diagnostics)
            if ($browser.ExitCode -ne 0 -or ![Threading.Tasks.Task]::WaitAll($streams, $remaining)) {
                $failures += "Edge did not finish its DOM dump (exit $($browser.ExitCode))."
                continue
            }
            $dom = $run.Output.Result
            if ($BothSites) {
                $cdnOk = Test-SiteDom $dom 3 'CDN'
                $mirrorOk = Test-SiteDom $dom 0 'Mirror'
                if (!$cdnOk -or !$mirrorOk) { $failures += 'Edge did not verify both public media galleries.' }
            } elseif (!(Test-SiteDom $dom $expectedAvatars)) {
                throw "Edge did not verify all $($expectedAvatars + 13) public images."
            }
        }
        if ($failures.Count) { throw ($failures -join ' ') }
    } finally {
        # Only the disposable browser processes are ours to terminate.
        $stillRunning = $false
        foreach ($run in $runs) {
            $browser = $run.Browser
            try {
                if (!$browser.HasExited) {
                    $browser.Kill()
                    if (!$browser.WaitForExit(2000)) { $stillRunning = $true }
                }
            } catch {
                if (!$browser.HasExited) { $stillRunning = $true }
            } finally {
                $browser.Dispose()
            }
        }
        # Helpers may briefly retain files in this unique profile after browser exit.
        for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $root); $i++) {
            Remove-Item -LiteralPath $root -Force -Recurse -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $root) { Start-Sleep -Milliseconds 150 }
        }
        if ($stillRunning -or (Test-Path -LiteralPath $root)) { throw 'Temporary Edge profile cleanup failed.' }
    }
}

$start = [Diagnostics.ProcessStartInfo]::new($exe.FullName, $trial)
$start.WorkingDirectory = $exe.DirectoryName
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$pending = $null
$tail = $null
$preferred = @()
$winners = @{}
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
            if ($BothSites -and $PinCurrentAnswer -and $line -like 'Adaptive desktop preferred*') {
                $preferred += $line
            }
            Write-Host $line
        } until ($line -cmatch '^Adaptive desktop ready ([0-9]{1,3}(?:\.[0-9]{1,3}){3})$')
        $peer = $Matches[1]
        $tail = $client.StandardOutput.ReadToEndAsync()
        if ($WindowsCurl) {
            Invoke-OrdinaryWindows $client
        } else {
            Invoke-AdaptiveEdge $peer $client $preferred $winners
        }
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
        if ($BothSites) {
            if ($PinCurrentAnswer -and ($lines -like 'Adaptive desktop preferred*')) {
                throw 'Unexpected preferred media address after readiness.'
            }
            if ($reports[0] -cnotmatch ' relay errors 0$') { throw 'Paired test reported relay errors.' }
            $minimum = 471047 * $profileCount
            foreach ($site in 'CDN', 'Mirror') {
                $delivery = @($lines -clike "Adaptive desktop delivery $site *")
                if ($delivery.Count -ne 1 -or $delivery[0] -cnotmatch "^Adaptive desktop delivery $site ([0-9]+)$" -or
                    [uint64]$Matches[1] -lt $minimum) {
                    throw "Missing or insufficient adaptive desktop delivery for $site."
                }
            }
            if ($PinCurrentAnswer) { Assert-PreferredDelivery $lines $winners $minimum }
        }
    }
} finally {
    $client.Dispose()
}
