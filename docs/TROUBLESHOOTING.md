# Troubleshooting

This page keeps operational checks short and current.

### Private Windows x64 desktop

Open **Slipstream Desktop Private** from Start or leave the tray checkbox
selected on the last page of setup. Run the installer and tray as a regular
user. Only the system component asks for administrator approval.

To replace a private build, stop the session and quit the tray first.
Run setup again as the same Windows user. It retains the existing startup
choice. If uninstall reports a startup error, check the per-user Startup
Apps settings. The uninstaller attempts to restore the previous files
and shortcut. Leave unrelated startup entries in place.

* For websites, choose **Включить системный режим**. This changes public
  IPv4 routes temporarily for the PC. Windows still handles IPv6 and more
  specific routes. This command leaves Geph off.
* For selected HTTPS destinations on private build 235 and later, use
  the separate [Geph option](#windows-desktop-geph-setup).
* For Discord, quit the previous Discord from its tray icon first. Choose
  **Запустить Discord и включить системный режим**. Wait for the channel
  list. A client launch alone cannot establish that calls or streaming work.
  From private build 251, if the tray says Discord is still updating,
  let the update finish and launch again through Slipstream. A signature
  error means verification failed. Check the installed Discord client
  before retrying. Neither message indicates a Gateway connection attempt.
* **Состояние и диагностика…** shows a snapshot. Reopen it for a fresh
  reading. If startup failed, the last result remains available until the
  next session finishes or the tray exits.
  In private build 240 and later, once the tray has attached Discord, look for three
  separate lines. Gateway shows whether Slipstream verified the client and
  destination and tried another strategy. Media lists routes that carried
  response bytes. Voice shows only the latest verified pair of UDP sockets
  within 40 seconds. Check login, complete images and sound in Discord.
* **Остановить Slipstream** releases routing. Restart Discord afterwards
  if you launched it through Slipstream and want to keep using it. To
  replace the installation, exit the tray too.

Do not run the old `Open-Discord.cmd` or start another trial alongside
the installed app. To check a running desktop session, pass the trusted
SHA-256 of **slipstream-windows-system.exe** from that build. The following
check leaves the session running and uses a disposable Edge profile.

```powershell
$folder = Join-Path $env:LOCALAPPDATA 'Slipstream Desktop Private'
./scripts/windows-preview/system-smoke.ps1 -Directory $folder -ExpectedSha256 $exeHash -RunningDesktop -DiscordEdge -DiscordMedia
```

The check requires access to the paths of both running components.
It rejects a session change during measurement. Check the HTTPS and UDP
results alongside the decoded images. A successful public fixture does
not verify delivery inside an authenticated Discord window.

<a id="windows-desktop-paired-progress"></a>

Starting with private build 236, the Discord action can choose Relay,
Flight or Original for each of the two Discord media hosts. Keep the
installed `media-driver` folder intact. A cold connection may need up to
30 seconds for its first reply. No additional proxy should be started.
For the [paired media path](DECISIONS.md#windows-desktop-paired-media),
the system helper exposes optional session markers named
`Global\Slipstream-VoiceProgress-<system PID>-<host><path>`. The host
label is `Cdn` or `Mirror`. A marker such as `CdnFlight` means that path
queued some encrypted reply bytes for the paired proxy. The public probes
cannot set it. It does not certify the file size or rendering. A separate
Edge session outside that proxy does not exercise this handoff.

If `--check-discord-scoped-gallery` reports `system_media=0` while the
tray uses shared IPv4 routes, check which process launched the requests.
The [separate Edge gallery](ROUTING_RESEARCH.md#desktop-236-tray) needs
exact host routes. On shared routes only the paired Discord client can
mark its sockets for media handling. Use the in-app check below.

For the Discord tray action, use the hashes of all three executables
from the **same trusted package**. Take a snapshot before and after
opening stickers in Discord. This command sends no requests, works
while the session uses WinDivert and leaves the client running.

```powershell
./scripts/windows-preview/system-smoke.ps1 -Directory $folder -RunningDesktop -DiscordPair `
    -ExpectedSha256 $exeHash -ExpectedTraySha256 $trayHash -ExpectedPreviewSha256 $previewHash `
    -DiscordPairProgress
```

For a slow launch, append `-GatewayWatchSeconds 180` to that command
as soon as both helpers are running. The optional watch samples Gateway
flags about once a second for up to 240 seconds. It prints the timeline
after rechecking the session and adapter. Compare local timestamps with
Discord's CONNECTED, CLOSED and READY events. `baseline` lists flags
already present on the first read. `firstSeen` records when a flag was
first observed. Events in one sample have no known order. An unreadable
flag may have been set earlier. Repeated events on the same flag remain
indistinguishable. Media and UDP still describe the final snapshot.

Compare only matching session tags. Except for `UdpLatestPair`, markers accumulate until the system
helper exits. A new `observed` flag
shows activity since the earlier snapshot of the same session.
`not observed` means the marker is absent. `unavailable` means the read
failed. Check the images in Discord separately. The snapshot cannot
establish which file triggered a flag or whether another driver was active.

On 240, `MediaMarkerError` means media observations are incomplete.
Read `UdpLatestPair` just after joining. `Prepared` means ownership and
queues were verified. `Waiting` also requires a complete discovery send.
`Exchanged` confirms that at least one matching reply entered the local
queue. `Expired` means no confirmed exchange within 30 seconds. A new
verified pair replaces that result. An unverified attempt cannot replace
it. After 40 seconds the helper reports `Idle`, even during a healthy call.
`Unknown` means the exchange is ambiguous. `unavailable` means the helper
is older, the snapshot changed during the read or the markers could not
be read reliably. None of these states confirms two-way audio or video.

From 261, reopen the tray diagnostics during the failure or read
`UdpFlow10s` in a fresh paired snapshot. It counts recent data on the
last verified pair's confirmed sockets, including after `UdpLatestPair`
has returned to `Idle`. The time window ends at the snapshot. A startup
watch reports it once at the end.

| UdpFlow10s | Last ten seconds at the relay |
|---|---|
| `Idle` | No confirmed socket to observe. Check the discovery result. |
| `Quiet` | A socket was confirmed, but no qualifying data was seen. |
| `Sent` | Outgoing only. Check again while someone is speaking. |
| `Queued` | Incoming queued only. Check while sending too. |
| `Split` | Outgoing and queued incoming data used different sockets. |
| `Duplex` | At least one socket saw both directions. Check actual sound at both ends. |
| `unavailable` | Older helper, read error, collision or inconsistent snapshot. |

Short keepalives and recognized setup traffic do not count. Other data
can include control packets or video. A successful enqueue cannot prove
delivery to Discord. See [the measurement limits](DECISIONS.md#windows-desktop-261).

For a failed rejoin, distinguish an immediate retry from a return after
five minutes without traffic. The first can overlap an earlier socket
pair. The second can reuse an expired mapping. From 262, both paths have
[separate regression tests](ROUTING_RESEARCH.md#desktop-262). Check that
new packets reach the client after the rejoin, even if discovery succeeded.
If an image stalls mid-record, check a subsequent fresh download too.
Releasing the old connection cannot finish the interrupted download.

If a call goes silent during a download, check whether packets arrive
in a burst when the load ends. Zero relay drops can coexist with a
backlog on the native socket. See the [260 shared-port test](ROUTING_RESEARCH.md#desktop-260-udp).
Check both directions during the load and again after a minute of
silence. A previous discovery reply cannot prove current delivery.

For a slow Discord start, compare the [paired snapshots](ROUTING_RESEARCH.md#desktop-236-tray)
with the client's CONNECTED, CLOSED and READY times. These Gateway flags
describe TCP traffic. Voice socket attempts have separate UDP counters.

For [264 and later](ROUTING_RESEARCH.md#desktop-264), run the matching
`observe264.ps1 -WatchSeconds 180` once per isolated tray launch.
Save each JSON report as UTF-8. Run
`python compare_startups.py first.json second.json third.json`.
Use three consecutive, distinct sessions with identical payload IDs.
To rebuild the observers from a trusted, independently verified extraction,
run `python scripts/windows-preview/build_observers.py --payload PATH --build 264 --out NEW_DIR`.
PATH contains the 12 installer payload files. Never derive reference
hashes from the installation under test.

Exit 0 requires three single connections with READY, paired markers and
no observed failures or reconnects. Exit 1 indicates at least one unclean
start. Exit 2 means the evidence is incomplete or inconsistent. Check
`start_covered` if the renderer log was rotated, truncated or too new.
Check `time_consistent` if READY falls in the helper's launch second or
an earlier sample still lacks GatewayOpen after the READY second.
`baseline` lists markers already present when observation began.
`first_seen_seconds` records when a flag was noticed, measured from
the helper's launch second. It cannot identify which socket failed.

| Newly observed marker | What to check |
|---|---|
| `GatewayOpen` | Compare with READY. An open connection alone cannot confirm login. |
| `GatewayOpenError` (264+) | A TCP open or peer validation failed during this session. Compare `GatewayFirstOpenError` with the original admission and check the retry timeline. A later error preserves the first result. |
| `GatewayPaired` | In 237 this only identified a visible Gateway name. Starting with 238 the socket must belong to the paired Discord process tree and its original peer must match the current DNS answer. Verify READY in Discord's own log. |
| `GatewayOuter` (238+) | The complete ClientHello named the Gateway and carried the outer ECH extension. This also covers GREASE. The inner name is unknown. |
| `GatewayUnverified`, `GatewayUnbound`, `GatewayDnsMiss` (238+) | Check for an ambiguous hello, an unverified process or socket, or an absent or mismatched DNS answer. These flows retain ordinary handling. |
| `GatewayFastFailure`, `GatewayChanged` (238+) | The first flag records an eligible startup failure. The second requires a successful first write with a different strategy on a subsequent connection. In 241+ an empty reply can lead to `GatewayChanged` alone. Neither confirms READY. |
| `GatewayMarkerError` (238+) | At least one progress marker could not be published. Missing flags are inconclusive. |
| `GatewayAckStall` (237+) | Two TCP samples confirmed stalled delivery of an early upload. [263+](DECISIONS.md#windows-desktop-263) can recheck outstanding data before the first TCP timeout. Look for `GatewayChanged` on a fresh connection, then verify READY. Discord's heartbeat timeout is a separate signal. |
| `GatewayRead`, `GatewayReset` | The relay saw an upstream read error. Reset identifies a connection reset, without identifying who sent it. |
| `GatewayGap`, `GatewayTimeout` | `GatewayGap` means the relay stopped waiting for an incomplete TLS record. On [259+](DECISIONS.md#windows-desktop-259) either a pause in reads or slow progress within the record can trigger it. The marker alone cannot distinguish the two. `GatewayTimeout` covers socket and other timeouts. |
| `GatewayPartialEof`, `GatewayEmptyEof` | Check whether the upstream stream ended inside a record or without a reply. |
| `GatewayUpload`, `GatewayDelivery` | Check the client-to-server path or delivery back to the client, respectively. For 248+ use the upload stages below. |

In 239 a slow first process check has its own deadline. A connection
without both proofs can no longer spend the paired client's retry.
Flags accumulate within one session. Seeing both `GatewayUnbound` and
`GatewayPaired` can indicate two different sockets. Use a fresh session
for each launch and compare its flags with Discord's READY time.
From 241, a failed DNS or ownership check stops the other check if it
is pending. A missing failure flag alone cannot establish that it passed.

From [248](ROUTING_RESEARCH.md#desktop-248-admission), read **Первое
соединение Gateway** separately from the session totals. It describes
the first recognized Gateway socket reaching the paired route. A later
socket can finish its checks earlier. Wait for the first result before
attributing a failure. Missing evidence cannot identify a failed login.

Starting with [254](ROUTING_RESEARCH.md#desktop-254-owner), the paired
session publishes changed Gateway markers on the 100 ms controller tick.
Reopen the tray diagnostics for a fresh snapshot. Console reports still
use a five-second interval. An owner check can expire while waiting
for a worker even when the process itself is alive.

| First marker suffix after `GatewayFirst` | What the first socket showed |
|---|---|
| `Paired`, `PairedOuter` | Client and destination confirmed. The latter used the public outer name. Check READY separately. |
| `Unbound`, `DnsMiss`, `BothMiss` | Owner or session lifetime, address, or both could not be verified. A pending check can be cancelled after the other fails. |
| `Unverified` | The name did not pass the full Gateway hello check. |
| `OpenError` | Opening or validating the original upstream failed before admission. |
| `Cancelled`, `ControllerError` | Attempt cancelled or tray state unreadable. |

`GatewayUpload` combines several errors. Use `GatewayInputError` for a
read from Discord, `GatewayWriteError` for a write to the upstream and
`GatewayShutdownError` for a failure ending that write after client FIN.
These counts cover the session. A result on one socket cannot explain
an error on another without separate evidence.

In [249](ROUTING_RESEARCH.md#desktop-249-overlap), a first DNS miss
during image loading still means the address could not be verified.
Both media checks now share the background limit. The marker alone
cannot distinguish a slow lookup from a mismatched answer. If
`GatewayFastFailure` appears without `GatewayChanged`, check whether
Discord opened another verified socket. Fresh data on a parallel
connection may preserve one retry. A delayed close alone cannot do so.

From 243, an early upstream write reset or broken pipe after reply
delivery can set `GatewayFastFailure` along with `GatewayUpload`.
Check for `GatewayChanged` on a later connection. An upload error alone
cannot identify a reset. The paired TCP observer saves its checks until
the first completed upload after a reply. Idle periods before that upload
cannot confirm a stalled connection.

From [245](ROUTING_RESEARCH.md#desktop-245-gateway), a paired Gateway
hello can span up to eight records. A short first fragment can keep the
same length across strategies even when write timing changes. Use
`GatewayChanged` to check the choice. If two connections overlap, a
confirmed early failure can replace a pending retry on the same peer.
An already started retry keeps its choice. Compare with READY separately.

Starting with 238 the tray and elevated helper independently check whether the
old interface has lost both IP bindings. A disabled row alone can
remain visible after restart. Check the active adapter, the new session
tag and the client's READY time. In 239 the tray also waits when two
inactive rows overlap. It cannot start while both remain.

On 253, Stop also cancels a pending restart while Windows reads its
adapter tables. If the tray says “Windows ещё выполняет предыдущую
проверку адаптера Slipstream”, the old read is still in progress.
Its result cannot launch Discord. Wait for it to finish before starting
again. A new or active adapter still blocks the launch.

Starting with 247, “Ждём завершения Discord” allows up to three seconds
for an old process to exit before Windows asks for elevation. Stop cancels
the wait. If Discord relaunched itself during an update, the previous
session ends with the original client. Quit the replacement from its
notification icon and start Discord from the Slipstream tray again.

After a quick restart, 237 can show “Ждём, пока Windows освободит адаптер
для Discord”. Click once. The request stays pending for up to six minutes
before elevation and continues automatically when the old link disappears.
Use Stop to cancel. If it times out or reports a conflict, keep the original
exit code. With both helpers stopped, run the installed system helper with
`--check-discord-idle`. The ordinary `--check` can pass while a link remains.
Never delete an adapter by name.

Run the following independent controls only when WinDivert is inactive.
The controls still reject an active driver of any origin. Omit
`-RequireOver300s` for a startup sample. The age check returns immediately.

```powershell
./scripts/windows-preview/system-smoke.ps1 -Directory $folder -RunningDesktop -DiscordPair `
    -ExpectedSha256 $exeHash -ExpectedTraySha256 $trayHash -ExpectedPreviewSha256 $previewHash `
    -RequireOver300s -DiscordEdge -DiscordMedia
```

The paired check verifies the tray, system helper and preview helper,
including their shared launch ID and adapter index at both ends of the
sample. It needs permission to read the two helpers' command lines.
It leaves other clients alone. A running `geph5-client.exe` prevents
a standalone verdict even if the process is idle. No other client is
needed for Discord. Process age alone cannot prove continuous delivery.

The same public 471,047-byte sticker must pass separately on
`cdn.discordapp.com` and `media.discordapp.net`. Edge verifies the file,
the displayed dimensions and the alpha data from all 25 decoded frames
for each host. Avatars and Wave use the CDN only. The separate download
check also verifies the source address. If the hosts disagree, record
which one failed before restarting anything.

<a id="windows-desktop-geph-setup"></a>
### Optional Geph in the private Windows tray

1. Extract the matching private `Slipstream-Geph-Windows-x64.zip` to
   `%LOCALAPPDATA%\Slipstream Geph Private` beside the desktop installation.
   The folder should contain `geph5-client.exe` and `geph.example.yaml`.
2. Make your private `geph.yaml` in that folder from the sample. Keep SOCKS
   on `127.0.0.1:9954` and use the in-memory cache. Disable LAN access, direct
   access and other listeners. Only edit credentials locally. Do not share
   the configuration or add it to a support report.
3. Stop the previous Slipstream session. Choose **Включить системный режим с Geph…**
   in the tray. Windows asks to start the system component. If port 9954
   is busy or verification fails, the tray leaves the other client alone.
4. Verify a reviewed site in the browser. The tray checks that the original
   client is listening. It cannot confirm account access or page delivery.
   If Geph exits, stop this session and start it again. Other sites continue
   using their original policy.

Discord and YouTube stay local in all modes. For Discord voice, select the
separate Discord action. Removing the desktop app leaves the private Geph
folder and its configuration under your control.

### Discord shows chats and images but stays on Connecting

For the **standalone Windows x64 voice trial** (226–230), quit Discord
from the tray. Double-click `Open-Discord.cmd` as a regular user.
Windows asks to elevate only the Slipstream system component. Keep both
windows open. The launcher waits for the routes before starting Discord.
Wait for “Discord attached” and the channel list before joining. If an
update replaces the client process, let cleanup finish, exit Discord
from the tray and use the launcher again.

If the channel list is slow, check the updater, then Gateway, then
voice. An up-to-date manifest says nothing about Gateway readiness.
Count `CLOSED` events before the first `READY` in the same launch.
Keep later disconnects and the end of the five-minute trial separate.
A close code of 1006 alone does not locate the failure.

From [230](ROUTING_RESEARCH.md#x64-gateway-230), read the private system
console's `Discord Gateway` line even when voice counters are empty.
Compare the changes in opens, partial-record deadlines, empty or partial
EOF, upstream reads before or after a reply, uploads and client delivery.
Resets are a subset of read errors. The largest timed-out response and
its complete bytes belong to one transfer. These aggregate counts and
best-effort markers cannot tie a particular socket to a specific login.

The trial changes system IPv4 routes for at most five minutes.
Quit Discord from the tray to end the proxy,
even if the trial timed out. Check for “Adapter removed. Original IPv4
routes verified.” before another run. No SSH controller is required.
Build with `prepare_media_engine.py --discord-voice-launcher --discord-client`
and the pinned private x64 inputs.

For the separate **media check**, use the
[paired desktop launch](#windows-opens-discord-but-fails-to-load-stickers)
from the same kit. An already running client cannot pick up the new rule.
The [voice control test](ROUTING_RESEARCH.md#x64-voice-206) uses a fresh
Edge or Chrome profile on Windows. Set `SLIPSTREAM_TEST_VOICE_HOST` to
a current public voice hostname only. Never pass a session URL or token.
From `crates/slipstream-windows-adapter` run

```powershell
cargo test --locked --features media-engine --bin slipstream-windows-preview -- --ignored --exact relay::tests::public_discord_voice_hello --nocapture
```

A greeting confirms only the first WebSocket exchange. Check the real
client for voice Ready and address discovery separately. If it gets that
far, verify both audio directions and a moving stream with a participant.
In the old
[225 startup trial](ROUTING_RESEARCH.md#x64-voice-225), the system
process must report `Discord attached` before joining. If that process
already printed `Adapter removed`, opening the client later cannot
exercise the trial. A running launcher alone is insufficient.

For a fresh pair, compare the **change** in `Discord voice start` with
the Discovery counters below and the native client events. `checked`
counts candidate pairs before ownership verification. `sockets` counts
admissions before the first send. Two admissions, twelve `warmup` sends
and zero `errors` indicate one complete preparation on both sockets.
`UDP sent` excludes these extra sends. A rejected or expired pair cannot
establish whether preparation would have worked. A lone request can
also expire without ever forming a pair. Totals cannot assign a timeout
to the first or second connection.

From 227, read `Discord voice pairs` in order. Each position represents
a candidate pair. From 228, the list keeps only the last three checks.
`prepared` counts complete preparations over the launch. `expired singles`
counts unpaired requests separately. `limited sockets` counts individual
eligible sockets forwarded normally while the check budget was exhausted.
Do not convert that count to pairs or user actions.

| Pair result | Interpretation |
|---|---|
| `Prepared` | All twelve preparation datagrams were sent. Check the reply counters separately. |
| `Waiting` or `Unused` | Verification is in progress or this slot has not been used. |
| `Deadline` | Verification ran out of time. |
| `WorkerBusy` | A previous Windows lookup is still finishing. Its result cannot verify a new pair. |
| `OwnerUnavailable` | The process check failed or the client exited. |
| `NoUniquePair` | The socket and login checks did not yield one eligible pair. |
| `Stale` or `BindingChanged` | The result was too old or did not match both original bindings. |
| `GenerationRejected` | The sockets were too old, already used or outside the observation budget. |
| `QueueChanged` | A mapping no longer contained just the first request or its receive queue was not clear. |
| `SendFailed` | A preparation send failed. The client request still proceeds. |

In [227](ROUTING_RESEARCH.md#x64-voice-227), `checked 3` means this
launch has used all three checks, even if some were rejected. A new
channel or server does not reset them. The system relay can still be
active while additional connections use ordinary UDP. Three native
`SOCKET_SUCCEEDED` events alone do not prove three preparations.

In [228](ROUTING_RESEARCH.md#x64-voice-228), four pairs within five
seconds could skip preparation on the fourth. In [229](ROUTING_RESEARCH.md#x64-voice-229)
the allowance refills gradually, with room for three immediate checks.
A `Limited` marker observed during the trial means at least one candidate
socket was skipped. `CheckedFour` and `PreparedFour` indicate at least four
checks and four complete preparations respectively. The markers refresh
on console reports and disappear at owner exit. Missing markers cannot
rule out a late event.

Compare counters from the **same attempt**. `Discord UDP setup` covers
short observation windows on the physical interface in the private
media preview. `Discord IP discovery` counts datagrams handled by the
system relay. A zero in one mode says nothing about the other.

| System relay counter | Interpretation |
|---|---|
| `requests` | A complete Discovery request reached the UDP relay. If this stays flat during a new attempt, check client activity and [adapter admission](ROUTING_RESEARCH.md#desktop-250-udp) before investigating the return path. |
| `sent` and `rebound` | The local socket accepted a send or the relay changed source port. Neither confirms a response. |
| `restored` (from kit 222) | A delayed matching reply selected the original port. Verify `queued` and the client result separately. |
| `unmatched` (after kit 220) | A complete datagram arrived on a socket awaiting Discovery, but did not match. Check the reply format and timing. |
| `replies` and `queued` | A reply matched the pending request, then the local stack accepted it. If the second count is lower, investigate delivery inside the relay. |

[Kit 220](ROUTING_RESEARCH.md#x64-voice-220) completed its trial with exit
0 and restored the routes despite four failed attempts. Neither Gateway
READY nor successful cleanup confirms a call. If no reply matches, compare
inbound traffic on the physical interface before attributing the failure.

In [223](ROUTING_RESEARCH.md#x64-voice-223), the two interfaces showed
18 outgoing datagrams each across three samples. Count those sends once.
Wi-Fi saw no matching return traffic. Do not treat unrelated UDP receives
as voice replies or infer where the packets were lost. A zero `rebound`
also means this trial did not exercise delayed replies on the old port.

From [224](ROUTING_RESEARCH.md#x64-voice-224), check `Discord Discovery
retry skips` when `rebound` stays at zero. Counts are cumulative. An
early send may still be followed by a successful replacement.

| Counter | What happened |
|---|---|
| `early` | An eligible repeat was sent less than 750 ms after the preceding send. |
| `invalid` | The request had a nonempty address or zero identifier. |
| `changed_id`, `changed_port` | The identifier changed, or the identifier stayed the same and the request port field changed. No values are logged. |
| `mixed` | The queue contained different packets, or another payload followed the pending request. |
| `queue_check` | The receive queue could not be confirmed empty before or after socket creation. |
| `open_failed` | Opening the replacement failed. The relay kept the original socket. |

These are selected reasons, not a count of lost datagrams. A flow that
already received traffic or expired need not increment any of them.

If Discord reaches Ready but stays on RTC Connecting, use the PC's
local start and end times for one attempt. From the repository root
in PowerShell, read only the native voice log on that PC.

```powershell
$from = (Get-Date).AddMinutes(-2).ToString('yyyy-MM-dd HH:mm:ss')
$through = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
Get-Content -LiteralPath "$env:APPDATA\discord\logs\discord-webrtc_0" -Tail 6000 |
    .\scripts\windows-preview\select_discord_voice.ps1 -FromLocal $from -ThroughLocal $through
```

The filter emits timestamps and event names only. A missing event may
mean log rotation or an unrecognized client format. In [207](ROUTING_RESEARCH.md#x64-voice-207)
three `UDP_SENDING_ECHO` events followed by `UDP_TIMEOUT` and
`SOCKET_FAILED` showed where setup stalled. Check incoming packets
separately. `SOCKET_SUCCEEDED` alone cannot confirm two-way audio.
Do not share raw logs, session URLs or account details.

To check local port reuse, start a sample before joining an empty
channel. Use a shell that can inspect both running kit processes.
Keep Discord itself running as a regular user.

```powershell
$sample = .\scripts\windows-preview\measure_discord_voice_ports.ps1 -Seconds 45
$sample
Get-Content -LiteralPath "$env:APPDATA\discord\logs\discord-webrtc_0" -Tail 6000 |
    .\scripts\windows-preview\select_discord_voice.ps1 -FromLocal $sample.FromLocal -ThroughLocal $sample.ThroughLocal
```

Read the log as the desktop user. If using a different SSH account,
apply the two displayed dates in the desktop user's shell. The sampler
counts local UDP ports across processes with the same signed Discord
image and Windows session. It separates the initial count from later
first sightings. It can miss short-lived sockets and reuse of a port.
Background traffic can add a port without a call. A snapshot provides
no remote peer and must never be used to configure a route.

For one chronological log, add `-Summary` to `select_discord_voice.ps1`.
`DestinationChanges` counts transitions between consecutive valid IPv4
destination and port pairs. With fewer than two `UDP_ADDRESS_RESOLVED`
events there is no comparison. Rejoining a channel can change local
ports while keeping the same server, as in [209](ROUTING_RESEARCH.md#x64-voice-209).
Keep the voice region unchanged. Record whether the server stayed the
same across attempts. Compare control, UDP replies and two-way audio
separately. A change of endpoint does not establish a change of region.
See the [Windows comparison](ROUTING_RESEARCH.md#windows-zapret-map)
and [acceptance plan](ROADMAP.md#windows-voice-plan).

### Windows opens Discord but fails to load stickers

For the [installed desktop app](#private-windows-x64-desktop), choose
**Запустить Discord и включить системный режим** and use the
`-RunningDesktop` check above. Compare both media hosts and Edge image
decoding while the same session is active. The standalone
`--check-discord-media` command only tests a single download through
the local proxy. Keep its result separate from the tray check.

For older x64 kits with two launchers, quit Discord from the tray. Start
`Discord-Desktop.cmd` as administrator. At `Open Discord now`,
double-click `Open-Discord.cmd` from the same directory as a regular
user within 90 seconds. Wait for `Discord attached`. Keep both windows
open. Quit Discord from the tray and wait for cleanup when finished.

If the pairing window expires without a client window, wait for
cleanup. Extract the complete kit into a fresh folder in the desktop
user's Downloads. Files moved from another account may keep permissions
that prevent the desktop user from launching them, even when all
[hashes match](ROUTING_RESEARCH.md#x64-media-203).

`Discord-90s.cmd` is a separate diagnostic. It stops system routing
after 90 seconds, even if Discord is still running. In an older kit
with only this check, new stickers may fail after the timer expires.
The local proxy stays open until Discord exits. Do not run both modes.
See [how to distinguish the two checks](#verify-both-discord-media-hosts-in-a-single-windows-trial).

From the extracted System Preview directory, run
`./slipstream-windows-system.exe --check-discord-media`. It requests one
public animation. No login, administrator access or route changes are
needed. Use this same command on each network being compared.

For a separate browser check on Windows, run the following from
`crates/slipstream-windows-adapter` with Edge or Chrome installed.

```powershell
cargo test --locked --features browser-preview --bin slipstream-windows-preview -- --ignored --exact relay::tests::public_discord_stickers --nocapture
```

The test starts a clean temporary profile through Browser Preview. It
expects twelve 160 × 160 public images in one page load, without login
or a protocol override. Check the decoded, failed and pending counts.
Compare [the physical PC results](ROUTING_RESEARCH.md#x64-media-browser)
before relying on individual downloads to predict gallery behavior.

If a transfer fails after connecting, compare `TCP last_data` and
`TCP reader_end` in the [failure report](ROUTING_RESEARCH.md#x64-receive-counters).
Unchanged `bytes_in`, zero `queued`, an open receive window and equal
`read` and `forwarded` counts mean no further data reached the reader
between samples. Check for unread or undelivered bytes before attributing
a stall to the upstream connection. A Windows error or short information
buffer means that measurement is unavailable. TCP counts include TLS
overhead, so compare only the HTTP body count to 471,047. A local read
deadline and a timeout returned by the socket are reported separately.
Read `socket_end` alongside the TLS error. An orderly close gives
`eof`. A failed read gives its error kind and, when available, the
numeric Winsock `os_code`. With `unobserved` the reader finished without
seeing either. For example, a [local deadline](ROUTING_RESEARCH.md#x64-media-receive)
can cancel a pending read and leave the TLS client reporting
`UnexpectedEof` without any upstream close.

For a browser gallery, count both failed and pending images. A busy
HTTP/2 connection can carry several thumbnails. A single upstream reset
can fail most of the gallery even if the browser opened several sockets.
Closing a stalled connection does not guarantee a retry. The [x64 checks](ROUTING_RESEARCH.md#x64-media-lifetime)
also reproduced an incomplete animation with zero outstanding sends.

To include the Windows TCP stack and Wintun, use the native System Preview
build in an elevated PowerShell window. Run
`./slipstream-windows-system.exe --trial-discord-media` on its own. This
temporarily routes one CDN address for up to 26 seconds and can interrupt
other traffic to that address. The shared driver may remain installed.
Keep zapret and other packet tools inactive. Verify their state before
and after. See the [x64 trial](ROUTING_RESEARCH.md#x64-wintun-media).

Expect adapter removal and route restoration, two local Discord TCP
connections, zero Geph connections and two verified hashes. A busy peer
or a route change invalidates the run. A short animation with an upstream
record timeout means the relay was still waiting for bytes from the server.
Check the full animation even if the avatar or the first frame renders.

If Windows curl succeeds while the relay stalls, run
`./slipstream-windows-system.exe --compare-discord-media`. Both downloads
use Rustls, HTTP/1.1 and the same validated IPv4 address on the same
uplink. This isolates the relay as a whole, including its timeouts. It
does not identify the individual setting responsible. A complete control
alone never passes the check. Neither request uses Discord credentials.

To compare Windows curl with the local relay, run the following from the
repository in PowerShell. Supply the extracted directory and the expected
SHA-256 of the **executable** from the build record. The ZIP hash differs.

```powershell
./scripts/windows-preview/system-smoke.ps1 -Directory $folder -ExpectedSha256 $exeHash -DiscordComparison
```

This mode runs once without `-Trial`. It reads the state of the `zapret`
service before and after the two downloads and prints a recognised profile
label when available. It never starts or stops the service. An unknown
label gives no evidence about the profile in use. Both clients must verify
the entire file by SHA-256, and the reported service state must stay stable.
If another service is running, its effect may reach both clients. Run a
separate check with Slipstream alone to establish independent success.

For one attempt through the packaged relay on the affected PC, use the
same directory and executable hash with this switch alone.

```powershell
./scripts/windows-preview/system-smoke.ps1 -Directory $folder -ExpectedSha256 $exeHash -DiscordStandalone
```

Before and after the request the script checks the `zapret` service,
both driver names (`WinDivert` and `WinDivert14`) and both process names
(`winws.exe` and `winws2.exe`). The service and drivers must be stopped
or absent, with no worker running. A failed query or a change
between samples makes the result inconclusive. The script leaves them
untouched. It skips the direct comparison and requires a native build,
Geph off and one complete, hash-verified sticker through the local relay.
These two samples cannot rule out activity between them. Test Discord
Desktop separately to verify that its own requests take the same path.

| Result | What to check next |
|---|---|
| No `Preflight passed` line | Check the unpacked files and the Windows IPv4 route table before investigating the CDN. |
| `Incomplete Discord sticker` | Compare the byte count on the other connection. A partial HTTP 200 can still render the first frame. |
| `upstream read timed out inside a TLS record` | The relay was waiting for more data from the network. Test the same executable on another connection before changing the timeout. |
| `upstream closed inside a TLS record` | The upstream socket reached EOF mid-record. This is distinct from a timeout. Record the byte count and whether the same file completes elsewhere. |
| Verified SHA-256 on all 471,047 bytes | Check the desktop picker during the system trial. The local relay test does not exercise Wintun or the signed-in client. |

For an independent x64 control, manually select `discord_media_only` on
the [Windows workflow](../.github/workflows/windows-packet-adapter-qualification.yml)
at the branch being tested. This rebuilds from source and compares a
direct Schannel GET with the packaged Rustls check. They use different
TLS clients. A passing result elsewhere cannot establish success on
the affected network. The regular Wintun job does not run in this mode.

<a id="windows-paired-gallery"></a>
### Verify both Discord media hosts in a single Windows trial

This is an internal x64 check. It needs an elevated PowerShell window
and the matching media-engine bundle. It temporarily routes each current
IPv4 answer for both sites for up to 26 seconds. Run on an idle test
machine. Leave existing system DNS and proxy settings alone. Do not run
alongside zapret, other packet tools or a signed-in client using these
addresses. See the [physical PC checks](ROUTING_RESEARCH.md#x64-preview-handoff).

From `crates/slipstream-windows-adapter`, build Browser Preview.

```powershell
cargo build --release --locked --features browser-preview --bin slipstream-windows-preview
```

Record the SHA-256 of `target/release/slipstream-windows-preview.exe`
on the build host. For a reproducible private directory, pass
`--preview-exe <path> --preview-sha256 <hash>` to
`scripts/windows-preview/prepare_media_engine.py` with the same system
executable, pinned driver archives and a new output directory. The
optional file must be the x64 GUI client. The default bundle stays
unchanged. Keep this internal check separate from both installers.
The script launches it with `--check-discord-gallery` and captures one
summary through a pipe. It rejects test binaries, additional output and
any mismatch between local and system media counts. Set `$expected` to the recorded hash and
`$repo` to the matching repository root. From the extracted bundle run

```powershell
& "$repo/scripts/windows-preview/test_adaptive_edge.ps1" -BothSites -PreviewGallery -ExpectedPreviewSha256 $expected
```

The test uses one clean browser profile with ordinary address resolution.
It requires 29 images, both file hashes and 25 decoded frames per animation.
Add `-RepeatPreview` for two fresh profiles in one adapter window with a
six-second idle interval after the first succeeds. Require both proofs and
at least 942,094 encrypted reply bytes per site in that mode.
Compare the sum of browser connection counts and the owner's count. They must match with zero
Geph connections and zero relay errors. Confirm the adapter is gone and the
original routes were restored. For a separate native control use
`-BothSites -WindowsGallery` alone. It verifies 17 public files through
Windows curl. Neither check covers the installed Discord client.

For a longer check with Browser Preview, use the same verified files.

```powershell
& "$repo/scripts/windows-preview/test_adaptive_edge.ps1" -BothSites -WindowsCurl -DiscordApplication -DiscordSession -PreviewGallery -ExpectedPreviewSha256 $expected
```

Require two successful client reports in the same session. The second
starts at least 40 s after readiness and 27 s after the first finished.
Check `Discord session idle checks` for a late connection during startup.
An occupied address can still prevent activation or cause rollback.
A failed startup is not an image failure. Do not close a user's socket.
On a failed client check, `gallery_state` reports how many images had
the expected dimensions and the animation request status for each host.
An XHR load alone does not verify the digest or frames. Missing counts
mean no usable report. Compare [the two late galleries](ROUTING_RESEARCH.md#x64-client-session)
with the gateway counters before attributing a reset to an image.

For a late timeout, compare the host that timed out with
`Discord session renewed N in M ms`. Each line measures a group of
one or two checks. Count the group once, even when both names resolved
to the same IP. The individual selection times can overlap, so adding
them overstates the time spent waiting. The total across groups still
does not tell how long one image waited. Check the [measured
example](ROUTING_RESEARCH.md#x64-renewal-burst).

For a gateway timeout the private trial can also print
`Discord gateway delivered N TCP at_gap`. Compare N with `bytes_in`
and `queued` on that line. Equal counts with an empty queue mean that
the socket had no further readable bytes at sampling time. They do
not identify the cause. A positive queue may include a late arrival.
Treat `wsa_` or `info_error` as missing evidence for that counter.
A reset, a normal close and an idle socket between records produce
no sample.

For `Discord gateway reset after`, compare `reply_ms` with `progress_ms`.
Both measure the same socket at the largest reset. The first counts from
the last chunk passed to the local client pipe. A shorter second interval
means the relay wrote to the server again after that chunk. Neither
counter confirms delivery to the application at the other end.
If `accepted prefix` appears, the last upload block was interrupted.
Its number counts only bytes accepted in that block.

`TCP quiet` reports one snapshot before a reset, taken during the last
pause at a complete record boundary. Compare `unacked`, `retrans_bytes`
and `tcp_timeouts` with the local receive queue `queued`. Retransmissions
and timeouts are cumulative. A zero at one instant cannot rule out
later loss. An absent line means there is no matching observation.
The client was still sending or able to send at sample time. A later
FIN can leave the last observation in a report with `client_done=true`.

If the desktop reaches READY but stickers or pack icons are missing,
use the [opt-in client](DECISIONS.md#windows-discord-media-client).
Prepare the private x64 kit with `--discord-desktop-launcher`,
`--discord-client`, `--discord-foreground`, `--preview-exe` and its
independent `--preview-sha256`. Follow the [paired launch steps](#windows-opens-discord-but-fails-to-load-stickers)
using `Discord-Desktop.cmd` and `Open-Discord.cmd`.
Only that launch receives the two-host rule. Keep both windows open.
Check a channel attachment, reopen the channel and switch to a new pack.
Look for progress from placeholders to rendered and moving stickers.
At the end quit Discord from the tray, wait for cleanup and reopen it
normally. Closing the window alone can leave Discord and its relay alive.

A small reply from one origin, even with megabytes from the other, can
fail the per-host check (471,047 bytes each). A clean later idle check
does not change an earlier failure. To isolate rendering with public
assets, use `-ScopedGallery` with `-BothSites -PreviewGallery -RepeatPreview`
and `-ExpectedPreviewSha256` outside a Discord session. Record both hosts'
system handoffs separately from the real client's results.

To reproduce the [after-idle check](ROUTING_RESEARCH.md#x64-media-203),
keep the paired client open. Wait at least 100 seconds after
`Discord attached`, including 30 seconds without opening new media.
From the same directory in a separate PowerShell window run
`.\slipstream-windows-preview.exe --check-discord-scoped-gallery`.
Record the exit code and `paired_gallery` result. The public gallery
has its own fresh browser profile. Its traffic contributes to the
system totals. Skip this step when measuring desktop bytes alone.

Read the [scoped gallery results](ROUTING_RESEARCH.md#desktop-235-routes)
separately from Windows route coverage. `system_media` counts exact
handoffs. A zero count is possible even with every address on Wintun.
`gallery_state` reports a failed browser proof. In builds after 235,
`gallery_render verified=true` on a failed check means both animations
passed but a host lacked a handoff. Check `cdn_handoff` and
`mirror_handoff`. The paired check still fails in that case. Neither
counter measures what appeared in the user's Discord window.

For the original session check, prepare the private x64 directory with
`--discord-launcher`. Quit Discord from the tray and close other trials
before starting `Discord-90s.cmd` as administrator. Wait for the system
process to print `Open Discord now`. Start Discord and open a channel with
images and animated stickers, switch away, then open it again.
Keep the window open until adapter cleanup finishes. No second
terminal or public gallery client is required. The session can touch
other apps connecting to the same addresses. It never starts Discord,
signs in or reads chat content.

If `busy at the last check` appears, the trial installed no routes.
One of the selected addresses still had an active TCP entry at the
last sample. This can include a closing probe. Let connections drain
before trying again. Do not terminate unrelated applications.

A missing origin or insufficient traffic can fail the automated check
even if cached images were visible. Conversely, counters cannot verify
a rendered sticker. Record the visible result separately and always
check cleanup. The launcher preserves the system process exit code.

If Discord stays at “Update failed — retrying”, compare the client's
manifest timestamps with `Discord updater opens` and `delivery` in the
private session. The updater can share all login addresses. An IP
alone cannot identify a request. A reply can advance startup while
the gateway still fails before READY. Check the desktop session that
owns Discord when using SSH. A lock screen in another session does
not establish whether the Discord desktop is locked.

In the private Windows session, `Discord gateway ack stalls` counts
locally ended startup connections with two matching measurements of
an outstanding upload. The two following numbers describe the last
such connection. These failures also count toward `other` timeouts.
Do not add them to the relay error total again or label them remote
resets. A zero here does not prove the client was ready.

When a session expires with an open gateway, `at cancellation` describes
the largest cancelled reply, keeping the first in a tie. Compare
`reply_ms` since the last completed downstream block with `progress_ms`
since the last transfer in either direction. A shorter second interval
means the client sent more data. `delivering=true` indicates a pending
delivery, and `accepted_prefix` counts only the accepted part of an
unfinished upload block. No timing line appears without a delivered
reply. A cancellation alone never changes the next connection.
See [the x64 shutdown example](ROUTING_RESEARCH.md#x64-discord-140).

A short public gateway response and successful image checks together
still cannot establish readiness of the desktop client.
`client_done=true` means client input had already ended. Always check
`Discord ordinary connections` before pairing a reset with a timestamp
from the installed client. The public control opens a gateway socket too.

For local desktop status, run the following from the repository root
on Windows. Replace the two example bounds with the observed adapter
interval on that PC. Both seconds are included. Keep the log on the PC.
Use only the filter output in a report. A recently written renderer
log can still include [events from other dates](ROUTING_RESEARCH.md#x64-gateway-dates).

```powershell
Get-ChildItem -Path "$env:APPDATA\discord\logs\*renderer*.log" -File |
    Sort-Object LastWriteTime |
    ForEach-Object { Get-Content -LiteralPath $_.FullName } |
    .\scripts\windows-preview\select_discord_gateway.ps1 -FromLocal '2026-12-16 06:26:11' -ThroughLocal '2026-12-16 06:27:51'
```

Preserve line order within each file. Sorting the result as text puts
`CLOSED` before `READY` even when the client logged them in the opposite
order during the same second. Overlapping log files cannot establish
the order of events across connections.

For a startup measurement, choose **one** renderer log covering the
entire launch. Set the interval from the paired preview process start
through the last observation on the same PC. Use the same bounds for
both commands and keep the raw log local.

The filter reads the timestamp, an optional log level, then
`[GatewaySocket]` and the event. A quoted event from another component
or a previous state in a debug message does not count. If the renderer
format changes, check the prefix locally before interpreting missing
events as a network failure.

```powershell
$interval = @{ FromLocal = '2026-12-19 23:59:55'; ThroughLocal = '2026-12-20 00:01:07' }
Get-Content -LiteralPath "$env:APPDATA\discord\logs\renderer_js.log" -ErrorAction Stop |
    .\scripts\windows-preview\select_discord_gateway.ps1 @interval |
    .\scripts\windows-preview\measure_discord_startup.ps1 @interval
```

`SingleConnect` means one observed connection before the first
`READY` or `RESUMED` with no earlier close. `Recovered` means a close
preceded a successful connection. For an uninterrupted observation,
check that `ClosesAfterReadiness`, `ConnectsAfterReadiness` and
`AdditionalReadinessEvents` are all zero. The last field counts later
`READY` and `RESUMED` events. A reconnect may lack a matching `CLOSED`
line. Several events can describe the same reconnect, so keep the counts
separate.
`NoReadinessObserved`, `MissingConnect` and `MultipleConnects` cannot
confirm first-try success. Compare runs only after checking the build,
session tag, adapter and absence of external clients.

`Timing` divides the seconds up to the first `READY` or `RESUMED` into
four intervals. Add them to check `SecondsToReadiness`.

| Field | Interval in the local log |
|---|---|
| `ToFirstConnectSeconds` | Preview process start to first CONNECTED |
| `ClosedConnectionsSeconds` | Sum of CONNECTED to CLOSED for attempts that ended before readiness |
| `BetweenAttemptsSeconds` | Sum of CLOSED to next CONNECTED, including work to reconnect |
| `FinalConnectionSeconds` | Last CONNECTED to first READY or RESUMED |

The timestamps have one-second resolution. Zero means both events fell
in the same logged second. If readiness is missing or CONNECTED and CLOSED
do not alternate from the first connection through readiness, `Timing`
is null. The log cannot say which endpoint closed a connection.

A session can now stop before selection with `a Slipstream adapter is still
listed` even when the IPv4 address is free. The previous disabled link
can remain visible to IP Helper after a clean PowerShell check. Wait for
it to disappear. Never remove an interface by name. See the
[physical checks](ROUTING_RESEARCH.md#windows-udp-rounds).

Read a 90-second session in four parts.

| Check | What it establishes |
|---|---|
| Two `paired_gallery=true` results with local media counts | Both clean browser profiles verified both animations, including after proof renewal. Check the native results separately. |
| `Discord gateway partial record deadlines` or `upstream reset` | A failed gateway transfer still fails the run even when every image arrived. `gateway cancelled` counts relays dropped at shutdown without a terminal result. Their byte totals alone cannot prove a stall. |
| Discord Desktop `CONNECTED` then `READY` or `RESUMED` before `CLOSED` | Check the timestamps against the active adapter interval and the client's local trial connection. Readiness alone says nothing about visible stickers, audio or video. |
| `Adapter removed. Original IPv4 routes verified.` | Windows no longer reports the adapter, address or routes. The IP may disappear before the link. The private Discord session can [observe a disabled link for up to 150 seconds](ROUTING_RESEARCH.md#x64-link-126) after the workers finish. This keeps the instance reserved without forwarding traffic. Other runs still wait at most five seconds. A later clean snapshot alone does not turn a failed check into a pass. |

For animation transfers use `-BothSites -WindowsCurl` alone. Check Wave
with compression and identity encoding. Both must decode to 173,015 bytes
with the same pinned digest. Two fresh APNGs per host follow. Require six
local connections, no Geph or relay errors and successful route cleanup.
A valid response through curl cannot certify playback in Discord.

To check discovery and media together from the internal x64 bundle, run
`./test_adaptive_edge.ps1 -BothSites -WindowsCurl -DiscordApplication`
in PowerShell. The [combined trial](DECISIONS.md#windows-discord-application-trial)
requires all four address sets to be idle. Check `Discord preflight
checks` for a busy start. Existing connections can drain for up to 32
seconds before any probes. If the wait expires, leave them intact. Require six animation requests,
two public origin checks, the full 17-file gallery and at least eight
media connections after subtracting login and gateway. The root 404
does not qualify a live gateway. Compare the client's READY or RESUMED
time and any close with the adapter lifetime. A zero gateway deadline
count rules out only that particular relay timeout in that run.

For the [private gateway check](DECISIONS.md#windows-gateway-169),
compare `Discord gateway diagnostic handoffs` with the desktop client's
CONNECTED and READY times. A handoff means the first record reached
the relay socket. Check `Discord login path OuterEch` for read resets
and failed writes even after READY. Compare both delivery totals with
an actual image and sticker in the client. In [169](ROUTING_RESEARCH.md#x64-gateway-169)
the gateway stayed open, but one media host had no traffic.

The [desktop check](DECISIONS.md#windows-desktop-174) requires a kit
built with `--discord-desktop-launcher`. Confirm that `Discord-90s.cmd`
calls `--trial-discord-desktop`. If the trial fails, read both the
original exit code and the fresh `--check-discord-idle` result.
`Snapshot: no preview link` describes only that later instant. Check the
original route and address results separately. If the snapshot fails,
keep the output and do not start a second copy.

Read the owner’s `Discord relay checks` summary before the snapshot.
`Wintun cleanup unconfirmed` with `Original IPv4 routes verified` means the
original route and uplink checks passed, while interface cleanup could
not be confirmed. A later clean snapshot does not erase the timeout.
[Windows recorded successful device removal](ROUTING_RESEARCH.md#x64-desktop-180)
even in trials where the down interface outlived the observation window.

For a simultaneous Edge and Windows
curl check use `-BothSites -WindowsCurl -DiscordApplication -DiscordSession -SessionEdge -DiscordDesktop`
with ordinary Windows resolution. To isolate the client, replace
`-SessionEdge` with `-PreviewGallery -ExpectedPreviewSha256 <sha256>`
and supply the matching release Browser Preview executable. The two
checks are mutually exclusive. Neither accepts address pins in desktop
mode. Record both public gallery results separately. Check
`Discord origin handoff bytes`
for positive login and gateway totals. The updater, public catalog
and gallery cannot supply these counts. Check for zero upstream
failures, exactly one gateway handoff and one to eight login handoffs.
A READY event does not establish that media rendered. If a legal
agreement blocks the client, defer the in-chat check to the user.

For the separate 90-second [continuity check](DECISIONS.md#windows-discord-session)
add `-DiscordSession` to the combined command. Expect two more
pairs at least 40 seconds after readiness and positive counts for
both names on the `Discord session fresh proofs` line. Require the
original adapter throughout, at least 12 media connections after
excluding origins, and 2,355,235 encrypted bytes per media site.
Also require a complete public sticker catalog with a Wave entry from
`discord.com` before and after the wait. The first request offers
compression and the second requests identity. Require three ordinary
login-origin connections including discovery. To isolate the same
catalog from Wintun on Windows, use the following from the adapter crate.

```powershell
cargo test --locked --features browser-preview --bin slipstream-windows-preview -- --ignored --exact relay::tests::public_discord_sticker_catalog --nocapture
```

Add `-SessionEdge` to the combined 90-second check for two cold
profiles. Start the second profile at least 27 seconds after the
first finishes so it can trigger fresh measurements. Start with ordinary
resolution. On a failure compare CDN and Mirror separately. The
[Browser Preview control](ROUTING_RESEARCH.md#x64-media-visible-names)
can pass while the same system binary fails in ordinary Edge.

| Gallery output | What it establishes |
|---|---|
| `pending` | The image had a source and no load or error event yet when Edge captured the page. |
| `error` | The image failed. The event alone cannot distinguish transfer from decoding. |
| `wrong-size` | The decoded dimensions did not match this kind of image. |
| `no-source` on the animation | The page had not assigned the local blob. Check the request outcome and length first. |
| `xhr=timeout` | The animation request exceeded 12 seconds. A zero status alone is ambiguous. |

On an animation failure, `peak=body-200-23601` means XHR observed HTTP
200 and at least 23,601 bytes before the request ended. A timeout can
clear the final status and body. `waiting-0-0` means no headers or bytes
were visible to XHR. `unknown` means no usable event was recorded. These
are browser observations only. Compare [the two origins separately](ROUTING_RESEARCH.md#x64-media-same-window).

Require the file digest and all 25 frames even on `xhr=load`. A first
gallery failure stops the second profile and the late downloads. Keep
those results untested. See [the x64 example](ROUTING_RESEARCH.md#x64-edge-image-state).

Use `Discord catalog` to compare HTTP status, curl exit code, transfer
size and decoded file length separately. A compressed transfer can be
smaller than the decoded JSON. A prefix with HTTP 200 cannot pass.
If only part of the file arrived, the following isolated diagnostic uses
one fresh local relay per address, up to five IPv4 answers. It omits the
cold-start check and reports each download, without credentials or Wintun.
A failure means at least one unranked answer did not deliver the catalog.

```powershell
cargo test --locked --features browser-preview --bin slipstream-windows-preview -- --ignored --exact relay::tests::public_discord_catalog_origins --nocapture
```

During the 90 s trial compare `Discord login selection` counts. A checked
set still needs a live preference. Only `changed` counts opens on a
different actual peer. `fallback` counts successful original opens after
a preferred dial failed. A successful repeat measures file delivery only.
Check the desktop client and voice separately.

If a catalog succeeds while other discord.com requests fail, compare
`Discord login path` rows. `Preferred` means the original address
matched the preference. `Changed` and `Fallback` describe the peer
actually reached. `Unranked` had no usable hint. `Preconnected` and
`OuterEch` kept their original sockets or addresses. `partial` counts
only read resets inside a record. Compare `largest` and `complete` on
the same row, never across rows. In the [new report](ROUTING_RESEARCH.md#x64-login-errors-153),
`upload` sums `input_errors` (client input, including an invalid first
record), `write_errors` (upstream writes) and `shutdown_errors` (closing
the upstream writer after a clean client FIN). Older reports with only
`upload` cannot distinguish these cases. Timeouts are counted separately.
These totals cannot tell a catalog request from another request to
the same host. Keep shared-address passthrough failures separate.

For the gateway, compare `Discord gateway partial record deadlines`
with `Discord gateway recovery`. Recovery affects only a later connection
to the same stalled address. A changed count of zero is expected if the
client never retries, picks another address itself or lacks a usable
alternative. A successful new TCP connection does not imply READY.
The initial timeout must still count as a failure for the overall test.

Read `Discord gateway kept` separately from the media TLS counters.
Preconnected and hidden opens cannot change peers. No-stall means no
live eligible gap was recorded. Different-peer means the current
original is not among the stalled peers. No-alternative means only one address was pinned
or all candidates failed. Scope and dns-error indicate a rejected answer or
lookup failure. Superseded means the decision changed during the lookup.
The public control counts as an open. These aggregate counts do not
identify users, requests or individual connections.

In the private 90 s session, `Discord gateway fixed` counts upstream
resets after data, EOF within a record, partial-record deadlines and
confirmed upload stalls on fixed connections. One [acknowledgment
timeout](ROUTING_RESEARCH.md#x64-discord-143) can appear in both
`ack stalls` and `fixed failures`. Do not add them. The upload timeout
does not authorize a different address.
A noninitial write requires an actual new client connection that sent
its first records in a different mode. It does not imply a complete
reply. With a long client backoff, the session can end before that open.
For a reset after response data, compare the largest delivered size
and complete-record bytes in `Discord gateway upstream reset`. The
pair describes the same connection. A difference indicates an incomplete
record. Equal sizes do not prove the application received everything.

If Wintun removal times out, preserve the adapter, route and address
presence flags. The index lookup is diagnostic. A later empty table
does not show which record survived the deadline. Never remove other
adapters or assume a shared driver belongs to this process.
For a delayed row, compare the same LUID in `GetIfTable2` before and
after process exit. [The .NET view](ROUTING_RESEARCH.md#x64-removal-observation)
can already be empty while IP Helper still lists the interface.

When a combined trial reports a server read error, compare the
`Discord upstream read` lines for login, gateway and media. Each row
counts failures before and after the first response byte on the ordinary
TLS relay. Resets are a subset of those failures. Timeouts, failures
writing to the client, unclassified traffic and direct copies after
a measured handshake are separate. Zero counts alone cannot verify
a successful gateway handshake or a complete media response.

If the images pass but the connection totals disagree, keep the run
unqualified. Read `Desktop TLS` alongside `Desktop passthrough` for the
same run. The latter reports only aggregate copy outcomes.

| Result | Interpretation |
|---|---|
| `unknown` | No approved single-record name was available. This includes an incomplete record or a policy mismatch. |
| `other-name` or `outer-ECH` | The visible name did not match a verified site on this address. An outer name cannot identify a hidden site. |
| `empty` | Neither direction transferred data before both sides finished cleanly. |
| `request-only`, `reply-only`, `both` | One or both directions transferred data. These counters do not establish which process opened a socket. |
| `errors`, `unfinished` | The copy failed or had no final result by shutdown. Neither establishes that the connection was empty. |
| `dial`, `no-reply`, `after-reply` | On error, the upstream socket had not opened, had opened without any bytes written back to the client, or had delivered at least one byte. |
| `reset`, `aborted`, `timeout`, `other` | The same errors grouped by I/O kind. These counts do not identify which endpoint caused a failure. |

Do not subtract unknown sockets from the owner total, credit their bytes
to a sticker, or infer the cause from a shared IP. See the
[physical controls](ROUTING_RESEARCH.md#x64-desktop-ownership).

For a second network, dispatch `windows-packet-adapter-qualification`
with only `discord_selector_only` enabled. The disposable x64 runner uses
the internal one-address `--trial-adaptive-media` command. Compare its
reported choice and verified sticker and avatar with the physical PC.
The command neither pins a winner nor uses the browser profile. A green
comparison does not qualify the ordinary system start command.

To compare both sites on a clean Windows x64 network, enable only
`discord_pair_only` on that workflow. It runs the existing paired Windows
curl check from the disposable bundle. Look for both Wave encodings, two
verified APNG pairs, exactly six local Discord connections, zero Geph
connections or relay errors, and verified route cleanup. The step must
finish successfully. A hash printed before cleanup is insufficient.

For Edge, select `pair_client=edge` with the same switch. On the same
runner, first check three avatars, Wave and a full animated sticker in a
temporary Edge profile before starting the adapter. Then require both
galleries in each of two new profiles through the trial, with ordinary
DNS. Both steps must pass. Check the per-site counters and route cleanup
even if the direct fixture fails. For a separate positive control,
`edge-pinned` restricts each test profile to one verified DNS answer per
site. Keep that result separate from ordinary Edge. A gallery may render
through unrelated or unattributed connections even if the owner reports
zero verified CDN bytes. These checks do not exercise installed Discord
or a user's own connection.

### Check Windows voice and video transport locally

From `crates/slipstream-windows-adapter` on Windows, run the opt-in
75-second test when voice fails after a pause or while watching a stream.

```powershell
cargo test --locked --features media-engine --bin slipstream-windows-system -- --ignored --exact stack::tests::voice_resumes_after_silence_during_live_udp_stream --nocapture
```

It uses the production datagram pump and two real loopback sockets,
with a virtual IPv4 client. It checks port continuity, sequence and
payload in both directions across a full minute without voice data.
The video flow must keep receiving throughout. No adapter, microphone,
Discord account or public network traffic is needed by the test.
Record the maximum observed frame gap. A passing result says nothing
about the public path, a voice handshake, audio or decoded video.
The private 90-second media check does not route arbitrary voice peers.

### DNS, partial pages and HTTP403 are different failure stages

| Observed symptom | Decisive evidence | Limit of the conclusion |
|---|---|---|
| Safari cannot find the server | System DNS result for the exact host, timestamp and whether a browser TCP connection exists | A pre-connect DNS error cannot be repaired by a TCP strategy that never ran. |
| Connection stalls despite available addresses | Resolver completion, original destination and first connect attempt | The supplemental system lookup now has a 1.5-second budget in source; qualify the installed build separately. |
| Codex reconnects and reports HTTP403 | Status, Ray ID, timestamp and the actual selected backend for that request | Successful DNS/TLS or a canary does not prove HTTP access; a retry is not evidence of recovery. |
| Page has missing styles/images or a video stops | The failed resource, status, bytes/completeness and route for that request | The main HTML succeeding does not prove that subresources or a long-lived stream work. |

See the October 23 entry in [ROUTING_RESEARCH.md](ROUTING_RESEARCH.md) for the
causal DNS regression and the limits of the current Safari observation. Preserve
external Geph and user-managed network settings while collecting evidence.

### Safari live-site gate stays outside the expected HTTPS document

`readiness_context_invalid` means the observed document failed the HTTPS,
secure-context or exact-host checks. It does not identify a DNS, TLS or routing
failure. A secure context with a different host and a non-HTTPS scheme does not
by itself prove that Safari stayed on `about:blank`.

In readiness run `41593333393/1` for source `80004f469`, Safari exhausted the
20-second window for `xpersonatoy.com`; Chrome opened it in 6.3 seconds and both
browsers opened the other three matrix sites. The control requests returned
HTTP200 followed by curl exit56, so neither control proved a complete response.
The release gate remained inconclusive and the long soak did not run. Preserve
that failure; a later working request does not make the earlier gate pass.

Use the retained `live-sites.json`, `live-site-failure-observations.json` and
Safari startup report together. Successful session creation and cleanup do not
establish successful navigation. The Safari sidecar records the navigation
request stage, bounded observation counters and first/final document snapshots.
A fixed document category distinguishes a blank page, another origin or scheme,
and the expected HTTPS document. Readiness and response-timing flags describe
only that observed document; they do not prove which route or server failed.

A later timeout or invalid response clears the final snapshot rather than leaving
older context looking current. The original observation deadline and success
criteria still apply. No extra navigation or reload is performed, and raw URLs,
titles, page contents and credentials are excluded from the sidecar.

### Incomplete DoH replies and cancelled semantic IPC

HTTP200 alone does not prove a complete DoH reply. The app-owned resolver rejects
a short declared HTTP body and DNS TC-marked answers; its existing provider
fallback and cache policies still apply. This is separate from an incomplete web
page response, a browser's system-DNS error or HTTP403 from the target site.

A cancelled semantic request must close its accepted IPC writer, including when
cancellation occurs during frame reading or dispatch. Cleanup also covers JSON
encoding failure and bounds waiting for close by two seconds. Closing the writer
does not establish that a previously dispatched thread effect was cancelled.
Check the installed source before attributing a user's symptom to these repairs;
see the November1 input/cleanup investigation in
[ROUTING_RESEARCH.md](ROUTING_RESEARCH.md).

### Closing while a browser-probe worker starts

An exception saying a thread cannot be joined before it starts points to the
worker publication/start boundary. Thread publication and start now share the
same lock, with shutdown rechecked after admission. This change does not prove
that an established video or call failure came from that worker.

### Recovery stalls after a cancelled request

Preserve the request phase and the circuit key/generation: resolver wait,
backend admission, first payload and established stream are different boundaries.
A completed HTTP403 is not a missing DNS answer. An available backend also does
not prove that its next request has a free circuit probe.

Source regressions now isolate shared DNS cancellation, shared owned-Geph recovery
cancellation and stale circuit results. In the Geph case, the first caller could
leave before publishing a completed worker's result, or another caller's timeout
could cancel the result shared by every waiter. Recovery now keeps its result
with the worker and isolates each caller's wait. A completed worker returning
true with failed/cancelled surviving callers is the causal regression signature;
a historical reconnect message alone does not establish this cause.

A separate failure can leave new Geph sessions refused after a restart attempt:
an OS error while observing the successor process used to escape before clearing
the restart drain. A synthetic `EMFILE` from successor `lsof` reproduces that
state. The restart executor now releases its own reservation on every failed
exit and retains it only for successful payload handoff. Preserve the actual
exception and drain state; do not infer resource exhaustion from reconnects alone.

Their in-memory checks do not qualify installed behavior, arbitrary sites or an
already established media stream. Confirm the installed source before attributing
a new report to a repaired path. See the November 1 ownership investigation in
[ROUTING_RESEARCH.md](ROUTING_RESEARCH.md).

### Quit reports that root process absence is unconfirmed

`cleanup incomplete: root process census is unknown` means the stop operation
could not trust its process observation. It does not prove that the service is
still running. The tray deliberately keeps the pending stop intent and may not
yet have reached owned-Geph cleanup. Preserve the exact error and installed
source identity; do not use an indiscriminate `killall` or alter external Geph.

The source repair accepts Darwin's legal initial `?` scheduling state without
weakening UID or executable checks. It also records an aggregate census reason
without process arguments and permits one fresh full observation for a transient
ambiguous root basename. Persistent ambiguity, incomplete output and permission
errors still prevent successful Quit. This requires native qualification and
installation before it describes an affected user's running build. See the
October 26 Quit investigation in [ROUTING_RESEARCH.md](ROUTING_RESEARCH.md).

## Routing Model

Use local bypass for DPI/SNI interference:

- Discord
- YouTube web and control hosts
- other hosts listed as local-bypass policy

YouTube media hosts under `googlevideo.com` use `direct_first`: an unmodified
TLS first flight is always attempted before a bounded local desync fallback.
They remain protected from Geph, Smart DNS, app-owned DNS, and generic
unknown-host promotion.

Use Geph only for services that need a foreign exit because the service rejects
Russian IP addresses. Do not route Discord or YouTube through Geph as a fix.

### Slipstream briefly opens Chrome or takes focus while idle

This is a defect in `v0.1.9-preview.22`, not expected background activity. Its
generic pending-navigation admission could launch ordinary Google Chrome for a
background TLS idle. Do not install a browser extension or register with Chrome
Web Store as a workaround. The P0 replacement uses only the bundled pinned
`Contents/Resources/chromium-headless-shell` runtime and must produce no Chrome
window, Dock item, visible or activating LaunchServices event, retained profile,
or focus change. The pinned shell itself uses macOS `NSApplication`, so an exact
owned `BackgroundOnly`/`UIElement` registration may exist only for its bounded
lifetime. Qualification binds that registration to the attested executable
path, SHA-256, process-group root, complete exit, and zero actual frontmost,
show, activation, Dock, or CoreGraphics-window evidence; any other registration
fails closed.
Its fresh owner-private temporary profile must disappear with the single owned
process tree and never touches a user's Safari or Chrome profile.
The legacy transport-idle broker is disabled permanently. Its replacement is
an exact-host pre-routing path that additionally requires signed foreground
Safari/Chrome provenance and recent input. That replacement is implemented in
the `.23` candidate source but is not a claim about the installed `.22`; it
must still pass packaged visibility, live-site, transport, and idle-soak gates
before publication.

The installed `.22` also lacks `LSUIElement`, so setting the Tauri runtime to
`Accessory` can happen after macOS has already classified the process as an
ordinary application. The `.23` source declares `LSUIElement=true` in the
bundle before launch and runs browser observation through a separately signed
non-AppKit helper; `Accessory` remains a second guard rather than the primary
Dock fix.

### macOS says “Slipstream is damaged” during development

Do not assume the dialog names `/Applications/Slipstream.app`. First bind it to
an exact path in unified logging, then verify the installed bundle separately.
On 2026-08-20 an updater rollback unit test executed its temporary
`.ctx-mode/.../apps/Slipstream.app`; the sandbox path contained a symlink loop,
so CoreServicesUIAgent reported `ELOOP` and offered to trash a file that no
longer existed. The installed `.22` was unrelated: its strict deep signature
passed and it had no quarantine attribute.

Unit rollback tests now inject and count a relaunch request without executing a
temporary `.app`; a source regression rejects test-section `spawn_bundle`
calls, and the post-fix full Rust run produced no new Slipstream Gatekeeper or
CoreServicesUIAgent records. If unified logging instead names the real
`/Applications/Slipstream.app`, treat that as an actual packaging/signature
failure: preserve the evidence and do not bypass Gatekeeper or strip quarantine
as a product fix.

### Update preparation stops before the worker starts

Native run39295979689 installed the old candidate and published Prepared, then
both cases exited before activation with worker_pid0 and an absent mailbox.
Cleanup retained the incomplete operation. The native inner exception was not
captured, so that run alone does not establish the precise filesystem cause.

A separate hermetic reproduction exposed a conflict between the old fixed
`/var/run/slipstream-update-requests` path and strict root ancestry validation:
macOS can give `/private/var/run` mode0775. The prepare fixture had replaced the
validator with mkdir and missed this. Both current protocol sides now use the
existing protected `/var/db/dev.slipstream-update/requests` parent. The real
validator still rejects writable or foreign ancestry. Do not change system
folder permissions or remove retained transaction state as a workaround.
The old immutable originating candidate cannot pick up this fix from a new
successor; a corrected originating candidate needs fresh native qualification.
This source repair is not evidence that a published update or rollback works.

### A new-version notification does not appear

Preview `.22` cannot discover `.23`: `.22` reports package version `0.1.9`,
while the honest preview channel starts at `0.1.9-preview.23`. Install the newest
compatible preview from its DMG; preview comparisons use ordinary semver precedence.

Released `.23` and `.24` also have a discovery-size defect. On 2026-10-15 the
public GitHub releases response contained 29 records and 417722 bytes, above the
client's 256 KiB per-page limit. This API response was fetched separately after
the run; client stderr was not captured. The blocker follows from the source and
API bytes, rather than a captured client error. The real public `.23` test opened its tray menu
but never offered `.24`; no installation began, and cleanup passed. This happens
before notification submission, so enabling notifications cannot repair it.
Use the published DMG. The source repair requests 10 records per page instead of
100 while preserving the 256 KiB page limit, 768 KiB total budget, shared
10-second deadline and 300-record ceiling. It still scans through the last page
and selects the highest eligible version. This repair is not in the `.24` binary.

From `.23` onward, Slipstream waits briefly after startup, then checks in the
background and at a long cadence. It does not open a window, activate itself,
or install/restart without the user. The tray item changes to “Install
Slipstream …” when an offer is available; choosing it is the explicit action
that downloads and installs the signed archive. “Check for Updates…” performs
an immediate discovery when there is no cached offer.

If the tray offers a version but no toast was shown, check System Settings →
Notifications → Slipstream. macOS may suppress display when notifications are
disabled or Focus is active. On the first discovered update, a fresh installation
requests only promptless provisional authorization: the notification can appear
quietly in Notification Center without a banner. Slipstream never opens System
Settings or shows the ordinary notification-permission prompt from background
discovery. If permission was denied, the explicit tray offer remains available.

Update alerts use `UNUserNotificationCenter` under the packaged
`dev.slipstream.tray` identity. Slipstream records notification deduplication
only after the bounded native submission succeeds; it never treats the legacy
toast backend's return value as delivery evidence or impersonates Finder. The
exact packaged gate goes further: it requires one capability-bound delivered
request, removes exactly that test request, and proves zero Dock, window,
activation, or frontmost-app change. The private `usernoted` database is only a
version-specific secondary diagnostic and is not delivery authority. The tray
action stays available when native notification delivery is unavailable.

An installation failure leaves or restores the exact previous application and
triggers a fresh channel check. The durable update watchdog keeps a verified
sibling backup until the successor's exact version, process identity, tray,
owned daemon, and advancing heartbeat are acknowledged. Wrong/cross-tag
metadata, an unsafe redirect, oversized or tampered bytes, a signature/key
mismatch, a replayed archive with the wrong internal version, a wrong bundle
identity/executable, or missing `LSUIElement` all fail closed. Do not bypass
these checks by replacing `latest.json` or the signature manually.

In published previews `.34` and `.35`, cancelling the administrator prompt also
discards the cached offer and triggers a full release-list search. A subsequent
GitHub403 can therefore hide an update that was already found. Public run
44490827068 proved successful native Cancel and cleanup, followed by this
discovery failure; a separate anonymous request confirmed exhausted GitHub quota.
The app's original response headers were not captured, so that diagnostic does
not identify the exact cause of its403 by itself. Distinguish this boundary from
failed authorization, a retained transaction requiring Resume, and failed
signature verification. Repeatedly choosing Check can spend more of the shared
anonymous quota; neither a diagnostic response nor successful Cancel proves a
completed update. See RELEASES.md for the exact accepted evidence and open gates.
The unreleased cancellation repair keeps the exact offer only after confirmed
root/local cleanup. This avoids the repeated discovery while preserving all
checks on a later explicit Install; it does not change published `.34`/`.35`.

Unit and MockRuntime mechanics tests do not prove native macOS delivery or a
complete public product transition. Preview `.24` publication follows the existing
mandatory candidate, audit, packaged/native and protected-readiness gates,
including the exact packaged OS-observed notification gate with no activation.
The real public `.23 -> .24` attempt stopped at discovery; download, installation,
relaunch and forced rollback remain unverified. Source review also found that a
released successor can acknowledge an advancing old daemon without checking the
new daemon payload, while asynchronous privileged installation is pending. That
separate defect was identified in source; the public run did not reach it.

The pending-successor repair requires exact bundled-daemon install evidence before
startup can reach an installer. Each ACK observation also checks fresh StatusV2,
matching daemon PID, owned process and an advancing heartbeat under the same
attested identity. Invalid transaction state cannot become ordinary startup.
Restart, uninstall, nested update and automatic daemon repair wait until the
watchdog has committed and its rollback state is gone under the transaction lock.
The rollback launch retains the legacy transaction marker for older clients and
provides a validated, persistent rollback receipt for newer clients, so removing
the active journal cannot turn a valid rollback into an invalid successor.
The restored app keeps its mutation guard until the same watchdog lock is free,
transaction files are removed and the retained receipt proves OldRelaunched with
the exact old app identity. Only then may ordinary daemon installation resume,
once; rollback never sends a successor ACK. This also prevents stale daemon
attestation from starting an installer during rollback cleanup.

This repair refuses an update when the installed daemon does not match; it does
not yet coordinate replacement of both daemon and app. The source tests and
packaged checks must be recorded separately from a genuine public update pair.
Keep preview auto-update and public upgrade/rollback marked unverified; use the
published DMG for manual installation. Do not preinstall a new daemon or replace
released assets to turn a public updater check into a pass.

For a packaged candidate, verify the runtime without starting it:

```bash
test -x /Applications/Slipstream.app/Contents/Resources/chromium-headless-shell/chrome-headless-shell
test "$(/usr/libexec/PlistBuddy -c 'Print :LSUIElement' \
  /Applications/Slipstream.app/Contents/Info.plist)" = true
test -x /Applications/Slipstream.app/Contents/MacOS/slipstream-browser-probe
/usr/bin/codesign --verify --strict \
  /Applications/Slipstream.app/Contents/MacOS/slipstream-browser-probe
python3 -m json.tool \
  /Applications/Slipstream.app/Contents/Resources/chromium-headless-shell/manifest.json
```

### The menu flips to Off and then recovers by itself

First distinguish a stale health snapshot from an absent service. If the daemon
PID and owned listener remain alive while the status timestamp pauses, this is
not `Off`; it is a health-publisher stall. P0 status carries an independent
heartbeat and the menu retains the last confirmed active state as
`Restoring/Updating` until repeated ping plus PID/listener checks prove absence.
Do not restart Geph or reinstall merely because one snapshot is older than the
former 15-second cutoff.

### A page loads but shows a regional or security denial

A complete denial page is not a successful user navigation. Current generic
categories distinguish regional denial, edge-access denial, challenge/auth and
usable content. Edge denial alone never learns a route: a fresh owned-Geph
connection must independently return a complete non-denial response for the
same exact host. Ordinary login pages, CAPTCHA, HTTP 403/429, truncated bodies,
or the same denial on both routes remain non-actionable.

### Historical `.22`: a clean Chrome profile stays at `about:blank`

This section explains an archival preview failure; it is not a current setup
instruction. The P0 architecture does not require or distribute a companion
extension, so do not install one or enable Developer Mode to apply this old
diagnosis.

When reproducing that archival build, the first check was whether its exact
Slipstream companion was installed and enabled in the affected branded-Chrome
profile. The user native-host manifest proves only
that an already installed extension with the allowed origin may start the
host; it does not install the extension. The protected qualification uses a
fresh profile with the reviewed source loaded as an unpacked extension, so its
success does not prove Chrome Web Store delivery to an ordinary clean profile.

Transaction `271C43D9-4906-4AF3-88E8-C2EF146A33ED` exposed this boundary: the
packaged daemon was active and the native-host manifest was present, but the
clean browser profile had no companion, emitted no semantic/recovery event,
and remained pending for 75 seconds. Exact rollback restored the previous
application and all network/runtime invariants. Do not compensate by weakening
the navigation signal, closing a quiet relay from byte count alone, or routing
the host through Geph without the normal independent evidence. That historical
qualification required the reviewed extension ID
`cecdingohhpfggapnlbghppcegbaciam` to be installed and enabled in that actual
profile.

### YouTube page loads but video playback fails

Check the effective packaged policy without starting or installing the daemon:

```bash
/Applications/Slipstream.app/Contents/Resources/slipstreamd/slipstreamd \
  --classify-host rr1---sn-test.googlevideo.com
/Applications/Slipstream.app/Contents/Resources/slipstreamd/slipstreamd \
  --classify-host www.youtube.com
```

The media host must report `direct_first/direct_first`; the web host must report
`local_bypass/fake_only`. Either host reporting `geo_exit/geph`, or a media host
reporting direct-only or fake-only routing, means the packaged daemon is stale
or misqualified. Do not compensate by enabling Geph for YouTube.

A successful YouTube HTML request does not prove media delivery. The controlled
2026-08-03 transaction reached the real Googlevideo host and selected an actual
media format, then all ten `yt-dlp` retries ended with
`UNEXPECTED_EOF_WHILE_READING`. The affected build had already counted the
initial TLS payload as local-route success and did not evaluate the later
server-first close because Googlevideo is `direct_first`, not literal
`local_bypass`.

Current protected-local recovery keeps valid TLS framing through the relay. A
single orderly short or medium close is provisional; one reset or incomplete
TLS record, or two matching closes for the same host, strategy, and close kind
within five minutes, demotes only that local strategy and starts an exact-host
local re-sweep. Medium means a complete-record server-first close between
`32 KiB` and `512 KiB`; it never combines with short-close evidence. If `plain`
failed for Googlevideo, the next request starts with a local desync strategy for
one minute and then rechecks direct. If that active fallback produces one
matching medium close, it is demoted immediately so a client retry can continue
through the local ladder. A provisional medium close is not enough to demote a
strategy, but it also is not recorded as local-health success. This path has no
Geph action.

The private daemon log records an armed observation as
`protected-local recovery armed` with host, service, strategy, close kind,
bytes, and duration. Repeated failures without that event indicate that the
installed daemon predates this correction or that the close is outside the
bounded signal and needs a fresh log-backed investigation.

## Basic Checks

Daemon status:

```bash
/usr/local/slipstream/slipstreamd --status
```

The command accepts both legacy StatusV1 (`ts`) and privacy-bounded StatusV2
(`daemon.updated_at`). A fresh V2 snapshot must not be reported as `off`:
the tray recovery path relies on this check before touching Slipstream's private
PF anchor.

After install or upgrade, the tray gives the daemon a short startup grace before
watchdog recovery. A missing or stale snapshot does not authorize a restart
while the daemon's owned loopback listener is still reachable. If both status
and listener remain unavailable, repair waits for a bounded fresh-status window;
failure may clear only Slipstream's owned network state and must not write a
durable disabled override.

The watchdog runs only when launchd reports the Slipstream label explicitly
enabled. A missing or disabled label is not repaired at startup. `Restart Proxy`
is the explicit action that may reinstall or re-enable it.

### A reviewed Geph route stalls while the direct site works

A live owned SOCKS listener proves only that the local Geph process accepted a
stream. It does not prove that the selected exit has delivered the target
server's TLS response. The 2026-08-10 workstation transaction reached active
StatusV2 and passed the shared Geph canaries, but a later Steam Store session
still stalled before its first target byte; the same origin returned more than
one MiB directly after exact rollback.

Runtime geo-exit handoff therefore keeps the buffered client first flight until
one target byte arrives through that exact Geph stream. SOCKS setup and the
first target read share one four-second deadline. Timeout, EOF, or reset before
payload closes only that stream, cools only the owned geo backend, logs the
reason, and tries the frozen original system destination on the same request.
Once a target byte has reached the client, replay is forbidden and normal relay
recovery applies. This fallback never changes the route policy, DNS, PF,
proxy/PAC/VPN, or external Geph and cannot send Discord, YouTube, or
Googlevideo through Geph.

### An unknown site fails while unrelated pages are also noisy

The network-wide unknown-host guard prevents a burst of unrelated failures from
teaching Slipstream that many sites need a foreign exit. An older build also
used that guard to discard a complete proof for the exact request already in
progress. In the reproduced case, Modrinth closed before TLS payload through
the system route, app-owned DNS, and multiple local strategies while the exact
owned Geph listener independently returned a complete HTTP `200`; the daemon
never attempted it and logged no host outcome.

Current behavior keeps the guard for every learned or persisted route but may
spend the complete exact-host zero-payload proof once on the current replay-safe
request. Its authorization and any older candidate are marked spent before the
owned-Geph attempt, while the observations remain until normal expiry so the
global guard stays active. Every mandatory stage must fail again before another
one-shot is possible. A successful first-payload gate serves that request only
and logs `used one-shot owned Geph`; it does not schedule background
confirmation. Any candidate, post-drain retry, or active confirmation created
before the wider noise appeared is invalidated immediately and cannot wake up
after the noise window expires. A candidate-backed request spends the same
exact proof before waiting for Geph, so noise that appears during its dial or
first-payload read cannot make that proof reusable by another request. If the
owned backend is briefly recovering, the spent proof still authorizes only
that current request; loss of learning authority does not strand it.
Regional-denial and incomplete-response workers also recheck revoked authority
immediately before persistence, including workers still performing their plain
precursor probe when noise appears. Eligibility, confirmation-token reservation,
noise evidence, and route persistence share the same lock, so an observation
cannot appear between authorization and reservation or between the final check
and the write.
Persistent learning starts again only from a
fresh complete proof on a quiet network. A failed one-shot attempt is not
reusable. This path remains unavailable to static routes, Discord, YouTube,
Googlevideo, external Geph, and external network settings.

The first one-shot may still finish its local proof near the browser's own TLS
deadline. When owned Geph then returns real server payload but the downstream
client has already closed, current builds retain one exact-host successor for
30 seconds. The next request consumes it before any network wait and tries the
same ownership-verified Geph backend before repeating system, app-owned DNS,
and local-strategy checks. A missing first payload falls back to the normal
sequence with no token left. A consumed successor cannot create another one,
and it never learns or persists a route. A log line containing
`retained one bounded successor` followed by `successor` on the next request is
the expected recovery; repeated full local ladders without those events need a
fresh timing investigation.

### A site partially loads or owned Geph returns `local_rate_limited`

An HTTP/2 page may return status `200` and tens of kilobytes before its stream
ends without `END_STREAM`. Rechecking that host with HTTP/1.1 is not equivalent:
the origin or network can complete one protocol and truncate the other. Current
completion recovery therefore advertises `h2` plus `http/1.1` and validates the
protocol actually negotiated. HTTP/2 is incomplete only after successful
response headers and body bytes followed by reset, EOF, or deadline before
`END_STREAM`; a local byte cap is unknown, not failure.

HTTP/2 framing errors are also unknown and cannot authorize a route. A
`GOAWAY(NO_ERROR)` whose `last_stream_id` still includes the active probe stream
is a normal connection drain: Slipstream keeps reading that stream until
`END_STREAM`, a real transport interruption, or the existing deadline. A
`GOAWAY` with an error code or one that excludes the stream is unknown rather
than evidence of truncation. Once an eligible graceful drain begins, any new
`PUSH_PROMISE` is a protocol error; only streams that were already eligible may
finish. A later GOAWAY may retain or lower the accepted `last_stream_id`, but
cannot increase it.

One narrow partial-frame case is not a framing error. After valid response
headers and earlier identity body bytes, the peer may send a valid DATA header
for the active stream and then stop before that declared DATA payload is
complete. Slipstream treats this as an interrupted response only when the frame
header, negotiated size, stream identity, available payload prefix, and padding
are all valid and its declared data length does not exceed any `Content-Length`.
The complete nine-byte header is sufficient for a nonempty unpadded DATA frame;
a padded frame also requires its padding-length byte. A partial DATA frame
without earlier body bytes, or any partial header, control, wrong-stream,
oversized, malformed, or length-exceeding frame remains unknown.

The live relay's partial TLS-record watchdog expires before its longer
payload-idle observer. For an exact unknown `system/plain` connection, that
watchdog therefore preserves the exact public-IP candidate. It does not probe,
select Geph, or learn from encrypted bytes until the independent system,
app-owned DNS, and multiple local-strategy evidence ladder is complete. The
route can change only after that ladder, a direct certificate-validating probe
that independently proves incomplete, and a complete usable response through
the currently verified owned-Geph listener.

If the body reaches the probe's local byte cap without `END_STREAM`, it is
capped and unknown rather than proven incomplete. A response exactly at the cap
is accepted only when HTTP/2 also proves stream completion.

The independent owned-Geph proof must complete the same negotiated protocol.
It remains bounded to two MiB and 20 seconds because an origin may ignore a
range request and return a roughly one-MiB document. `429 local_rate_limited`,
compressed or incomplete data, regional-denial content, an unowned listener,
and protected/static routes cannot authorize an exact-host overlay. This is a
generic transport contract, not a rule for the hostname that exposed it.

A partial page can return HTTP `200` and still end with curl error `18`, a
blank browser document, or missing assets after tens or hundreds of KiB. A
successful status line, TLS handshake, or first payload is therefore not a
complete-response check. One bounded system/plain server-first close remains
ambiguous and inert. A second matching close, including a short compressed
response or an ambiguous response between 32 KiB and 512 KiB, may run one
bounded HTTP-framing probe against the first public system-selected IP. It no
longer waits for the same user-visible failure to repeat through app-owned DNS and
two local strategies. app-owned DNS remains the next local fallback, while opaque
byte count and repetition cannot select Geph or learn a route. A visible
network-wide unknown-host failure blocks this early probe. A complete response
ends the incident. Only a strictly proven local body shortfall
followed by the existing complete owned-Geph proof can learn a temporary
exact-host route.

A live owned Geph process and listener do not guarantee a usable exit session.
Workstation A/B evidence on 2026-07-30 and 2026-08-01 received partial direct
responses, then HTTP `429` with body `local_rate_limited` through the verified
owned `:9954` listener. One incident recovered after the first exact
`dev.slipstream.geph` PID replacement; the later incident required a second
replacement before the same request returned a complete HTTP `200` response.

The 2026-08-02 controlled transaction found a second form of the same problem:
a generic unknown host completed the local evidence ladder, the one-shot Geph
stream delivered encrypted payload, and Slipstream learned the route before an
independent HTTP check. The next request then received persistent HTTP `429`
with `local_rate_limited`. Encrypted TLS payload therefore no longer authorizes
a learned route. Generic learning requires two consecutive complete, usable
HTTP responses on independent owned SOCKS sessions; unsuccessful, incomplete,
or over-deadline responses cannot clear backend hold or create the route.

Current recovery drains active owned sessions once, verifies the listener and
LaunchAgent ownership before every replacement, and requires a changed live
PID. It may perform at most two replacements, repeating the same two-response
proof after each and stopping immediately on stable success. The exact host is
learned only after that proof. A new recovery incident is globally rate-limited
for ten minutes.

Listener and control-port liveness are not payload readiness. Transaction
`7D29A3E8-1B4C-4E51-A2D8-8A2E6A5164C7` observed a new exact owned listener
before Geph had completed authentication and opened a usable exit session. An
immediate semantic retry therefore failed without opening the target tunnel and
spent both replacements. After each replacement, current recovery pins the
successor PID and waits in the background for one existing portfolio HTTPS
canary to meet its payload threshold through that same PID. Only then does it
retry the target's independent semantic probe. This wait is bounded to twenty
seconds by one absolute deadline across SOCKS, TLS, request, and response
operations; PID drift, ownership conflict, listener loss, shutdown, or no payload
remains fail-closed and cannot learn a route. The target response itself and
the final route write are checked against the same pinned PID, so a KeepAlive
replacement during the target probe also fails closed.

A `launchctl kickstart -k` timeout is not evidence that the mutating command did
nothing. The 2026-08-03 workstation transaction observed the exact owned
LaunchAgent replace its listener PID after the shared five-second command bound
had already expired. Recovery therefore treats this result as indeterminate,
keeps the backend drain active, and waits only for a different listener that
passes the complete exact-ownership and readiness checks. If no such successor
appears within the bounded window, or an unknown listener appears, recovery
fails closed and does not issue a duplicate kickstart.

For a long-lived one-shot relay, the independent proof starts after its first
payload rather than after connection close. If that worker fails while the
relay prevents session drain, Slipstream retains one post-drain retry and
consumes it after the active session finishes; no unbounded retry chain is
created.

Do not work around this symptom by adding the hostname to static policy,
restarting an external Geph process, or changing system DNS, proxy, PAC, VPN, or
PF state. Discord, YouTube, and Googlevideo remain excluded from Geph.

### Steam activity is followed by broad failures and an administrator prompt

The 2026-07-26 workstation incident began with a working root daemon carrying
large Steam flows. Status publication then fell behind while the process and
listener were still alive. The tray treated three missing two-second polls as a
dead daemon, opened a privileged repair prompt, ran `kickstart -k`, waited only
three seconds, then executed `launchctl disable` and `bootout`. The daemon's
normal shutdown cleared `com.apple/slipstream`; Discord local bypass and every
other transparent route disappeared together. Slipstream's owned Geph
LaunchAgent remained alive because this was watchdog recovery, not uninstall.

The decisive launchd sequence was:

```text
osascript -> authtrampoline -> launchctl kickstart
launchctl disable system/dev.slipstream.tproxy
launchctl bootout system /Library/LaunchDaemons/dev.slipstream.tproxy.plist
```

This sequence occurred before the diagnostic log-copy prompt. Reading or copying
the root log did not disable the daemon.

Current behavior treats the listener as independent liveness evidence, bounds
every daemon system command, and strips inherited `Malloc*` debugging variables
from child commands. Automatic watchdog cleanup no longer writes
`launchctl disable`. If the same symptom returns, preserve the launchd and root
log timestamps before using `Restart Proxy`; do not infer that Steam, DNS, or
the log viewer directly disabled routing.

During exact-artifact installation on the same workstation, unprivileged
`lsof` omitted the live root-owned TCP/1080 listener while `netstat` reported
`slipstreamd:<pid>` and the socket was reachable. The tray now uses `netstat`
only as a PID fallback, then requires that PID's exact installed command to run
as root; a mapped executable returned by `lsof` must still match. Unknown or
user-owned listeners are never accepted or terminated.

### Install validator reports `Permission denied` for `slipstreamd`

The installed frozen daemon and its directory are root-only (`0700`). An
unprivileged tray or temporary coordinator must never open
`/usr/local/slipstream/slipstreamd` to compare its bytes. The 2026-07-28
workstation transaction did that after an otherwise healthy install, received
`Permission denied`, and correctly rolled back.

PR #245 CI run `30349298867` also proved that mode `0700` is too restrictive:
both installed lifecycle jobs kept the daemon safely dormant because the old
console-user baseline child tried to execute the installed runtime. Run
`30350707555` then proved that execute-only `0711` is still insufficient:
PyInstaller reads its own executable while starting. No workstation was
mutated in either run. The corrected boundary keeps the installed runtime
root-only and runs bounded console-user DNS and HTTPS qualification through
fixed `/usr/bin/dscacheutil` and `/usr/bin/curl` children instead. The curl
child ignores user configuration and proxy environment and must return a
verified HTTP status plus header bytes.

The privileged installer now hashes the source before mutation, verifies the
installed regular file after launch, and requires exact owner, mode, launchd
PID, exclusive listener, fresh StatusV2 state, and matching private-PF state.
Only then may it atomically publish
`/Library/Application Support/dev.slipstream.tray/install-attestation.json`.
That persistent root-owned record survives reboot. A sibling root-only hard-link
witness retains the installed daemon inode without exposing its bytes; deleting
or replacing the installed path reduces or changes that identity and invalidates
the record even though the tray cannot traverse the `0700` install directory.
The tray accepts the bounded record only when its source and installed SHA-256
equal the current bundled daemon and the witness still has the exact attested
device/inode with at least two links. Missing, oversized, symlinked, stale, or
mismatched evidence requests a normal privileged reinstall. Any publication
failure executes the same exact rollback and removes the evidence, witness, and
temporary artifacts.

### Install rolls back with `status missing`

The 2026-07-20 controlled workstation validation found a startup ordering bug.
The exact packaged daemon started its owned listener and reached the standalone
Telegram-proxy check, then blocked in the first synchronous system-DNS lookup
for the neutral HTTPS baseline. Because StatusV2 was published only after that
qualification, the installer timed out with `status missing` and invoked its
normal rollback. The rollback removed the launchd job, installed runtime,
listener, status, PF token, loopback lease, and private-anchor state without
changing the user's DNS or proxy settings.

Current required behavior is different: publish a probe-free `dormant` snapshot
as soon as the listener is owned, resolve each baseline target in a separate
killable console-user child with a short timeout, continue to later targets,
and enforce one total preflight deadline. Regular status publication uses only
cached DNS diagnostics; their background refresh is bounded separately. A
timeout must leave PF absent and may only schedule a later qualification
attempt. Do not repeatedly reinstall on a workstation to diagnose this symptom;
the disposable packaged lifecycle blackholes the first neutral macOS resolver
target and must prove status-before-query, later-target activation, helper exit,
and cleanup first.

After the daemon stops, `/var/run/slipstream.status` must disappear. A former
shutdown race allowed the monitor thread to recreate that file after PF cleanup,
so the tray could display stale state even though the private anchor was gone.
Status publication is now serialized with teardown and permanently disabled for
the remainder of the process. A surviving file after a confirmed daemon exit is
a lifecycle defect; do not infer active routing from that file alone.

`strategy_scores` in daemon status and copied diagnostics summary is
aggregate-only: it reports host counts and ok/fail totals by service group and
strategy, but does not expose hostnames.

Tray diagnostics:

- `Open Status` opens a sanitized owner-only JSON snapshot without an
  administrator prompt. It includes StatusV2, install checks, daemon recovery,
  and the current/previous private stdout/stderr tails of Slipstream's owned
  Geph LaunchAgent, but not the root daemon log. Each current Geph log rotates
  after 1 MiB into one 256 KiB previous tail. Snapshot generation reads at most
  the final 128 KiB of each file before selecting and redacting recent lines.
- `Copy Diagnostics` copies a redacted JSON snapshot and saves the same snapshot
  as `slipstream-diagnostics.json` in the macOS temporary directory, then reveals
  it in Finder for bug reports.
- The snapshot has a short `summary` section first, followed by raw daemon
  status, install checks, and recent log lines.
- The summary includes both app version and daemon version so install drift is
  visible in bug reports.
- The snapshot includes `daemon_recovery` when the tray watchdog recently tried
  to recover the root daemon or clear Slipstream's private PF anchor.
- Because the raw daemon log is root-only, `Copy Diagnostics` may show a named
  administrator prompt to make a temporary owner-only copy. The exported tail
  is redacted and the intermediate copy is removed.

Daemon log:

```bash
sudo tail -f /var/log/slipstream.log
```

The current log and retained rotations are root-owned regular files with mode
`0600`. Each daemon start writes a `daemon session start` marker so retained
errors from an older process are not mistaken for the current session.

Administrator prompts:

Slipstream asks macOS for administrator access only for privileged maintenance:

- installing or upgrading the background daemon;
- restarting, repairing, or fully stopping the background daemon;
- copying the root-owned daemon log for `Copy Diagnostics`.

The prompt should name Slipstream and the specific action. Cancel unrelated or
unnamed `osascript` password prompts.

Ordinary tray startup must not silently install a missing or disabled daemon.
An explicit user opening after a recorded full stop is a separate resume action:
it requests administrator access to start the saved configuration. Login launch
keeps the recorded stop. An automatic upgrade prompt is valid only for an
existing, explicitly enabled installation whose bundled daemon changed.

### Start times out while waiting for Geph

On preview .36 a message containing `readiness=daemon-geph-not-up` means the
daemon passed the identity and PF checks, but its latest sample had not confirmed
Geph by the end of the 45-second startup check. The menu can still show **Start
Slipstream** even though .36 will refuse that action because the previous start
is incomplete. If the menu is back to normal, no action is needed. If .36 stays
blocked, **Stop Slipstream and Quit**, then reopen Slipstream when a brief
interruption is convenient. Settings are retained.

With the tray fix, a fresh Geph-ready heartbeat from the same daemon triggers
one automatic readiness check. **Check startup again** also lets you repeat
the check manually after a timeout. A sample taken while the daemon reports
`recovering` leaves the automatic check available for the next active sample.
Both paths use the running service and its owned client. If the Keychain is
temporarily unavailable while starting, Slipstream reports the error and keeps
the saved Geph configuration.
The `att` fields in diagnostics describe the installation receipt. `live_pf`
describes the latest observed rules and can change after installation.

## Removing Slipstream

`Stop Slipstream and Quit` stops the background routing service, then the
bundled Geph client, and closes the menu only after both stops are confirmed.
Settings, account and learned routes are retained. Confirm the macOS
administrator prompt; on cancellation or failure the app stays open and shows
the unresolved phase. Retry Stop to complete an interrupted operation. Ordinary
opening after a completed stop starts the saved configuration; launch at login
keeps it stopped. These changes require qualification of the packaged menu and
administrator path before being described as an installed fix.

A failed reopen reports a bounded `Resume: readiness=...` reason and keeps the
pending intent. A retained install receipt may say `dormant` while the same
owned daemon has already become `active`; that difference alone is not failure.
Runtime identity still has to match, and current daemon state must agree with
a newly observed PF health sample. A progressing heartbeat without renewed
health evidence must not clear the pending operation. Keep the failure snapshot
before cleanup; repeated administrator approval cannot fix a stale-health
comparison.

`Quit menu bar app (keep routing)` is a separate explicit action. Older builds
called this `Quit Slipstream`, which is why background processes could remain
after what appeared to be an ordinary quit. A crash of the menu process also
keeps routing alive. Deleting the application bundle does not itself establish
that its previously installed services stopped.

Turning off `Enable Geph` stops only Slipstream's own Geph job. A failed or
unreadable `launchctl print` response must not be treated as proof of absence.
Only a response identifying the exact missing job and user, or a validated
loaded job, establishes state; other results remain unknown. The disabled
preference is saved and verified before cleanup starts. A failed save leaves
the current service untouched. A cleanup failure keeps the checkbox off and
shows that the owned client may still be running; the checkbox reflects the
saved choice, not confirmed shutdown. Opening Slipstream again retries cleanup
for a disabled Geph preference. A successful stop also requires removing the
owned RunAtLoad plist so a later login cannot silently bring it back. Never
kill a standalone Geph process by its name.

An old launcher defect could leave invalid `geph-owned.json` while its job was
running. Once the exact job and related current-user processes are confirmed
absent, the repaired cleanup preserves that record in a private
`geph-ownership-quarantine-<pid>-<counter>/geph-owned.json` directory and proceeds.
Both the old app-bundle executable with its private config and the current
runtime/launcher are checked. Unreadable or changed files and uncertain process
observations still stop cleanup; do not delete the record to bypass that check.
A crash after the preference save can still interrupt cleanup. The saved
choice remains disabled, but process absence must be checked before calling
the stop complete.

`Copy Diagnostics` reports `summary.geph_lifecycle: sidecar_only` when the root
daemon is absent but Slipstream's own Geph LaunchAgent remains loaded. This does
not claim an active PF redirect; it identifies the remaining user-side job so it
is not mistaken for an external VPN or proxy.

To remove Slipstream, choose `Uninstall Slipstream…` in the tray and confirm the
native dialog. It first disables tray autostart, stops new transparent accepts,
clears only Slipstream's private PF anchor, and gives already accepted streams a
bounded drain while the owned Geph backend is still alive. It then removes only
Slipstream's verified Geph LaunchAgent, private runtime, and Keychain account
entry. A detached privileged helper moves the validated application bundle out
of its installed path only after that user cleanup succeeds, then revalidates
the exact tray PID before deleting the staged bundle.
Cancelling the administrator prompt or failing owned-Geph cleanup does not
commit application removal.

The root uninstaller disables the launchd label, clears only the private PF
anchor, and then boots out the launchd `KeepAlive` job before signalling any
surviving process. A PID is signalled only after revalidating the installed
daemon command; an old PID that disappeared during `bootout` is already clean.
Install and reinstall use the same quiescence transaction and do not replace
the existing runtime until launchd absence, listener shutdown, private-anchor
cleanup, leased `lo0` restoration, and owned-token release are all proven.
If `bootout` fails and launchd still reports the job loaded, no process is
signalled. After launchd and every verified survivor are quiescent, cleanup
flushes the private anchor and restores the leased `lo0` state a second time so
a final monitor tick cannot re-arm during removal. It reports failure if a
verified surviving daemon PID resists the bounded stop. Only then does it remove
the plist, owned runtime, and status, and release the owned PF token. The token
record is removed only after a successful release. If the installed uninstaller
was already deleted, the tray uses the copy inside the application bundle. A
partial install follows the same rollback.

Do not delete the app first or use broad `pkill`, `pfctl -F states`, or DNS
changes as normal removal steps. External Geph, DNS, proxy, PAC, VPN, and PF
state are never changed by this action.

The 2026-07-14 incident combined two failures: half-open transparent relays
exhausted the daemon's file descriptors, leaving its listener and PF redirect in
place, while root-first uninstall could stop before the independent user Geph
LaunchAgent was reached. The log contained 2,115 `Too many open files` entries
and pending relay tasks. The tray then appeared stuck, the app remained in
`Applications`, and `geph5-client` continued under LaunchAgent `KeepAlive`.

Current required behavior is fail-open for native traffic: every backend relay
has a bounded shared lifecycle and awaits both stream closures. The daemon keeps
an emergency descriptor reserve and, at a bounded high watermark or
`EMFILE`/`ENFILE`, immediately pauses only `com.apple/slipstream`. It may re-arm
only after descriptor use falls below the low watermark and normal backend
readiness succeeds. Uninstall keeps the owned Geph process alive only while the
root daemon clears PF and drains accepted streams, then removes that exact user
job before the tray exits.

The 2026-07-19 primary smoke exposed a separate final-step failure: privileged
daemon/PF cleanup completed, but `/Applications/Slipstream.app` remained. The
tray had attempted to detach its app-removal shell through macOS
`/usr/bin/nohup`; in the administrator AppleScript execution context that
process could fail before the worker started, while all output was discarded.
App self-removal now uses a one-shot PID-scoped `launchctl submit` worker. The
worker waits for the tray's post-Geph-cleanup ready marker, validates the bundle
and exact tray PID, removes the staged bundle, and removes its own launchd label
on every exit path. The regression test must prove that the app, staged bundle,
ready marker, and submitted worker are all gone.

## Geph Exit Locations

The Geph submenu normally lists city-level exits such as `CA / Montreal`. On a
fresh launch, Geph may not have answered its local control RPC yet. Until a live
or cached verified catalog exists, Slipstream shows an unavailable state rather
than a fabricated country-level fallback list. Saving an account, enabling
Geph, or selecting `Restart Proxy` starts a fresh bounded catalog poll, so a tray
restart is not required.

If the menu remains unavailable after Geph is connected, use `Open Status` and
inspect `geph_logs`. The owned LaunchAgent writes private `0600` stdout/stderr
logs instead of discarding startup errors. The app caches the last verified city
catalog locally, so later launches should show the city list immediately even
while Geph is reconnecting.

## PF Ownership

Slipstream owns only `com.apple/slipstream`. Normal lifecycle and recovery do
not load Slipstream rules into the global PF ruleset, edit `/etc/pf.conf`, or
disable PF. This preserves macOS rules and external anchors such as `zapret`.

macOS may show `lo0 (skip)` in the live kernel PF interface table even when no
corresponding `set skip on lo0` line exists in `/etc/pf.conf`:

```bash
sudo pfctl -v -s Interfaces
```

That flag prevents a private `route-to`/`rdr on lo0` path from reaching the
listener. Slipstream loads its private rules first, atomically records a
root-owned `0600` lease, clears only `PFI_IFLAG_SKIP` with the native PF ioctl,
and verifies the result. Every rollback flushes the private anchor, restores
and verifies the original skip flag, removes the lease, and only then releases
the owned PF token. Do not clear the flag manually or use Control-D/global PF
reload as a workaround.

Inspect the private anchor:

```bash
sudo pfctl -a com.apple/slipstream -sr
sudo pfctl -a com.apple/slipstream -sn
```

Emergency cleanup is scoped to that anchor:

```bash
sudo pfctl -a com.apple/slipstream -F rules
sudo pfctl -a com.apple/slipstream -F nat
```

Do not use `pfctl -F all`, `pfctl -F states`, `pfctl -d`, or load a replacement
global ruleset as Slipstream recovery. On macOS, `-F all` includes the shared PF
state table even when `-a` is present. The daemon therefore flushes only its
private filter and NAT rulesets. It stores its own PF enable token under
`/var/run` and releases only that reference during normal teardown.

If a pre-anchor build left a global HTTPS redirect targeting Slipstream's local
port, the current daemon treats the matching signature as an unowned conflict.
It disables only its own launchd label, clears its private anchor and token,
reports the conflict, and exits. It never reloads `/etc/pf.conf`: a root ruleset
listing cannot prove which product owns those rules. Inspect and remove the
legacy rules explicitly before selecting `Restart Proxy`.

Reviewed PF changes use the disposable privileged smoke in CI instead of an
installed workstation. Its local no-root preflight is:

```bash
python3 scripts/pf_anchor_smoke.py --dry-run
```

Real mode refuses to start if Slipstream status, token, loopback lease, or
private-anchor state already exists. It targets a high test port and never
TCP/443.

If the required `com.apple/*` parent anchor is absent from the host PF setup,
Slipstream exits safely instead of taking ownership of global PF configuration.

Only one transparent HTTPS redirect can own a connection. If another active
PF interceptor appears before `com.apple/*`, PF sends real application traffic
to it before Slipstream's private anchor is considered. Slipstream reports
`state: conflict`, shows `Paused` in the tray, clears only its own anchor, and
automatically re-arms after the conflict disappears. It does not stop or edit
the other product.

Inspect ordering and the reported conflicts:

```bash
sudo pfctl -sn
sudo pfctl -sr
python3 -m json.tool /var/run/slipstream.status
```

An anchor can remain declared in `/etc/pf.conf` without being a conflict; only
an active earlier HTTPS `rdr` plus matching `route-to` counts. If two transparent
bypass tools are installed, stop one through its own UI or service controls.

Transparent-path curl test:

```bash
curl --noproxy '*' -I https://discord.com/api/v9/experiments
```

The `--noproxy '*'` flag matters when another local proxy is running. It keeps
the test on Slipstream's transparent `pf` path instead of a browser or shell
proxy.

## ChatGPT Or Codex Reconnecting

### Distinguish lookup failures from HTTP refusals

The October22 report included both Safari's "Cannot Find Server" for
`www.youtube.com` and a Codex HTTP403 response. These are separate observations:
the former requires evidence about resolution at the time of failure; the
latter means that the specific request reached an HTTP responder. A generic
block page and a Cloudflare Ray suffix do not identify the block rule, the
selected Slipstream route, or the client's exit country.

After the user removed Slipstream, read-only checks found neither owned launchd
job and no StatusV2; only standalone Geph was running. System lookup of
`www.youtube.com` and `chatgpt.com` succeeded. Safari then rendered YouTube
without an agent refresh. These later observations cannot retroactively prove
the route or cause of the earlier failure. The root log was not readable in
that session; no DNS, proxy, VPN, extension, or external Geph settings changed.

Slipstream's transparent path receives TCP/443 after the client has an address.
Its per-connection DoH fallback cannot repair a browser lookup that failed
before any TCP connection reached it. At recurrence, capture the time, exact
hostname and current owned-service status, then make a bounded system lookup
for that hostname. A later cached success is insufficient. Compare DNS
transports only if that contemporaneous lookup fails; do not replace the user's
resolver as a diagnostic shortcut.

Separately, the source audit reproduced a DoH fallback defect: an exception
while creating or configuring the first resolver connection escaped before
the fallback loop could try its second resolver. Setup and query now share
the exception boundary, with socket cleanup in `finally`. Offline regressions
cover connection, socket setup, TLS setup/handshake and malformed responses.
This repair does not change the routing policy and is not proof of the cause
of the October22 screenshots.

The native ChatGPT/Codex client uses long-lived streaming connections. A loop
such as `Reconnecting 2/2` with `websocket closed by server before
response.completed` can be caused by Slipstream capturing TCP/443 before its
geo-exit backend is ready.

The July 2026 incident had this exact sequence in the daemon log:

```text
>> pf anchor com.apple/slipstream active: TCP/443 -> 127.0.0.1:1080
>> geph SOCKS up (:None)
>> geph route retry for chatgpt.com: SOCKS connect failed
>> geph SOCKS down (:[9954])
>> geph route retry for ws.chatgpt.com: tunnel down
```

`up (:None)` is invalid. The cause was cold-start hysteresis preserving two
failed probes even though no previously verified SOCKS port existed, while PF
was already active. OpenAI hosts then reached the geo-exit fail-close branch in
`_handle_impl` and the client retried into the same redirect.

A recurrence on 2026-07-13 stopped only after the root launchd label was
disabled, `com.apple/slipstream` was empty, the owned PF token and all
Slipstream/Geph processes were absent, and the application retried natively.
The user-managed `111.88.96.50/111.88.96.51` DNS configuration was unchanged.
This confirms a stale transparent lifecycle path, not DNS replacement, as the
incident boundary. The source already contained the zero-byte close guard, but
the installed lifecycle did not guarantee that the fixed daemon was loaded or
that a partial install rolled back.

A separate 2026-07-18 uninstall incident produced a repeatable
`Reconnecting 5/5` followed by stable operation. Two effects overlapped:

1. The old tray stopped owned Geph before stopping the root daemon, while the
   daemon handled `SIGTERM` with immediate `os._exit`. Accepted TCP streams were
   therefore cut instead of drained.
2. The user-managed Smart DNS resolved several OpenAI hostnames to
   `87.228.47.204`. Unified networking logs showed an otherwise viable HTTP/3
   connection timing out after about 180 seconds, and Chromium's persistent
   network state recorded repeated broken QUIC attempts before the app settled
   on working TCP.

The second observation does not mean Slipstream intercepted QUIC: the macOS
adapter captures TCP only, and global UDP/443 remains untouched. It explains
why a fixed number of app retries can continue after every Slipstream process,
listener, launchd job, and private PF rule is already gone. The owned fix is to
clear the private PF anchor before closing its listener, drain accepted TCP
streams within a deadline, and stop Geph only afterward. Slipstream must not
rewrite the user's DNS or add
a global QUIC block to hide an application or Smart-DNS transport fallback.

The user observed `Reconnecting 5/5` again on 2026-07-19 after confirming that
the Slipstream launchd job, listener, private PF rules, token, and processes
were absent and no system proxy was active. That symptom alone therefore does
not prove an active Slipstream interception path. Installing the affected build
still reproducibly triggered a separate broad HTTPS outage, so both facts must
remain visible instead of assigning every later reconnect to one cause.

The 2026-07-19 clean-install incident exposed a separate lifecycle defect.
Exact-main `0.1.8` installed a healthy listener but kept the daemon `dormant`
because the whole private PF anchor was gated on an owned Geph listener. With
no Geph account configured, Discord and YouTube therefore received no local
bypass at all. The packaged smoke had masked this by injecting `SLIP_GEPH=0`
after installation. Clean install and reinstall now have to become `active`
without that patch and without any Geph account or listener.

The repaired artifact then exposed a data-plane baseline defect on the primary
workstation. PF correctly redirected TCP/443 into the daemon, but direct,
unknown, non-TLS, and TLS-without-SNI connections still entered the generic
local engine. That engine could replace the original destination with a DoH
answer, select desync for an unclassified host, and wait for a first server
payload before relaying. Installing Slipstream therefore changed ordinary HTTPS
even when no policy requested a bypass. The transparent baseline first tries the
exact pre-PF numeric destination. For non-TLS, no-SNI, direct, and protected
routes it remains a byte-transparent passthrough. For an eligible unknown TLS
request, a zero-server-byte close means the buffered first flight has not been
exposed downstream and is still safe to retry. That same request may therefore
continue through per-connection app-owned DNS and the local strategy ladder. It
may reach verified owned Geph only after the system route, app-owned DNS, and
two distinct local strategies have each closed or hit their owned bounded
first-payload timeout with zero server bytes, and the complete exact-host
evidence gate passes. Once that proof exists, waiting for additional local
strategies only risks client cancellation and does not add authorization. The
first server byte commits the route and forbids replay. An orderly client EOF
is still propagated as a bounded TCP half-close so a delayed server response is
delivered.

A later doc-only CI rerun reproduced the broad outage before this repair was
merged: packaged Safari reported `You Are Not Connected to the Internet` at
`before-tray-start` while `com.apple/slipstream` was active. That disposable
failure confirms the baseline bug without requiring another install on the
primary workstation. The same packaged browser gate must pass on the exact
repair commit before any guarded workstation smoke.

The automatic guard verifies a small neutral HTTPS baseline as the console user
before PF is loaded, then repeats only the exact pre-proven numeric destinations
after the private anchor is active. A preflight failure leaves PF untouched. A
postflight failure removes only `com.apple/slipstream` and blocks re-arm until a
real wake or network change. If PF cleanup is temporarily unavailable, the
listener and runtime stay alive while cleanup is retried; install, uninstall,
and force-stop paths must not create a redirect to a dead listener. Public
status exposes only the generic recovery reason, not probe hosts or addresses.

The first packaged run of this guard found an uninstall ordering regression in
disposable CI: the daemon was signalled while its loaded `KeepAlive` job could
still supervise it, and `bootout` happened only after waiting on the old PID.
The command then reported incomplete cleanup even though the private anchor had
been cleared. The lifecycle is now ordered as private-anchor clear, launchd
`bootout`, then exact-identity cleanup of any surviving PID. This prevents a
replacement process from appearing during removal and treats a process already
terminated by `bootout` as a successful outcome.

The primary-Mac post-arm failure had a lower-level cause: the kernel reported
`lo0 (skip)`, so loaded private rules could not receive the traffic redirected
back to loopback. A high-port probe, separate from installation and TCP/443,
proved that clearing only the skip bit made the exact redirect topology work
and that rollback restored the original bit, global PF rules, external
sentinel, anchors, token, lease, status, and listener state. Until the matching
packaged lifecycle gate passes, this proof is not permission to install an
unqualified build on a workstation.

Required behavior:

- arm the private PF anchor when the proxy listener and local routing capacity
  are ready, regardless of whether optional Geph is configured;
- never report Geph up without a verified port;
- on runtime geo-exit failure, including a successful SOCKS connection followed
  by an early zero-byte remote close, cool down only Geph and keep local bypass
  active; the consumed stream closes, while the next client retry may use the
  original destination selected by the user's DNS/VPN/system route;
- never move a geo-exit host into the local desync ladder merely because an
  app-owned backend is absent;
- preserve direct, protected, non-TLS, and no-SNI traffic on the exact pre-PF
  destination without alternate DNS, desync, or first-payload probing; an
  eligible unknown TLS request may continue through the bounded recovery ladder
  only while zero server bytes have reached the client;
- do not let tray polling restart a live Geph process from endpoint failures;
- on uninstall, clear the private PF anchor before closing its listener, then
  perform a bounded accepted-stream drain while the verified owned Geph backend
  remains alive;
- on file-descriptor pressure, pause only `com.apple/slipstream` before accept
  failures can strand the machine behind a non-serving listener;
- do not modify DNS, proxy, PAC, VPN, certificates, Keychain, or network plist
  files as a workaround.

Emergency cleanup remains scoped to Slipstream. Prefer the transactional
uninstaller; the second command is the fallback when the installed copy was
already removed:

```bash
sudo /usr/local/slipstream/slipstreamd --uninstall
sudo "/Applications/Slipstream.app/Contents/Resources/slipstreamd/slipstreamd" --uninstall
```

Do not use a global `pfctl -F states`, `pfctl -d`, or replacement DNS as normal
recovery.

## External DNS, Proxy, PAC, VPN

Slipstream does not own external DNS, proxy, PAC, or VPN settings. If one of
them is active, treat it as outside state:

1. Record it in diagnostics.
2. Warn when it may bypass Slipstream routing.
3. Do not disable, rewrite, restore, or replace it automatically.

Every combination is valid: a user may have an external VPN, custom DNS, both,
or neither. Slipstream must not require or infer any one of them, and its owned
Geph backend is optional rather than a substitute for the user's environment.

This includes user-managed DNS services such as `xbox-dns.ru`. They may be part
of the user's working setup, but Slipstream should not silently enable or remove
them. A direct fallback reuses the exact destination selected before PF and
lets macOS route the new plain connection without changing external state. If a
full-tunnel VPN owns the default `utun*` route, Slipstream instead clears only
its own anchor and stays dormant. Split/per-app VPN equivalence is a separate
qualification boundary and is not inferred from full-tunnel behavior.

Slipstream's on-demand app-owned DNS fallback is separate from that external state.
The bundled Xbox provider is retired: current requests use verified Cloudflare or
Google DoH without changing the user's resolver configuration. An old Xbox DNS
status or canary cannot select a geo-exit route. Legacy automatic Geph authorizations
are discarded once; local strategy learning stays intact. The recovery sequence is:
after a local failure for one generic hostname, it can make one verified DoH
query and try the returned address locally. It never changes the system resolver
configuration. Recovery is ordered and bounded for every eligible unknown TLS
hostname; it is not a per-site list:

1. Preserve the exact destination selected by the user's current system route.
2. After evidence of a failed generic stream, try app-owned DNS locally.
3. If that route also fails, continue through the local DoH/strategy ladder.
4. Only after the exact host exhausts system, app DNS, and at least two distinct
   local strategies without receiving a server byte, confirm a real payload
   through the currently verified owned Geph and remember a temporary route.
   Explicit EOF and a bounded first-payload timeout can prove one completed
   attempt; cancellation, connect failure, generic probe error, or incomplete
   address-race evidence cannot.
5. Recheck the original system route after the bounded recovery/overlay window.

One failed route, a successful Geph probe by itself, or a network-wide outage
cannot select Geph. Discord, YouTube control, Googlevideo media, reviewed
geo-exit services, direct routes, and traffic without usable SNI keep their own
policies and never enter this generic sequence. A generic exact host advances
beyond the local ladder only under the complete zero-payload gate above or the
separate framed-record proof below.

For a partial page that becomes blank after a long wait, one orderly browser
close is intentionally treated as ambiguous. The generic local relay records
that the client closed first before stopping its now-undeliverable upstream read.
Two client-first closes after a long downstream silence for the same generic host
schedule that exact local DNS retry. This is process-local, expires automatically,
and does not route the host through Geph. If app-owned DNS produces the same broken
route or its stream later stalls, the host advances to the local strategy ladder
instead of returning immediately to the first system route. The retry can still
use the same IP when resolvers agree, so recovery is evidence-gated rather than a
guaranteed alternate route.

A synthetic uncompressed HTTP probe can stall even when a compressed main
document completes. Neither result alone proves browser health. A blank page
can be caused by mandatory same-origin CSS or JavaScript stopping after an
initial TLS record, while a bare-HTML view can also survive in browser cache
after the network path is healthy. Qualification therefore uses a fresh
owner-only profile, rejects browser error pages, and requires the main document,
mandatory CSS/JavaScript/images, and a nonblank styled DOM. Reopening the user's
existing profile is diagnostic context, not a routing pass. A successful
connect, first TLS payload, or main-document `200` is not enough.

An unknown route can also end immediately after one or more complete TLS
records. Slipstream cannot decrypt the response to compare HTTP
`Content-Length`, and it cannot safely replay a request after any server byte
has reached the browser. It therefore adapts only the next connection. An
upstream reset or incomplete TLS record inside the first 32 KiB and 10 seconds
is exact host-and-stage evidence; an orderly short server-first EOF requires
two observations for the same host and stage inside five minutes. A larger,
later, client-first, or otherwise healthy completion clears provisional state.
This advances only the existing system, app-owned DNS, and local-strategy
sequence. It is not a per-site rule and one early close cannot select Geph.

When the exact system destination, app-owned DNS route, and at least two
distinct local strategies each complete at least one TLS record but leave the
next syntactically valid framed record incomplete beyond the idle bound,
Slipstream can run one stronger confirmation for that exact unknown host. A
connection failure, attempted stage, or one orderly complete-record close is
not this proof. The bounded repeated server-first evidence above can contribute
the same stage observation without weakening the remaining gate. Confirmation
requires a clear network-wide failure guard and a real HTTPS payload through
the explicitly enabled, ownership-verified bundled Geph. Only then may the
daemon remember a private, expiring exact-host `geo_exit` overlay. The
classification remains active during an owned-Geph cooldown so the next client
retry uses the exact pre-PF system destination instead of replaying the failed
local ladder. The learned route may dial Geph only while the current listener
remains verified as Slipstream-owned on the owned port. Static policy remains
authoritative, and repeated owned-Geph runtime misses discard the overlay. This
path does not use or stop external Geph and does not change system DNS, proxy,
PAC, VPN, or PF policy.

External proxy tools may also leave disabled `ExceptionsList` entries after
their proxy is turned off. Slipstream reports this as `system_proxy` stale
exceptions in status/diagnostics, but still treats the system proxy as off.

## Sleep, Lid Close, And Wake

Adrafinil-style keep-awake tools may hold `PreventUserIdleSystemSleep` without
holding `PreventSystemSleep`. With the lid closed, macOS can still enter
SleepService/DarkWake cycles. In daemon logs this appears as:

```text
>> woke from sleep (gap 903s) -> re-arming
```

After wake or an unrelated tunnel failure, a Geph process can keep its control
RPC and local SOCKS port open while payload probes stall or close without a
response. Slipstream records this under `geph_detail`; process/listener
readiness alone is not a healthy result. Repeated hard payload failures across
multiple geo-exit hosts may schedule owned recovery. Soft/optional canaries do
not. The daemon blocks new owned-Geph sessions, cools only that backend, waits
for active owned-Geph streams to drain, and kickstarts only the exact verified
user LaunchAgent. External or ownership-mismatched listeners contribute no
restart evidence. The private PF anchor and local bypass remain active; the
tray is not required. LaunchAgent `KeepAlive` still handles a process that exits
on its own.

When the owned backend becomes verified ready again, Slipstream retries only a
small bounded set of still-valid exact-host confirmations whose earlier attempt
was consumed by backend failure. It does not reset all routing evidence and it
does not admit Discord, YouTube, Googlevideo, direct routes, or static policy
into Geph.

While a long-lived Geph stream is active, StatusV2 may briefly report
`owned_geph_restart_waiting_for_idle`. This is a bounded safe wait, not a request
for manual action. A mismatched ownership claim or unknown listener is never
restarted; diagnostics retain that distinction.

Wake canaries may briefly run before Geph/DNS recovery is complete. If a tray
summary still says routing needs attention after the tunnel is back, check
`canaries.last_reason`, `route_health`, and recent `geph SOCKS up/down` log
lines. Forced recovery triggers should queue a short rerun instead of waiting for
the normal periodic interval.

`rearm` in daemon status records the last sleep-gap or network-change re-arm
observed by Slipstream.

Useful checks:

```bash
pmset -g assertions
pmset -g log | egrep 'Entering Sleep|Wake from|DarkWake|SleepService|Adrafinil|lid'
python3 -m json.tool /var/run/slipstream.status
tail -n 160 /var/log/slipstream.log
```

## Discord

Expected indicators:

- updater reaches `updates.discord.com` without TLS transport errors
- renderer log reaches `[GatewaySocket] [READY]`
- voice log reaches `RTC_CONNECTED` when joining a call

If Discord stalls:

1. Check that it is not being routed through Geph.
2. Check `pf_state.interceptor_conflicts`; a second transparent filter can
   receive Discord before Slipstream while internal canaries still look healthy.
3. Check `/var/log/slipstream.log` for `NO RESPONSE` lines.
4. Restart Discord after the daemon is active.
5. A runtime miss automatically starts a deduplicated exact-host re-sweep of
   the allowed local-bypass strategies. If the same endpoint keeps failing,
   capture diagnostics instead of selecting a strategy manually.

## YouTube

YouTube/video traffic should not require a global UDP/443 block. QUIC is left
open by default because working HTTP/3 paths are often required for playback.
`youtube_video` is the hard health signal. `youtube_web` is warning-only because
the web shell can succeed over browser IPv6/QUIC even when a daemon-side IPv4/TCP
probe is noisy.

If playback fails:

1. Test with browser/system proxy disabled.
2. Confirm the daemon is active.
3. Check whether external proxy/PAC settings are bypassing Slipstream.
4. Avoid global QUIC blocks unless a new scoped failure mode is proven.

TCP local-bypass misses trigger the same exact-host re-sweep as Discord. The
recovery path remains local and never promotes YouTube/googlevideo to Geph.

## Steam

Steam Store web hosts use `geo_exit` because the direct path can return a tiny
partial page and then stall. This is intentionally narrower than "all Steam":
Steam CM, game traffic, and download paths are not routed through Geph by
default.

Useful checks:

```bash
curl --noproxy '*' -L -o /dev/null -sS \
  -w 'http=%{http_code} connect=%{time_connect} start=%{time_starttransfer} total=%{time_total} ip=%{remote_ip}\n' \
  https://store.steampowered.com/
tail -n 120 "$HOME/Library/Application Support/Steam/logs/connection_log.txt"
tail -n 120 "$HOME/Library/Application Support/Steam/logs/bootstrap_log.txt"
```

Do not widen Steam routing without endpoint-level evidence. Steam can use
store/CDN/update hosts plus CM WebSocket and UDP paths, so one working endpoint
does not prove the whole app is healthy.

The `steam_store` canary checks real HTTPS payload through Geph. A passing
SOCKS/TLS connect alone is not enough to mark the store healthy, because the
browser-visible failure can happen after the page starts loading.

## GitHub

GitHub developer endpoints use `direct_passthrough`. If `gh api` works but
`git fetch` or `git push` hangs, check that `github.com`,
`objects.githubusercontent.com`, and `codeload.github.com` still resolve to the
`github` direct policy and plain-only strategy. They should not use Geph or the
generic desync ladder.

## Unknown-Host Recovery

Slipstream does not turn an unknown host into `geo_exit` from an ordinary local
failure plus a successful Geph probe. That result cannot prove that a foreign
exit is needed.

For a repeated exact-host local stall, Slipstream may make one local retry via a
Slipstream-issued app-owned DNS query, then continue through distinct local
strategies. It never changes the system resolver.

If a browser visibly remains on `about:blank` but copying the address produces
the requested site, the target navigation is pending and has not committed its
first document. This is not evidence that the browser opened the wrong URL.
The daemon must not infer this browser state from a quiet connection. After
eight seconds, the companion may send a privacy-bounded `navigation_pending`
signal only while the same top-level HTTPS `pendingUrl` is still loading. The
daemon then correlates its hostname and request start to one live public
unknown-host relay with valid complete TLS records, less than 8 KiB of server
data, and no recent downstream progress. Only that relay may close so the
browser can decide whether to retry; the daemon does not replay the encrypted
request. Each retry advances one local stage. After the full system, app-owned
DNS, and two-strategy ladder, the final relay remains open unless independent
direct and owned-Geph confirmation was actually scheduled and succeeded.
Direct, static, and protected routes are excluded. A curl response that consists
of a JavaScript challenge does not replace a fresh real-browser check for this
symptom.

If every required local stage completes one TLS record but then leaves the next
framed record incomplete, the daemon may confirm a real HTTPS payload through
its verified owned Geph and learn only that exact unknown hostname temporarily.
A complete quiet record, ordinary connection failure, network-wide failure, an
unavailable or unowned backend, an explicit policy, or a different failure
shape cannot authorize this overlay. This avoids per-site rules while keeping
local bypass and direct routes out of Geph.

If that complete exact-host proof coincides with a brief owned-Geph recovery,
the replay-safe request waits for at most five seconds and actively probes the
exact owned listener instead of relying on the periodic monitor. Listener
ownership and port conflicts are rechecked throughout the wait. A successful
real payload through the exact owned `:9954` listener also clears an older
backend hold so the page's following resources use the confirmed route
immediately. Missing proof, a failed payload, an external listener, or an
ownership conflict does not wait, clear the hold, or select Geph.

Google and Spotify use `direct_first`: the next connection always starts with
plain TLS, then can use bounded local desync only if direct did not work. They
never fall through to Geph.

## Installed Daemon

After rebuilding the daemon, keep all copies in sync:

```bash
shasum -a 256 \
  spike/dist/slipstreamd/slipstreamd \
  app-tauri/src-tauri/slipstreamd/slipstreamd \
  /Applications/Slipstream.app/Contents/Resources/slipstreamd/slipstreamd \
  /usr/local/slipstream/slipstreamd
```
