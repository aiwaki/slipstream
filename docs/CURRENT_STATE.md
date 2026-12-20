# Current Project State

## Windows — System Preview 0.1.8 candidate, December 21

**266, private x64 candidate.** [TCP and UDP under load](ROUTING_RESEARCH.md#desktop-266).
Keep TCP data and FIN moving across full UDP batches. Share partially
available UDP buffers on a busy port. The host passed 89 stack and
datagram tests and a separate 75 s UDP loopback run with 60 s of voice
silence and no drops. Both Clippy checks passed. Installer
`f6fc40d3308141b9969a722acfff3489a5b663e7f300ecafc3ac30ac1c78101d`
in `engine-native/continuity/desktop266/out/`. Verified 12 payloads,
both tray pins and six x64 binaries. The local kit
`desktop266/Slipstream-Windows-x64-266.zip` has SHA-256
`1667eb1a846084abc739856bbfc4a4e8694792ac42d80b32ee2fd431b48fd495`.
Matched 167 build inputs and reproduced both observer scripts byte
for byte from `32a5e6097`. The [separate Windows build](https://github.com/aiwaki/slipstream/actions/runs/50693483444)
passed at that commit. Checked 161 named results including the five
new tests, both driver cleanup paths, install, busy refusal, rollback,
removal and three Wintun cycles. Local mixed run verified 24 concurrent
471,047-byte TCP bodies and voice resumption during simulated video.
See the [load results and limits](ROUTING_RESEARCH.md#desktop-266).

Physical PC temporarily offline. Defer SSH and interactive testing.
On return verify installed version, upgrade the last observed 237 to
266 and confirm hashes. Run the read-only
`desktop266/observe266.ps1 -WatchSeconds 180` at startup for three
consecutive system-mode launches without Geph or zapret. Check
[the first result](TROUBLESHOOTING.md#private-windows-x64-desktop),
admission, strategy changes and READY against the 237 baseline
(170 s/4 closures and 72 s/2). Give `desktop266/compare_startups.py`
the three observer JSON files in order. Exit 0 means three clean starts,
1 means at least one was not clean, 2 means incomplete or inconsistent evidence. Verify stickers
and images. Start the local read-only `desktop266/observe-call266.ps1`
before joining. It samples discovery and `UdpFlow10s` for 120 s without
reading Discord logs. Check two-way audio,
pause for a minute, resume, then verify a viewer stream alongside downloads.
The 237 logs cannot prove the original cause. No PC results yet for 266.

**265, private x64 candidate.** [Gateway retries across two peers](ROUTING_RESEARCH.md#desktop-265).
An independent delivery can now preserve the previous strategy only
once. Both paired paths passed the two-peer loopback case. Reclaimed
completed tasks at capacity and rejected late name hints. On the host,
71 relay and selection tests, 34 TLS checks and ten rounds of six
overlap and capacity tests passed. Windows Clippy passed. Installer
`0c71b495bb855580c6b40bacb001ae40c4db81559bfc2424d597ab248d450cc6`
in `engine-native/continuity/desktop265/out/`. Verified 12 payloads,
both tray pins and six x64 binaries. The local kit
`desktop265/Slipstream-Windows-x64-265.zip` has SHA-256
`93992ebbdfd954d229a5e4f79d8a0f4a6c3589f03cd3d548b6132480def83844`.
Matched 167 build inputs and reproduced both observer scripts byte
for byte from `21963e167`. Eight startup and eight call fixtures passed.
The [separate Windows build](https://github.com/aiwaki/slipstream/actions/runs/50691762107)
passed at that commit. Checked 156 named test results, including the
six new regressions. Confirmed both driver cleanup paths, install,
busy refusal, rollback, removal and three Wintun cycles.

**264, private x64 candidate.** [Gateway attempt timing and later TCP failures](ROUTING_RESEARCH.md#desktop-264).
Preserves first admission and reports later failed opens and strategy
changes together. No routing change. Replayed both 237 launches offline.
The three-launch check now requires matching payload IDs, pre-launch
log coverage and consistent readiness timing. Nine synthetic tests
passed, along with eight startup and eight call fixtures. Installer
`1273d9f424e6df7cec0aa2333ce523b5f34bd7aa015f88d3604ce1ceab0615b9`
in `engine-native/continuity/desktop264/out/`. Verified 12 payloads,
both tray pins and six x64 binaries. The local kit
`desktop264/Slipstream-Windows-x64-264.zip` has SHA-256
`8c813edb411c51fbd4815cd7da3ce87bc06cb819a22ff57286f5ed3f90c05b2f`.
Matched 167 build inputs and reproduced both observer scripts byte
for byte from `9ac070bf4`. The [two-shell smoke test](https://github.com/aiwaki/slipstream/actions/runs/50690212733)
and [separate Windows build](https://github.com/aiwaki/slipstream/actions/runs/50690212773)
passed at that commit. Checked 150 named test results, both driver
cleanup paths, install, busy refusal, rollback, removal and three Wintun cycles.

**263, private x64 candidate.** [Gateway retries after a delayed TCP timeout](ROUTING_RESEARCH.md#desktop-263).
Loopback with scripted TCP counters reproduced a 15 s timeout before
the fix. It now confirms the stall and checks selection on the next
connection in 11 s. A recovered upload leaves a check for the next one.
Late successful TCP opens no longer escape the deadline. Host checks
passed (15 system with media, 8 without, 6 in the observer lab).
Clippy passed on host and for Windows. Installer
`4135ef1eba34b4ffd877a693beb8d5dbe8fa5b868593b1edd521e0374fbad85d`
in `engine-native/continuity/desktop263/out/`. Verified 12 payloads,
both tray pins, six x64 binaries, unchanged DLL imports and both observer
fixture suites. Another 24 loopback cases passed with real timers
and scripted counters. See `real-data.log` and `real-time.log`.
The local kit `desktop263/Slipstream-Windows-x64-263.zip` has SHA-256
`fdf78e31a121aae0882085828ee02131d283c355e418dc6b4534b4c41b16f1b0`.
Matched 167 build inputs to `421b7c5f8`. The separate
[native Windows run](https://github.com/aiwaki/slipstream/actions/runs/50688104060)
passed at that commit. Matched 147 named results including the four new
tests and extended loopback case. Verified both driver cleanup paths,
install, busy refusal, rollback, removal and three Wintun cycles.

**262, private x64 candidate.** [Rejoins, expired UDP replies and stalled Discord assets](ROUTING_RESEARCH.md#desktop-262).
A duplicate on a held single socket leaves room for a fresh pair.
Mixed queue replay produced no stale frames across 32 full batches.
Both relays released silent partial responses and preserved late data.
Local tests passed (77 system with media, 54 without, 14 paired preview).
Clippy passed on host and for Windows. The 125 s loopback matched 12/12
checkpoints after a 60 s pause and delivered all 6,251 background packets.
Local installer
`2c5c43864a7bf96c3f4fea0c0d0c509db3a1e557a9a408803149d037022d7a3c`
in `engine-native/continuity/desktop262/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and unchanged DLL imports. Startup and
call observer fixtures passed. The local kit `desktop262/Slipstream-Windows-x64-262.zip`
includes setup, both observers, comparison tool, guide and checksums.
Matched 167 build inputs to `d2b883f13`. [Native Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50685954196)
passed at that commit on a separate CI build. Matched 141 named results
including all nine regressions. Confirmed both driver cleanup paths,
install, busy refusal, rollback, removal and three Wintun cycles.
The host loopback also passed after 300.155 s of real time. See
`desktop262/idle-lab.log` and `desktop262/queue-lab.log`.

**261, private x64 candidate.** [Recent UDP directions](ROUTING_RESEARCH.md#desktop-261-udp)
in tray diagnostics and PowerShell. A discovery reply alone cannot
produce `Duplex`. Tested same vs separate sockets, a minute of simulated
silence, failed enqueue, setup duplicates, repeated joins and replacement
during observation. Host tests, both Clippy targets and PowerShell fixtures
passed. Local installer
`eb488cc3c98aacc6adec78e7c13c167c8fdcafca5ca8c94fa27d9d91718fea30`
in `engine-native/continuity/desktop261/out/`. Verified 12 payloads,
two tray pins and six x64 binaries. Only system and desktop changed.
Matched 167 inputs to `e39688960`. Both shells passed the
[progress and startup checks](https://github.com/aiwaki/slipstream/actions/runs/50684147080).
[Native Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50684147008)
passed at the same commit. Matched 132 named results including the six
new tests. Verified driver cleanup on both exits, install, busy refusal,
rollback, removal and three Wintun cycles on a separate CI build.
Local loopback matched 12/12 checkpoints over 125 s with 6,251
background packets. See `desktop261/live-lab.log`.


**260, private x64 candidate.** [UDP receive turns and Gateway expiry](ROUTING_RESEARCH.md#desktop-260-udp).
In a 48-flow loopback test a small UDP packet stream went from 0/96
to 96/96 delivered. All 288 outgoing messages passed on both versions.
The 75 s synthetic stream delivered 3,751 video packets and 751 voice
packets each way, resuming after 60 s of silence. A paired Gateway
reopen at 301 s retained the mode used at 299 s while dropping expired
peer hints. A late client FIN no longer extends an old reply.

Installer `c5ac41fcbe7a37bcca4c68392490e025de54e46f1a246171b7cc9f3a2523b35e`
in `engine-native/continuity/desktop260/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and unchanged imports. Replayed 237
timings and seven observer fixtures. Format, host and x64 Clippy and
targeted host tests passed. Matched 165 inputs to `aa1a169b6`.

[Windows x64 CI](https://github.com/aiwaki/slipstream/actions/runs/50682380341)
passed at that commit. Matched 126 named results, including eight new
tests. Checked driver cleanup after both exits and three Wintun cycles
with IPv4/IPv6 clear. Install, busy refusal, upgrade, rollback and
removal used a separate CI build. The local installer is untested on
the PC. Local `desktop260/live-lab-comparison.json` covers eight UDP
load runs and 12 real-time loopback reconnects comparing 259 and 260.
At 302 s only 260 retained the mode after 256 KiB delivered by 298 s
and let a delayed FIN expire without renewing a stale mode.

**259, private x64 candidate.** [Gateway slow partial replies](ROUTING_RESEARCH.md#desktop-259-wait).
On 258 one byte every two seconds kept a partial record alive for
61 s and the next connection repeated the same mode. On 259 both
paired paths timed out at 30 s and switched on the next connection.
A complete slow response took 44 s and a tail after client FIN took
30.5 s. Both arrived intact. Passed 56 Gateway/media and eight browser
checks, host/x64 Clippy and format. Installer
`3f523dd8495cb74c867e2fbb82d0d6113457856fd42b9b8ef6ea91a05bc7e7a3`
in `engine-native/continuity/desktop259/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and unchanged imports. Matched 165
inputs to `19ee4c265`. Replayed 237 timings. The private observer
rejected rotated logs and inconsistent samples. A watch ending at
READY no longer counts as a clean launch.

[Windows x64 CI](https://github.com/aiwaki/slipstream/actions/runs/50680208102)
passed at that commit. Matched 118 named results, including the four
new Gateway tests. Driver cleanup passed after normal and forced exit.
All three Wintun cycles cleared IPv4 and IPv6, twice reusing the index.
Install, upgrade, busy refusal, rollback and removal used a separate CI
build. The local installer has not run on the physical PC.

**258, private x64 candidate.** [TCP scheduling and Gateway half-closes](ROUTING_RESEARCH.md#desktop-258-tcp).
Reproduced starvation with 128 busy neighbours and a premature strategy
switch while a complete Gateway response waited for client FIN. All 256
sockets moved data both ways in a single sweep. Tested clean half-close
at 32 KiB and one byte short, late close and live controls on both paths.
Passed 69 stack, 55 Gateway/media and 8 browser control tests, host and
x64 Clippy and format. Installer `731a5eebf3d815edb07bb33f7c1e9cacc8142a3be33d457733c593935990fe5b`
in `engine-native/continuity/desktop258/out/`. Verified 12 payloads,
both tray pins, six x64 binaries, unchanged imports and observer checks.
Matched 165 inputs to `0ba41fe21`. In the synthetic Gateway lab, 257
missed the two-second deadline in seven of 15 cases. On 258 all 15
passed in one sweep, plus 12 mixed TCP/UDP cases. The 75-second UDP
loopback passed with no drops after one minute of voice silence.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50678237504)
passed at that commit. Matched 114 named tests including all three
new ones. Verified cleanup after normal and forced exit and three
Wintun cycles with IPv4 and IPv6 clear. Install, upgrade and rollback
used the separate CI build. The local installer has not run on the PC.

**257, private x64 candidate.** [Discord media queue](ROUTING_RESEARCH.md#desktop-257-queue).
Reproduced head-of-line blocking behind a cancelled request and loss
of a live retry queued behind a second origin. Group live callers for
up to two exact endpoints. Filter quoted Gateway events from startup
measurements. Passed 34 continuity tests, host and x64 Clippy, format,
Gateway and observer controls. Installer `b52a629fa68e3d08ea53a387ec1ea43111bde923977438fa6b2bc61c53f32951`
in `engine-native/continuity/desktop257/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and unchanged DLL imports. Matched 165
inputs to `a9e9db480`. The offline queue lab passed 117,649 sequences
and 196 drain scenarios. [Both PowerShell hosts](https://github.com/aiwaki/slipstream/actions/runs/50676698898)
passed the desktop progress and startup checks. [Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50676698806)
passed at the same commit. Verified 111 named tests including all four
new ones, driver cleanup after both exits and three Wintun cycles with
IPv4 and IPv6 clear. Install, upgrade and rollback used the separate CI
build. The local installer has not run on the physical PC.

**256, private x64 candidate.** [Discord media and blocked writes](ROUTING_RESEARCH.md#desktop-256-media).
Reproduced reuse after an upstream write reset and stale Gateway/CDN
progress after a blocked one-byte tail. A failed transfer can now retire
only its own desktop measurement. Confirmed both relay paths at 24 KiB,
one byte short of 278,613 and at the final record boundary. Passed 30
continuity, 160 media-engine relay/adaptive and 25 browser-preview tests,
format and host/x64 Clippy. Five opt-in tests skipped.
Installer `20a8838abb2b0f5b594f67b301ae8475924edd4be3984561b8add61d7cd65f6f`
in `engine-native/continuity/desktop256/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and offline observer controls. Matched
156 Rust/Cargo files to `156ad4868` plus three static inputs in the lab.
Integrated cache/relay checks passed 18 cases. Replayed 237 intervals
in 16 Gateway sessions alongside 32 media transfers. Six switches on
six forced Gateway resets, none in the clean cohort. No active relays
at exit. Local evidence in `desktop256/rig-evidence.json`.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50674763031)
passed at `156ad4868`. Verified 107 named tests including all ten new
ones, driver cleanup, CI install, upgrade, rollback and three Wintun
cycles leaving both IP families clear.

**255, private x64 candidate.** [Overlapping Gateway connections](ROUTING_RESEARCH.md#desktop-255-delivery).
Reproduced both directions of the delivery race on 254. A delayed
observation can no longer preserve a failed strategy after a retry
starts. A fresh complete record on a live stream above 256 KiB can
protect a pending retry. Passed 20 paired tests, 46 related media-engine
tests, 26 browser-preview tests, format and host/x64 Clippy.
Installer `e98d34287e151dcaf8883d427c8ccad767d9f00dbdbfd99a98a23c0aa5ce34df`
in `engine-native/continuity/desktop255/out/`. Matched 155 inputs to
`38d14c653`, 12 payloads, both tray pins and six x64 binaries. The
observer now counts later connections and repeated READY/RESUMED events
even without CLOSED. Reproduced three false clean verdicts and excluded
all three without changing either 237 timing. With the two recorded
schedules, 16 local TCP sessions produced six switches on six forced
resets and none on clean closes. See `desktop255/rig-evidence.json`.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50672302945)
passed at `38d14c653`. Verified 97 named results, driver cleanup,
CI installation, upgrade, rollback and three Wintun cycles with both IP
families clear. [Desktop diagnostics](https://github.com/aiwaki/slipstream/actions/runs/50672579416)
passed on Windows PowerShell and PowerShell 7 at `1beb868ed`.

**254, private x64 candidate.** [Gateway ownership under load](ROUTING_RESEARCH.md#desktop-254-owner).
Includes 253's restart fix. Cancelled owner checks queued behind a busy
worker delayed the next valid attempt past 500 ms on 253. A controlled
burst of 18 DNS rejections now leaves only the two required TCP reads.
Delayed replies no longer pass expired checks. The tray publishes
Gateway status independently of console output. Passed 29 focused
host tests, format and host/x64 Clippy. Installer SHA-256
`9438306fb6e03223b4a5574bd88119f88e8b71bd30b7062389065a2b5c75f90a`
in `engine-native/continuity/desktop254/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and four offline observer cases.
Matched 154 package inputs to `308568d18`. Under simulated media and
DNS pressure, Clear and Outer passed on the first attempt and changed
strategy on the next connection, including after 51 s and 55 s resets.
Local `desktop254/rig-evidence.json` pins the two test overlays and logs.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50671119778)
passed at that commit. Matched 95 targeted results. Verified the CI
installer, upgrade, rollback, driver cleanup and three Wintun cycles.
IPv4 and IPv6 cleared each time, including both interface index reuses.

**253, private x64 candidate.** [Discord restart and cancellation](ROUTING_RESEARCH.md#desktop-253-restart).
Includes 252's update handling and [Gateway checks](ROUTING_RESEARCH.md#desktop-251-admission).
Reproduced false adapter conflicts when one of several disabled rows
disappeared mid-read. The tray can now cancel a pending adapter check
even if Windows has not returned the table. Confirmed 36 host tests,
18,190 simulated table transitions, format and host/x64 Clippy.
Installer SHA-256
`c6fcb3f01c9a6ba4c2e44d2eb3e1fda712048c601cfd18a76843a4da46610b92`
in `engine-native/continuity/desktop253/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and four offline observer cases.
Matched 154 package inputs to `799205525`. On the timed test rig,
252 refused the restart and 253 accepted it after the same 153 polls.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50669571275)
passed at that commit. Matched 91 targeted tests including modal exit.
Verified the CI installer, rollback, driver cleanup and three real
Wintun cycles with the system reservation held. Windows reused the
interface index on both restarts.

**252, private x64 candidate.** Includes [251's Gateway fix](ROUTING_RESEARCH.md#desktop-251-admission).
Discord can replace its version folder while Slipstream waits for
the executable. Reproduced the failure on 251. Now reselect and
verify the newer file under the same deadline. Permission denial
still stops launch. Passed 17 focused tests, format and host/x64 Clippy.
Installer SHA-256
`32403c24fa78e8df20b0b2cb023f31830d0c7259c1a15105a1e6d99927853600`
in `engine-native/continuity/desktop252/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and four offline observer cases.
Only the launcher and tray changed from 251. All 154 local Rust source
and Cargo file hashes match the package input commit.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50668055211)
passed at `34f7959f2`. Matched 86 targeted test results, including an
update replacing the version folder and an open writer. Verified the CI
installer, rollback, driver cleanup and three clean Wintun cycles.
On the local test rig all four partial and complete record scenarios
with retries under load at 51 or 55 s changed strategy on the next
connection. DNS answers and process ownership were simulated.

**251, private x64 candidate.** [Gateway under load and Discord updates](ROUTING_RESEARCH.md#desktop-251-admission).
A paired media burst could starve both Gateway checks on 250. In the
same synthetic workload 251 admitted all ten media connections and
both Gateway checks. The launcher waits for an update in progress
and reports specific failures to the tray. Passed 59 focused host tests,
formatting and host/x64 Clippy. Installer SHA-256
`1a332a8bec88655de6e2dbe0605db023b087cbc38a1983e7318414eeda8fdde5`
in `engine-native/continuity/desktop251/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and four offline observer cases.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50667531339)
passed at `08a7b27a6`. Matched 85 targeted test results, installation,
rollback, both driver cleanup cases and three clean Wintun cycles.

**250, private x64 candidate.** [UDP admission under load](ROUTING_RESEARCH.md#desktop-250-udp)
keeps stalled reassembly and failed sends from occupying slots ahead
of the next call. Both regressions reproduced on 249. Local checks
passed (88 media-engine, 63 system-preview, formatting, host and x64
Clippy). The separate 75-second loopback test resumed after 60 seconds
of silence, with all 3,751 video packets and 751 voice packets each way.
Installer SHA-256
`aa2cc679c047510f71ebdc2ce88d0bd64e8cd9eb4d123457cddb66f74cb3b9d4`
in `engine-native/continuity/desktop250/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and four offline observer cases.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50665609053)
passed at `66f076cd6`. Matched 73 targeted results including the three
new tests, installation, rollback, both driver cleanup cases and three
clean Wintun cycles. Local matrices passed across payloads of 0–4068
bytes (24,414 ingress and 8,664 egress datagrams). In a 310-second
loopback run, voice resumed on the same socket after 295 seconds of
silence while all 15,501 maximum-size video packets arrived intact.

**249, private x64 candidate.** [Gateway retries under media load](ROUTING_RESEARCH.md#desktop-249-overlap)
shares the background DNS queue with the desktop media worker. Late
client shutdown or a delayed progress report cannot suppress a pending
strategy change using old bytes. Reproduced both races locally.
Local checks passed (93 preview, 65 system, 36 browser, focused
recheck of 21 overlapping tests, formatting and host/x64 Clippy).
Installer SHA-256
`fdde72c50d949c2b797d720e339f4955f81a536f16b6d9004917fe8a962a82cc`
in `engine-native/continuity/desktop249/out/`. Verified 12 payloads,
both tray pins, six x64 binaries and four offline observer cases.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50663760998)
passed at `dec6597d7`. Matched 69 targeted results, installation,
rollback, both driver cleanup cases and three clean Wintun cycles.
On loopback, all 80 overlap and cancellation cases and 12 timed
resets at 51, 55 and 62 seconds matched the expected retry decision.

**248, private x64 candidate.** [First Gateway attempt](ROUTING_RESEARCH.md#desktop-248-admission)
reserves DNS capacity for admission and rechecks both live processes
after DNS. Tray and PowerShell distinguish the first recognized socket
from later retries and split the upload error by stage. Local checks
passed (31 tray, 45 system, 66 relay and resolver, formatting, host/x64
Clippy and offline PowerShell). Installer SHA-256
`02facef26c64ee00f3ccb611419a27ec38cef4f4ad6c13af345ce14e9b3861b3`
in `engine-native/continuity/desktop248/out/`. Verified 12 payload files,
six x64 binaries, both tray pins and four offline observer cases.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50662257285)
and [both PowerShell versions](https://github.com/aiwaki/slipstream/actions/runs/50662257221)
passed at `4d677a6dc`. Matched 61 targeted results, installation,
rollback, both driver cleanup cases and three clean Wintun cycles.
In the local eight-lookup burst, the reserved slot allowed a strategy
change on the first retry. A mismatched address still failed admission.

**247, private x64 candidate.** [Paired restart and updater EOF](ROUTING_RESEARCH.md#desktop-247-restart)
adds a cancellable Discord exit wait, checks both parent links across
attachment and releases stalled uploads on broken control responses.
Local checks passed (28 tray, 42 system, 57 relay, formatting and
host/x64 Clippy). The retiring-process reproduction passed five times.
Installer SHA-256
`0c12cf1c78c4fdb9ef40441f0013de6442e99ce5de0ce991827ee86d9763ceae`
in `engine-native/continuity/desktop247/out/`. Verified 12 payload files,
six x64 binaries, both tray pins and four offline observer cases.
[Native x64](https://github.com/aiwaki/slipstream/actions/runs/50660495261)
passed at `2a8d578b3`. Matched 46 targeted results including all eight
new tests, both driver cleanup cases, installation and rollback, and
three clean Wintun cycles in 1305 ms. On loopback, all four 51/55 s
resets advanced the next attempt. Both 62 s idle controls resumed.

**246, private x64 candidate.** [UDP replies and voice control](ROUTING_RESEARCH.md#desktop-246-udp)
covers shared IPv4 fragmentation, late-port starvation, provisional
reservations after failed opens and broken voice-control connections.
Locally passed 75 system and nine relay checks, formatting and host/x64
Clippy. Eight UDP tests passed 30 times. A 75 s loopback run resumed
after 60 s of silence with two sockets and no drops. Installer SHA-256
`ce68ae75aedd8513d47147b5b80e21ae6393a8c4e3c7bb9934e6a39748c5e7ff`
in `engine-native/continuity/desktop246/out/`. Verified 12 payload files,
six x64 binaries, both tray pins and four offline observer cases.
[Native x64](https://github.com/aiwaki/slipstream/actions/runs/50658541369)
passed at `59054dfab`. Verified 33 targeted results including all nine
new tests, driver cleanup, the runner's install and rollback, and
three Wintun cycles in 1361 ms. The same 4332 local boundary cases
lost 680 of 8664 replies in 245 and none in 246.

**245, private x64 candidate.** [Gateway and tray restart](ROUTING_RESEARCH.md#desktop-245-gateway)
covers fragmented Gateway hellos, cancelled DNS lookups, concurrent
failures and the last detached interface disappearing mid-read.
Local checks passed (71 relay, 38 system, 14 tray, formatting and
host/x64 Clippy). Five race tests passed 12 times. Installer SHA-256
`315f6104d0d431b2b29f02ffe126121a2d07635299dfc2063fd2d9b6bffbbe58`
in `engine-native/continuity/desktop245/out/`. Verified 12 payload files,
six x64 binaries, both tray pins and four offline observer cases.
[Native x64](https://github.com/aiwaki/slipstream/actions/runs/50656398343)
passed at `8d6343b5d`. Verified 21 targeted results, driver cleanup,
the runner's install and rollback and three Wintun cycles in 1066 ms.
Local fixtures exercised 98 TCP connections and five DNS queue comparisons.

**244, private x64 candidate.** [UDP under load](ROUTING_RESEARCH.md#desktop-244-udp)
covers voice ownership under socket churn, bursts during discovery,
sticker TCP checks and expiry before the first packet. Local checks
passed (91 system, 12 snapshot/route cases, formatting and host/x64
Clippy). Installer SHA-256
`56ab867acd6d3f43095ea91567c72e399ba013275e75b0a1184c8b551a076ef5`
in `engine-native/continuity/desktop244/out/`. Verified 12 payload files,
six x64 binaries, both tray pins and four offline observer cases.
Local UDP loopback passed 75 s with 60 s of silence, zero drops.
[Native x64](https://github.com/aiwaki/slipstream/actions/runs/50654263199)
passed at `389a86d0f`. Matched 24 targeted results, driver cleanup,
the runner's installer and rollback, and three Wintun cycles in 1553 ms.

**243, private x64 candidate.** [Gateway recovery](ROUTING_RESEARCH.md#desktop-243-gateway)
covers a growing TCP owner table, lost observation windows before an
upload, and early write resets during delivery. All 11 paired Gateway
tests passed 12 times locally. Installer SHA-256
`fd974a1b4dfe2cc5a66ca8f43861346330b05caaf1b19b1d25f2c3b01e7efcee`
in `engine-native/continuity/desktop243/out/`. Verified 12 payload files,
tray pins and four offline observer cases. Host tests passed (65 client,
12 system), formatting and host/x64 Clippy.
[Native x64](https://github.com/aiwaki/slipstream/actions/runs/50652503164)
passed at `65f55323b`. Verified 17 targeted tests in the log, driver
cleanup, the runner's installer, rollback and three Wintun cycles in
1429 ms.

**242, private x64 candidate.** [Discord startup and restart](ROUTING_RESEARCH.md#desktop-242-restart)
now discard late adapter snapshots, collect completed launch checks
between route polls and verify both IP families on shutdown. Installer
SHA-256 `dc1749751683ac0333f25dcdb184034cc35a9d711789b05e8ead8626e25a5791`
in `engine-native/continuity/desktop242/out/`. Verified 12 extracted
files and four offline observer cases. Local tests passed (20 tray,
8 launch/admission), formatting, actionlint and host/x64 Clippy.
Replayed both 237 launches. Connections closed before readiness accounted
for 126 of 170 s and 57 of 72 s. Startup timing tests passed locally.
[Windows x64](https://github.com/aiwaki/slipstream/actions/runs/50651072316)
passed at `864c2b654`, including all 28 targeted cases, driver cleanup,
the runner's own installer and three Wintun cycles in 1480 ms.
[Windows PowerShell and PowerShell 7](https://github.com/aiwaki/slipstream/actions/runs/50651501702)
passed the launch timing checks at `8dbae8f18` with identical adapter source.

**241, private x64 candidate.** [Gateway retries](ROUTING_RESEARCH.md#desktop-241-gateway)
consume cross-peer progress once. Failed admission no longer waits for
the other check. [Native x64](https://github.com/aiwaki/slipstream/actions/runs/50649335544)
passed at `0fbd07644` with its own installer.
[Windows PowerShell and PowerShell 7](https://github.com/aiwaki/slipstream/actions/runs/50649716187)
passed the optional Gateway watch at `fc0563449` with identical adapter source.

**240, private x64 candidate.** [Discord tray diagnostics](ROUTING_RESEARCH.md#desktop-240-tray)
and the paired PowerShell report separate cumulative Gateway/media events
from the last verified UDP exchange. Installer SHA-256
`f1a185a6d08337f332ff982481e5fe97ee34aec83b44d5d04d21d12e4137837b`
in `engine-native/continuity/desktop240/out/`. Verified all 12 extracted
files. Local checks passed (67 system, 75 s UDP loopback, 18 tray,
8 PowerShell groups, formatting and host/x64 Clippy).
[Native x64](https://github.com/aiwaki/slipstream/actions/runs/50647346391)
and [both PowerShell editions](https://github.com/aiwaki/slipstream/actions/runs/50647346410)
passed at `8c09e76ec`. The runner built its own installer. Checked driver
cleanup, tray, upgrade, rollback and two Wintun cycles (1176 ms total).

**239, private x64 candidate.** Installer SHA-256
`857f9cacfd6a8384010aa3b8ad508197af5030256402cfb9e0aee44cbe392c5c`
in `engine-native/continuity/desktop239/out/`. The 12 extracted payload
files were checked. Host checks passed (25 relay, 11 system and 7 tray,
PowerShell and Clippy). The physical PC is temporarily offline.
Defer SSH and interactive testing until it returns.
Reproduced [shared Gateway learning](ROUTING_RESEARCH.md#desktop-239-tray)
on loopback and isolated unverified sockets. Separated attachment and
TCP verification deadlines. The tray waits for multiple inactive rows
to retire without authorizing startup while two remain.
[Native x64 CI](https://github.com/aiwaki/slipstream/actions/runs/50635849563)
passed on `56bc40bc0` including installer, driver cleanup and two Wintun
cycles in 832 ms combined. The runner built its own package.
[Startup measurement](https://github.com/aiwaki/slipstream/actions/runs/50636061587)
passed on `aca5ddd4f` in Windows PowerShell and PowerShell 7 with the same
adapter tree. Replaying 237 logs gave 170 s and 72 s to READY.

**238, private x64 candidate.** Built from the Windows worktree.
Installer SHA-256 `7f628fc4e54f2b0edfcfa155f6480f95e3f55310886f08769bd9bb4cd9e9a4c1`
in `engine-native/continuity/desktop238/out/`. Tracks clear and outer
Gateway starts, verified Discord socket ownership, DNS match and the
first write with a different strategy. Fast restart requires an
unchanged down interface with both IP bindings removed. Host Gateway
and PowerShell checks passed. [Physical x64](ROUTING_RESEARCH.md#desktop-238-tray)
passed 45 system, 30 client and 25 tray tests plus both package
guards. The 238 preflight correctly refused the busy address on 237.
The verified 238 installer is in the interactive user's Downloads.
237 was running at last contact. 238 was staged only. The 238 scripts
are pinned to that package. See `recheck238.py` for READY and
`transition238.py` for read-only observation across restart. Do not run
the exclusive idle check concurrently with startup. Audio and streaming
are deferred.

**237, private x64 candidate.** Added a cancellable tray wait for an
inactive link during Discord restart and bounded recovery on the next
Gateway connection after an early upstream reset or proven TCP stall.
The installer in `engine-native/continuity/desktop237/out/` has SHA-256
`9288c3875162bb0029c93c0cd33f880557c4659c878556dbeeeb497dadb49199`.
[On physical x64](ROUTING_RESEARCH.md#desktop-237-tray), 38 system,
31 client and 23 tray tests passed with Geph and winws stopped. Missing
helper rejected. The separate read-only observer found no leftover link
after 236 exited at 17:09:53. Upgraded 236 to 237 through Explorer.
All 12 installed hashes matched and the idle network baseline was unchanged.
Both tray launches reached Discord READY without Geph or zapret, but
neither on first connect. Four 1006 closures preceded READY at 170 s,
then two before READY at 72 s. The tray restarted automatically 153 s
after exit, with the old link still listed at 152 s. The second session
showed Friends online. Both had GatewayReset and GatewayGap without
an observed GatewayPaired marker. Next distinguish origin rejection
from marker creation failure before changing Gateway recovery. Audio
and streaming are deferred.

**236, private x64 candidate.** On the same physical CDN peer with
235, [Flight delivered both complete files](ROUTING_RESEARCH.md#desktop-236-flight)
and Relay stalled twice around 24 KiB. Private V4 now combines the
[adaptive media selector](DECISIONS.md#windows-desktop-paired-media)
with the existing voice pump for the paired Discord launch. Local
tests, x64 checks and packaging passed. The unsigned installer in
`engine-native/continuity/desktop236/out/` has SHA-256
`408e2bc5d3c4622c5df6230dc63595949934a2f430f2d016cf90af4f01e1a4f0`.
[Windows CI](https://github.com/aiwaki/slipstream/actions/runs/50611350055)
passed at `a9ad7616b`, including native ownership checks, driver cleanup
on exit and forced termination, and installer upgrade and rollback.
CI built its own package. [Both PowerShell checks](https://github.com/aiwaki/slipstream/actions/runs/50612857098)
passed at `f767f819b`.

**236, physical x64.** On December 20 SSH recovered after starting the
existing server. Its startup type remains manual. The nine installed 235
files and both installers in Downloads matched. The 236 extraction passed
22 system, 20 client and 20 tray tests. The desktop check rejected a
missing helper. Temporary files were removed. IPv4 routes, adapter count,
DNS and the SSH user's proxy matched before and after the checks.
See `desktop236/native-tray.log`, `before236.log` and `after236.log`.
[Flight verified 2/2 transfers and the adaptive Edge gallery passed 29/29](ROUTING_RESEARCH.md#desktop-236-pc)
with both animations. This used temporary host routes, outside the tray session.
The longer desktop trial verified both gallery rounds and all 17 native
files but **exited 1**. Only ordinary login and Gateway requests arrived,
without either required outer ECH handoff. Wintun cleanup and a separate
idle check passed. Keep the missing evidence open.

**236, [installed tray session](ROUTING_RESEARCH.md#desktop-236-tray).**
Upgraded 235 in the interactive Windows profile. All 12 hashes matched.
First startup saw a Gateway read reset and Discord close 1006 before
READY. The client recovered in 5 s. Voice connected on the first try.
External Geph was idle. After stopping it, two fresh Discord sessions
reached READY on their first connections at +8 s and +4 s without winws.
An enlarged image and 24 stickers rendered, including animation.
[Paired progress](TROUBLESHOOTING.md#windows-desktop-paired-progress)
showed both Flight paths. The separate Edge check (5/29) had zero
media handoffs on shared routes. The reset source remains unknown.
Discord exit also exposed a separate restart problem. The owner exited
1 and Windows still listed a preview interface nearly five minutes later.
The next idle check eventually passed without intervention. Preserve the
overlap guard. Two-way sound and stream playback with a second participant
remain deferred.

**235, installed on physical x64.** [Discord media failed](ROUTING_RESEARCH.md#desktop-235-live)
in the tray session. Nine installed files matched. READY followed two
Gateway closes at +105 s. The same three components remained active at
+312 s. Both hosts returned the correct 6,114-byte thumbnail but their
471,047-byte animations stopped at 23,229–23,630 bytes. The installed
gallery decoded 2/16 and 2/13 twice. The in-app view remains unverified.
An external Geph process prevented isolated acceptance. A later SSH
check found just the tray, no Discord, proxy, system helper or Slipstream routes.

**235, [route comparison](ROUTING_RESEARCH.md#desktop-235-routes).**
The tray uses the voice path without the verified per-peer selection
from 201/203. On one CDN address without Wintun, both controls reset at
TLS and both ordinary relays stalled at 23,634 and 23,590 bytes. A
separate check forwarded all 28,852 incoming wire bytes, then stalled.
The same symptom does not require stacked relays. Source diagnostics
now distinguish a complete render with missing handoffs from failed
rendering. The installed 235 is unchanged. Local checks passed for the
gallery (12), route hints (3), media bodies (13), PowerShell 7 helpers,
Clippy and Windows x64 test compilation. Logs in
`engine-native/continuity/desktop235/route-comparison/`.

**235, paired desktop check.** [Windows PowerShell and PowerShell 7](https://github.com/aiwaki/slipstream/actions/runs/49879719855)
passed the offline diagnostics at `312326a43`. The previous Edge check used only the CDN.
On the physical PC, Edge decoded both local copies of the public sticker
and rejected a copy cut to 24,474 bytes while the other still passed.
This exercised the browser and the verdict without network requests for
the fixtures. See `engine-native/continuity/desktop235/qualification/`
(`offline-pc.log`, `edge-verdict.log`, `ps-tests.log`, `hosted.log`).

**235, private Desktop x64.** [Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49876273256)
passed at `8f44c686b`. The hosted runner built its own installer and
verified install, busy refusal, startup ownership, rollback and removal.
Driver cleanup also passed after parent termination (`desktop235/ci-235.log`).

[Geph startup](DECISIONS.md#windows-desktop-geph) is a separate tray
action for system mode. The V3 installer does not
include Geph or credentials. Discord and YouTube stay local. The physical
PC ran 7 system, 14 preview and 20 tray checks from the private build.
The installed-file probe exercised a hidden window, menus, timer and close
in a temporary extraction. A separate test process served 96 KiB over
loopback with the real process/port checks. Cancellation and abrupt
controller exit both released the test port. An unrelated listener
stayed up. These checks used no system routing or real Geph account.
See `engine-native/continuity/desktop235/native-tray.log`.

**Physical PC.** The interactive user's Downloads contains the unsigned
`Slipstream-Desktop-235-x64-setup.exe` (supersedes 233 and 234, SHA-256
`2642b2f61dadca9c9bde01ed92c0cec1926a817967ccc0a503c8f2590fbceed6`)
and the separate optional `Slipstream-Geph-Windows-x64.zip`. Both copies
matched the local files (`desktop235/stage.log`, `stage-geph.log`).
Routes, DNS, adapter count and the SSH user's proxy matched the previous
baseline (`desktop235/after.log`). The SSH and desktop users have
different profiles.

For 236 keep the voice path and the exact handoff guard intact. Require
[full files and decoded frames](TROUBLESHOOTING.md#private-windows-x64-desktop)
on both hosts and the actual Discord UI. Keep the external client and
execution policy intact. Independent validation and Stop cleanup remain open.
Two-way audio and viewer playback are deferred until a second participant
is available.
Separately verify [Geph setup](TROUBLESHOOTING.md#windows-desktop-geph-setup)
and a reviewed page with a real account.

**234, private Desktop x64.** [Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49870561994)
passed at `638d35949`, including install, busy refusal, startup ownership,
rollback and removal. [Incomplete HTTPS replies](ROUTING_RESEARCH.md#desktop-234)
on ordinary sites now reach the shared watchdog in both tray modes.
In `engine-native/continuity/desktop234`, see `compare-233.log` (2 failures
before the fix), `unit-final.log` (417 passed, 6 ignored), `https.log`
(524,288 bytes verified on a new loopback connection) and `package.log`
(9 tests). All 9 extracted files matched on the physical PC. All 22 native
tests, preflight, package check and missing-helper rejection passed there
(`native-tray.log`).

On the physical PC the 234 standalone relay stopped at 24,474 of 471,047
sticker bytes (`desktop234/standalone-media.log`). This did not exercise
the installed tray. The Geph option in 235 does not change Discord routing.

**233, private Desktop x64.** [Two tray modes](DECISIONS.md#windows-desktop-session).
The interactive installer can open the tray on Finish. The diagnostics
dialog retains the last session outcome in memory. An observed Discord
failure is preserved even if the system helper initiates shutdown first.
All nine extracted files matched on the physical PC. The read-only
preflight and idle checks, 11 tray and 3 client tests passed there, as
did 7 local packaging tests. The system executable is identical to 232.
Receipts in `engine-native/continuity/desktop233` include `package.log` and
`native-tray.log`. Before starting, a fresh Edge profile without system
routing decoded 0/3 avatars and neither public sticker
(`desktop232/edge-before.log`). Hosted [232](https://github.com/aiwaki/slipstream/actions/runs/49864943924)
and [233](https://github.com/aiwaki/slipstream/actions/runs/49866118141)
passed silent install, busy refusal, reinstall and cleanup on Windows.

The physical PC disallows PowerShell script files.
The [offline checks for the running-session script](https://github.com/aiwaki/slipstream/actions/runs/49867374214)
passed on Windows PowerShell and PowerShell 7. Local PS7 results are in
`desktop233/ps-tests.log`. These test the verdicts only. No public release.

[Discord screen share on the physical PC](ROUTING_RESEARCH.md#x64-share-dec16)
reached RTC_CONNECTED for about 20 s between the measured 229 and 230
runs. Build attribution, outgoing frames and viewer playback remain open.

[230, private Windows x64 Gateway start](ROUTING_RESEARCH.md#x64-gateway-230).
Reproduced two relay defects on loopback. A delayed reply lost 6,421
bytes and an incomplete EOF left the upstream open. Both tests now
pass. Physical PC, verified kit with the 229 client. First Gateway
connection reached READY at +7 s, channels confirmed. No pre-READY
CLOSED in this launch. One successful start cannot attribute the four
previous closes. The only CLOSED coincided with the 300 s owner
deadline. Independent idle and settings checks passed. The 75 s UDP
loopback control resumed after a minute of silence with zero drops.
No voice attempt in this run. No public release.

The [Windows workflow](../.github/workflows/windows-media-engine.yml)
now includes both missed 230 tests and watches the voice launcher template.
Local test selection rose from 41 to 43 with no removals. Both added tests,
the launcher packaging check and actionlint passed. [Hosted CI passed
for 4298e2dcd](https://github.com/aiwaki/slipstream/actions/runs/49861349120).
Next verify cold starts, then two-way audio, recovery
after silence and remote playback when a second participant is available.

[229, private Windows x64 voice trial](ROUTING_RESEARCH.md#x64-voice-229).
Physical PC, verified 14-file kit. **19/19 voice socket successes** with
one echo each, including four in 3.928 seconds. User confirmed all joins.
Two-way audio, silence recovery and stream playback remain unverified.
The updater passed on first check. Gateway closed four times (1006)
before READY at +114 s. No per-connection cause was captured. Owner
exited on schedule, settings and idle check passed. No public release.

[228](ROUTING_RESEARCH.md#x64-voice-228) renewed the three-check budget
from [227](ROUTING_RESEARCH.md#x64-voice-227). Native results improved
from 3 successes and 18 timeouts in 23 attempts to 14 successes in 15.
Replayed the skipped 11th attempt and fixed refill timing in 229.
Both series passed on loopback in the 33-test physical x64 run.

[226](ROUTING_RESEARCH.md#x64-voice-226) passed the first update check
and reached READY in four seconds. First join timed out, retry worked
on the same endpoint. One pair prepared in two checks. System trial
ended, settings matched, idle preflight passed. The two fixes in 227
cannot be attributed to that specific timeout from cumulative totals.

[225](ROUTING_RESEARCH.md#x64-voice-225) connected three times on the
physical PC with a coordinated launch. Its client-only shortcut did not
start system routing. Use the [new launcher](TROUBLESHOOTING.md#discord-shows-chats-and-images-but-stays-on-connecting).

[224, retry reasons](ROUTING_RESEARCH.md#x64-voice-224). Recreated
the two-socket cadence on loopback. Identical repeats changed all 18
mappings once. Changing a request field yielded zero replacements with
the same send count. New aggregate counters distinguish these from a
socket failure. 16 focused tests passed on each of macOS and physical
Windows x64. No new live call. Do not assign a skip reason to 223.

[223, paired Wintun and Wi-Fi counts](ROUTING_RESEARCH.md#x64-voice-223).
Physical x64, private `81955db31`. Nine Discord attempts timed out.
54 Discovery sends, zero replies. Three fresh socket pairs accounted for
18 sends visible at both adapters, zero matching inbound packets in the
sampled windows. The last window spanned the timeout. No rebind, so the
[late reply fix](ROUTING_RESEARCH.md#x64-voice-222) was only exercised on
loopback (234 portable and 37 physical x64 tests passed). Routes, settings,
idle check and monitor cleanup verified. No call or stream acceptance.

[220, physical Windows x64 Discord call](ROUTING_RESEARCH.md#x64-voice-220)
failed before audio. The 90 s system trial sent 24 Discovery datagrams,
rebound four times and matched zero replies. Discord reported four
timeouts across one destination change. Original IPv4 routes and settings
verified. [221](ROUTING_RESEARCH.md#x64-voice-221) added `unmatched`.
Port replacement alone did not establish audio or a stream.

[215–217, simultaneous Discord UDP counts](ROUTING_RESEARCH.md#x64-voice-217).
Physical x64, [206 kit](ROUTING_RESEARCH.md#x64-voice-206) active without
winws. Five completed attempts to one destination timed out. On the last
retry each verified child socket sent three packets over Wi-Fi. Zero
replies through timeout. Wintun reported zero in both directions. The
`81c8c64b9` kit remains separate. Monitor stopped and filters cleared.
The [last CI](https://github.com/aiwaki/slipstream/actions/runs/49791326229)
covers earlier diagnostics only.

[Plan and acceptance criteria](ROADMAP.md#windows-voice-plan).
The earlier zero Wintun counts apply to the media-only trial.

[204, desktop alone](ROUTING_RESEARCH.md#x64-media-204).
Same x64 kit. READY, attachment, three game icons, Scream and all
12 visible Wumpus stickers loaded. System exit 1. Both media totals
were below threshold and ten outer-ECH connections reset before
reply. No Edge gallery. Tray exit restored routes, settings matched
and fresh idle check passed. Next distinguish background retries
from media activity without assuming an inner host. Keep live
voice and screen share open until tested with a participant.

[202–203, desktop after idle](ROUTING_RESEARCH.md#x64-media-203).
[5645b4246 CI](https://github.com/aiwaki/slipstream/actions/runs/49777707669)
passed. Private kit in `Downloads\Slipstream-Discord-Desktop`, 17/17
hashes verified on the physical PC. The installed client displayed
an attachment and all 12 Cheerful Choco stickers with animation.
Fresh Edge at +100 s passed 29/29 in 9 s. No zapret or Geph route.
Tray exit restored routes, settings matched, fresh snapshot clear.
System exit 1 persists. Ten resets before reply on outer-ECH connections.

[201, after idle](ROUTING_RESEARCH.md#x64-media-201). Two clean
profiles passed 29/29 at +33 and +69 s on the physical PC. Two peer
refreshes per burst, 56 local connections, no relay errors. No Discord
launch, so login and gateway were missing (exit 1). Settings and
teardown verified. 152 native tests and 43 selected on Windows passed.

[199–200, installed Discord](ROUTING_RESEARCH.md#x64-media-200).
[22428306c CI](https://github.com/aiwaki/slipstream/actions/runs/49771743194)
passed, 36 PC tests and 10 packaging tests passed. Verified 17 files
in `Downloads\Slipstream-Discord-Desktop`. A channel attachment and two
animated packs (12/12 each) displayed. Both packs were checked past
90 s. Tray exit stopped system mode after 9 min 37 s. Fresh snapshot
clean. The strict transfer check failed. A separate fresh Edge profile
after idle timed out on 29/29 with ten address refreshes.

[197–198](ROUTING_RESEARCH.md#x64-media-198) explain the old 90 s limit.
Only the [private paired kit](DECISIONS.md#windows-discord-foreground)
keeps routing for the lifetime of Discord and its launcher. The normal
installer is unchanged.

[195–196, native UDP loopback](ROUTING_RESEARCH.md#x64-media-voice-196).
Two 75 s runs on the PC. Voice packets in both directions resumed after
60 s of silence. Continuous video traffic, no drops, same ports.
No live call or screen share. Do not count this as Discord qualification.

Physical PC, interactive profile `Downloads\Slipstream-Discord-Media`.
[86c6ab144 CI](https://github.com/aiwaki/slipstream/actions/runs/49763773450)
passed. Private archive SHA-256
`225c82e14cfbef6a1dd131636149b000df3b9a39931d710ffa059d71d8d7a677`.
All 15 files matched. The SSH user's previous 13 files still matched.
Staging removed. Quit from tray before and after the
[separate launch](TROUBLESHOOTING.md#windows-opens-discord-but-fails-to-load-stickers).
No installer change.

[187–194, real Windows x64](ROUTING_RESEARCH.md#x64-desktop-189).
Standard Discord launch missed Scream and pack icons. Two private
launches showed both, an attachment and moving stickers. Reopened
the channel and watched all 12 Hammy Ham placeholders fill. No zapret
or Geph path. Neither met the per-host traffic and relay checks.
The down link persisted at 150 s even with Discord closed (0 packets).
Fresh checks clear. Routes and settings matched. EndSession reverted.
[CI a2ffde2f1](https://github.com/aiwaki/slipstream/actions/runs/49762555859) passed.

192 decoded both galleries but failed strict TCP equality. 193 added
candidate counters. Two fresh scoped Edge runs on the PC passed with
14 requests, candidates and system connections each. 0 relay errors.
Adapter removed. Loopback reproduced two empty sockets from one delayed
race. Keep the 192 failure. No retroactive attribution. 13 focused
client tests and 17 gallery fixtures passed.

[183–186, physical x64](ROUTING_RESEARCH.md#x64-desktop-185).
After [182](ROUTING_RESEARCH.md#x64-desktop-182) the user accepted
the notice. Installed Discord reached READY on the first cold start.
Channel image visible after teardown, cache status unknown. Sticker
motion unverified. Mirror 1,425,158 bytes, CDN 0. Down link at 150 s,
fresh check clean. Seven diagnostic tests passed on the PC.

[180–181, private kit](ROUTING_RESEARCH.md#x64-desktop-180).
Physical x64 `Downloads\Slipstream-Discord\Discord-90s.cmd` uses
`79b870b9f`. [CI](https://github.com/aiwaki/slipstream/actions/runs/49742423772)
passed. All 13 hashes matched. Idle check clean and staging removed.
No installer change.

SetupAPI recorded 13 successful device removals in 17–36 ms, including
cases with a down interface at 150 s. Relay, Wintun and route checks
now report separately. Three tests passed on the physical PC.

[176](ROUTING_RESEARCH.md#x64-desktop-176). No zapret or Geph path.
Discord READY. Native gallery 17/17, Browser Preview 58/58, both
catalogs passed. Two unmatched connections reset. Down link at 150 s
without routes or address. Exit 1. Fresh post-exit check clean.
[CI for 00ebbc884](https://github.com/aiwaki/slipstream/actions/runs/49737933704)
passed. [Ordinary Edge on 174](ROUTING_RESEARCH.md#x64-desktop-174)
passed Mirror 13/13, CDN 0/16. Do not retry unchanged sessions.

The desktop result uses an opt-in launcher. Regular launch, reliable
teardown, voice and streams remain open. Keep local UDP evidence separate.

[161–163, updater](ROUTING_RESEARCH.md#x64-updater-163).
Private x64 trial only. The desktop started after four failed manifest
checks with the previous kit. The new local relay delivered 6,422
updater bytes. Three gateway connections, no READY or desktop media.
Exit 1. No routes or address left, Wintun row still visible at the
deadline, clear after exit. Settings matched. Temporary kit removed.
[CI for 09ad1105b](https://github.com/aiwaki/slipstream/actions/runs/49720739516)
passed. Verify chat media on first and repeat open, then calls and
streams. No installer change.

[160, pre-route shutdown](ROUTING_RESEARCH.md#x64-pre-route-cancel-160).
The earlier `9fe2926dd` kit lacked updater handling. [CI](https://github.com/aiwaki/slipstream/actions/runs/49715573554)
passed 119 browser, 29 session and 205 system tests plus driver cleanup.
The [159 launcher](ROUTING_RESEARCH.md#x64-desktop-159) and public
gallery ZIP are separate earlier checks.

[157–158, launcher](ROUTING_RESEARCH.md#x64-activation-157).
[CI for b30efd814](https://github.com/aiwaki/slipstream/actions/runs/49711850927)
passed 119 browser, 29 session and 201 system tests plus driver cleanup.
157 stopped before routes after 41 busy samples. Cleanup verified.
158 separates busy expiry and overlaps the final DNS checks under the
same cutoff. Six focused tests passed locally and on the physical PC.

[154–156, desktop only](ROUTING_RESEARCH.md#x64-late-upload-154).
The background Discord client still failed to reach READY without
parallel gallery traffic. 154 exposed an upload outside the 30 s check.
Fixed in 155 with bounded second-sample coverage. 16 targeted tests
passed on the PC. 156 confirmed one stall and a later changed write.
The second connection had four seconds before shutdown. The down link
missed the removal deadline. Independent post-check clear. No evidence
yet of in-chat rendering or sustained recovery.

[152, private x64 ZIP](ROUTING_RESEARCH.md#x64-kit-152) tested on the
physical PC. [CI for 950b798bc](https://github.com/aiwaki/slipstream/actions/runs/49704185755)
passed 119 browser, 26 session and 201 system tests plus driver cleanup.
System `d1b4e166d`, browser `12118a1f8`. Native 16/16 and Edge 58/58,
four verified animations. Clean adapter and routes. No zapret or Geph
routing. ZIP verified on the PC. Installed and published builds unchanged.

[151, no Edge load](ROUTING_RESEARCH.md#x64-native-151) reached desktop
READY for 82 s until trial shutdown with all public media verified.
Still failed with four outer login errors, two other ECH resets
and a down link at the owner deadline. Final check clean. No evidence
that Edge caused prior failures. The successful open used the initial
mode.

[153, login diagnostics](ROUTING_RESEARCH.md#x64-login-errors-153).
[CI for 1c1515f42](https://github.com/aiwaki/slipstream/actions/runs/49707938766)
passed 119 browser, 28 session and 201 system tests, plus both driver
cleanup checks. Eight focused tests passed locally and on the PC.
New reports split `upload` into input, write and shutdown errors. The
earlier public gallery ZIP has the older aggregate only. Do not repeat
public galleries as a substitute for the missing in-chat result.

[150, gateway write reset](ROUTING_RESEARCH.md#x64-write-reset-150).
Reproduced an unchanged mode after a confirmed write reset. Fixed
within the existing independent reconnect path. 21 focused checks
passed on the physical x64 PC. This does not cover a missing ACK.

[147, public gallery](ROUTING_RESEARCH.md#x64-gallery-147) on the physical
PC, private system `a783f8cd8` and browser `b8d625ea4`. Two cold profiles,
58/58 images and four animations with verified sources. No zapret.
28 local connections, zero Geph routes or relay errors. Clean removal.
[CI b1d2015a5](https://github.com/aiwaki/slipstream/actions/runs/49700663324)
passed 119 browser, 25 session and 201 system tests and driver cleanup.

[148](ROUTING_RESEARCH.md#x64-discord-148) and
[149](ROUTING_RESEARCH.md#x64-discord-149) both passed the repeated
gallery, native media and catalogs while the installed client failed
to reach READY. Each had a confirmed 139-byte acknowledgment stall.
The original down link was still listed after 150 s. Fresh checks
after exit clear. Removed timing and idle-runtime experiments. See
[146](ROUTING_RESEARCH.md#x64-discord-146) for early library release.
Keep the installed client, prompts and accounts unchanged. No ordinary
activation, in-chat rendering, voice or stream qualification yet.

[Physical 126 and 128](ROUTING_RESEARCH.md#x64-link-126) measured
82.6 s and 131.55 s from loss of IPv4 state to link disappearance.
Six removal tests passed on x64 with up to 150 s of passive verification
only after clean shutdown. The 90 s routing window is unchanged.
128 passed 58/58 images, 27 native downloads and both catalogs, with
zero Geph or zapret. Discord lost both connections after five seconds.
On the larger gap Windows, the reader and the internal pipe agreed
on 23,732 bytes. No buffered tail. Removed the unsupported alternate
outer start, keeping independent histories. Tested in 130.

After the late mirror timeout in 118,
independent renewals overlap in pairs with exclusive driver access.
[Physical 120–122](ROUTING_RESEARCH.md#x64-renewal-burst) each passed
29/29 early and 29/29 late through Browser Preview, 27 native media
downloads and both catalogs on the same x64 PC without zapret or Geph.
The 121 runtime experiment was reverted. Private builds only.

All three sessions still failed. Discord logged CONNECTED then CLOSED
5–6 s later without READY. [122](ROUTING_RESEARCH.md#x64-gateway-gap-queue)
measured 22,779 bytes received and forwarded, zero queued and 4,272
in an incomplete gateway record. No evidence of unread buffered data.
The down adapter row persisted 15 s with no IPv4 address or routes.
Independent post-checks clean, settings unchanged. Installed chat rendering,
voice and streams remain unverified. Leave account prompts to the user.

[Physical 113](ROUTING_RESEARCH.md#x64-client-session) passed 58/58,
four APNGs, 27 native checks and both catalogs. All 60 connections
local, no recorded relay errors. CONNECTED without READY. Overall
failure on the pending down link after five seconds. Post-check clean.
114 refused busy peers before routing. Require full removal of the
link, address and routes.

[Physical x64 trials 108 and 109](ROUTING_RESEARCH.md#x64-client-gallery) passed
with Browser Preview itself instead of the Rust test executable. Two
profiles per trial rendered 58/58 images, four verified animations and 28
local system connections. All cleanup checks passed. No zapret,
address pins or Geph. This still required the internal system owner.

[CI f58816c7c](https://github.com/aiwaki/slipstream/actions/runs/49667455737)
passed 114 browser, 13 session and 183 system tests plus driver cleanup
before integrating the client gallery.

[Paired x64 trial 107](ROUTING_RESEARCH.md#x64-media-same-window) with
system code `71ab45948` failed overall. In one window ordinary Edge
decoded 13/29. Only the disposable profile given freshly verified
answers decoded 29/29. The first CDN request timed out without visible
headers. Seven unmatched outer ECH connections reset before a reply.
No zapret. Verified route, adapter, test files and settings cleanup.

The installed preview lacks this path. [103–105](ROUTING_RESEARCH.md#x64-media-visible-names)
used the older test binary. Never infer a hidden name from a shared IP.
Keep the installed Discord UI check separate from public galleries.
Leave any account prompts to the user.

[Delivery sockets](ROUTING_RESEARCH.md#x64-media-socket-options)
now request the selection timeout. Read back four seconds on loopback
and passed five seconds of idle reuse. [99](ROUTING_RESEARCH.md#x64-edge-image-state)
reached desktop READY for 41 s. The separate early DLL unload experiment
failed in 101 and was removed. Keep the existing removal checks.

[CI dc1dce02e](https://github.com/aiwaki/slipstream/actions/runs/49664299221)
passed 114 browser, 13 session and 182 system tests and both driver
cleanup paths before the disposable probe guard.
[94](ROUTING_RESEARCH.md#x64-session-reset) passed 58/58 images only
with current per-name answers pinned for Edge and six other resets.
Preserve original peers for ECH, the active 90 s limit and all cleanup
checks. No gateway probes, replay or terms acceptance. The installed
preview lacks this path. Desktop rendering, voice and streams unverified.

[87–91](ROUTING_RESEARCH.md#x64-gateway-controls) all passed 27 native
media checks and four origin controls each. READY in 89 lasted 77 s,
with three other errors. No run passed overall.

[73–74](ROUTING_RESEARCH.md#x64-discord-catalog) documented READY for
83 s and two complete Browser Preview catalog responses. The installed UI,
voice and streams still need verification.

[Physical 71](ROUTING_RESEARCH.md#x64-discord-continuity) exposed a
gateway record timeout. [Windows CI 0002fe28f](https://github.com/aiwaki/slipstream/actions/runs/49634688572)
passed after the clock and deadline changes. In [72](ROUTING_RESEARCH.md#x64-discord-reconnect)
the client reached READY. Separate origin counters followed.

[Physical 70](ROUTING_RESEARCH.md#x64-shared-origin) kept both public
redirects on shared addresses separate from 22 media connections and
two origins. All 23 files passed. No active adapter left on the PC.
[Windows CI f2dfb55b4](https://github.com/aiwaki/slipstream/actions/runs/49631058632)
passed the gallery checks and cleanup tests. Local follow-up covers busy
preflight, trial error reporting and port retention on oversized UDP replies.
105 browser tests and 153 system tests passed locally, four ignored.

[Physical 67–69](ROUTING_RESEARCH.md#x64-discord-application) on x64
without zapret verified the [combined trial](DECISIONS.md#windows-discord-application-trial).
Run 69 passed 23 media downloads and two origin controls in one 26 s window.
The client reported READY in 68. A terms prompt remains untouched. A
prior early gateway close is unexplained. Regular activation still lacks
this media path. Verify visible client media separately, then voice and video.
[Windows CI ca03d902c](https://github.com/aiwaki/slipstream/actions/runs/49629136635)
passed before adding the gallery and gateway counters.
[Windows CI f030db77c](https://github.com/aiwaki/slipstream/actions/runs/49628088707)
passed for the preceding login correction.

[Physical 63–66](ROUTING_RESEARCH.md#x64-login-open) fixed stale login
address preferences and paced short origin handshakes. Local tests passed
(101 browser, 93 system). On regular x64, login and discovery passed
twice each. Discord reached READY before teardown. A terms update was
visible afterwards. The public sticker still stopped at 24,447 / 23,608
of 471,047 bytes. The earlier paired test covered only media.

[Physical 59–62](ROUTING_RESEARCH.md#x64-physical-reboot) without zapret
verified six files and Browser Preview 58/58. Ordinary Edge 14/58, 14
unmatched outer ECH connections unfinished. [Hosted Edge](https://github.com/aiwaki/slipstream/actions/runs/49621447365)
rendered 58/58 but failed the owner check with zero attributed CDN bytes.
[Hosted control 1aa901482](https://github.com/aiwaki/slipstream/actions/runs/49623218995)
passed the direct fixture and two isolated profiles with pinned answers
(58/58, 26 exact connections). Trial 62 ended on the loading
screen. Channel, voice and video remain unverified. Routes and settings
restored.

[Windows x64, c4a03b38b](https://github.com/aiwaki/slipstream/actions/runs/49617649823)
passed 104 browser and 150 system tests (14 ignored) and both driver cleanup
checks. [Parallel downloads and resets](ROUTING_RESEARCH.md#x64-media-late-owner)
passed both arrival orders and 12 local stress rounds. Desktop media and stock Edge remain open.
[Hosted Windows curl](https://github.com/aiwaki/slipstream/actions/runs/49619629121)
verified [all six downloads](ROUTING_RESEARCH.md#x64-hosted-pair) with Relay.

[Windows x64, d77a29f1c](https://github.com/aiwaki/slipstream/actions/runs/49614142133)
passed 150 system and 99 browser tests (14 ignored), Wave assertions
and two driver cleanups. [Same Rust sources at 4dd1968b6](https://github.com/aiwaki/slipstream/actions/runs/49613978350)
chose Relay in 166 ms and verified both public files via Wintun.
[SSH 52](ROUTING_RESEARCH.md#x64-wave-relay) verified Wave compressed and
identity (173,015 decoded bytes each) and four complete APNGs on 3992dc5d6.
The newer build isolates ordinary decisions and fixes a TCP upload tail.
SSH was restarted once after reboot. Startup type remains manual.

**[Target](ROADMAP.md#windows-discord-media) — physical Windows x64 PC.**
[Earlier adaptive trial](ROUTING_RESEARCH.md#x64-forward-outcomes).
[3992dc5d6](https://github.com/aiwaki/slipstream/actions/runs/49409540060)
passed 147 Windows system and 97 browser tests plus both driver cleanups.
[Hosted Windows](https://github.com/aiwaki/slipstream/actions/runs/49409663170)
selected Relay in 160 ms. Same sources on the physical PC selected Flight
on 5+5 addresses in 5.438 s. SSH 50 without zapret or Geph verified
[58/58 across two fresh Browser Preview profiles](TROUBLESHOOTING.md#windows-paired-gallery),
four file hashes, 25 frames per file, 28 exact connections and zero relay
errors. Original routes and settings verified, scratch folder removed.

[Ordering fix](ROUTING_RESEARCH.md#x64-proof-order) tracks response time
across cleanup. Idle waits end when the full trial cannot fit. Only
synthetic tests cover mid-selection changes. [Shared IP](ROUTING_RESEARCH.md#x64-desktop-ownership)
passed on loopback. Run 48 verified both galleries but failed strict
ownership with 10 additional unknown connections. No attribution.

[Stock Edge](ROUTING_RESEARCH.md#x64-forward-outcomes) run 51 without
Browser Preview or address overrides returned 0/32 CDN, 14/26 mirror.
All 14 relay errors were on the unmatched outer ECH path. Never infer
a hidden host from an IP. The selector remains an internal trial. Normal system
start, Desktop, calls and streams remain open. The later shared-address
check covers two other public Discord names. SSH session 0 cannot
verify the Discord UI in session 1.

[01:17–01:23](ROUTING_RESEARCH.md#x64-edge-frames).
[3d4c89fa8](https://github.com/aiwaki/slipstream/actions/runs/49382360870)
passed 119 native tests and both cleanup checks. With one answer pinned
in a disposable Edge profile, 3/3 avatars, 12/12 thumbnails, full sticker
and 25 frames passed. Default DNS 0/16. Seven pass-through connections.

[01:01–01:02](ROUTING_RESEARCH.md#x64-auto-interrupt), [da1b89cde](https://github.com/aiwaki/slipstream/actions/runs/49379173665).
113 native tests and both driver cleanup checks. After Ctrl+C on an active
/32, native exit 1, verified adapter and route cleanup. The next launch
verified all 16 responses in one trial, including the 471,047-byte repeat.
Selection 1,050 ms, idle 131 ms, 0 relay errors, no zapret or Geph.
Removed scratch files. The new selector runs only in the internal trial.

[00:53–00:55](ROUTING_RESEARCH.md#x64-auto-gallery), [c33c637ba](https://github.com/aiwaki/slipstream/actions/runs/49377508305).
Over SSH, Wintun verified all 3 avatars and 12 thumbnails concurrently
and the sticker again. Isolated headless Edge decoded 16/16 digest-matched
copies offline. No direct Edge traffic or Discord Desktop result.

[00:45](ROUTING_RESEARCH.md#x64-auto-trial). The verified alternative
passed both Wintun trials on [3282c7986](https://github.com/aiwaki/slipstream/actions/runs/49375782122).
Serial sticker and avatar 528/239 ms. Concurrent stickers 494/534 ms.
All four hashes matched. SSH 40 adaptive/relay regressions.

[00:08, ordinary x64 ZIP](ROUTING_RESEARCH.md#x64-package-730d9b6b).
`730d9b6bd` passed [102 Windows tests and both cleanup checks](https://github.com/aiwaki/slipstream/actions/runs/49368442585).
Over SSH, package preflight and a separately saved 160 px WebP passed.
The single GET stopped at 23,623/471,047 bytes. Windows received
29,157 encrypted bytes, all forwarded. No live desktop qualification.
[00:06, adapter output](ROUTING_RESEARCH.md#x64-tun-output) passed 4/4
native tests with simulated ring pressure.

[23:48–23:53, queue and handoff fixes](ROUTING_RESEARCH.md#x64-media-queues).
28/28 selected tests passed on this PC, including UDP queue pressure,
fairness and closure during an unclassified ClientHello. No live call.
The combined TCP/TLS experiment still failed 0/2 on each path.
A second HTTP/3 client timed out on Discord with QUIC v1, v2 and ECH.
No zapret, Geph, install or route changes. Remote test files removed.

**Next** — check the two exact names in one browser session and
distinguish opaque connections from eligible transfers on the same
route. Keep unknown names separate. No Discord Desktop or release result.

- [23:41, segmented TLS](ROUTING_RESEARCH.md#x64-media-fragments).
  The avatar passed. Sticker 23,589/471,047 bytes, all 29,095 TLS bytes
  forwarded. [Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49363500763)
  passed on `e94814d41` including cleanup after forced parent exit.
- [22:37–22:51, standalone engine](ROUTING_RESEARCH.md#x64-media-engine).
  0/12 transfers on each path. At 22:51 both observed SACKs and the
  driver vs TCP byte counts agreed. Reordering alone did not suffice.
- [22:04, HTTP/3](ROUTING_RESEARCH.md#x64-current-http3). The control
  passed. QUIC idled on all five public CDN peers. No global IPv6.
- [21:57, file delivery](ROUTING_RESEARCH.md#x64-media-delivery).
  Corrected partial write accounting and publishing incomplete files.
  Only the separate range save verified the full PNG on disk.
- [21:46–21:51](ROUTING_RESEARCH.md#x64-media-data-segments). All eight
  samples stopped at 25 TCP data segments across directions. The file
  offsets varied from 5,306 to 24,959. Peer and mode rotation worked.
  Do not repeat buffer, first-write, address hint or rotation trials.
- [21:43](ROUTING_RESEARCH.md#x64-media-https). Ordinary TLS and accepted
  ECH both stalled on the same address. No ECH changes shipped.
- [21:26–21:33](ROUTING_RESEARCH.md#x64-media-reassembly). No complete
  GET on five media peers. One had data pending reassembly.
- Fixed lost preference for a live parallel download on a
  [failed TCP open](ROUTING_RESEARCH.md#x64-media-open-progress)
  and a [parallel transfer failure](ROUTING_RESEARCH.md#x64-media-parallel-hint).
  Native x64 passed 20 and 17 selected tests respectively.

[20:35–20:44, path controls](ROUTING_RESEARCH.md#x64-media-path-controls).
The animation stalled at 24,970/471,047 bytes even after a confirmed
TLS 1.3 resumption. All six transfers from GitHub and cdnjs passed
SHA-256 with the same client and three initial write patterns. No
general 24 KiB cap in those tests. The socket MTU readback did not
change the advertised MSS. No transport variant qualified.
The owner requires a standalone PC test over SSH without zapret.
Keep the reference driver out of this run. That standard SSH
session has no interactive desktop. No deployment or network changes.

[20:29–20:34, late socket close](ROUTING_RESEARCH.md#x64-media-late-close).
Fixed an earlier failure in System Preview. A speculative socket can
close during ClientHello assembly. The patched handoff dropped it and
the public 6,114-byte thumbnail passed SHA-256 on native x64. All 14
inspection tests passed. The normal single GET still stopped at
23,601/471,047 bytes. No zapret, user deployment or route changes.
Keep the desktop check open. A replacement socket is possible only
before any client data goes upstream. Next, establish a local path
that delivers one whole animation without changing the client.

[20:21–20:25, socket results](ROUTING_RESEARCH.md#x64-media-receive).
The single GET stopped at 24,482/471,047 bytes. With an isolated
60-second wait, 0/5 fresh CDN addresses delivered the animation. All
five sockets stopped yielding data within 353 ms. No reset or EOF was
observed before cancellation. Six native checks passed for the new
diagnostic. No zapret, driver, route or service changes. Keep the
production deadlines. Verify a full single response and the actual
gallery before deployment. The location of the loss is still unknown.

[20:01–20:19, failed connections](ROUTING_RESEARCH.md#x64-media-lifetime).
Fixed three reproducible defects in browser peer selection, the shared
relay and system TCP slot cleanup. All 65 selected native tests passed.
Public media still fails. Edge decoded 3/3 avatars and 1/12 thumbnails.
System Preview stalled at 24,472/471,047 bytes. No zapret, no Geph route,
no install or network changes. SSH scratch directory removed.
The busy browser socket can lose ACKs before teardown. A second single GET
stalled at 23,590 bytes without unacknowledged writes or adapter errors.
Aggregate drops were also present outside the transfer.
Do not treat retries, HTTP/1.1 or a range save as a desktop fix.

[19:35–19:49, browser and HTTP/2](ROUTING_RESEARCH.md#x64-media-browser).
Fixed concurrent retries selecting the same previously failed CDN peer
and stale TCP preferences in System Preview. The native browser rendered
3/3 avatars and 2/12 stickers, with ten still pending. On a second render
the busy socket stalled at a complete record boundary after delivering
all 20,138 encrypted bytes it received. One HTTP/2 connection
completed 2/12. Six connections with two requests each completed 12/12.
The single GET in System Preview still stopped at 23,590/471,047 bytes.
An app-owned TLS shutdown after the stall left unacknowledged bytes and
retransmissions. Keep the [single full response](TROUBLESHOOTING.md#windows-opens-discord-but-fails-to-load-stickers)
and ordinary desktop render checks open. No user deployment.

[19:18–19:28, native transfer and reuse](ROUTING_RESEARCH.md#x64-sticker-reuse).
Local SSH and file transfer verified under a standard account. A single
GET stalled at 23,589 and later 24,970 of 471,047 bytes. Explicit saving
verified all 25 frames and SHA-256. Fresh TLS sessions delivered all eight
8 KiB samples per run. Reuse stalled during request three at 8 KiB or
four at 4 KiB, even starting 256 KiB into the image. No outstanding
client bytes or retransmits in the new snapshots. No external service
changes. Range saving cannot satisfy the single-response check.

[18:40, native x64 socket check](ROUTING_RESEARCH.md#x64-receive-counters).
One public sticker stalled at 23,589/471,047 body bytes. Windows received
29,062 encrypted stream bytes and the relay forwarded all 29,062. No new
bytes in 5,018 ms. Empty receive queue at both samples. Slipstream's
read deadline fired. No zapret, WinDivert, Geph routing or Wintun activation.

At 18:16 the native x64 [Wintun media trial](ROUTING_RESEARCH.md#x64-wintun-media)
failed on the sticker (23,240/471,047 bytes in 5,350 ms). The avatar
passed SHA-256 (1,268 bytes in 363 ms). Both flows were local, Geph 0.
One upstream TLS record timeout. No zapret, WinDivert, WinDivert14 or
winws/2 detected before or after. Adapter removed and IPv4 routes restored.
This earlier trial predates the timer split. Desktop media, voice and
streams remain unverified.

[17:14 and 17:17](ROUTING_RESEARCH.md#x64-no-reference) same binaries,
no zapret or WinDivert service or winws/2 process found before or after.
0/10 complete. Direct TLS reset twice. The four relay transfers stopped
inside a TLS record at 23,590–24,576 bytes. Sending the intact record
without a pause also failed TLS twice. Both the [direct](ROUTING_RESEARCH.md#x64-both-orders)
and [one-write](ROUTING_RESEARCH.md#x64-relay-isolation) controls had passed
with zapret running. No service changes, Geph or adapter activation.
At 17:35 the hash-verified `Check17.exe --check-driver-conflicts` found
no registered driver, active device or running zapret service. This later
snapshot did not test a download. The [separate comparison](DECISIONS.md#2026-12-14--isolated-windows-x64-sticker-check)
is deferred while testing Slipstream alone.

The [single sticker gate](TROUBLESHOOTING.md#windows-opens-discord-but-fails-to-load-stickers)
for the packaged EXE now checks both `WinDivert` and `WinDivert14`
alongside the service and processes before and after the request.
PowerShell 7.7.1 passed 22 offline cases on macOS. The prior version also
passed eight simulated script runs. No live pass yet. Desktop media,
voice and streams remain open.

[Silent first reply](ROUTING_RESEARCH.md#media-fin-first-byte) and
[timeout before client close](ROUTING_RESEARCH.md#media-timeout-close-order)
fixed after upload FIN. In a controlled TLS 1.3 test the client's second
GET moved to B and verified 471,047 bytes instead of stalling again at
23,589 on A. This is separate from the first request on the PC. Host
preview suite 67 passed, four ignored. Strict x64 Clippy passed. System
Preview x64 ZIP built and checked locally, no PC install.

**[Confirmed EOF before client cancellation](ROUTING_RESEARCH.md#windows-eof-before-a-retry-2026-12-14).**
Retries now deprioritize the failed address before the client sees EOF.
Host relay 34 passed, four live tests skipped. Strict host and x64 Clippy
passed. Seven Windows regressions per architecture and both preflights
passed. The ARM64 ZIP still timed out upstream at 23,590/471,047 bytes.
No install. Guest clean and suspended. See `media018/confirmed-eof/`.

**Windows test target.** Separated Wintun runtime effects from the unit
test build. Strict local x64 Clippy passed for all targets with all
features and separately with system-preview. Five focused tests passed
on native ARM64 and five on emulated x64. That ARM64 ZIP passed
preflight, then stalled inside an upstream TLS record at 23,601 of
471,047 bytes. No install or route changes. Guest cleaned and suspended.
Logs and unsigned ZIPs in `media018/relay-final/win-scope/`.

**[Discord HTTP/2 on a fixed peer](ROUTING_RESEARCH.md#windows-discord-http2-reuse-2026-12-14).**
On bridged Windows ARM64 without zapret or Geph, 12 concurrent thumbnail
requests delivered 12/12 on six connections and 2/12 on one. Sequential
requests on one connection also stalled after two. The test owns the
HTTP/2 client. It cannot change how Discord pools encrypted requests.
No user session in the VM for Edge or the desktop picker. Require a
complete sticker before testing desktop media, calls
and streams. Keep the physical PC's external services untouched.

**[Pending reply fix](ROUTING_RESEARCH.md#windows-pending-reply-on-upload-failure-2026-12-14).**
On a concurrent upload error, finish the in-flight write once. The
regression delivers 1,029/1,029 bytes instead of 129. Cancelling the
drain preserves the upstream failure. Host relay 34 passed, 4 skipped.
Windows ARM64 and emulated x64 passed 10 each. The rebuilt ARM64
package still timed out upstream at 23,623/471,047.
[Socket experiments](ROUTING_RESEARCH.md#windows-discord-socket-controls-2026-12-14)
also failed. No driver activation or installation.

**[Standalone Discord media](ROUTING_RESEARCH.md#windows-standalone-media-2026-12-14).**
Native ARM64, bridged Windows 11, no zapret, WinDivert, Geph or preview
adapter. Same CDN peer, six single GET attempts. The current relay stopped
at 23,612/471,047 bytes. One alternative stopped at 24,609, four failed
during TLS. No new layout shipped. Guest cleaned up and suspended.
A helper download or a working external service cannot pass the standalone gate.

**[Physical x64 sticker check](ROUTING_RESEARCH.md#windows-discord-isolated-x64-check-2026-12-14).**
At 11:53 local the approved test stopped zapret briefly. WinDivert
remained running for all 12 checks. The wrapper skipped the diagnostic
and restored zapret. Both services were running afterwards. At 11:56
the reference alone verified all 471,047 bytes. No standalone result.
Leave external services intact. The [later snapshots](ROUTING_RESEARCH.md#x64-no-reference)
supersede the morning service status. Inspect conflicts before elevation.
The normal x64 and ARM64 packages exclude the reference executable.

**[Windows TCP shutdown](ROUTING_RESEARCH.md#windows-tcp-shutdown-2026-12-14).**
Fixed buffer loss in both directions, stranded workers after reset and
misreported EOF. Host system 49 passed, browser 60 passed and 4 skipped.
On the ARM64 Windows guest 14 focused checks passed natively and 14 under
x64 emulation. No install or change to the isolated archive above.

**[Windows media, matched peer](ROUTING_RESEARCH.md#windows-discord-physical-pc-2026-12-13).**
On physical x64 with the user's `zapret` service active (ALT11), the
same-peer Rustls control verified 471,047 bytes. Slipstream got 24,473.
The upstream parser missed both Discord media names in all three split
modes. Preserving the name alone still stalled on standalone ARM64.
No new retry enabled. A previous TLS layout experiment failed ZIP integrity
after clipboard transfer and was never run.

`--compare-discord-media` now distinguishes upstream record timeouts
from EOF. ARM64 returned 10054 on the control and a record timeout at
24,959 bytes in the relay. Host tests 59 + 42 passed, 4 skipped.
Packaging 2 passed, format, host and x64 Clippy passed. Both unsigned
preview ZIPs and logs under `media018/name-lab/final/`. VM suspended.

**[Failure after progress](ROUTING_RESEARCH.md#windows-discord-write-failures-after-progress-2026-12-13).**
Fixed upstream write failure feedback on reused connections. A client reset
preserves the working address. Host relay tests 31 passed, 4 skipped.
Windows ARM64 10 passed. Format, host and x64 Clippy and offline PowerShell
checks passed. Edge still decoded 2/12 with an upstream read error. Keep the
desktop gate open. Logs under `media018/write/`.
No install. Zero test processes or adapters, VM suspended.

**[Reused media connections](ROUTING_RESEARCH.md#windows-discord-reused-connections-2026-12-13).**
Windows kept retransmitting an unacknowledged write after three WebPs.
Bound retransmission on the two local asset hosts. Sequential HTTP/1.1
recovered some GETs, but default Edge still rendered 2/12. Standalone
APNG stalled at 23,612/471,047 bytes on ARM64 and 20,896 on emulated
x64. Host relay tests 27 passed, 4 skipped, native Windows 3 passed.
Clippy, builds and preflight passed for both architectures. Unsigned
artifacts and logs in `media018/reuse/`. No installation. Test files
removed from the guest, zero preview processes or adapters, VM suspended.

**[Single sticker still incomplete](ROUTING_RESEARCH.md#windows-discord-parallel-downloads-2026-12-13).**
Windows 11 on the affected uplink received 23,262/471,047 bytes on ARM64
and 23,589 on emulated x64 after the parallel learning fixes. Unsigned
packages and receipts in `media018/parallel/final/`. Host tests passed
(57 preview and 39 system, 4 skipped). Five native ARM64 tests passed.
VM suspended after cleanup. No install or change to routing.
The physical PC initially returned SCM 1060 for `zapret`, `WinDivert` and
`WinDivert14`. The VM-tested `parallel/final/Slipstream-Compare-x64.zip`
includes Compare.cmd. The [PowerShell comparison](TROUBLESHOOTING.md#windows-opens-discord-but-fails-to-load-stickers)
is also available from source. Neither starts the reference service.
Require independent success without that service before a desktop trial.

**Same connection, partial recovery only.** [Windows comparison](ROUTING_RESEARCH.md#windows-discord-explicit-image-save-2026-12-13)
on ARM64 and emulated x64 saved the full public sticker, thumbnail and
avatar. The separate x64 single-response check still failed at 23,251
bytes. This does not fix automatic loading in Discord Desktop. Keep the
same uplink. An alternative for the desktop must preserve end-to-end TLS,
avoid replay and respect the local-only rule. No Geph exception approved.

Commits f820f7d3d and 30f282a48 cover upstream reset feedback after
client FIN and explicit image save. Both earlier System Preview ZIPs are in
`crates/slipstream-windows-adapter/target/dist/system-preview/media018/recovery/zip/`.
53 preview + 38 system tests passed on macOS, 4 skipped, both packaging
tests passed, format and host/ARM64 Clippy clean. VM suspended after
cleanup. No physical PC install or release. Desktop, calls and streams open.

**Large sticker failure reproduced on a physical Windows PC.**
The [x64 check at 9750e8a62](ROUTING_RESEARCH.md#windows-discord-physical-pc-2026-12-13)
received 23,601 of 471,047 bytes before an upstream TLS record timeout.
Direct curl timed out before HTTP. This also happens outside Parallels.
Keep this uplink for the fix and avoid changes that interrupt remote control.

[Same uplink comparison](ROUTING_RESEARCH.md#windows-discord-same-uplink-comparison-2026-12-13)
reproduced the truncation with and without Windows interface binding and
on the Mac's physical Wi-Fi. The earlier full Mac download used a tunnel.

Local diagnostics based on 81bf2dcea preserve read error kinds and distinguish
upstream TLS timeouts from a close. Three focused tests passed on Windows
ARM64 and macOS, plus formatting and ARM64 Clippy. The temporary ARM64
ZIP in `media018/uplink-comparison/` reproduced a record timeout at
24,476 bytes. No install or policy change. See the independent controls
in `media018/direct-control/control-{count,wait}.log`.

Published [Windows source branch](https://github.com/aiwaki/slipstream/tree/codex/windows-desktop)
at 555a1b484, then docs only at 81bf2dcea. No release. Main aa7e63e75
(#512) unchanged. Fixed speculative connection EOF and parallel address
learning. Added the standalone
`--check-discord-media` command for a single verified public download.

[Windows socket measurements](ROUTING_RESEARCH.md#windows-discord-socket-counters-2026-12-13)
show an empty receive queue with all inbound bytes read before timeout.
The installed ARM64 check explicitly failed at 23,623/471,047 bytes.
The x64 ZIP under emulation failed at 24,479. No new desktop trial.
No Mac relay, Geph or network changes. Windows 11 paused after cleanup
with zero preview adapters or routes. ARM64 is staged separately in
`%LOCALAPPDATA%\Slipstream System Preview\candidate-018`. Shortcuts
are unchanged. Both unsigned ZIPs and SHA256SUMS are in `candidate/`
under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/`.
See `guest-scratch/{socket018.log,standalone018.txt,x64check018.txt}`.

Native ARM64 tests 58 preview (12 ignored), 33 system, zero failures.
Host preview 52 passed (4 ignored), system 29 passed. Formatting,
ARM64 Clippy, both package tests and both preflights passed.
[Native x64 comparison](https://github.com/aiwaki/slipstream/actions/runs/49119310901/job/151096723272)
passed at 555a1b484, attempt 1. Direct Schannel and the packaged local
relay both verified all 471,047 bytes. The OS, build and network differed
from the affected VM. Keep Discord local-only. Require a complete APNG
on the target machine before a fresh picker trial, then check voice and streams.

## Windows — System Preview 0.1.7 candidate, December 13

Local `codex/windows-desktop` after 02f252cab, unpublished. Main aa7e63e75
and merged #512 unchanged. [Upstream comparison](ROUTING_RESEARCH.md#windows-discord-upstream-reads-2026-12-13)
reproduced the media failure in Windows alone, on both hosts. The user
wants a standalone solution with no Mac relay. Preserve the local-only
policy. Client backpressure and upstream failure after upload FIN now
produce different feedback. System mode reports TLS endings separately.

Windows 11 ARM64 preview tests 57 passed, 12 ignored, system tests
28 passed. ARM64 `--check`, format, ARM64 Clippy, host preview (51
passed, 4 ignored), packaging tests and offline thumbnail checks passed.
Unsigned ARM64 and x64 system ZIPs in `candidate/` under
`crates/slipstream-windows-adapter/target/dist/system-preview/media017/`.
**Still failing** on the updated relay: 6,114-byte WebP complete, APNG
23,623 or 24,631 of 471,047 bytes, each with a record read timeout.
All 29 public ranges assembled to the correct SHA-256 on Windows.
This is a diagnostic control only. Keep TLS end-to-end.

[Desktop results](ROUTING_RESEARCH.md#windows-discord-gateway-and-sticker-thumbnails-2026-12-13):
Schannel Hello improved from 0/3 to 3/3. Normal cold startup did not
reach confirmed READY in the trial. A new trial with the client open
reached READY and Friends. Missing avatars after shutdown, no verified
picker result. No HTTP/2 override retained. Both trials restored the
baseline. Windows 11 paused with zero preview routes or adapters.
Local ARM64 copy at `%LOCALAPPDATA%\Slipstream System Preview\candidate-017`.
Shortcuts still use 0.1.5. Logs in `media017/guest-scratch/` include
`desktop017.txt`, `warm017.txt`, `relaycheck.txt` and `pieces017.txt`.

Next require a full single-request APNG on a standalone Windows path
before another desktop trial. Avoid repeating timing or address sweeps.
No exception to local-only routing has been approved. Desktop media,
two-way voice and actual stream playback remain open.

## Windows — Discord media, Preview 0.1.6 candidate, December 13

Local `codex/windows-desktop` tested at 369db2e26, unpublished. Main aa7e63e75
and #512 unchanged, CI and audit green. [Delayed connections](ROUTING_RESEARCH.md#windows-discord-media-on-delayed-connections-2026-12-13):
separated idle time from TLS parsing and collected the first short writes
on the two local asset hosts. Host browser/system tests 45/24, guest
51/28 passed. ARM64 and x64 unsigned packages, checksums and
`windows-media.log` in
`crates/slipstream-windows-adapter/target/dist/system-preview/media016/`.
Edge in three isolated gateway runs loaded all nine images and parsed
Wave three times. **Open**: identity curl 56 at 24,362/173,015 bytes.

Windows 11 paused. Both installed shortcuts still use 0.1.5. Tested System
0.1.6 from `%LOCALAPPDATA%\Slipstream System Preview\candidate-016`
(EXE SHA256 `dc30b53cfd0cbd5d439eea21f65780ff07df9cb409fe63af846b4fdb3d6dfc78`).
All three Wintun trials restored the baseline. No preview routes or
adapter remain. **Desktop media failed** despite Edge avatars and Wave.
[Same-pack comparison](ROUTING_RESEARCH.md#windows-desktop-sticker-picker-2026-12-13)
in the isolated gateway completed 12/12 small WebPs and 0/12 full PNGs.
Local receipts in `media016/desktop-20261213/`. The strengthened
`system-smoke.ps1` rejects a truncated animation offline. The follow-up
above isolates the stall on the upstream side of the relay.

## Windows — Discord media, Preview 0.1.5, December 13

Local `codex/windows-desktop` after 40a4030f0. Main aa7e63e75 / #512
still green, Windows work unpublished. User reported broken images and
voice on installed 0.1.3. Reproduced TLS timeouts and three UDP sends
without a completed voice connection. Never use Geph for these services.
Header pacing restored TLS on two addresses per image host. Based on
the 0.1.4 trial, 0.1.5 uses it in fallback modes too. [Media evidence](ROUTING_RESEARCH.md#windows-discord-images-and-voice-setup-2026-12-13).

Local 0.1.5 unsigned ARM64 and x64 packages, SHA256SUMS, build logs and
`windows-media.log` under
`crates/slipstream-windows-adapter/target/dist/system-preview/media015/`.
Installed ARM64 browser a6c6fb4e3861 and system f5f9cb13d0e0. Host
42 browser / 19 system and guest 48 / 23 passed. Browser proxy 9/9
avatars across three fresh Edge profiles. System trial decoded two
avatars and parsed compressed Wave. **Open**: raw Wave disconnects,
Edge system routing only completed one of four image sets within the
deadline, and real Discord attachments, two-way voice and streams
remain unverified. Next correlate fresh Edge transport and timings, then
observe discovery counts during a real call. No credential or chat data.

Windows 11 paused with both previews installed, no active preview,
no temporary routes or adapter and original DNS and proxy. User signed
in to Discord during the 0.1.3 session. Avoid inspecting chat windows.

## Windows — Discord cold start in Preview 0.1.3, December 13

Local `codex/windows-desktop` tested at 6e083cf7a71a. Remote main aa7e63e75
(#512) green, no remote Windows branch or release. Local unsigned ARM64
and x64 packages, `SHA256SUMS`, `cold-runs.log`, `system-012-trial.log`
and `system-013-trial.log`
under `crates/slipstream-windows-adapter/target/dist/system-preview/discord/`.
Verified both installed ARM64 previews (browser ae2d55419be6, system
c64fd9684a33), shortcuts and system preflight. Host 40 browser and
16 system tests, 46 Windows ARM64 browser tests and Clippy passed.

[Discord observations](ROUTING_RESEARCH.md#windows-discord-first-load-and-desktop-startup-2026-12-13):
fresh browser relay and Edge sign-in form 3/3, plus visible Edge login
without refresh. On the 0.1.3 system trial the installed Discord client
passed the update check and displayed the sign-in form on one normal
Start menu launch. Verified the desktop window separately from Edge.
HTTPS and two UDP STUN checks passed. IPv4 routes, DNS and proxy matched
the baseline after exit. Zero preview adapters, routes or client processes
left. Windows 11 paused. Both previews and Discord remain installed.

No account used in the initial sign-in screen test. Repeatability
of desktop startup, browser handoff and native x64 execution remain open.

## Windows — foreground IPv4 System Preview 0.1.2, December 13

Local `codex/windows-desktop` after 3bb784529da8, no remote branch or
release. Base aa7e63e75 / #512 green. ARM64 and x64 local unsigned packages,
`SHA256SUMS`, `browser-checks.json` and `edge-final.log` in
`crates/slipstream-windows-adapter/target/dist/system-preview/`.
Installed System Preview (EXE 492010dc0911, Start shortcut with `--start`,
use Run as administrator) and Browser Preview 0.1.2 in Windows 11 ARM64.
Verified both installed payloads and shortcuts. VM paused after cleanup.

Two 90 s trials (initial and final) passed HTTPS and UDP STUN via Wintun
and captured Discord TCP. Both verified baseline restoration. No adapter
or routes left. The driver may remain. ARM64 offline tests 20 system and
41 browser, host 85 scoped Rust tests, two packaging tests and ARM64
Clippy passed. System smoke script checked for preflight, hash rejection
and stable baseline only. Native x64 trial and optional Geph exit untested.

[Discord observations](ROUTING_RESEARCH.md#windows-11-system-preview-and-discord-2026-12-13):
Edge login rendered on the second attempt. Desktop got the manifest in
four seconds, then the updater rejected the install plan. Reinstalled
official Discord normally. With the adapter off its requests reset (10054).
See the follow-up trial above for the outcome after reinstall.

## Windows — adaptive Browser Preview 0.1.1, December 13

On `codex/windows-desktop` after `8573d0e45`, upgraded the Windows 11
ARM64 guest from 0.1.0 to 0.1.1 and verified the final installed payload
hashes, Start shortcut and uninstall entry. Fixed the NSIS comparison that
rejected an existing installation. Local unsigned packages and evidence
are in `crates/slipstream-windows-adapter/target/dist/adaptive-preview/`
(`checks.json`, `windows-final.log`, `windows-fresh.log`, `windows-native.log`).
35 offline tests passed per Windows architecture (x64 emulated), plus an
ARM64 stall check. The real x64 Geph client passed SOCKS loopback and
shutdown. No account or Internet exit tested. No remote run or release.

Edge played a short YouTube video in the initial 0.1.1 build. After peer
ranking, Discord rendered a login form in headless Edge on attempt 3/3.
The installed dashboard opened, but Parallels did not deliver tab changes
on the final check. See [measurements](ROUTING_RESEARCH.md#windows-11-browser-preview-2026-12-13).
Test processes and profiles cleared. VM confirmed paused. Next measure
cold-start reliability in ordinary Edge and qualify an opt-in Geph exit.
This is isolated browser HTTPS only. Native Discord and UDP are out of scope.

## Windows — per-user Browser Preview, December 13

The [optional browser build](../crates/slipstream-windows-adapter/README.md#browser-preview)
on `codex/windows-desktop` uses isolated Edge/Chrome, the bundled route
classifier and the shared address planner for direct HTTPS. No SCM, driver,
system network or Geph setup. The unsigned NSIS installers and SHA-256 list
are local in `crates/slipstream-windows-adapter/target/dist/browser-preview/`.
Both ARM64 and x64 payload pairs match the MSVC cross-builds byte for byte.
Eleven offline tests passed on macOS, including the reserved DNS worker
capacity and a half-close with 512 KiB + 17 bytes. The manual HTTPS test
returned complete Example Domain, GitHub and TestGlider HTML. One subsequent
GitHub sample reached the 25 s client deadline at 493240 bytes. A paired
recheck completed through both paths (539763 bytes via the relay, 539999
via system curl). The reason for the intermittent timeout remains unknown.
The new Windows workflow passed actionlint. No remote run or release yet.

Build `935ee64c5` installed per user on Windows 11 ARM64 in Parallels.
Verified both installed hashes, Start shortcut and uninstall entry.
16 offline tests passed natively and 16 under x64 emulation. Edge rendered
Example Domain and GitHub. Entering rust-lang.org on the Russian dashboard
opened a styled page. TestGlider stayed blank, then showed broken layout
and a missing image on reload. **Public HTTPS check failed.** Windows curl
timed out at 17,898 of 241,531 bytes both directly and via the preview.
The test now preserves curl results when the peer leaves a tunnel open.
That regression passed on ARM64 and macOS. See local `checks.json` and
`guest-validation.json` beside the installers.

Closing Edge removed the profile, listener and preview process. Removed
staged test files and kept the installation. Parallels 27.0.0 aborted
during pause after cleanup. Windows booted back to sign-in and the VM
was then confirmed **paused**. Next isolate the incomplete transfers on
the guest before claiming reliable page loads. Native x64 installation
and production service qualification remain open.

## Windows — service diagnostics and sleep/wake, December 13

Work on `codex/windows-desktop` started from `aa7e63e75`. The [diagnostic
tool](../crates/slipstream-windows-adapter/README.md#windows-diagnostics)
and service cross-built for MSVC x64 and ARM64. The macOS host passed 243
Windows adapter tests and the synthetic PowerShell sleep/wake cases.

On Windows 11 ARM64 in Parallels, both diagnostics ran as a standard user
after SHA-256 verification (x64 under emulation). Both reported an absent
service and Modern Standby via `--json` and rejected invalid arguments with
exit code 2. The ARM64 dialog displayed the same state. UI control was lost
before the refresh and close sequence could be verified. The test process
and files were removed. The awake System event query returned only the
watermark. No service was installed and no network configuration was changed.

Next run the native x64 and ARM64 workflow, including dialog refresh/close
and no-sleep rollback. Then run the [attended sleep/wake test](RESILIENCE.md#windows-sleep-and-wake)
on a disposable sleep-capable Windows host. VM pause is insufficient.
Updater and uninstall orchestration remain open before production routing.

## Preview .38 — published for macOS on Apple Silicon

[Slipstream .38](https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.38)
was published on December 12 at 23:16 UTC. The [publisher](https://github.com/aiwaki/slipstream/actions/runs/49038944458)
promoted the verified main build from `a968949adfb5675a572cb860230008fe38b78ebe`.
The release ID is `479919979`. All 12 public file identities, the signed
manifest and the downloaded updater archive and signature were verified.

The [packaged test](https://github.com/aiwaki/slipstream/actions/runs/49032044210/job/150825916480)
opened the portable tray and verified that it displayed the version with no
update actions. Only an eligible copy in `/Applications/Slipstream.app`
checks for updates and offers to install them.

[Main CI](https://github.com/aiwaki/slipstream/actions/runs/49032044210/attempts/2)
built candidate `16641534861` after Geph revision 7 became available.
Manifest SHA-256 `b47d517e63e26712f9e973d827dc2641dbb017126de6f17a7359809e3d3475b7`.
The [dependency audit](https://github.com/aiwaki/slipstream/actions/runs/49032044206),
[readiness checks](https://github.com/aiwaki/slipstream/actions/runs/49035309844)
and [both updater tests](RELEASES.md#preview-38) passed.

The [public .37 → .38 menu update](https://github.com/aiwaki/slipstream/actions/runs/49042166676)
committed. The [interrupted update](https://github.com/aiwaki/slipstream/actions/runs/49042776703)
restored .37. Both reports passed independent verification against the
same published files and observer.

On December 13 the attended menu update from .37 to .38 passed on a
physical Mac. All 809 installed files and links matched the published DMG.
A Swift Accessibility check found one enabled update action in Applications,
none when running from the read-only DMG, and one after restoring the
installed menu bar app. The test ejected the DMG. The daemon and embedded
Geph kept their PIDs across the menu switches and the heartbeat advanced.

Safari and Chrome rendered TestGlider and Example Domain. External Geph
stayed active while Slipstream reported `dormant` with PF off. These browser
observations cover the combined setup only.

## Preview .37 — published for macOS on Apple Silicon

On December 3 UTC the fifth authorized Geph run passed for main
`7a14891e3043ef0864cdcd9df2cf6cebe17b22ec`. Signed candidate `15717145747`
came from [main CI 47101109848/1](https://github.com/aiwaki/slipstream/actions/runs/47101109848).
The manifest SHA-256 is `badfaad5cb20f1b1f23c8c55efc183443f1270ab2b8e96c1d010db11381c4868`.
The notification was delivered and removed in attempt 1; the runner still
listed its removed app in LaunchServices after five seconds. The targeted
notification and cleanup check passed on the same archive in attempt 2.
The [dependency audit](https://github.com/aiwaki/slipstream/actions/runs/47101109310) passed.

Safari and Chrome each rendered all four sites. On the first navigation to
`xpersonatoy.com`, Safari showed usable content in 7.539 s and Chrome in
7.073 s. The daemon kept its PID and its heartbeat advanced over 1,800.115 s
of background observation. Cleanup passed. Both hosted attestations and the
reports were verified against the signed candidate. [Readiness run](https://github.com/aiwaki/slipstream/actions/runs/47107636049)

The [native update and rollback](https://github.com/aiwaki/slipstream/actions/runs/47107629956)
passed 87 checks. The [packaged updater](https://github.com/aiwaki/slipstream/actions/runs/47108866762)
passed 13 checks for the same pair. It installed .37 after acknowledgement
and restored both the .36 app and daemon when interrupted before acknowledgement.

[Preview .37](https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.37)
was published on December 3 at 13:48 UTC. The [publisher](https://github.com/aiwaki/slipstream/actions/runs/47118868257)
promoted the qualified archive. The public release ID is `467810931`. It lists 12 files, including the 151,141,824-byte Apple Silicon installer.
In the [public .36 → .37 menu update](https://github.com/aiwaki/slipstream/actions/runs/47123819582),
the user cancelled the first offer, discovered the update again and confirmed
it. The new app acknowledged the installation and the watchdog exited successfully.
In the [public rollback check](https://github.com/aiwaki/slipstream/actions/runs/47126354905),
stopping .37 before acknowledgement restored .36. Both public runs passed
verification against their published release files and observer
`b7b7513fff001fca70928404f0c3ae39f3559bd3`.

## Preview .37 — earlier candidates

The [packaged lifecycle on main `7e3e7794`](https://github.com/aiwaki/slipstream/actions/runs/47093895920/job/144219075430)
received the worker's request and the original browser's retry 7.349 s apart.
The fixture requires at least 7.5 s. [PR #502](https://github.com/aiwaki/slipstream/pull/502)
started the eight-second observation at the first matching document request.
It also suppressed a recovery signal when a finished document was waiting
for a subresource. No Geph dispatch used the earlier archive.

On the earlier `c46c7501` archive, the [packaged Chromium check](https://github.com/aiwaki/slipstream/actions/runs/47080744286/attempts/2)
passed with one navigation in 9.957 s including cleanup. The
[native update and rollback](https://github.com/aiwaki/slipstream/actions/runs/47087301261)
passed 87 verifier checks and the [packaged update and rollback](https://github.com/aiwaki/slipstream/actions/runs/47088334467)
passed 13.

## Preview .37 — Safari relay and Geph connection setup

An unrelated Geph preference read could pause every relay on the daemon's event
loop. In a Safari 27.0 loopback test, the corrected relay delivered the
render-blocking script and Safari applied the expected style while another
connection was still waiting for its preference read. A new connection reads
the current console user's settings even when a previous client disconnects.

A stalled SOCKS CONNECT response used to keep an exact-host session open and
prevent recovery from draining. The corrected client released the session
after 8.0 s in the same loopback experiment. Regression tests cover fragmented
replies, invalid replies, cancellation and changes of console user.
See [Routing Research](ROUTING_RESEARCH.md#2026-12-03--a-blocked-geph-preference-read-stalled-unrelated-safari-resources).

The monitor also used to treat a listening control port as proof that a new
Geph process had established a session. The first failed connection could
then place the backend in a 30 s cooldown. The regression now serves the next
request when the owned process reports its first session. A late observation
of the previous process cannot overwrite that result.

The public site still needs a Safari measurement through the signed candidate.
The December 3 run below used the fourth authorized account-backed attempt.

## Preview .37 — December 3 Safari result

[Main CI](https://github.com/aiwaki/slipstream/actions/runs/47065770470)
and [dependency audit](https://github.com/aiwaki/slipstream/actions/runs/47065770489)
passed on `e2b5bc975c5c88842c19d83dcebcaab4801e608b`. Signed candidate
`15700886615` came from builder `47065770470/1`, manifest SHA-256
`ae1b09ce3dcdcede7151a3c8d1eb8e0e0d5c1d5d822ce3a52b1991a2c069cae1`.

[Readiness 47070510201/1](https://github.com/aiwaki/slipstream/actions/runs/47070510201)
used the authorized fourth position. Seven of eight site/browser measurements
passed. For `xpersonatoy.com` Safari finished the HTTPS document transfer in
2.052 s and still showed no main content at the 20 s deadline. Safari without
Slipstream took 6.604 s. Chrome with Slipstream took 10.698 s. Both cleanup
steps passed, the long soak was skipped and no readiness attestation was issued.
The local SOCKS observer reported `not_ready_at_navigation`. The report does
not identify which request delayed the page. See [routing research](ROUTING_RESEARCH.md).

[Native update 47070530048/1](https://github.com/aiwaki/slipstream/actions/runs/47070530048)
passed commit. GitHub cancelled the pre-ACK rollback before its first step
because a macOS arm64 runner was unavailable. The packaged update was not
started. Public preview remains [.36](https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.36).
This run consumed the fourth December 3 position. The fifth is reserved for the subsequent signed candidate.

The follow-up prepares the passive observer before installing Slipstream. The
next protected run should record whether the worker was ready before the
single Safari navigation and compare browser resource timing with the local
flow observations. Its end-to-end behavior is unverified. Keep the 20 s
deadline and the existing content and cleanup checks.

## Earlier .37 candidate 25ec968 — preparation for the December 3 Safari run

[PR #497](https://github.com/aiwaki/slipstream/pull/497) merged as
`25ec968916aa67b50395cee4dc4649da1b7568c0`. It adds passive observation of
the owned SOCKS connection during the first Safari navigation.
[Main CI 47028771274/1](https://github.com/aiwaki/slipstream/actions/runs/47028771274)
and [dependency audit 47028771327/1](https://github.com/aiwaki/slipstream/actions/runs/47028771327)
passed. The signed .37 candidate is artifact `15683821461`, manifest SHA-256
`9026f840c06636998d566022bae8ba22184e01ee6748a252df656ef9fd2e275d`.
The .36 → .37 [native update 47032088377/1](https://github.com/aiwaki/slipstream/actions/runs/47032088377)
and [packaged update 47033589170/1](https://github.com/aiwaki/slipstream/actions/runs/47033589170)
passed commit, rollback and cleanup on this pair. Readiness is still pending.
The [public preview](https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.36) is .36.

The owner approved position four on December 3 UTC for one fresh
`release-readiness.yml` run observing Safari. The shared count already includes
`47005758739`, `47007043970` and `47018651720`, in that order. At that stage only position four
was authorized. The usual three combined positions resume December 4 UTC.

After the budget change merges, verify the new main SHA's CI and dependency
audit and freeze its signed candidate's artifact ID, builder attempt and manifest
SHA-256. Run readiness with that CI run ID. For promotion, verify the native
commit and rollback reports against published .36 and that new candidate, then
the packaged reports against that same pair and native attempt. Require signed
readiness for the same bytes, including the browser matrix and 30-minute soak.
Both update workflows download OLD from CI `44633339140/1`. Its candidate
artifact `14583416096` expires at 2026-12-03T23:07:28Z.

## Previous .37 candidate a38dae80a — complete fragmented TLS ClientHello before route selection

[PR #496](https://github.com/aiwaki/slipstream/pull/496) merged as `a38dae80a`.
Its final PR checks passed, including the packaged browser, native lifecycle
and dependency audit. [Main CI](https://github.com/aiwaki/slipstream/actions/runs/47015759972)
and [main dependency audit](https://github.com/aiwaki/slipstream/actions/runs/47015759918)
both passed for that commit. The signed candidate is artifact `15677997741`,
manifest `0dcdcf9db9c4f792d04ea5baad3bc3bab34c3e3c733eecf8c3c1edaf59b32fe8`.
The [native update](https://github.com/aiwaki/slipstream/actions/runs/47018606074)
and [packaged update](https://github.com/aiwaki/slipstream/actions/runs/47019871283)
both passed. The normal update committed .37. Killing it before acknowledgement
restored the .36 application and daemon. Both cleanup checks passed.

[Release readiness](https://github.com/aiwaki/slipstream/actions/runs/47018651720)
again stopped at the Safari TLS error on `xpersonatoy.com` (20.116 s). The
same Mac loaded the site in Safari before install (16.500 s), and in Chrome
after install (9.044 s). The other six browser/site combinations passed. Both
control downloads returned HTTP 200 up to their 128 KiB cap. A Geph restart
fell within the Safari navigation in both runs. The new host-specific failure
was logged 19.7 s after Safari finished. Neither event identifies its socket.
This run produced no signed readiness report. It used the third shared
position on December 3 UTC.

On `42dec562`, a real TLS 1.3 server responded to a one-record ClientHello.
Splitting the same message before, within or after the server name reproduced
a wrong name or a first-payload timeout. The source change assembles the
handshake and forwards the original records before waiting for a response.
A certificate-verified loopback HTTPS client received all 33,600 body bytes
through the real handler with one upstream connection.
See [Routing Research](ROUTING_RESEARCH.md#2026-12-03--a-fragmented-tls-handshake-stalled-before-serverhello).
The Safari report from the previous candidate has no record-level evidence
to attribute that navigation to this defect. Qualify the changed source
before publishing .37.

## Previous .37 candidate 42dec562 — native startup and update results

[PR #495](https://github.com/aiwaki/slipstream/pull/495) merged as `42dec56244`.
Its product checks, native packaged browser and lifecycle tests, and dependency
audit passed. [Main CI 47002061329](https://github.com/aiwaki/slipstream/actions/runs/47002061329)
passed on attempt 1, including the native lifecycle and packaged browser.
Its signed artifact `15671247810` has manifest SHA-256
`9098d8e12526b1beb93bdefe0e141ef2dde17f67afb690d11d0068064d496784`.
The [source audit](https://github.com/aiwaki/slipstream/actions/runs/47002061425)
passed. [Delayed native Geph startup](https://github.com/aiwaki/slipstream/actions/runs/47005758739)
passed. Releasing the held port restored Restart without another menu click.
The original daemon stayed up (PID 2188, heartbeat 35 → 47), and the owned
client received 68,103 bytes over TLS 1.3. Cleanup passed. Both cases in the
[native .36 → .37 pair](https://github.com/aiwaki/slipstream/actions/runs/47005832453)
passed. [Packaged update and pre-ACK rollback](https://github.com/aiwaki/slipstream/actions/runs/47006683355)
also passed. The normal update acknowledged .37 and committed. Killing the
successor before ACK restored .36 with an advancing heartbeat. Both watchdogs
exited successfully and released the transaction lock.
[Release readiness](https://github.com/aiwaki/slipstream/actions/runs/47007043970)
stopped before the 30-minute soak. Seven of the eight browser/site pairs
passed. The system Safari control opened `xpersonatoy.com` in 8.517 s.
On the same hosted Mac with Slipstream active, Safari reached its own TLS
error page within the 20 s observation window. Chrome opened the same host
in 6.194 s. Both curl controls received HTTP 200 up to their 128 KiB read
limit. Neither measured the failed Safari connection. The daemon recorded one
owned Geph restart, 8.73 s before the post-Safari snapshot. The report cannot
attribute a route, an admission decision or a first upstream byte to that
navigation. The lifecycle test deliberately kills Geph only after the browser
checks finish, so that later action cannot explain the earlier restart. Both
cleanup checks passed. There is no signed readiness result
and the latest public app remains .36.

The next diagnostic needs to observe the failing navigation and upstream
connection together. Preserve the signed candidate and completed update
checks. The post-failure measurements alone do not justify a route change
or an unchanged release retry. Diagnostic artifact `15673793668`, archive
SHA-256 `bc40bd65cce91ef44e5d6952cd289a6fac2720c44a8eb879425989b381398200`.

[PR #491](https://github.com/aiwaki/slipstream/pull/491) fixed late native
startup. [PR #493](https://github.com/aiwaki/slipstream/pull/493) selected
.37. [PR #494](https://github.com/aiwaki/slipstream/pull/494) bound reruns
to the original signed builder. On the previous candidate the delayed startup
test refused a clean, absent PF anchor before reaching the menu. A
[fresh hosted Mac](https://github.com/aiwaki/slipstream/actions/runs/46991439492)
and a [second comparison](https://github.com/aiwaki/slipstream/actions/runs/46991997844)
confirmed the PF response. PR #495 corrected that fixture. The results above
are for its exact merged candidate.

Published .35 → .36 already passed [Cancel and Install](https://github.com/aiwaki/slipstream/actions/runs/46932093180)
and [pre-ACK rollback](https://github.com/aiwaki/slipstream/actions/runs/46958155211).

## December 2 — delayed Geph readiness after starting .36

The installed .36 reported `daemon-geph-not-up` after the root service had
started. The owned client logged failed connection attempts around the incident.
A later start had a different daemon PID, advancing heartbeats, active PF and
an owned Geph client reporting up. A failed start in .36 persists a stop intent
for crash recovery while leaving Start enabled. Start requires a completed stop,
so the offered action cannot resolve that state.

PR #491 ties each recheck to the original root PID and kernel start time in
microseconds. A late Geph response, a cached health sample, or a recovering
daemon can leave the manual check available. Only a fresh active observation
can trigger the one automatic check. A temporary Keychain error preserves the
configured client and prevents startup from being marked successful. Full
Stop still works, and crash recovery retains the saved intent.

All 256 tray library tests passed on Apple Silicon, including on the combined
source with PR #492 head 4ac111534. The tray suite used the same placeholder
sidecars as product CI. The protected Geph diagnostic
now includes an optional native-menu test (`diagnostic_only=true`,
`delayed_start=true`). At head `8f8f01dc8`, all required PR checks passed, including the
[dependency audit](https://github.com/aiwaki/slipstream/actions/runs/46907460439).
The packaged app passed the browser and service lifecycle checks on hosted
macOS. The hosted test later passed on the signed .37 candidate (see the top entry).
The standalone Geph client was running on the user's Mac on December 2.
Neither Applications folder contained Slipstream, and its root launchd service
was absent. [PR CI](https://github.com/aiwaki/slipstream/actions/runs/46907460143)

PR #490 merged as `405e02d05`. Head `6fabc1025` passed all 52 reset-wait
tests locally. Removing the deadline guard made the new assertion fail on the
first probe. The published .35 → .36 update and pre-ACK rollback subsequently
passed as recorded above. [PR #490](https://github.com/aiwaki/slipstream/pull/490)

In the GitHub Chrome contract on 0d97539f7 the browser PID and full command
matched after launch, but the process group changed. The observer now checks
the kernel process birth time for continuity and still rechecks the full tuple
before sending a cleanup signal. Both Chromium test modules passed (114 tests).
An isolated local Chrome 149 confirmed the process identity, then timed out
in Page.navigate. Hosted Chrome 151 passed on the corrected observer. The
recovery case made two document requests and loaded each expected stylesheet,
script and image once. [Chrome log](https://github.com/aiwaki/slipstream/actions/runs/46907460143/job/143553625217)

## Current continuation — 2026-12-01, preview .36

Physical checkout: `/Users/aiwaki/.codex/worktrees/geph-route-continuity/slipstream-codebase-audit-20260905`,
branch `codex/public36-qualification-december`, HEAD `cb96d764b7b02c80237500ddbe2f8fbf37df2461`.
PR #487 merged. CI 44721032306 and audit 44721032004 passed. The merged tree
matches the tested checkout. The shipped .35 and .36 builds are unchanged.

Public commit [46678220790/1](https://github.com/aiwaki/slipstream/actions/runs/46678220790)
finished on a GitHub-hosted macOS runner. Both release payloads were downloaded
and verified. At 15:34:21 UTC the runner received HTTP 403 on the anonymous
release feed (0 of 60 remaining, reset 15:46:56 UTC, 755 seconds away).
That exceeded the 60-second wait. One feed request, no app launch or update
transaction, no cleanup errors. Job 142751957035 failed. Result artifact
15504968507 was authenticated (SHA-256
`a85a2f7f99c37758567a0007efd731c0ffabc6ade52511050f6cb834de5e15cc`).
The watcher, report collector, source binding and evidence are under
`output/continuation-20261120/preview36-main/public-update36/reset-wait/attempt`.
The previous run 44711034559/1 stopped before starting the app. The local
preflight now authenticates the published release manifests independently of
the retention period of the historical CI ZIPs. Both attestations verified.
The hosted root qualification artifacts were still available through Dec 3.
No GetMac sign-in or changes to the user's installation were required.

The December follow-up gives the anonymous feed check its own time budget for
one hourly reset on the same macOS runner. The app's transaction keeps its
original budget. Commit/Cancel and pre-ACK rollback still require evidence from
the published apps. Preserve the prior failed reports. Do not rerun the old
workflow, substitute its feed or inject credentials. A workstation update
requires a separate agreed window.

## December 2 — bundled Geph dependency repair

The macOS Geph dependency audit for PR #491 identified three blocking
registry findings. This branch updates the Geph 0.4.3 vendor source to
revision 6. Both Darwin target graphs resolved with the reviewed lock, and the
source materialized from the original registry archive. A local scan with the
pinned OSV scanner found zero blocking findings across 408 registry packages
and six source-owned packages. Six informational findings remain. The existing
exception rules and source-review expiry were preserved.

A direct Dalek 3 upgrade failed three of four initial compatibility checks.
The adapted encoders passed seven tests, including old/new signed handshakes
in both directions. See the [wire test receipt](../security/geph-source-owned-review/dalek-20261202/wire/receipt.json).
PR #492 includes the application and Geph changes together. GitHub passed both
dependency audits, product checks, the Chrome contract and native Windows checks
on a6b9eb0e0. The final checks job flagged trailing blank lines in two extracted
RPC fixtures. The corrected extracts passed the seven wire tests and their
review bindings were refreshed. All required checks on 4ac111534 passed.
PR #492 merged as 08a171115. The [vendor build](https://github.com/aiwaki/slipstream/actions/runs/46904431860)
passed on GitHub, including the universal binary, synthetic tests, audit and
attestation verification. The [r6 dependency release](https://github.com/aiwaki/slipstream/releases/tag/geph-vendor-0.4.3-r6)
targets the same commit and contains all nine expected files. The 52 isolated
public-update reset tests passed on the merged dependencies.
The published .35 and .36 are unchanged. Original ZIPs for the two root reports
from 44635969609/1 were checked against the live GitHub SHA-256 digests on
December 2. Their first expiry is December 3 at 23:17:06 UTC. The observer
still needs to complete an ordinary public update and pre-ACK rollback.

## Previous checkpoint — 2026-11-20, preview .36

Physical checkout: `/Users/aiwaki/.codex/worktrees/geph-route-continuity/slipstream-codebase-audit-20260905`.
Branch `codex/public36-feed-reset-wait`, HEAD
`4344a9d51cffe035552325ef9414a6de9579d34c` (PR487), based on actual observer
merge `e1f1a6ea5f51dd48998fa7cb27b19e41256c1345` (PR486).
Frozen published product remains `a598fe8e7d4954f0b0892e9af2d3960c00b018a4`,
product tree `acc25810dcbf1363bed63fe5b22bf3b5146b0f4d`.
Observer tree `c47fc47a08f15caf6418b8148f5dbb9a1c1d947c` equals actual tested
PR merge `ad4606db44a1b34807e3aa871b4be0f381172217` and PR head7bf5832b.
All dirty GetMac/docs bytes were preserved at the branch switch; snapshots in
M/public-update36/pre-merge-switch. Public commit44711034559/1 failed before OLD launch: anonymous feed403/remaining0.
Observer55009 and collector79100 terminated0; no retry has been started.
Do not replace this checkout with the older dirty Developer locator.

M=`output/continuation-20261120/preview36-main`; Q=`M/qualification`.

**Active gate:** all hosted qualification accepted. R44636045133/1 passed97checks;
collector59112 and unchanged offline verifier terminated0. Verification SHA
`bee22baba75d5f5cb3b6ede368305d12cd338094ef98029a7f7ac085300f2eeb`.
Root and independent review checked17evidence+6source files+6attested subjects,
ZIPs and actual crypto verification. All4hosts usable in Safari and Chrome.
Soak1800.001s/3600samples/maxgap0.659s;11zero counters, stable daemonPID,
advancing heartbeat,cleanup[]. Q/r-independent-review.json SHA31be09649084b82596e4e3bcc79c1bd7ef98c998139107e000c3871b60b79c1c.
G44635969609/1 accepted87checks;30evidence+9source files; cleanup[].
P44636842093/1 accepted13checks;14case+5source files and bothZIPs/16members;
commit/realACK and preACK rollback/quiescence accepted, cleanup[].
G verificationSHA109aa5d3/rootSHA37186162; P verificationSHA698ae73c.
Independent P receiptSHAf3742600. All observers/collectors terminated0.
G/P/R each submitted one POST only. R ordinary UTCNov19 budgetposition1/3.
No accepted checks need repeating. Publisher44641903438/1 SUCCESS;
dispatcher83671/observer54076/verifier13581 terminated0. Published .36 release452085648.
Post-publication receiptSHA19207a7687192865273a98e436945ae284f1285c91757a3a5d33b19d7c97b36a
passed109checks,12assets/3actualcrypto verifications. Root rehashed22local+4external
files. Same6candidatepayloads; previous35assets retained, title archived only.
No application payload downloaded/executed locally. Independent publication review
CLEAR; receiptSHA59b3d685bd6ec941411f99e64d0d71173542c50197bdb87ebf726ff3a98fa9af.
Do not repeat publication or accepted qualification.

**December 2 dependency update.** The earlier green audits describe the published
candidate. New advisories blocked both audits on the December changes. The app
dependency update replaces cookie, url and the Dalek signature stack. The native
Apple Silicon app audit scanned 372 packages and found zero blocking advisories
and eight informational findings. The four consumer locks agree on the fixed
curve version. Core tests and the production Windows cross-check passed on
Rust 1.85, the new minimum for those two crates. The separately bundled Geph
client has its own dependency graph and audit.

**Main accepted:** CI44633339140/1 and dependency-audit44633339135/1 SUCCESS.
All12common consumers plus Windows and all4audit jobs passed.
Watcher57048 and metadata collector61146 terminated0; do not repeat.
Candidate artifact14583416096,455135182bytes, expires2026-12-03T23:07:28Z;
manifest `e4d4ed65c7c4bf78036ff53afc507d2e414f52cf4a29a596273f241e2361a568`.
Watcher SHA `f4e36d565a1cfeac6e9df3e5d4d504738407ad2c08a015f97d7f9efbf130e8ae`;
candidate receipt SHA `6e5c40ed7e32a5df89b43c5b035280fc56132a3789fd2d25a63b8af18fb8fab3`.
Root rehashed31evidence files. This is metadata/notification acceptance;
local payload authentication remainsfalse. Hosted G/R authenticate actualbytes.

**Audit accepted:** `M/audit-report/verification.json` binds actual main source,
app/Geph uploads and canonical reports; blocking0. Root checked25evidence and
120exact Git source files. Compatibility projection `audit-evidence.json` SHA
`eede6aeb4138925514b36e11a94775c7ff73a7f6fb24c2761efc5798fc9b12d6`
is independently/root accepted,30file+3parent closure, flat copies byte-identical.
Primary verification SHA `ef0e9f1397c534ea705a01d4a531a310a8bbe948da736cf6ee81683df9a8dde9`.
App raw OSV independent recomputation is not claimed; Geph recomputation passed.
Chromium integrity-only review expiresDec3; Geph source reviewDec10.

**In progress:** PR487 source follow-up. Current head4344 is pushed. New CI44721032306/1 is running/partly queued;
audit44721032004/1 passed. Only watcher64262 monitors them, under U/reset-wait/pr,
with35s polling. One transient metadata GET EOF recovered; read-errors.jsonl retains
it. All3 earlier review threads are resolved after fixes/explicit canonical-policy
disposition. No merge/new public dispatch occurred. New checker21509070 has10
focused tests including exact late-start boundary; preparationbee40c038a1e7cdf0790fba33f600cdabfc1a311316b503377413acba3fee520.
Unbound attempt updated only literal pins to head4344/newCI/newchecker; prior11files
archived in attempt-before-deadline. Preparation0f7c2c589f26ee966318f6a8391df1a2876e2dbbf8020c4e0df9e7538d42aab4;
binder28896a9a0bcf9862e1cbce6e6b83a07e7849ab3b07eeeaa088783d871bcb3361.
Root rehashed current files and confirmed all4helper function ASTs unchanged.
Actualmerge/proof/publicrun pins remain None/PENDING; preserve priorfailedrun.

Initial headc86 CI44713668357/1
(8success/5expected skips) and audit44713668501/1 (4success) passed. Exact tested
merge6793c63d20a739ec5db9f8d126dc9ab9c957ba10/tree dd67e16320d73435b8985ff8ccc4c2476a4d7cc2.
Terminal receipt448b1e9f5193dc861cf552653826629a1d7ee58aed6956a678dbf808a224c422
is archived under U/reset-wait/pr-c86f08599a61675ca949b0bac64b056e278f369b;
watcher45086 terminated0. Merge was refused because review threads were unresolved;
no merge or new public dispatch occurred.

Two review findings were confirmed and repaired: socket inactivity timeout was not
an overall read deadline; a scheduler pause could occur after the late-wake check.
The source now uses an owned POSIX interval timer, rechecks the second-probe cutoff
after timer setup and validates the observed start before admitting OLD. The
original sampler and canonical date parser remain unchanged. The third finding
requests broader HTTP parsing; this is intentionally outside the observer's
canonical admission policy, now explicit in DECISIONS. No unsupported header can
trigger a retry. Focused pair/reset baseline360passed/15existing skips; final reset
suite46passed, including actual 0.05s interruption of a blocked local read and both
late-start cases. Independent source review CLEAR; U/reset-wait/review-fix-tests.json.

New schema2 checker includes the final observed-start bound; its predecessor proof
and the failed first public attempt remain retained. U/reset-wait/attempt helpers
remain unbound with both public run IDs PENDING. Refresh only literal source/check
pins after fresh PR CI and actual merge; no rerun or source-discovery shortcut.
The new attempt inventory must contain exactly failed44711034559/1 and no others.
Published product a598 and all accepted G/P/R/publication gates are unchanged.
This observer repair does not change product-level recovery from API rate limits.

**Next action:** public commit is NOT accepted. Existing44711034559/1 failed
at prelaunch anonymous feed admission before OLD launch, HTTP403/remaining0.
One request at2026-11-20T09:30:38Z; that egress reset was09:30:46UTC. Reset time
passing does not establish quota for another CI-IP. Do not retry automatically,
rerun the old attempt, inject a token or substitute feed. Reconcile this concrete
external failure before preparing any separately admitted next attempt.
U=`M/public-update36`. Observer55009 and collector79100 terminated0. Collector
U/commit/artifact-authentication.json authenticates failed report artifact14616623753,
109616bytes, SHAc923df14014d6bd7bf403f38d46f02c33a90846dd6aaa55e9f8233d01970b31c.
Root checked ZIP/extracted member hashes, metadata and uploader log. Result has
identitynull,transaction_observedfalse,cleanup[]. No success context exists;
unchanged success verifier was deliberately not invoked. This is external refusal,
not an observed installation failure or accepted public update. Root failure receipt
U/commit-failure-root-review.json SHA f0dd0afe0f3c72fea071ffe44a70827aac7a51e20a016ec0122acbd926edfda6 records the exact boundary.
Independent review confirms38retained files, exact upload identity and two source
files proving feed admission precedes install_old/launch. Receipt
U/commit-failure-independent-review.json SHA7f0250b1e0e53ebc914df6a40f50190d9a12ac6bb8d858a49c30be7038a77bd8.
Dispatcher13035 completed0 with one POST; discovery22285 proved one exactrun.
Observer e1f1a6ea; created2026-11-20T09:28:36Z. Source/run literal-only binding
independently CLEAR (run review230f193d). No native/user-Mac effect occurred.
Rollback remains PENDING until a real accepted public Commit+Cancel.
PR486 CI44708434135/1 and audit44708433978/1 completed SUCCESS; observer3709
terminated0. CI8successful/5legitimate skips; audit4successful. Terminal receipt
U/pr/watcher-receipt.json SHA56ba20192ad8dd2636473c4c70b00a4598689917836036246837e92fe5b6d716.
Root rehashed18retained files and exact six-file checkout proof; independent
review CLEAR,cdf66fe5af0bfd0ef741ace89d433a23411d1bb2f32b41abc8a9c7593a192cc8.
Actual CI/audit checkout IDs136193806756/136193897797; proof SHA234e6fce17758029d290fd7c2adc80e3b74f80f7bad4b1d2fecdca909c90c7d9.
PR merged with expected head; actual tree equal verified by fetched Git objects.
U/pr486-merged.json SHA933c9c02f3181c614530f0d6d74aedaa14bf33c95429280101fb1550def20315.
Private source binder executed once: U/commit/source-binding/receipt.json
SHA2f489d18f93a219460611b8bc1dc33d544ce72a07357440a445b416c83817039.
Only actual observer/PR/proof constants and exact source hashes changed;
semantic functions and checker unchanged. Pins SHA7609a577bd7f27257ce7cd7ebeb62d0f8fcd0169e805828ef86148d2b835a0e5.
The source-binding snapshot retains pre-dispatch PENDING pins; current commit pins
bind actual44711034559/1. Rollback remains PENDING. Preflight proved zero priorruns.
Source helper review receipt U/commit-preparation-review.json SHA2e7074e79d4acbfdb43f79acba4feba1026f4cc4c300aa8fbb62debe452e40d8.
65focused tests and actionlint reused; no unchanged suites repeated.
The one commit attempt is now authenticated failed evidence. No rollback dispatch
is permitted from this result. Anonymousfeed remains unchanged.
Do not rebuild/repeat candidate G/P/R or publication. No workstation installation
is authorized by hosted gates; GetMac stays inactive and uncommitted.

**Reusable PR result:** CI44567315717/3 SUCCESS; actual build/browser/7native
Stop-Quit cases and4authorizations verified,cleanup[]. Evidence under
`output/continuation-20261120/github-recheck/build-retry`; root rehashed12new+
62reused files. Product/Windows reused attempt1,Chromium/checks attempt2.
Observer43215/collector84099 terminal0. No repeat required.

**Deferred GetMac:** eligibility confirmed, login declined, OAuth tab closed.
No account connection/payment/repository transfer/variable activation.
The reviewed opt-in workflow remains local/uncommitted alongside CURRENT_STATE
and RELEASES; do not accidentally publish it. Main source checks read committed
Git objects, never this dirty ci.yml. Preparation:
`output/continuation-20261120/alternative-runner`.

**Open gates:** ordinary public update and
rollback, installed Mac/browser validation. Published .36 accepted; .35 assets preserved; OLD35
candidate13793810157 expiresNov24. Fresh user-approved window is required for
workstation validation. No local native tests/builds, app payload downloads,
apps/services/network/account/external-Geph/learning changes occurred.

## Historical checkpoint — 2026-11-10 (superseded)

The following evidence remains historical; its next-action labels are not the
current work plan. Use the compact continuation above and reconcile live state.

M=`output/continuation-20261110/source-review-refresh/main-r5`;
Q=`M/qualification`; S=`output/continuation-20261110/sqlite-repair`.
All following run IDs are attempt1 except CI42874103966/2.

Merged source replaces vulnerable bundled SQLite with libsqlite3-sys0.39.1 /
SQLite3.54.1 using a manifest-only SQLx derivative. Schema2 binds raw OSV
receipts to projections. Disposable Chromium launcher verifies kernel executable
identity and bounded pre-exec transition instead of mutable argv. These changes
alone do not establish the cause/fix of every reported browser/Discord failure.
Prior focused test and PR evidence below remains reusable; no broad suite repeated.

### Accepted exact-source evidence

- PR476 CI42872342720 and audit42872342955 passed;5 required checks and4 resolved
  review threads before merge. Equal PR/main tree proved. Evidence under
  `output/continuation-20261110/source-review-refresh/pr476-kernel-identity`.
- Geph r5 automatic producer42874104205 accepted.9release assets,3artifacts,
  10actual crypto checks,33synthetic cases, exact raw OSV recomputation/SBOM,
  arm64+x86_64. `S/producer-r5/acceptance.json` SHA
  `1ab76996ba77b2c265090935744a0ca0f800ecb9f160351058b2b378fefe8299`.
  r5 tag binds main5a; GitHub immutable-release protection is false, so do not
  claim platform immutability. Binary was statically checked, never executed.
- Main CI42874103966/1 hit only r5-not-yet-published404 during packaging.
  After r5 acceptance ONE failed-job rerun produced CI42874103966/2 SUCCESS;
  unchanged green tests were reused,8packaging jobs executed. All12consumers pass.
  `M/ci-attempt2/watcher-receipt.json` SHA
  `f004c07416b9d8ee892d00a0ad9b0626a49e9a4b52e03cc0bc59313653f2e6ed`;
  candidate receipt `0452cdf10302438ed552e520f51e21e321c1758bdf021f48712c1c1c0069c666`.
  Candidate artifact13793810157, manifest
  `65748e547a3f36abaf728fa310a41e83e53a743daf708755028d39f8fb18014d`,
  ZIP metadata digestdc62d0260ab1c9cc887a72f7a68d66abe57ca95cea76b8eea2cd39aad1027fbe,
  expiresNov24. Initial local metadata receipt honestly says candidate_authenticated=false;
  actual six-file verification was subsequently performed in R/G/P hosted consumers.
- Main audit42874103977 accepted. `M/geph-audit/verified-receipt.json` SHA
  `c54cb98ee863d4536260fd4be33e43c82e99930feb3c644d7ad3c6adcddcf895`.
  407scanned+4owned; blocking/exceptions/affected/unresolved0, informational4.
  Root rechecked16pins; raw OSV report recomputed byte-identically. No rescan.
- R42880931292 SUCCESS.6signed reports authenticated with actual gh verification.
  All4hosts x Safari/Chrome usable within deadline. Soak1800.112s,3600samples,
  maxgap.659s,11counters0, stable daemonPID/advancing heartbeat,cleanup[].
  Normal UTCNov10 budgetposition1/3; no budget exception or rerun.
  Pre-G140checks receipt d6f4218e139302f16a7aab55317e6dabd8ab60020032dff05c06f26a454627ce
  was superseded by unchanged full verifier AFTER accepted G:93checks PASS,
  `Q/readiness-r/verification.json` SHA
  `4b2c444862444d3963c134fb73d1a610e68609f9999456d667e5a2d631aab734`.
- G42887546582 SUCCESS,75checks. Real commit and crash-before-commit cases.
  `Q/native-g/verification.json` SHA
  `63610e105c6c2692beb305aa9756762996a54b9122ce08849ec4aebd893d889d`;
  root-acceptance `5f012fb5eca07240c66e3357a5aa2570a4e027a70faf88dcb94967cee3998da9`.
  Root rehashed36evidence/4source files. Independently materialized app-tree
  `5af7673d1314c60e70e23c8d9618408e5ee78c3dd888ab589cb96f304d0996ec`
  equals signed R tree. Exact OLD41634434348/1 sourcea0a60e080, manifest
  e71e6ea85e821c836fdd363af1989d4cac237a47586dd45c1f7a78dcc09f9deb;
  NEWCI42874103966/2 as above. Old app audit uses reviewed historical-policy path;
  this does not renew expired Geph r4 source review.
- P42888475035 SUCCESS,13checks. Real successor ACK/committed/sequence2/quiescent;
  real pre-ACK stop+kill/noACK/aborted/sequence2/quiescent and OLD restored.
  Both daemon heartbeats advance, watchdog successfully exits, transaction paths
  absent,cleanup[]. `Q/packaged-p/verification.json` SHA
  `9c86808a1c75da70489ffa424910c803b76d598467b3233e961af5323b9a743a`.
  Root rehashed14case/5source files. Actual submitted10inputs retained.

### Active publication and next action

Root reviewed guarded publisher, bound actual P receipt ONLY, then made ONE
POST after fresh main/CI2/audit/R/G/P, artifact expiry and complete no-collision
checks. Exec36103exit0. Actual build-app42890549828/1,source5a3e64b,
created19:58:11UTC, completed20:02:29UTC SUCCESS. Inputs:version0.1.9-preview.35,
preview_sequence35,release_candidate_run_id42874103966,
dependency_audit_run_id42874103977,readiness_run_id42880931292. No deprecated
qualification input or historical release_source override. No duplicate/retry.
`M/publication/dispatch-preview35.py` bound SHA
`e3f1277b0f477c5d9b4a14e160c2ed1f8862b7fe0a841f2ca6eeb05d39721eb4`.
Original preparation,pins,intent,preflight,response,discovery all retained.

Publisher42890549828/1 completed SUCCESS. Watcher28659 and one bounded
postpublication verifier54145 exited0. All12assets/tag/source match;3smallJSONs
were downloaded and their actual gh attestations verified (93checks). .34assets
preserved and title archived. `M/publication/publication-verification.json` SHA
`e9f6b0aa3e4d104741f17bd51518cee134ef4a7419f9d088f13b707ef9896752`,
release440846924, published v0.1.9-preview.35. Root rehashed21retained+1external
files. No app payload downloaded locally. Do NOT dispatch publisher again.
README.md/README.en.md and live About/topics reviewed: stable release-list links,
macOS Apple Silicon preview scope/limitations remain accurate; no edits needed.
RELEASES.md now records .35 publication and real gates, leaving public/Mac checks open.

Public .34→.35 updater remains UNQUALIFIED. No matching branch/openPR existed;
root created `codex/public-preview35-qualification` in the SAMEphysicalcheckout.
The patch adds ONLY3newobserver files plus the existing focused test
matrix using actual .35assets and preserved .34title/inventory. Root owns docs.
240module tests passed. The actual workflow/driver invocation contract now covers
32/33/34/35 in both modes:8changed cases passed; the240baseline was reused.
Public commit42899876525/1 FAILED before installation, created20:54:50UTC at observer1c6dd.
8sharedhelpers remain byte-equal; publicworkflow uses qualified product source5a.
No new CI bypass: existing classifier treats observer/test files as product, so
normal required CI/audit will run; R/G/P need not be repeated on observerSHA.

`M/public-update35/offline-verifier` was prepared from
accepted public34 verifier main67ceb, independently reviewed. verify.py SHA
0ac890bb931c18e0867fd6ff13bc2318adeb6ae4d8685150390afe1b7c03265e; pins SHA
259dd88350addc46cbd3a0269e0eff8e59d6adb4b4818d40d36b1100297083af.
17pure functions unchanged;4PENDING guard checks passed. Commit/rollback semantics unchanged; new
observerSHA and publicrunIDs stay PENDING. NEW bundle_tree comes from accepted G
expected.json and is distinct from candidate app_tree; never substitute hashes.
The actual observer is bound to1c6dd and commit run42899876525/1; rollback remains
PENDING. Frozen checker code is unchanged; current pins SHA
`aae50fe56aa9b0f18ac5b86e064e0307dae39f8fcd4d956f01454ceac45fcbb2`.
`public-commit/dispatch.py` made exactly one POST after source/release/expiry
and duplicate checks. Two earlier preflight refusals were before intent/POST:
actual proof uses checked_out_commit/tree; GitHub clears pull_requests after merge.
The corrected guard retains hashed pre-merge association plus exact live run/PR/tree.
Independent review passed. Prepared helpers/backups and corrections are retained.
No repeated main packaging gate is needed for this observer: exact PR tested tree
matches merged tree; the existing product candidate/G/P/R remain authoritative.
This follows DECISIONS503–519 / RELEASES626–635; normal main CI was not cancelled.

Public commit42899876525/1 is terminal FAILURE, evidence upload succeeded.
Artifact13802392333 (113385bytes), digest026ab27dd472be31aefa2e4e30c11752dc486bf54f4c92d53c9f76d940d841e6.
The original collector refused artifact creation20:58:28 versus uploadstep end20:58:27;
job ended20:58:35. Its metadata/failure remain preserved, no context/acceptance created.
Root retrieved only the exact bounded diagnostic ZIP, enforcing source/run/digest,
job window and safe extraction; receipt explicitly DIAGNOSTIC_ONLY with no acceptance.
Actual report: one AXPress menu-open returned-25204; exact .35 Install was enabled,
owner/ancestry passed, but supported AXVisibleChildren=[] and shadow frame invalid.
Install was never pressed, transaction_observed=false,cleanup[]. Feed prelaunch200,
anonymous remaining28. This proves an observer menu-interaction failure, not an
updater transaction defect or that delay caused the native timeout.
`public-commit/failure-analysis.json` binds report/AX/diagnostic receipt hashes.

Narrow source repair is ready on this branch: scripts/public_update_ax.py and
scripts/test_public_update_observer.py. After exactly one -25204 menu-open action,
up to8 fresh read-only observations (250ms spacing) retain the initial20s deadline.
Only supported empty visible-children plus validated owner/ancestry and exact-owned
shadow or finite zero geometry may be observed again. Foreign/ambiguous/malformed/
read errors fail immediately; only a fresh strict positive postcondition succeeds.
Native agent and independent public35 review found no blocker; root reviewed diff.
RED-before delayed-menu case failed, affected module121PASS plus3 newly added boundary
cases PASS (not a claimed single124case rerun). Reconstructed tool-result record
`M/public-update35/visibility-wait/test-execution-record.json` SHA
7abf357cacbbcd6f7bead4a5b1b9d4ad46454ddfdd7746e3eaa79784b32bc964;
full original stdout was not redirected. PR478 CI passed including packaged browser/lifecycle checks; no new public update validation yet.
This addresses one-shot observation fragility, not a proven explanation of the
native timeout. Persistent hidden menus still fail. Product/released app unchanged.

Separate output-only collector-repair/template57ae1a954369169a4f788b76bf579ff583e1a9e623742ba307bb23c5299d61b4
replaces the disproven step-end timestamp assumption with exact upload log
identity(name/id/size/digest/URL), bounded step timestamps and unchanged job window.
21pure fixtures passed, including real metadata-gap RED and negative bindings;
no API/native calls, no changes to original failed collector or offline verifier.
Root and independent review passed. Its auth receipt has a new explicit upload-identity
field and raw joblog hash; future rollback consumer must verify that closure too.

Historical November10 checkpoint, superseded by run42910934921/1 and the
current continuation above: quota refusal is authenticated in next-commit/failure-analysis.json.
No runtime defect/AX result can be inferred from42908459773. Old42899876525 AX
failure is separately preserved. Do not rerun either or dispatch rollback.
The one subsequent attempt after reset2026-11-10T22:02:07Z was prepared in
after-quota-commit with fresh no-active-run/source/public-payload/expiry checks
and both prior failures allowed explicitly. It passed feed admission and stopped
at fixture setup; it does not authorize another automatic attempt or rollback.
No token/feed override or retry loop was used.
R/G/P/publication/PR478 green tests stay reused. Fresh Mac window remains required;
no .35 install or external Geph/settings changes authorized by this wait.


Read-only Mac check20:42:43UTC Nov10 found /Applications/Slipstream.app version.31
and launchctl print system/dev.slipstream.tproxy returned113/service absent.
This is not full installed qualification. `M/public-update35/workstation-readonly.json`.
No .35 local install attempted. New workstation update requires a fresh agreed
window after failed .31→.34; old Nov5 permission window expired. Preserve backups,
settings/learning and external Geph. No app/CI harness on workstation. Before any
install follow canonical bundle verifier and after install verify:local-install;
then real browser/media/Quit validation. Do not claim all-site or Discord success
from the hosted fixed-site/soak checks. Normal account-backed budget3/UTCday;
Nov6 exception expired. Existing goal must remain incomplete.

## Previous source repair evidence — 2026-11-10

Physical checkout: `/Users/aiwaki/.codex/worktrees/geph-route-continuity/slipstream-codebase-audit-20260905`.
Branch `codex/source-review-refresh-20261110`, PR476. Last pushed HEAD
84438bcbecec00188e67e92058a776e17a99c3a8; main/base remains
1edbe80c33b2c7e1f90ecae86bb8c018aca3b9d5. Schema2 follow-up is committed and pushed; fresh exact-head CI/audit running. No workstation app/service/
network changes or app downloads. Active goal remains incomplete.

The original refreshed review passed, but audit42842890479 failed for bundled
libsqlite3-sys0.30.1 CVE-2026-119375/RUSTSEC-2026-0459/GHSA-72w2-rjgg-q729.
The repair selects official libsqlite3-sys0.39.1/SQLite3.54.1 through an exact
sqlx-sqlite0.8.6 manifest derivative. All51 Rust files are unchanged; exactly two
lock records change,488 others stay. Native SQLite remains disabled; no exception.
SOURCE1fdd3e49418c7a47e06e092dbac411cb8c41022e6688b7115a071bd89c81f9c8;
lock2d017b845167e97d0a2178acc589851aeffa2269809fca8c63de0d0c925d4143.
Geph0.4.3-r5 is not built/published yet; r4 remains immutable. Producer extends
its existing30 synthetic cases with3 SQLite cases in the same build.

Evidence S=output/continuation-20261110/sqlite-repair;
A=output/continuation-20261110/source-review-refresh/pr476-r5.
Reuse the unchanged287 affected-area tests, both macOS locked metadata graphs,
3 isolated SQLx cases and6 old/new engine cases each. The old engine reproduces
the disclosed defect; fixed engine zeroes the tail. Peak spike RSS167MB. This is
not evidence that SQLite caused the user's network symptoms or a compiled-Geph claim.

For pushed8b933fb1, CI42853411066/1 and audit42853411197/1 both passed. Watcher
receiptffff603ee19c3d9c50d0c1e0c2f41e11b239e259e954b2439d8dce6c3cf67e75.
Geph artifact13780224091 authenticated; canonical report/SPDX/source checks and
raw OSV recomputation passed:407scanned+4owned, blocking/exceptions/affected/
unresolved=0, informational4. Receipt1a85517285e5e02a0ae85f29f8be87eb616bcc7542f32a735b27291c9cd52393.
PR merge2cbc4e1b has the same treeb44da550 ashead8b933fb1. Packaged app jobs
intentionally skipped under exact PR-only source bootstrap; no candidate claim.

Real PR review PRRT_kwDOTLueX861wvKZ found that hashed raw ancestor OSV evidence
could contradict the separately admitted projection. Synthetic RED confirmed it;
current production raw responses were empty and consistent. Schema2 now requires
explicit raw/receipt/request bindings, exact official query coordinates and HTTP
success, strict paths/hashes/sizes/timestamps, complete IDs/aliases and inherited
dispositions. Cross-receipt contradictions and null required sizes reject. Only
the exact historical r4 schema1 binding survives, with original Nov7 expiry.
Two subprocess scanner comments were independently reviewed as false positives
and resolved: fixed argv/path/version, shell disabled; no external command input.
Details and evidence paths are in ROUTING_RESEARCH and A/osv-query-regression.

Verification:72 affected consumer tests,24 raw-query tests,2 additional projection/
cross-receipt regressions and34 scope/transition tests passed. Each discovered
semantic defect has RED evidence. Final actual SOURCE/metadata -> SPDX -> review ->
canonical pack/unpack passed with109 existing payloads unchanged and expired-review
rejection. Exact historical r4 accepts Nov7 and rejects Nov10 or extended expiry.
Final local receipt S/osv-final-local-receipt.json; roundtrip in
S/actual-review-verification-queries-sentinel/result.json. No broad suite repeated.
Review9e9c629f87efd1f9e19fddbafa6bc32a6c3b1bdf5b8913cc4fc86a63bd5b8eb4;
canonical policy2d1f4f4e70d4a7a354d5f5d22fc00552e0a61067d1131ea286d30df0e8d4eef0.
Final frozen bootstrap64 files/72 changed, SHA
29fec216a78c57c7bfa9cf19c873e965c16cfcc4f4703719db4d8fdc39afa272.

Committed Git delta proof passed:64 mapped files/72 changed, PR bootstrap=true,
main bootstrap=false, missing bytes rejected, full diff check passed. Receipt
5453498a594b024a92e1d5a4361a3c874401cbe70400352910291a683313ccd8
in S/actual-git-delta-schema2.json. New exact runs: CI42860064822/1 and
audit42860064809/1; watcher and metadata under
output/continuation-20261110/source-review-refresh/pr476-schema2.
New audit42860064809/1 passed and artifact13784417328 was authenticated.
Canonical report/SPDX and raw-OSV recomputation passed with schema2; blocking/
exceptions/affected/unresolved0. Receiptc4dcbebeece876faa67cbaefb7745d03013a768d7aaecfca9aaa5b3765c8a0cb,
root rechecked tracked/evidence/report hashes. CI chromium-webrequest-contract job129983590163 failed its browser observation
step; all product-checks passed. Final watcher ended1 with receipt
bd8fc84c22b435397cf2d840ea789439d8b70324c2e2d9599ddd528ec124f8c5. Failure investigation is in
pr476-schema2/chromium-failure. No rerun or merge. Exact failure: initial LaunchAgent PID observed UID0 instead
of501; page observation never began. The harness is unchanged from the preceding
green run and samples UID once; production already handles the documented
xpcproxy/root-to-console transition. This single failed sample cannot distinguish
a transient from persistent root. The disposable launcher now waits only for exact target/command pre-exec or
root-to-console transition inside the original10s deadline, requires final
non-root UID/command and unchanged PID, and rejects late admission. First-job
state/PID fields cannot be overwritten by nested coalition fields. Startup and
deadline RED evidence is retained;83 affected Chromium tests and11 subsequent
bootstrap tests passed. One parser regression (two subcases) also passed after recorded RED.
Final frozen map66 files/74 changed, SHA
6c0321fa6ca8bbbd459b411153855e83ae33ea5ad7a18504778d5aa66fecffbb.
34 scope/transition tests passed; root readback and independent review agree.
The addressed raw-OSV review was resolved after pushed/real-audit verification.
Launcher fix committed/pushed as272a9006b7beb8bcc9f207d5888eb42d0709a795.
Actual Git delta verified66 mapped/74 changed, PR-only bootstrap and mandatory
product checks; receipt130366a87577254f31773c89c152137d27ec9a159c49b05b2da59d8f234ddd6e.
New exact automatic CI42865472926/1 and audit42865472658/1;
observer/evidence under pr476-launcher.
CI42865472926/1 ended failure only for Chromium and its aggregate checks;
product-checks passed. Watcher10786 ended1, receipt
e8180573ac9ed726bbd79b3846b225958e9ea8735db8c954b0fa6f8b48f94a71.
Audit42865472658/1 authenticated PASS, artifact13787690804; receipt
264d64bd68121e852c0f75fe7a0f5b012abf147e0bf973edd9733c687c2d3637.
Chromium job130002668089 failed again before observation, nowwith state=xpcproxy,
UID501, expected_command=false,pre_exec=false. The assumed xpcproxy argv shape
was unproven. Actual argv was not retained. Diagnosis68577570021d004107cf0b18cdd394c847444061248c86ad770fc431b84795ef.
The correction now follows the existing production phase contract: xpcproxy
with exact target/PID and root/expected UID only waits; it never qualifies,
even with an apparently final command. Exact command/UID/same PID/deadline are
required after the phase.11 focused regression tests passed after RED; root
reviewed the two-file diff.34 scope/transition checks passed, final map66/74 SHA
7a452fb553fbdb9c67466452eb853cd2a3b3e6919cdd67f4ee87ef4c21e3ca15.
Phase fix committed/pushed df64b6e62932cd84e3ca008157f5b795b552ddbd; actual Git delta
66/74 verified, receipt78475aea9ca975209be58ede4fecdadc3ca40dc2d4851fb61320188c66a74a43.
New exact runs CI42867899775/1 and audit42867899682/1.
Observer/evidence: pr476-preexec.
Audit42867899682/1 authenticated PASS, artifact13788810463; root verified receipt
05b3f1a3e9172ce93e3e02b08948c0f3bd84e7466c270184e2fffaf46a7e75f1 and file pins.
Chromium job130011813167 failed before observation: running/PID1512/UID501, but
expected_command=false. The actual command is absent; the mismatch cause is not
proven. Diagnosis4a33f00a8cd1ebb4954de1dae520cefa4f98109d391c51264b40bb37bfbeb42e
is in pr476-preexec/chromium-failure. The previous green baseline had no full
command-equality guard; it does not validate this new guard. No blind retry.
Bounded mismatch diagnostics now retain lengths/hashes/first mismatch, safe argv0
category, diagnostic-only rendered-command comparisons and one fresh exact-target
snapshot. No arbitrary argv or exception text is exposed; admission unchanged.
15 focused tests passed after RED;34 scope/transition tests passed with PYTHONPATH=
scripts (initial missing-PYTHONPATH import failure retained separately). Frozen
map66/74 SHAe8d4553b233b70f18df7dfc8f6fe7a2d8a99388a30c7edd867d811ba4329fa97.
Diagnostic follow-up committed/pushed84438bcbecec00188e67e92058a776e17a99c3a8.
Actual delta66/74 proof6bac77358052cb0476e2e40ce809df9b8d3ac16458a3de59b4b7a819683e200e.
Previous CI42867899775 ended failure only for Chromium and aggregate; product
checks passed. Watcherreceipt2225d1ad6ba8fd2e942e60f7eb07aa9cdc9d4cac596fb5e425ce3f78fe33816e.
New automatic CI42870072229/1 and audit42870072078/1; observer/evidence under
pr476-command-diagnostic. No workflow rerun.
Audit42870072078/1 authenticated PASS (artifact13788134762), root-rechecked
receipt8b05a31bb62670eb34e1419cd2125930705da91121fcf356b6c42937fa9a1a99.
Chromium job130018746723 now retains actual mismatch shape: same running PID1607,
UID501, argv0 fullopen, expected893 vs observed571 chars, firstdiff342. The exact
mechanism shortening argv is not proven; diagnosis751627d938d7afec295a5f1634f4f38313221596d91a5da6cdc877f3fc2e2344.
An isolated native C child confirmed argv can change while kernel executable
identity remains exact; result under pr476-command-diagnostic/native-identity.
Child exited; no browser/launchd/app/network mutation. SDK and Apple XNU bind
proc_pidpath to executable vnode, and public_update_ax already uses this API.
Implemented exact kernel-path /usr/bin/open identity; private plist, target/
PID/UID, deadline and downstream Chrome/profile checks unchanged. New helper
requires a bounded successful native result with exact NUL length, UTF-8 absolute
path; unavailable/malformed/truncated results fail closed. Independent review
found no blocker.21 focused tests and all87 affected module tests passed after
RED; root verified the actual helper against only its native child.34 scope/
transition checks passed; map66/74 SHAa71cd54bf10dbc250f74fff452f333bb2bb50e4ed51d34f5851aed42e511bc77.
NEXT: push the kernel-identity correction and require actual Chromium PASS,
exact CI/audit and live PR checks before guarded merge. No specific open-argv
mutation mechanism or product networking repair claimed.
After merge observe the existing main Geph producer; S/producer-r5 is prepared
with fresh file pins and PENDING run/source guards. Require33 synthetic cases,
universal binary, audit and immutable r5 assets/attestations before app CI.
Then require exact app candidate/R/G/P and ordinary update/rollback. Historical
R42367078722/1 (86 checks,4 sites/8 observations,1800.146s soak) and G42367845720/1
(75 checks) belong to source1edbe80c, not the new candidate. No P or .35 publication.
Preserve .31/settings/learning/external Geph. The Nov5 local window is expired;
no new local update is authorized by this source repair. Normal protected CI
budget remains3 per UTC day; the Nov6 exception expired.

## Previous checkpoint — 2026-11-07, Chrome startup evidence merged

Physical checkout: `/Users/aiwaki/.codex/worktrees/geph-route-continuity/slipstream-codebase-audit-20260905`.
Branch `codex/browser-startup-evidence-release`; HEAD/main
`1edbe80c33b2c7e1f90ecae86bb8c018aca3b9d5`, tree
`7bbacd913cc619b8f9d5fe3ec2b8edc371dd0a32`, merged PR475. Exact guarded squash
matches the PR-tested tree. This goal turn made progress: retained bounded startup
evidence, passed local and packaged checks, merged. No original Chrome/Safari
cause is claimed fixed, and no workstation app/service/network change occurred.

B=output/continuation-20261107/browser-start-evidence. B/local-evidence.json binds
initial RED, 144 Python tests plus8 subtests, 31 Rust browser-worker unit tests,
Clippy with warnings denied, eight docs tests, continuity and independent review.
Unit commands used empty Tauri resource lists only to avoid a missing sidecar;
packaging was separately qualified on CI. No original deadlines, ownership,
routing or browser/release acceptance changed. Detailed scope is in ROUTING_RESEARCH.

PR475 CI42364569190/1 and audit42364569121/1 passed; the packaged browser failure
did not recur. B/pr475 contains complete run/job evidence, pre-merge and merge proof.
Its observer24722 ended0; do not repeat it. Main CI42365774666/1 and
audit42365774651/1 pass; observer7569 ended0. All12 common consumers and4 audit
jobs are verified. Candidate artifact13571253899, manifest SHA
2496328f64999b4ee861c7b1dd0b3efd4cbf59da60fd4184911c15df434b426d.
B/main-ci/candidate-receipt.json SHA
38b98460e51e6b8b6f599ca6389df36c952115d3db90841c7f2c0e7f650e84f7
binds exact-main producer metadata, not local app bytes. No app downloaded. Do not dispatch duplicate CI or retry old
failed protected runs. Source/candidate/run identity must remain consistent.

Fresh UTC Nov7 budget inventory at10:37 found zero account-backed runs today,
no active protected run; normal limit3 applies. The dispatcher will recheck
immediately before its single POST. B/qualification holds repinned helpers,
independent review and12 offline guard simulations (all passed; no dispatch).
The Nov6 allowance/helpers are expired. R42367078722/1 is submitted once at
normal Nov7 budget position1 of3. Its canonical live report passed all8 browser
observations on4 sites; xpersonatoy Safari6013ms/Chrome3071ms. The 1800s measured
background soak is running. Its four small diagnostic members are ZIP-digest
verified; B/qualification/readiness-r/live-intermediate-verification.json is
partial evidence only, not final R acceptance. Exact source/candidate matched.
B/qualification/readiness-r holds intent, preflight, initial metadata and observer;
G42367845720/1 is also running once during R soak, after canonical live PASS.
This native root update workflow has no R/account-backed prerequisite and uses
separate hosted Macs; P still requires accepted matching G. B/qualification/native-g
contains exact .34 OLD/.35 NEW pins and atomic dispatch intent. No .35 publication
or local installation. Existing .31/settings/learning and
external Geph remain untouched.

NEXT: observe existing R42367078722/1 and G42367845720/1, no duplicate/rerun.
Accept G only through its exact two-case collector/verifier, then one matching P. If it fails,
authenticate its bounded failure reports before changing code. If successful,
collect/verify the six small proof subjects and qualify new-source G/P.
R final acceptance intentionally waits for accepted matching G materialization. Use the
new Safari/Geph failure hints if it fails. Keep criteria and first-attempt rules;
new-source G/P and proof verification remain required before publication.

## Previous checkpoint — 2026-11-06, budget renewed; CI browser startup blocked

Physical checkout: `/Users/aiwaki/.codex/worktrees/geph-route-continuity/slipstream-codebase-audit-20260905`.
Branch `codex/account-budget-renewal-release`; main/HEAD
`a9fdac98f0d07e953770097be08fe4fddc0d1f65`, tree
`073e65f8ab0011883eb65849316621ea14dfcb40` after merged PR474.
The owner explicitly requested a forced limit renewal. This supersedes the
budget-only blocked state and wait-until-Nov7 instructions below. Committed
policy grants three extra slots only on UTC Nov6, total six; other dates return
to three. History, first-attempt checks, complete inventory and release/browser
criteria remain. No upstream Geph quota changed. Three slots used; no additional
protected dispatch, release or workstation action was performed this turn.

Focused checks:78 tests and17 subtests PASS after initial RED, independent review,
continuity and whitespace PASS. Earlier runtime/observer tests remain reused.
PR474 CI42218340792/2 and audit42218341020/1 passed; guarded squash/fetched main
matches tested merge tree. Attempt1 failed before tray startup with dscl exit10,
zero cases and no outer cleanup errors; exact operation/cause unknown. One
failed-job retry passed, preserving unchanged green jobs. All PR observers ended.

B=output/continuation-20261106/account-budget-renewal.
B/focused-verification.json and B/pr474 contain focused/retry/pre-merge/merge proof.
Main audit42221917506/1 PASS. Main CI42221917459/1 is terminal FAILURE:
packaged-browser-qualification job127913258448 failed with worker exit1 and
chrome_start_failed; dependent lifecycle aggregate127916835845 also failed.
All other common jobs passed, including native Stop-Quit. Observer90863 exited1;
do not restart it. B/main-ci/watcher-receipt.json SHA
3661e97688175836a0f557b252b377c33789fbeee1be2dd16cead9724b4d651d
binds final run/jobs/artifacts. Browser failure is preserved in
B/main-ci/browser-qualification.log and browser-failure-evidence.json.

The worker failed before navigation: owned main plus DevTools readiness did not
arrive by the existing deadline. chrome_start_failed is a generic category from
nonempty readable UTF-8 stderr; the raw private stderr was not retained. Exact
cause (runtime versus runner condition) is unresolved. Browser source, fixture
and ci.yml are unchanged since prior green bb167. Independent review agrees no
causal timeout/source change is justified yet. Rerunning only this consumer
would set latest CI attempt2 while candidate manifest stays attempt1, rejected
by current R admission; no such rerun was made and no acceptance was relaxed.

B/qualification contains repinned private helpers and independent helper-review.
Run IDs remain0, manifest is deliberately PENDING; no intent/dispatch exists.
Fresh inventory at preparation had three Nov6 attempts, no active protected run,
no exact-source R. The three extra slots expire at 2026-11-07 00:00 UTC.
NEXT: resolve the Chrome startup failure with bounded retained launch evidence,
then obtain a fully passing, consistently bound candidate before one new R.
Do not run old Nov7-only helpers, pending pins, or repeat protected failures.
The user-requested internal budget renewal itself is complete; Safari/release
qualification remains incomplete. No .35 publication or Mac changes.

## Previous checkpoint — 2026-11-06, Safari failure diagnostics

Physical checkout: `/Users/aiwaki/.codex/worktrees/geph-route-continuity/slipstream-codebase-audit-20260905`.
Branch `codex/live-site-failure-evidence-release`; main
`bb1674130a24b725178d682d7bb73a9d91df76fd`, tree
`d7e6aacc82f047193550d191cd37d3a4a55c64e9` after merged PR473.
Diagnostic PR473 CI42157784955/1 and audit42157784999/1 passed. Guarded squash
and fetched main match the tested merge tree. D/failure-causes-pr473 has the proof;
watcher46369 exited0. Main CI42159219304/1 and audit42159219294/1 passed; all12
common consumers and4 audit jobs verified. Main observer64654 exited0.
Evidence: D/failure-causes-main-ci. Do not restart either observer, create
duplicates or repeat the accepted focused tests.
E=`output/continuation-20261105/preview35-release`;
D=E/safari-parser-control; R=D/owned-probe-qualification/readiness-r;
F=R/diagnostic-followup. No `.35` publication or workstation installation.

### Reused runtime fix at 03760fe5c and last failed native gate

PR472 fixed a reproduced ownership hysteresis defect: a negative Geph RPC probe
cleared ownership while readiness still retained the same verified PID. Owner
identity is now checked before and after the probe; a replacement cannot inherit
its result. Existing readiness/cold-start/hold rules remain unchanged. Retained
RED and focused proof are in D/owned-probe-local-verification.json, SHA
f65e3b8f743dc7125791890533a87d3aec829f796e69cd146fc47a8cae5152ec.
This defect is not established as the cause of Safari's live failure.

- PR472 CI42148664085/1 and audit42148664185/1 passed; guarded squash has the
  tested tree. D/pr472/merge-verification.json SHA
  a8394b608464b0873099c75042a4896d6ef57bfc0f6ca1aca77205253dbc6cbe.
- Main CI42150528780/1 and audit42150528788/1 passed all12 common consumers and
  all4 audit jobs. D/owned-probe-main-ci/watcher-receipt.json SHA
  0192e67e9700533b2ab0d2b17d13e6d242ee1c9e95d4541e102b8374157c4d28.
- Candidate artifact13471659846, manifest SHA
  2a0a9593351908307e71a454de25c46471113e3422c9f3437a796c29665c2d99.
  D/owned-probe-main-ci/candidate-receipt.json SHA
  95455bdad972d7accd54ff46f505d964ab5cb7c1b3e5d8e3a68395fa52c1aaa1
  binds producer metadata/full log and CI only; no app archive downloaded.
- R42152828184/1 failed before soak. Authenticated diagnostic artifact13472952760
  has four exact members, ZIP SHA
  c52bbcbe07eb06c410c0a10b0a716e4fe0b3af9e23fc7cf45b6a313bf814b6a4.
  R/failed-run-verification.json SHA
  0aeef4b533758b17a985afe5e26f6edb503b8a2e8701575844957cc239a21756.

Seven of eight browser cases passed. For xpersonatoy.com, system Safari was usable
in8060ms with absence/proxy/PF guards verified. Selected Safari failed after20140ms:
other document1205B, body164 characters, host/HTTPS false, no navigation timing.
Chrome was usable4862ms. Post-Safari PID8086/up became PID9038/down18.105s later;
controls did not restart Geph. Product recovery versus exit/KeepAlive is unresolved.
Curl HTTP200 controls prove only bounded128KiB prefixes. Hosted cleanup passed;
soak and success attestations were skipped. Initial probe precedes PF/active, so
source review rejected a speculative ordering fix. Full investigation and limits
are in ROUTING_RESEARCH.md.

### Scoped follow-up, locally verified

The observer now retains bounded Safari error-category hints, separate health and
heartbeat freshness, and fixed failure/restart enums from current daemon log plus
`.1`. No raw text/URLs/secrets are exported. This does not change runtime routing,
readiness criteria, timeouts or retry count. Log rotation and the two-second
filesystem observation budget are cooperative, not atomic/hard cancellation;
missing events cannot prove no dial or distinguish every admission denial.

Combined focused verification:140 tests and158 subtests PASS, including14 transport
and17 error-hint JavaScript VM cases. F/combined-focused.json binds command, source
hashes and log; receipt SHA
1f94454e6c589a3fa52c9d6a1083e37e2c5c9f35d0d41af9bada87b68e6cc633.
Independent review found no blocker. Eight documentation tests, continuity and
whitespace checks passed. Native Safari still fails on main; observer fixtures
are not proof of a browser fix. Graph tools unavailable; bounded direct source
reads used. F/review-and-verification.json binds these results to the committed
source (SHA ff9fe83d0e4d5e8bdc3baa1f60acdb593581e83baa61877b73cbe3b58c3321c8).
PR473 passed all8 PR consumers and4 audit jobs; watcher receipt SHA
06e7c7105c9dc71adbf3c5a9a44b64c7862b4cc20fb9825cd4068847da32c4b3.
D/failure-causes-pr473/merge-verification.json SHA
1866cd3c9e372e074d763ddc0e042b47a5c35ed52560973677f14209ac9c0b00.
Exact-main watcher receipt SHA
3fbc77633690910c5d2fb2c9124c344614048aa780437ccb400c7f5bf4ee4cf9.
Candidate artifact13476048382, manifest SHA
d1a41ef46b765cfa4d07d9e598576741d25c3a6ab62efc07e4a1ddfbc9027d7b.
D/failure-causes-main-ci/candidate-receipt.json SHA
0d1792b93db5fde3e3a48894e5a6a95be92ba887eb9aaa66aa5bc888dbbde4ef binds the full
assembly log, producer job/upload metadata, artifact inventory and terminal CI.
No app archive downloaded. Native Safari and final R/G/P remain unqualified for
this source. Code/tests/research are merged; only this checkpoint update is local.

### Budget, reused evidence and next verified action

UTC2026-11-06 account-backed slots are exhausted:42134381208/1,
42144912276/1,42152828184/1 (ranks1–3/3). All are terminal; observers18614,28016,
72012 and earlier ones exited. Do not restart observers, repeat unchanged green
suites, dispatch another protected run today, or retry an unchanged R later.
Prepared helpers: D/failure-causes-qualification (Qnew). All source/CI/manifest
pins match the candidate above; observer, dispatcher, success collector and final
verifier are prepared. Qnew/preparation-receipt.json and prepared-pins.json bind
11 effect-free guard cases (no real network/dispatch), syntax and review. The new
final budget intent input is included in evidence hashes. R remains0 in the
collector/verifier until the actual run ID is reconciled; final accepted native G
for this same source remains mandatory. Nothing has been dispatched. The latest
paginated budget observation found three terminal Nov6 attempts, no active run,
and no bb1674130 R. A fresh full inventory at2026-11-06T04:38:22Z confirms
unchanged main, the same three terminal attempts and no active/matching R.
Qnew/blocked-audit-live.json binds that observation. The previous goal turn made
preparation progress; this turn has no available live job or safe new action.
The same UTC-budget blocker has now recurred in three consecutive goal turns;
the blocked audit is satisfied. Resume only after the external budget day changes,
then revalidate it; do not spend automatic turns repeating this known condition.

User resumed the goal. Resumed audit1 at2026-11-06T12:09:50Z confirms unchanged
main/HEAD, successful exact CI/audit, an unexpired candidate, the same three
terminal account-backed attempts and no active or matching R. Open PR inventory
was reconciled; no replacement candidate is accepted. Evidence:
Qnew/resumed-audit-1-live.json, SHA
37d0408c5b01120f2cc4586ce6dd89d0eebe93b849a04817e96aac5e47515cfe.
This is the first blocked audit after resume; the earlier three-turn count does
not carry over. No new dispatch or workstation change occurred. Goal remains
active; the UTC-budget prerequisite and next action below are unchanged.

Resumed audit2 at2026-11-06T12:12:55Z again confirms unchanged main/HEAD and
three terminal attempts in the complete Nov6-or-later workflow inventory; no
new matching R or dispatch intent exists. Qnew/resumed-audit-2-live.json SHA
7abd74cc2ea0c1343c4463198c65624dd1be313afba9e36a242d4bc66655a06e.
Previous resumed turn was no progress; the same blocker has recurred twice
since resume. Goal stays active; no tests, dispatches or Mac changes were made.

Resumed audit3 at2026-11-06T12:15:59Z rechecked the complete paginated workflow
inventories: same three terminal Nov6 attempts, no active account-backed job,
no matching R, no dispatch intent, unchanged local HEAD and main. Evidence:
Qnew/resumed-audit-3-live.json SHA
a86b4974417109b1fd98974f2d89fe2cf94e65d97537a368748cd18861c063fb.
All three resumed turns found the same genuine UTC-budget blocker without a
live process to wait for or a new safe action. The fresh blocked audit is now
satisfied; mark the goal blocked rather than continue repetitive checks. Safari
completion remains unproven. The next eligible boundary is2026-11-07T00:00:00Z.

NEXT: no more account-backed work before UTC2026-11-07. When eligible, reconcile
unchanged main/candidate and the complete paginated budget/duplicate inventory;
observe any existing matching R instead of dispatching a duplicate. Review the
prepared pinned helpers, use the dispatcher with explicit --execute only on its
prepared UTC day, then bind the actual reconciled run ID before collection. Do not
rerun an old attempt, infer tomorrow's quota, relax the Safari gate, or
download/install on the Mac.
Order CI/audit → R → native G → packaged P → publication remains valid. G/P are
explicit final gates even though the publisher does not enforce them automatically.

Accepted older G42131959745/1 (75 checks) and P42132780497/1 (13 checks) qualify
b80d8aec5 bytes only. E/semantic-qualification/native-g/verification.json SHA
040638c2290443d8a11bd716568806e989cb50d3a6f8724b56ba712a73393cad;
packaged-p/verification.json SHA
ee59d0843bcb2760c6d6e9e0cd17ca911fea02a1960dcb83ed0e104d311cd631.
Earlier causal fixes and observer PR471 retain their proofs under E; do not rerun
them merely for reassurance or treat their acceptance as new-source qualification.

Restored `.31` remains the last verified local state. Temporary Safari Apple Events
JavaScript was restored OFF after the earlier one-page observation. Preserve
backups, settings/learning and external Geph. A fresh local window is needed after
a candidate is qualified; no failed workstation transaction is retried implicitly.

### Retained PR465–468 evidence (historical)

Qualified main/candidate baseline: `82b3c2a77b22657524c28678422342799fdf1745`.
Main is now `874472c952f7149206054ccb88b8e5a00e3bca17` after PR468.
The old candidate acceptance below does not cover the new source.
PR465 is merged. Exact-main CI42027514369/1 and audit42027514435/1 are
SUCCESS, including all12 required common consumers. E/main-ci/watcher-receipt.json
SHAbe23f249aefe414e3d1dc60e5ffe698556be1fd669475313298dfeb71d83bacb binds
terminal metadata. E/main35-packaged-native-proof.json confirms the real packaged
stale-receipt Stop fixture passed with global PF unchanged (initial PF disabled).
E/receipt.json SHA1ae1c002fa3c958f640d132ff565179d380726c88b23fdb6c57bb1cebc000a65
binds producer/candidate and exact CI evidence. No candidate acceptance is inferred
from a partial run.
The single .35 candidate is artifact13415420856,
`release-candidate-82b3c2a77b22657524c28678422342799fdf1745`, archive digest
`af37055810a3532ff297e88a68dcd2a0bbf432e860927650dec68a30ce413dc0`.
The successful canonical assembly job127248827787 printed manifest SHA
`ce0d63b516b9a7b4f043caf148aba1f89d15c8c5be8a43c56ed005984a546af4`
(1988 bytes,6 payload artifacts, producer42027514369/1). Its full log is retained
in E/main35-assembly.log. These are producer bindings, not release qualification.
E=`output/continuation-20261105/preview35-release`.

G42031462763/1 SUCCESS and independently ACCEPTED for exact .34 -> .35.
E/native-g/verification.json SHAcdcd848720bd307c1824e5782ad4747bf6e110b44250845738b7c125377f18ee
binds75 checks, both small report archives, source/job/upload windows, canonical
prerequisite, daemon heartbeat, durable commit and kill/abort/late-commit refusal.
Full payload authentication ran on the disposable hosted materializer; local
verification downloaded only small JSON reports. P42033637214/1 SUCCESS and
independently ACCEPTED for the same G/pair. E/packaged-p/verification.json SHAd89f278538c0d4d24246210bad2d23a6726bf7701f85efcd9d29ce9728c940bf
binds13 checks: real successor ACK/committed root, pre-ACK kill/aborted root,
restored old app/daemon, advancing heartbeats and terminal watchdog/path cleanup.
The first private collector refused because its file allowlist omitted three
workflow-declared trigger logs/receipts. Corrected to the exact8 declared members;
original refusal retained; no hosted rerun or relaxed runtime predicate.

R42031470021/1 FAILED before soak. Its authenticated diagnostics report7/8 usable
browser cases: Safari xpersonatoy.com reached the expected secure HTTPS/h2 document,
but stayed readyState=loading without DOMContentLoaded through20s. Serialized DOM
was142202bytes, visible body text length15, no visible app. Chrome passed in3684ms;
other3 sites passed both browsers. Both curl controls got HTTP200 then receive56,
so the report is inconclusive, not a confirmed origin or routing fault. All Safari
starts and their cleanup passed. E/readiness-r/failed-run-verification.json binds
run/job/artifact13416164015 and ZIP4254a76c78068354a434a60661771ffebcbc502133d5180264d91596ec84af24.
No long soak, success attestations or publication; do not retry blindly. This is
today's first combined account-backed dispatch. Check complete live budget before
any justified fresh run; never rerun R.

PR466 merged as adf6521c4bcb853e2beb5aef6a1eb9ea1cb2876b after
exact-head CI42077737545/1 and audit42077737899/1 passed at6885e0b92.
All8 required PR jobs and all4 audit jobs passed;5 expected PR skips matched.
E/safari-diagnosis/pr466-transport/verification.json
SHA784b7893739d5f4a93f7957f6b09e66255bff754ac2f732a9aac71e220376114
binds their exact terminal metadata. merge-verification.json confirms the fetched
main tree equals the reviewed source tree. The merge introduced no production routing change.
The current physical branch is recorded with PR468 below.
The prior PR observer79672 exited0 and must not be restarted.

Exact-main CI42080793003/1 FAILED; audit42080793122/1 SUCCESS.
The failed packaged-app-lifecycle-heavy step was Native Stop-and-Quit:
`native authorization observation unavailable; stage=script code=None`.
Its required aggregate also failed. The archive was produced, but this is NOT
candidate acceptance. E/main-observer-ci/lifecycle-failure.log and annotations
retain the failure. Observer39922 exited1 after terminal metadata verification;
do not restart it or rerun CI. Its watcher-receipt.json SHA
e415b947c69fa4421ef3ff6ab77e3dccadb7840aa58e6d1a99ba56687e4fa94c binds the failure.
Artifact13440838699 was authenticated against SHA
5de4bbc10176dd80f56d513a4c450fe9272ce16c2ecb48c215d596559e71cc79.
E/main-observer-ci/failed-ui-verification.json SHA
39cf47e3e19e07bcef501d3059e141a437bb1a9f42772e9f3558d35140030992
binds the report: native_cancel passed; root_lock_failure submitted once,
then176 pending observations; cleanup_errors=[]; final snapshot is post-unwind.

PR467 merged as `7a827fcbd8789b45d2ff4a280bd93b0f49e1df7c` after exact-head
CI42088386134/1 and audit42088386229/1 passed at2c2f4facd. All8 required PR
jobs and4 audit jobs passed;5 expected skips matched. The authenticated native
report has7 passing cases,4 confirmed/completed authorizations, verified fixture
credentials and no cleanup errors. Tested PR merge31c6c3d6e, reviewed head and
fetched main have the same tree. E/native-auth-pr467/verification.json SHA
952d137a63b0ead1ab79e438ab9288231a2e9ccd590afe52b7aba3f33394ee42 and
merge-verification.json bind the result. Observer83540 finished; do not restart.

Exact-main CI42092036501/1 and audit42092036658/1 are SUCCESS at7a827fcbd.
All12 required common consumers passed. E/main-native-evidence-ci/watcher-receipt.json
SHA734a43c123b72276921c561f0531f2c547c5eca20ab414c26523ecf263f827b4 binds
terminal metadata; observer31110 exited0. native-proof.json independently binds
the exact-main Stop-Quit report:7 cases,4 completed native submissions, verified
temporary credentials, no cleanup errors. E/observer-7a827fcbd/producer-receipt.json
binds artifact13447090845 / ZIP383ebb94504768755963cfa426f6346b27705a07ce5ff92cefc18a543c033087,
manifest024bdd101028be08fb0021663c07987195be1284b3a2c7f2fe528792d3938bd8,
1988bytes,6 payload artifacts. No app ZIP was downloaded locally.

R42095886020/1 FAILED at7a827fcbd, candidateCI42092036501. Safari xpersonatoy.com
passed in8036ms; Chrome rejected navigation in188ms with ERR_CONNECTION_CLOSED.
The other3 sites passed both browsers. Direct control returned a usable HTTP200
prefix; owned-Geph control returned curl7/connect/status0. Its process/listener
state at that instant was not recorded, so a restart race is not a proven cause.
E/readiness-native-r/failed-run-verification.json SHA
0be485318034e12032b6d77e025b4ab36e8acb3eef94f970c62cf3ffb76019a5 binds run/job,
successful upload, artifact13447642214 and all4 small report files. ZIP digest
faf39238f2870d3fab475de8f046f41bca0ecf6679094ea6bf3a49378d08ad60. No soak or
success attestation ran. Observer18508 exited1; do not restart it or rerun R.
This was UTC2026-11-05 account-backed position2; fresh complete budget and source
checks are required for any justified future dispatch, not an automatic repeat.

PR468 merged after CI42102833069/1 and audit42102833132/1 PASSED at
b6ad687c294e3fd2d264763a1632991ae685c8ce. All8 required PR jobs and4 audit jobs
passed;5 expected CI skips matched. Tested PR mergec68dc2867 and fetched main
have the same tree2ab61bd7c026e1c45e7217c9057ea0a496c1b58b.
E/runtime-pr468/watcher-receipt.json SHA
de53a0b476f38fa50fbc962d3838e6285c1d936c793016dddb28f0a7c8dd3b33 and
merge-verification.json bind the result. Observer43441 exited0.
Exact-main CI42106603414/1 and audit42106603334/1 are SUCCESS at
874472c952f7149206054ccb88b8e5a00e3bca17. All12 common consumers passed;
observer35930 exited0. E/main-runtime-evidence-ci/watcher-receipt.json SHA
771f902e0f9880e3a0fa54dd35127523e4e49f07b0f563f156fa7762105b9a23 binds them.
Physical branch: codex/preview35-runtime-qualified. Candidate artifact13453510219
has ZIP SHA47d2647860af8b4671418d1d14a128c6144d5e887c2cea8abbd0d5594880b455
and manifest50b9a152617a35ee754aea4b7403fadc76a690b538c58b573c1dec626fc11651
(1988bytes,6 payloads). E/observer-874472c95/producer-receipt.json SHA
1f0dfc4818064e437be9ddd24cd0c529d95ca84613b0f83c9500471d79e42e37 binds producer
metadata; no app archive was downloaded locally. This is not protected acceptance.
NEXT: one justified R with the reviewed passive runtime evidence. Full-paginated
live account-backed lists show UTC2026-11-05 positions1/2 above, no active run and
no existing dispatch for874472c95. Live main and local tracked source match;
E/readiness-runtime-r/dispatch-preflight.json SHA
651d4dc27b99fe10aef4c11125e88f1833787fea88e309b07d538b1ec38b4f38 binds the check.
R42111013665/1 was dispatched once at21:15:44UTC, exact874472c95 and
candidate42106603414. It FAILED; the authenticated result and repair are at the
compact checkpoint above. Observer54632 exited1 and must not be restarted.
This is daily position3; no further account-backed dispatch today. Never rerun
green main checks or either failed historical R. New G/P remain pair-specific follow-up gates;
their old82b evidence cannot qualify these bytes. No workstation retry authorized.
Independent review's lsof rc1/stderr ambiguity was fixed;9 tests and65 build/docs
contract cases passed. The live-site sidecar now
captures bounded passive daemon/owned-listener evidence at a browser failure
before fixture cleanup, and after its one owned control.106 focused tests passed,
then9 followups; logs E/readiness-native-r/runtime-{focused,followup}.log. The
existing immediate close of a new owned-route request during recovery is deliberate
under DECISIONS.md; changing it without attribution would not establish this
failure's cause. No production routing patch, new dispatch or workstation retry.

The patch preserves safe timeout/deadline classification and the first snapshot/
primary error before fixture cleanup, and validates temporary admin credentials
once before UI use. Focused50 tests and8 review followups passed; independent
review found no new blocker. E/main-observer-ci/auth-review/verification.json
SHAc351c442cc43d52c34f299c1981721655ec0a379c500e52fc7c9410607cc07f2
binds source hashes and checks. Runtime routing, UI actions, one-submit and90s
acceptance deadline are unchanged. The historical pending-prompt cause is still
unknown; the successful PR is not new-main candidate or Safari readiness acceptance.
The justified fresh readiness dispatch failed as recorded above; no workstation retry occurred.

E/observer-adf6521c4/producer-receipt.json records ONLY successful assembly:
artifact13440253770 / ZIP56e6a793e2b5c3a43529676486ae5a9be126d1aa9883b3d98fa6fc4e1f5de648;
manifest21d8e3ee147e72c83bf561993251bc6892caaff63ffbde41a2f1703a5b3a910f,
1988bytes,6 payloads. It does not admit a release or a protected readiness run.
No local app archive was downloaded and the restored .31 remains unchanged.

The observer retains navigation body sizes, bounded script/stylesheet evidence
and the last completed observation when a later observation times out. Focused105
Python tests, eight JS VM cases and three real Chromium loopback paths passed.
The unchanged99-test/PR baseline is reused; only the two affected followups were
rerun after review. The owned fixture browser and server exited.
E/safari-diagnosis/transport-diagnostics-verification.json binds source/test hashes
and output/playwright/transport-20261105/result.json. The `.35` Safari failure
itself remains unexplained, not fixed by this telemetry.

Protected readiness requires its observer, candidate and workflow at the same
exact main SHA. The new R above uses7a827fcbd for all three; do not detach that
binding or reinterpret old R. R precedes new pair-specific G/P so a repeated
live-site failure does not repeat already-green runtime checks. The accepted
82b3c2a77 candidate and its G/P proofs are historical and cannot qualify new bytes.
No publication or local installation has started; no user question is pending.

Safari27 on restored `.31` loaded xpersonatoy.com in one navigation: decoded
HTML838287bytes, responseEnd2746ms, DOMContentLoaded6179ms, load12466ms. At5.134s
the serialized DOM was only47662bytes despite the complete response; by10.186s
the document was interactive and all38 observed stylesheet objects were attached.
The30s screenshot visibly shows styled content and product images. This is a
successful workstation observation, NOT `.35` CI acceptance or proof of the old
stall's cause. E/safari-diagnosis/safari-observation-summary.json binds the
sanitized report, expression and screenshot. The test window was closed; JavaScript
from Apple Events was temporarily enabled with explicit user permission, restored
off and verified off after reopening settings. Remote automation stayed off.
No user tabs/cookies, applications, services, network or external Geph were changed.

The earlier SafariDriver session attempt returned500/session-not-created, made
zero navigations and left no driver. Two AppleEvents setup attempts also made
zero navigations; the first read the checkbox before its delayed change settled.
Its premature restoration claim is explicitly invalidated in the private report;
the final independent settings observation confirms off. Do not repeat these
attempts. No native CI qualification harness ran on the workstation.

Draft PR466's original revision98418b2133fa1f3869cac3db44af04127b48d8ca on
codex/safari-control-size-boundary contains the focused curl observer correction.
CI42043712587/1 and audit42043712597/1 are SUCCESS for that revision, not the
new transport diagnostics. Metadata verified the exact source, eight required CI jobs,
five expected PR skips and all terminal check contexts. Observer session69614
exited0 after observing terminal GitHub success; it must not be restarted.
E/safari-diagnosis/pr466/verification.json binds the saved run/job/PR metadata.
This is PR CI evidence, not live-site/readiness acceptance. Earlier main stayed
pinned while the workstation observation was pending. That observation is now
complete; the expanded observer is the reason for the next source change and
live measurement, not a blind rerun. One real execution of the
bounded control on the unchanged workstation returned200/exactly131072bytes with
curl56 and the exact maximum-file-size message. This exposed misclassification
of curl8.7.1's h2 size-cap exit as a receive failure. The patch admits only the
exact local message plus exact prefix length; resets/EOF and ambiguous evidence
still fail. Three new tests reproduced3 failed assertions before the fix;
99 focused live-site/readiness tests passed afterwards. Offline replay of the
captured result also passed. E/safari-diagnosis/control-fix-verification.json
records it; detailed findings/limits are in docs/ROUTING_RESEARCH.md. The retained
CI controls did not save their stderr/size, so do not reinterpret that old run.
Browser readiness still blocks release; its fresh R is listed above. At this
historical PR466 stage no protected run/publication/local install had been started.
Existing candidate acceptance here applies only to82b3c2a77.

The workstation independently downloaded full HTML and all14 early body CSS
files (each under2s), followed by the one Safari observation above. These are
another network/version observation, not `.35` reproduction/acceptance.
The old candidate's G/P/R are terminal; the current main observer is listed above.
The GitHub connector lacks workflow dispatch/listing support; normal gh is used.
No local app archive downloads, workstation installation retry, service mutation
or external Geph change is authorized by the .31 restoration approval.
OLD .34 remains the published and previously qualified source
`a0a60e080cc97214cebd7491f4ea5d56dff66e0e`, CI41634434348/1, manifest
`e71e6ea85e821c836fdd363af1989d4cac237a47586dd45c1f7a78dcc09f9deb`.
Read-only E/old34-candidate-availability.json verified release433775703 and
artifact13229144546/digest60483c70999b7986dcee9ea640456c5a4a345d65c48f4613881a02bb679151d6,
unexpired until2026-11-17. No applications were downloaded locally. Existing .34
G/P/R and .33 -> .34 public reports below qualify only those original bytes.
Published .34 assets must remain unchanged; .35 needs its own evidence and later
public-update/rollback checks. The publisher is pinned to preview_sequence35.

Accepted source changes: PR464 fixed installed-stop cleanup of a proven dead PF
receipt while holding the installer lock; ambiguous/foreign references and
unlocked foreground callers still refuse retirement. CI42017506255/1 and
audit42017505491/1 passed at final sourcef85d5c39, with real source and packaged
Stop proofs (initial PF disabled, global PF unchanged). Focused checks:130
stop/adapter,138 updater/lock,99 harness tests with64 subtests. PR464 merged as
b0e1724e5; its separate main CI42021590721/1 and audit42021591004/1 also passed.
Those proofs remain accepted. Graph tools were unavailable; bounded direct reads
were used.

PR465 synchronizes .35 metadata, publisher admission and the reviewed .34 -> .35
packaged prerequisite. Candidate authentication, transaction handling, routing,
dependencies and the verified daemon fix are unchanged. Initial b6d1158 failed
one of971 metadata tests in CI42022986292/1 because the publisher still admitted
sequence34; E/pr465-product-checks-failed.log preserves the cause. The corrected
publisher guard passed57 configuration tests. The reviewed pair/hash updates
passed140 prerequisite/source-boundary/workflow tests, including refusal of old,
reversed, identical and unreviewed pairs. Final source396ba362 passed
CI42025027322/1 and audit42025027364/1, all17 contexts green/expected skipped.
E/pr465-packaged-native-proof.json (SHA3510b654f4dd6fa27f53735aa9126ebdcbff29716615599d760b47a621c0bc8b)
binds the native packaged report and full log. The fetched merge tree matches it.

Workstation restoration is COMPLETE, not a .35 installation. With the user's
explicit approval, the one-operation guarded repair ran once at09:19:37–09:20:41
UTC and saved the invalid PF receipt privately before removing only that record.
The already-running .31 -> .34 abort then restored .31. At09:28:35 UTC,
ROOT/public-update34/workstation-check-20261105/recovery-acceptance.json reported
RESTORED_PREVIEW31 with all16 checks true: expected old app/daemon bytes, running
app PID91171 and daemon PID91087, fresh active StatusV2 and advancing heartbeat,
terminal quiescent root abort and exited0 workers. Settings, learning and external
Geph identities were unchanged; backups remain. The existing recovery cleaned
its journal/stage slots. Browser/media/Quit qualification is still open.

Cause proved: a saved token no longer existed in the kernel; successful
pfctl -s References returned No pf starter references held while PF stayed enabled.
The old worker repeatedly refused cleanup. What invalidated the reference is
unknown; discarding the original worker exception is a separate open observability
issue. The fixed code is not installed in .31, and downloading a successor cannot
retrofit its old worker. Details and evidence are retained in docs/RELEASES.md
and ROOT/public-update34/workstation-check-20261105. Do NOT run that directory's
recover_stale_receipt.py again, re-arm the failed operation or delete transaction
state. Its SHA is b74ea69d47a2d8eaa970177b450b7dc6709936e0906a93910834e790e0a521c4;
the approved restoration and its8 guard fixtures are complete.

Physical checkout: `/Users/aiwaki/.codex/worktrees/geph-route-continuity/slipstream-codebase-audit-20260905`.
Branch `codex/safari-control-size-boundary` is based on main
`82b3c2a77b22657524c28678422342799fdf1745` (PR465 merged after verified
release configuration, source, packaged lifecycle and browser checks).
The accepted .33 -> .34 public proof below binds14 observer helpers and workflow
to0a451afe6; those historical pins do not qualify the new candidate.
Published .34 qualified product source is `a0a60e080cc97214cebd7491f4ea5d56dff66e0e`,
tree79dfb9c10f9196c1b7520ba6f76bd65d0604aeb8; never substitute a new CI build.
Historical Developer checkout is different; preserve user changes.
ROOT=`output/continuation-20261101/preview34-release/post-stall-main-a0a60e080`.

Exact CI41634434348/1 and audit41634434632/1 SUCCESS; reusable candidate
artifact13229144546, digest60483c70999b7986dcee9ea640456c5a4a345d65c48f4613881a02bb679151d6,
manifest e71e6ea85e821c836fdd363af1989d4cac237a47586dd45c1f7a78dcc09f9deb.
All exact G/P/R hosted runs now terminal SUCCESS; no live qualification observers.
- G41808901780/1 accepted: native-g/verification.json SHA719b93a111280962618b513b831c24dd71c8e150ddb9bd6a2b86b824c7f10327; 12 checks.
- R41806799686/1 accepted: readiness-r/verification.json SHAba860744f32cfca9b22ac5a14b286c5ba0cbe88b56a1768a19477e32012c8193; 81 checks, authenticated six reports, 8/8 live sites, measured1800.046s soak. Daily guarded rank1/3.
- P41809745407/1 accepted: packaged-p/verification.json SHA27ac166dd91af558f8b9de9dc572aae799994035f2c658daa9df93ce6b8d8daf; 13 checks, real ACK commit and pre-ACK kill/rollback.
Each directory has root-acceptance.json. R/G retained evidence hashes rechecked.

P initially refused locally because private checker only accepted a registered
exited watchdog. Canonical unchanged observer also accepts a missing job after
observing its authenticated process, safe free transaction lock and exact five
absent paths. Actual commit returned113/no job fields; preACK retained exited0.
Original checker/refusal/execution preserved. terminal-checker-fix.diff and
17 positive/negative pure fixtures document corrected private checker. Independent
d_p_verify reviewed it. Raw absence stderr is not serialized; proof relies on
successful exact-source hosted predicate, not independently reconstructed stderr.
No production source or release policy changed; no qualification rerun.

Publication COMPLETE, verified from fresh public API and small JSON assets.
Publisher41813047079/1 SUCCESS; release433775703 is non-draft prerelease,
https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.34 .
Lightweight tag binds exact a0a60e080; all12 unique public asset sizes/digests
match artifact-manifest and immutable candidate manifest. Qualified manifest
hash unchanged. Publisher verified full remote bytes and current-date policy;
local verification downloaded only three small JSONs. Previous .33 release430591253
retains12assets and is now titled `Slipstream 0.1.9-preview.33 (архивная)`.
ROOT/publication/publication-verification.json SHA
0476d0a6dea80b540d4d973173a35d87a57bdc4b8088a72dde28f61bc0d9d6c9
binds run/jobs/release/tag/manifests/previous metadata. Do NOT redispatch publisher.
Earlier workflow/observer processes are terminal; new rollback41896398249 is pending below.

PR462 MERGED after all17 check contexts completed (expected Windows skip),
CI41816640607/1 and audit41816637269/1 SUCCESS; review threads empty.
Observer session2820 terminal. GitHub outage required exact-SHA Git API push;
public-update34/api-{tree,commit,ref}.json and merge-verification.json bind this.
All14 helper hashes/workflow match reviewed source. Historical .32->.33 unchanged.
315 hermetic tests plus final12 pin/source/workflow checks passed.

Public commit41818750355/1 is terminal FAILURE, not an updater transaction failure.
Fresh exact-attempt GitHub metadata and authenticated report show the anonymous
prelaunch feed returned HTTP403 with x-ratelimit-remaining=0; classification
external_rate_limited. OLD was NOT installed/launched by the trial, no transaction
occurred, cleanup_errors=[], no public commit acceptance or rollback dispatch.
Observer session66026 is terminal. Source-bound report artifact13315454267 is
109574 bytes, ZIP SHA f20c1f7dec39cb061154a1fb5271421df05f3b76583d606177c598358861e1e3.
public-update34/public-commit/artifact-authentication.json SHA
fa8e9d0df52486f3bfd59c4a2435cc49eb1bbecd3aea8ba4a5f129f525ddf8ac
verifies exact run/attempt/source/job/upload windows, ZIP bounds and source binding;
status AUTHENTICATED_FAILED_RUN_EVIDENCE, runtime_accepted=false, context_created=false.
No success context or full semantic acceptance was fabricated.
GitHub's captured reset time is 2026-11-04 11:36:37 UTC / 16:36:37 Yekaterinburg.
This is not a guarantee of available quota on another shared runner IP.
Post-reset run41823085631/1 SUCCESS and independently ACCEPTED for public
Cancel + commit. Observer session11522 and collector67662 are terminal exit0.
Anonymous feed returned200, remaining57; normal OLD background discovery and
visible Install, native Cancel preserving OLD, fresh discovery/Install/admin
confirmation, normal OLD exit, NEW acknowledgement and durable committed root
transaction before lease deadline were verified. NEW heartbeat advanced;
watchdog registered-successfully-exited; cleanup_errors=[]. No app feed override.
Report artifact13318475913,142151bytes, SHA
9eeb22316bd54c5b05c6a4470f697707d2929a434299db9c7238d769cfb0e991.
ROOT/public-update34/public-commit-after-reset/verification.json SHA
2e71cba42bccbe7102a7391499f0a3b5e8b74f24db677004a27e9a35c12d19b9;
artifact-authentication.json/context.json/metadata and root-acceptance.json bind
actual attempt/source/job/upload windows/public inventories and semantic proof.
Source remains observer0a451afe6/producta0a60e080; original refusal41818750355
retained independently. Old quota blocker is no longer the next blocking gate.
Public rollback41880503074/1 terminal FAILURE before OLD launch: anonymous
feed403, remaining0, new runnerIP13.105.117.253; reset17:56:46UTC/22:56:46local.
No transaction observed, cleanup_errors=[]. This does not qualify or disprove
rollback. Observer85644 and collector19116 are terminal. Initial cached job
snapshot remained queued after run terminal; fresh exact-attempt metadata then
confirmed completed failed UI step and successful report upload (no job restart).
ROOT/public-update34/public-rollback/artifact-authentication.json SHA
cae118112a194ddeb9d54b48b131e673bc2845486b19613f22f2063c5086dfd5;
artifact13349840109,109607bytes,SHAef17a019f227925a7afb9459b131a1201380a3dadd2bd2fcff1c6fe4c3207a87.
Exact source/run/attempt/job/upload provenance verified; failure-diagnosis.json
retains original response, no success context created. Accepted commit retained.
Post-reset rollback41882183022/1 terminal FAILURE without acquiring a hosted
Mac. Exact-attempt job126757224971 is completed/cancelled, no runner name,
steps=[], artifacts total0. GitHub failure annotation: "The job was not acquired
by Runner of type hosted even after multiple attempts"; accompanying notices
state macOS arm64 capacity constraints. No app preparation or rollback occurred.
Observer20651 is terminal. Collector8130 correctly refused missing successful
upload; no ZIP or success context was created. API metadata and annotations are
retained in ROOT/public-update34/public-rollback-after-reset/;
failure-diagnosis.json binds their hashes and exact source/run/attempt/job.
Public rollback41896398249/1 SUCCESS and root/independently ACCEPTED.
Observer67ceb1c0, producta0a60e080 unchanged. Actual successor stopped/killed
before ACK and deadlines; durable aborted decision, exact .33 app and daemon
restored, heartbeat6->7, watchdog exit0, free lock/exact5paths absent, cleanup[].
Initial/final12asset inventories and public tags unchanged; no feed override.
Artifact13355762694,131469bytes, ZIP SHA223d1fe6920534967c77f00ab4103a424108ef485506bc3701cd01a9b1bd6ca0.
Evidence ROOT/public-update34/public-rollback-capacity-recovered/:
verification SHA4b84492ba0759825b7271a4ae1bd4f5b4aba7915588a644bb0bc90719e1177bd;
independent-review SHAc1eefae7ed94ab782b02459983306fbbd82e0bd53ab557dfaad05d4276013da4;
root-acceptance.json binds these to authenticated source/run/report.
Separate offline-verifier-main67ceb changes only expected observer SHA;
pins SHAa571ff1592f82ff10fea1d120d2c0e7c570818af624cb57424680b4679ea04a8;
checker unchanged17398b90637109a90897517ae5b5ead0c49c5d5801c342b3e33e41ba98846a19.
All observers terminal; accepted commit/G/P/R/publication and failures retained.
Do not rerun any of these gates. Heartbeat slipstream-34 has delivered its result;
the one-shot automation was deleted after verification. No new workflow dispatch needed.
Previous handoff: requested ordinary Check Updates -> Install .34/admin action;
the user has now attempted it, with the failed recovery recorded above.
Window authorized today2026-11-05 Asia/Yekaterinburg; public rollback prerequisite met.
Local baseline at19:44UTC: .31 app stopped, owned service absent; external Geph active.
Durable .31 ZIP backup verified plus signed official .34 archive/sig downloaded;
verify_updater_artifacts.py and GitHub attestation PASS, canonical staged app-tree
8806356c96cdeb4ea309760e7bc654001fa561bf1d3ef37270bd38c545892d98 matches manifest.
CUA launched .31 PID50553 but app/SystemUIServer AX timed out -10005; Finder works.
At19:53UTC pre-replacement guard found owned .31 service running PID50967 and
owned Geph51120. Cause of activation not yet attributed; external Geph PIDs
574/594/738/56311 remained present. No signal, app rename or manual replacement
occurred: guard refused first. On disk remains .31. Do not rerun manual swap.
ROOT/public-update34/workstation-20261105 retains baseline, backup, signature/
attestation/staged proofs, installation preparation and baseline-change-refusal.json.
Existing root runtime /usr/local/slipstream is root-only, retained unchanged by
our file operations; no claim of full runtime backup. User now asked for ordinary
public menu update because native tool cannot click it. The subsequent check
above found failed recovery; no blind reinstall/re-arm. No CI harness on Mac.
Workstation .34 installation, ordinary Quit and sustained media/voice remain open.
Independent commit review saved public-commit-after-reset/independent-review.json
SHA58ae7badb6dc64bab4c8cb9da11dda098cf7906d0677c6b0201b8d2193213e0b.
The frozen rollback verifier already binds the root deadline to the prepare
deadline through validate_root -> validate_status, then requires fault kill
before that deadline and the successor deadline. An explicit comparison with
fault_stopped_window.root.deadline_unix would be redundant, not a missing gate.
The first independent review overstated this point; no verifier change or
qualification rerun is required.
The earlier commit heartbeat was deleted; the separate rollback follow-up was also deleted after accepted rollback.
No user Mac apps/services/network/account changes or local app downloads.
Read-only workstation snapshot in public-update34/workstation-readonly-snapshot.json:
/Applications/Slipstream.app reports preview.31; launchctl print of owned system
service returns113 with exact missing-service diagnostic. This is not canonical
installed verification of .34, nor proof about external Geph state. No native
verifier or app was launched. DECISIONS.md workstation-window rule still applies.
Current checkout does NOT provide npm verify:local-install or scripts/verify_macos_app_bundle.py;
those external instructions are stale for observer0a451afe6. Existing canonical
source paths: scripts/release_candidate.py verify (read-only package/tree proof,
requires manifest + all six candidate files and exact pins); status_client.rs +
slipstream-core/status_v2.rs parse fresh /var/run/slipstream.status;
install_attestation.rs validates root-owned schema3 record and daemon witness.
There is no combined read-only installed app/launchd/fresh StatusV2 CLI here.
Do not run build/install commands to compensate for that missing entrypoint.
Checker prepared from accepted .33 verifier; root-reviewed diff and22 pure
terminal fixtures pass. Pins now bind actual merge0a451afe6 + reviewed patch470fce858;
14source hashes and G/P/public identities retained. No fabricated run acceptance.
Watchdog absence113 permitted only by source-bound successful hosted predicate,
all5jobfields empty, no process, free safe lock, exact5paths absent; raw stderr
not serialized. Loaded exit0 branch remains strictly checked. Do not weaken UI,
Cancel/ACK/kill/deadline/visibility/final-public or cleanup evidence.
Accept real public commit BEFORE dispatching separate pre-ACK rollback.

Git post-commit sessions68613,27706,28226 ended0, but Entire PIDs25510,43091,43727 ended signal9; cause unknown,
Entire history checkpoint success unproven. Source commit intact; don't restart hook.
Pin OLD .33 CI41302269258/1/source9eccd1ddf691aef5f76d493103513f2fada2fd5c,
manifest e2e0e5432ea12208922c775c7a6d7ea5ab87f44491d45de94524df8c41193ba0;
NEW uses current candidate above, G41808901780/1. Freeze public12asset IDs from
fresh retained release metadata, not guesses; previous .33 archive title changed.
Update pair NEW_SOURCE/PAIR/PUBLIC_RELEASES/ROOT_GATE/source_binding helper names,
menu VERSION and import (its class uses its own module globals), workflowpins.
Retain eight reused helpers byteequal qualified source, with separately reviewed
observer-only descendant source binding. Add focused contract tests; PR by default.
Run public commit (ordinary discovery, Cancel->confirm) first, verify receipt,
then independently admit pre-ACK kill/rollback. Hosted UI/Accessibility preflight
must actually pass. Packaged P cannot substitute this public product path.
Physical workstation/media/Discord/sleepwake remain open. Previous intermittent
Safari stall not reproduced; cause unproven.
Green fixed-site matrix is not proof for arbitrary sites or product completion.
No Mac app/service/PF/DNS/proxy/PAC/VPN/account changes, local native builds,
app downloads or live probes. External Geph untouched; only small evidence/Git/API.
Full preceding checkpoint: publication/checkpoint-before-publication.md.

**B** = `output/continuation-20261101/preview34-release/`.
**DROOT** = B/post-observation-main-a2761595/.
**H** = B/chrome-navigation-pr458/head-49c39dc31/.
**EROOT** = B/post-chrome-main-80004f469/.
Previous complete checkpoint preserved EROOT/checkpoint-before-main.md.

### Candidate F — accepted G/R and failed original P

PR459 MERGED as f612f97a59e83688e1c7c798ecbeb77a4bbf6cc8.
F remains the immutable candidate; main H adds observer diagnostics only.
Reviewed62f6f05dd and mainF trees equal. All8 applicable PR consumers and3
required contexts passed, no unresolved review threads. PR observer11145 terminal.
Main CI41601618690/1 and audit41601618546/1 SUCCESS; all12 applicable
consumers passed. Observer6074 terminal. Root independently matched producer
125805278379 logs/API, manifest a22f671c3bed6d30a80d97936328ef8442cd4cce877c96feef63ef06e10388ff,
artifact13215890729/452662762B/digest9a30270a449bd1b6bf620d1bdf571c5299cee28060d81f136701b5b370545bf5.
FROOT = B/post-safari-evidence-main-f612f97a5. Main receipt SHA
2ca8e15edaa2138db82cf55827cd052404359a20cba3c406c906ecb4ed441135.
Root producer proof FROOT/root-producer-preflight.json; canonical candidate
bytes authentication happens in hosted R before installation, no local app download.

R41604292643/1 dispatched ONCE08:34:30Z on mainF, candidateCI41601618690.
FROOT/readiness-r/root-admission.json verified current main/CI/audit/artifact and
complete Nov3 budget lists: previous1run41593333393, prospective rank2/3.
Actual budget125810198194 confirms rank2/3; log SHA
b02da19cb14e17962d1206fcda9cf9fc0a754fcb768b0a2020cde0632c078ef8.
d_p_verify observer88503 terminal. No redispatch.
Live-site guard PASSED08:40:16Z; measured soak PASSED09:10:27Z.
R full acceptance is recorded below with authenticated reports/attestations.
Known failing site gate is now passed. While independent R soak runs, root
admitted and dispatched G41605285175/1 ONCE08:42:32Z for exact .33->F pair.
FROOT/native-g root-preflight/inputs/dispatch saved. d_r_diagnose owns one
read-only G observer and unchanged verifier; no app archive local download.
G41605285175/1 accepted12checks, raw/source hashes and live terminal jobs
independently matched. Verification SHA d53b15350bffb459cfb745930fcf5bcfebcc358397ca234315f11a5aaf6f7dd3;
root-acceptance SHA fb84af70f6e3d64c54062f51cba808bbc75824710043e2acb0dc24c8bf42e43f.
G observer18169 terminal. P41606509130/1 dispatched ONCE08:52:16Z;
d_r_diagnose owns P observer/verification, FROOT/packaged-p evidence.
P checker a10e0d368ad63f075951b1a2541a4277c05a05e9d3f50db21b71097142f68c08
is identity-only adaptation of E9595c880, exact reverse matches; no predicates changed.
R41604292643/1 is hosted SUCCESS09:11:42Z: live sites passed,
measured soak08:40:16–09:10:27, attestation and final require-passed steps passed.
Observer88503 terminal. R accepted79checks: two small proof ZIPs, exact
certificate/statement source/ref/run1 and6subjects, canonical live/soak/transport,
budgetrank2/3 and G NEW app_tree cross-binding all passed. Measured1800.15s,
3600samples,maxgap0.749s,11zero counters,stablePID/heartbeatadvance/cleanup[].
FROOT/readiness-r/verification.json SHA
4911602e4b1d41700dbcbee569a291135b7167b0ff84f0bce1439bd8308dcf06;
root independently verified retained hashes and fresh terminal jobs:
root-acceptance.json SHA8019338db9f453fca2f0a7e2feec2d030138652d169e671983e4f89b80459cb8.
This is fixed-site/mechanics/background-invisibility evidence, not user-Mac
continuous media, Discord or sleep/wake qualification.

P41606509130/1 FAILED commit at09:01:10Z; preACK rollback scenario passed.
Same-sample watchdog diagnostic: PID present, UID/state valid, command_match=false;
helper hash not evaluated. The failing command form was not retained, so launchd
pre-exec/path/argv/foreign-process causes remain unproved. No pass checker or retry.
Both small report ZIPs authenticated; FROOT/packaged-p/failure-diagnosis.json
SHA9742109fa7add6edcb426dad2866a0fac920735fb396553e8fcbdfa6407259ba.
P observer24461 terminal. Same-sample command classification and nullable
launchd identity facts are implemented; errors preserve the original booleans.
39 scoped tests PASS after old-code RED;0.126s/RSS53MB/forbidden_calls0.
Root reviewed46 source invariants; all existing functions and original guard
AST-identical except isolated best-effort enrichment in the failure handler.
FROOT/packaged-p/command-diagnostics/review-corrections/verification.json
SHAfd29a248d0949cf20f52c0659c8a686022021be063add5068ed9f5e672ca374f;
root-review.json SHAe14a2460faa0063b55627cbbf1c089ff869bea89eba9b6091f6c92e8f747d030.
This is diagnostic repair, not a claimed product fix. PR460 has passed and merged;
the one new H-harness diagnostic P is recorded at the top. Original F P remains
failed. No protected R redispatch. Root owns checkpoint/Git/PR.

All mandatory gates remain required; E G/P does not qualify F. Publication remains
blocked by F P failure, not by completed R polling. Observer-only main descendants
may diagnose unchanged candidates under docs/DECISIONS.md, but publisher .34 still
requires its exact main source; do not broaden publisher policy or silently reuse F
as a newer payload. Preserve accepted F evidence and do not rerun green suites.
User-Mac limits and .34 unpublished status remain unchanged.

### Safari evidence repair — 2026-11-03T07:15 UTC

PR459 OPEN, exact head62f6f05ddba2ed25539c732fa7472ba120640bc9.
https://github.com/aiwaki/slipstream/pull/459
CI41599663839/1 running; audit41599663739/1 SUCCESS.
At08:03Z packaged-app-build and Chromium passed; packaged browser/heavy lifecycle
executing, product lifecycle sentinel executing. Root confirmed empty review
threads and exact head/base. d_p_verify owns observer11145; root cannot poll
agent-owned tool handle directly. Do not infer termination from root Unknown ID.
Evidence B/safari-navigation-pr459/head-62f6f05dd. Do not dispatch duplicates.
Next: verify required CI/review at exact head, then merge if all gates pass.

Git commit session50232 terminal SUCCESS after auxiliary Entire post-commit
failed to finish in >17min. Root verified ownedPID62710 and sent SIGTERM, then
SIGKILL after >60s without exit. Only own hook process stopped; no hook/config
changes or checkpoint/session deletion. Commit and ordinary git push succeeded;
PIDs62676/62710 now absent. New Entire checkpoint completion is NOT asserted.
Interruption/sample evidence EROOT/readiness-r/failure-diagnostics/entire-*.
Do not restart commit or old hook; current continuation is PR459 CI.

Current branch `codex/safari-navigation-evidence`, based on exact main E.
E main CI41514778142/2 + audit41514778253/1 SUCCESS (12common consumers).
Candidate13210440053 manifest
f3de6f8af3aa2a954b8a4d940178c561e234a8f9569a84587dbc1b363058b355.
G41591766189/1 accepted,12checks; root-acceptance SHA
 d359573b271a9952f9c2e8eb31d4faeb8b5a2e012ff50e4d5265478ef927cf12.
P41593326142/1 accepted,13checks; real successor ACK and preACKSTOP+KILL
restored OLD, heartbeat/watchdog/cleanup passed. Verification SHA
4532394f5ee78cf25ee234090f6c6c9a586c756ff6ec54687f3d92899af1ecc6;
root-acceptance SHA6176cff037137cc51532ae61b35968d096b6493a001a116294b1beea77f409df.
Evidence EROOT/native-g and EROOT/packaged-p. Watchers60742/29003/6497 terminal.

R41593333393/1 FAILED live-site gate, no soak. Watcher37253 terminal exit0
(observer completion, NOT gate success). Nov3 actual budget position1/3.
Safari xpersonatoy20106ms readiness_context_invalid: https=false,
host_matches=false,secure_context=true. Chrome samehost usable6265ms; other3
hosts usable in both. Both controls HTTP200/curl56 receive failure: origin full
payload unknown. No proven routing cause and no source repair inferred.
Four-member diagnostic ZIP13211745454/1531B authenticated SHA
 e30af9ad1bff5c7fa93f6c0c7950976590165d67a6f36057176f0ca2330f3449.
R log/failure-diagnostics/failure-diagnosis.json retained EROOT/readiness-r.

Observer-only patch is ready on this branch: fixed document kind, first/final
snapshots and bounded counters within existing Safari snapshot; no raw URLs,
extra browser requests or changed gate/deadline/cleanup. New cases old-source
RED then GREEN; guarded affected module87PASS,0.090s/RSS49.8MB/forbidden0;
33 pure V8 fixtures PASS. Verification SHA
cc3c234fa23769bcc127d340365577a16b6a903fca6210de5f4aeae1678e047e;
root review/evidence in EROOT/readiness-r/failure-diagnostics. Agent frozen.
Smoke SHA c5af0185e55169942eee65597d38cdd97bb0f5ff30fa332aced4cff68efb3071;
tests SHA4162e4725e37727768ac31eb63f69dfe2e99be082b15cf86ea14e0bfc3d45701.
Root verified unchanged classifier/readiness/settle/Chrome AST and reviewed
privacy/exception/cleanup boundaries. PR459 is already open; await required
CI before merge and new exact-source qualification. Do not repeat commit/push.
Do not re-dispatch R unchanged or call it origin-down. No new P/R/publication.
Prepared publication baseline EROOT/publication/existing-publication-baseline.json
SHA cb3edcfbd13de30a14eb3ae65ba0ab7fac227690640fb4d9b317e314fca77946
preserves .33 twelve assets and stablev0.1.4 five assets; .34 absent. Prepared
inputs are NOT admitted; fresh exact-source P/R/current audit required first.
.34 UNPUBLISHED. Public update/media/Discord/sleep-wake remain unproven.
No workstation app/services/network/externalGeph changes or local native builds.

### Resumed main recovery — 2026-11-03T06:25 UTC

User reactivated goal; fresh blocked audit starts here. E/source/main unchanged.
Fresh API: CI41514778142/1 terminal failure; audit41514778253/1 success;
no active/queued repo workflows, no candidate artifacts. All three macOS jobs
have zero steps and confirmed hosted acquisition failure. About10h cooldown.
Root admits ONE --failed/dependency rerun of missing main gates, preserving
successful audit and all source/runner/gate policy. No local app/native work.
Admission and fresh snapshots EROOT/attempt-2/retry-admission.json.
Admitted rerun command accepted once; latest API attempt2 statusin_progress.
Existing d_p_verify assigned read-only observer. Do not resend rerun command.
Watcher60742 is live (d_p_verify); handle EROOT/attempt-2/watcher-handle.json.
Actual attempt2 jobs: build125763266080 runner1000013703,
product125763266265 runner1000013702, Chromium125763266313 runner1000013704.
All got runners; Chromium SUCCESS, build/product executing at last fresh poll.
Next: await same attempt2 closure, capture producer log + candidate manifest hash
and metadata without app binary download; root authenticates admission before G.
Candidate manifest/producer/attestation AND successful CI must bind attempt2;
no blind PR-style mixed-attempt admission. Stop and diagnose any new failure.
Scheduled one-shot slipstream-34 ran at20:35UTC Nov2, confirmed unchanged
capacity failure and was deleted. Old watcher81064 terminal, never restart it.
All blocked/queued/live statements below are historical, superseded here.

### Main CI external blocker — 2026-11-02T20:16 UTC

E CI41514778142/1 terminal FAILURE. Root independently verified exact source
and all three actual macOS job cancellations with zero steps and explicit
hosted runner-not-acquired annotations: product125515613762,
build125515613784, Chromium125515613830. Audit41514778253 SUCCESS.
Root evidence: EROOT/root-capacity-blocked-audit.json plus exact job/annotation
snapshots. No E candidate was built. Watcher81064 already terminal exit1;
no signals/cancel/rerun sent. Persistent macOS capacity blocker recurred over
consecutive main waiting turns; goal marked BLOCKED pending external capacity.
This is not a source/test failure and not completion. User-scheduled heartbeat
slipstream-34 remains active for01:35 local; no immediate retry, no local build.
On user resume perform fresh blocked audit; historical PR recovery is not E proof.

### User-scheduled follow-up — 2026-11-02T20:13 UTC

User requested a later check. Created one-shot thread heartbeat `slipstream-34`
for 2026-11-03 01:35 Asia/Yekaterinburg (2026-11-02 20:35 UTC), read-only status
of existing E CI41514778142/audit41514778253. No duplicate workflow dispatch.
d_p_verify instructed to stop ONLY local metadata watcher81064; GitHub workflows
continue. Scheduled check reads this checkpoint and actual API state, reports
result or active step, and performs no release/local app/network mutation.
Goal is not marked complete or paused; user asked scheduling, not goal closure.

### Next verified action

Fresh exact-E main CI41514778142/1 queued/running and audit41514778253/1
in_progress, both auto-triggered by merge. Observe THESE actual runs, no extra
workflow dispatch. EROOT/merge-source.json binds PR/tree/source/run IDs.
Read-only watcher81064 (d_p_verify), EROOT/watcher-handle.json, is live.
Audit41514778253/1 SUCCESS; CI jobs product125515613762/build125515613784/
Chromium125515613830 queued at last fresh check; no duplicate run.
Main recovery caution: Native.verified_manifest requires the SAME pinned
manifest builder attempt to have successful exact-main CI. Do not copy PR
leaf-rerun strategy blindly if main later fails: EROOT/attempt-binding-preflight.json.
Old .33 publication/artifact13081049724 and unchanged G checker verified in
EROOT/old-reference-preflight.json; no E candidate/G admission yet.
Verify actual jobs/required consumers,
attested immutable candidate artifact/manifest after CI closes. Never use
PR success as main-candidate payload proof. Retain all producer outputs.
After fresh E CI/audit acceptance: native G -> packaged P and readiness R;
use original .33 as OLD, E as NEW. D G/P cannot qualify E; D R failed and must
not be rerun. Re-read current R budget/UTC admission and source rules before
any new protected dispatch (max3/day including failures); no secret output.
After accepted E gates: publish .34, verify public assets/finalizer, real published
.33 -> .34 Cancel/commit and pre-ACK rollback. User-workstation sustained media,
Discord voice/stream and sleep/wake remain separate/unproven; do not claim done.

### Completed PR458 proof; do not repeat

Root fresh CI41490482724/5 SUCCESS, audit41490482859/1 SUCCESS; all three
required contexts green, all applicable jobs success/skipped. Actual original
execution lineage independently fetched, not GitHub copied sibling job IDs:
build2/125443004101; Chromium2/125443003971; product3/125492080660;
checks3/125501689147; browser4/125502711270; heavy5/125505126780;
required lifecycle5/125514278804. Review threadPRRT_kwDOTLueX86yx7tX resolved;
fresh head/base/source verified before protected expected-head squash merge.
Root acceptance H/merge-admission/root-acceptance.json SHA
1a4fefb910335677b005e9af8ab3ee4a246c372bcadd8e332da69b561590693a.
Heavy watcher28548 terminal exit0; receiptacc1fcd432b2bb0acbc7c04df0bdc300936d526e200526924c0fc1ea90a62b57.
All earlier watcher handles terminal; NEVER restart them. Actual product963
metadata tests plus daemon/Rust/contracts passed; local module83/83 alreadygreen.
Build artifact13165409068,453572589B,digestd1551be119876d995a7431a3bbdc03d185568e9305b5d0dbb4d6d3b790d759a3,
expiresNov9. Browser actual download ID+digest verified; packaged headless smoke
passed, not the future protected live-site matrix. Product receipt SHAaa0ecaae2497d89d4a1019d3904091bfef4cbb94e45f2524d3a0189642a6e192;
browser receiptd8f79a1cffa87a7ed17311887da37d7f73fbaa94357c6914e8b8a8c69b1bf618.
Root checked all those retained hash maps. First two attempts failed because
macOS runners never acquired jobs; only missing leaves were retried serially,
without source/runner changes or repeats of successful build/tests. This blocker
has cleared for PR458; no historical blocked status applies to current goal.

### Cause and reviewed repair

D R41349606587/1 failed before soak. Safari xpersonatoy usable8737ms;
Chrome terminal navigation_rejected10039ms, sidecar exception_class TimeoutError.
Page.navigate response timeout10s escaped the observation loop despite the
existing20s semantic host window. Timeout does not prove rejected navigation.
Both controls: HTTP200/curl56/markertrue/categoryreceive. Full payload and origin
health are unproven; no blanket transport/network explanation is claimed.
Authenticated four-member diagnostics artifact13101096744/1534B SHA
36e9ecb6cdbec50fb1e1a5068f5277e4136d0e3604353d34cab875940e92fde6.
DROOT/readiness-r/failure-diagnostics/failure-diagnosis.json SHA
a488f6d5121c8d559e9f3168f41e675eed6cf90551b133765f60b77912e1522e.

Repair catches only Page.navigate TimeoutError as pending, then observes same
owned page without navigation resend/reload, within the original deadline.
Navigation response budget min(10s, site budget); explicit errors stay terminal.
Classifiers, positive signals, HTTPS/ownership/activation confirmation and late
observation rejection unchanged (all production AST except _run_chrome identical).
This preserves semantic acceptance deadline, not a hard wall-clock cap on every
socket read: shared CDP helper has per-read timeout; no helper redesign here.
Five new guarded cases: exact-D RED3/5 -> repaired GREEN5/5; five affected existing
controls GREEN5/5. No native/network calls; no broad suite repeated locally.
Observer SHA45f884f4a470cfdb9ec875a3c32b3a6be7f552cefbed2c7ee8a9d0de492884f0;
tests SHA56d377afab2c11e4dacc11e91400e5f86a161e47f3babbbc85c9faf0b998ed13.
Independent review DROOT/readiness-r/independent-chrome-pending-review.json SHA
c1fb0792c7fcae58989d05ab6be359d6c19371db8ed895ae80c8058fe7fe7727.
All source/guarded runners/logs/diff/baseline evidence retained under readiness-r.

### Immutable D evidence

Exact-main CI41347397805/1 and audit41347397796/1 passed all12 common consumers.
DROOT/receipt.json SHA002c561df15c1b26245c453171a48ebb1e32833c1b491ffc1d7b8e27e40b319d.
Candidate manifest73b4c0d25958507cde3ac9d2bb9008b335e5bc4e4b431dfadfa7aca9ddb26d92;
artifact13099578792/452665654B/transport
9b9d62983aa1da5e520363b1cbc330896a5733f9c36c66c9b4c49a163e8db462.
G41349034621/1 accepted12 checks; verification SHA
f12b2673f9d7d0e2654fd96a30a91fb700bc4a4c1b4218efe0ead8b03d6c9559;
root acceptance efbbf118d4ec1f4f88fc29d5d1a166f3fac2a488f16d21a71c3fe1584dc4fac6.
P41349603079/1 accepted13 checks: real ACK committed NEW, pre-ACK STOP/KILL
restored OLD; both same-PID heartbeat, watchdog terminal and empty cleanup.
P verification SHA f9de617d191be683574c5c7ca8422efba4d0133665e5be7517e7eef65e12e332;
root acceptance9dd27952ebc099556c4194336016c46fdd2fbc98decd9fd80514cc0466095f50.
Pin-only P checker independently reviewed, executed once, no predicate weakening.
D R remains FAILURE/inconclusive; no soak, retry, waiver, or publication.
Budget124976746208 proved Nov1 UTC position3/3. Fresh complete admission lists
required before future changed-source R/owned-Geph dispatch; new day is not a
reason for an unchanged rerun. Old watchers16513/92809 terminal; no active watcher
remains. Bounded d_p_verify/d_r_diagnose agents finished their reviews/diagnosis.

### Reviewed diagnostic patch

P retains a fixed bounded watchdog_identity_diagnostic on the existing identity
failure: same process/hash observations and short-circuit order; no extra native
call, retry, argv, nonce or raw error. Original exceptions/refusals survive failed
evidence storage; success events are unchanged. Seventeen focused guarded cases
passed (0.10s, RSS51.3MB, forbidden calls0), including ten old-code missing-evidence
regressions. Root independently confirmed the unwrapped guard AST equals C.
B/failure-observations/P/verification.json SHA
0af4913849bed4bd8cea7462f97acf7d7a68026e13007bbfa1460dedbd4e759b;
root-review.json SHA055fd9c55dbc576b7954d6b4b514455f8153027a808e8d2eb510734feef48660.

R adds a separate --failure-report containing existing curl exit/status/category,
Chrome net-error/class and final Safari context booleans. No new network/browser
observation. Missing final signals clear stale context. Only the new sidecar write
is tolerant; existing startup/authoritative writes and schema2 remain strict.
Always-stage/upload preserves flat diagnostic ZIP members separately from attested
dist-readiness. Focused RED/GREEN, unchanged15-case baseline, five affected writer
checks and final curl metadata subcases are retained; no broad repeat.
B/failure-observations/R/receipt.json SHA
47b0fc48a10c0f2592e1b208a3aee2f2cdef5888e67a35c72d42d89c18b04f8a;
root-review.json SHA2bbf363fa29e49a0f7826ebda361a2facfa8a13107e314e1e43ef9e99687bd50.
Independent reviewer approved final source/test/workflow hashes in that receipt.

### Failed C qualification: preserved, not accepted

P41342380406/1: commit job124954948234 passed; pre-ACK job124954947986 failed
before STOP/KILL/ACK at `Refused('packaged watchdog process mismatch')`.
The process presence/UID/state/command/helper hash mismatch was not retained;
no runtime, quoting or infrastructure cause was proven. Both authenticated ZIPs
and all8 members are in B/packaged-p. failure-diagnosis.json SHA
cdaa0d94568a01f99bd6200e54747048051ec97f3728892767d46c20d8790618.
The success-only P checker is unchanged/unrun (SHA078e7ad971400d0697073b08a81878c476320663851d181f8ffeccac8f96d891).

R41342383932/1: failed before soak at Require passed live-site matrix.
xpersonatoy.com: Safari readiness_context_invalid after20s; Chrome
navigation_rejected after336ms; both direct/owned-Geph controls unavailable.
The other3 hosts passed both browsers; all Safari starts and product cleanup passed.
Control reasons were discarded; this does not prove origin outage or product bug.
The three logged SSLEOFErrors were intentional earlier closed-route probes, also
present in successful .33; do not misattribute them to the failed site.
B/readiness-r/failure-diagnostics/bounded-static-diagnosis.json SHA
0a9deba76f33008e198f730ca0917f3c9eeda7fbfa76e918f00bb68088107732.
Budget job124954957424 recorded position2/limit3 at19:34:14Z on2026-11-01;
budget-verification.json SHAc9e6127c093110ffbfee84013569aab7456849d78b05bb7f146c0a91d631edcc.
Combined watcher78446 exited1. No readiness/soak PASS or .34 publication exists.

### Accepted baseline C (not proof for future D)

C = 91d49cc04c06299aa853b80647f96ac2ba73b2c7.
C came from PR455, checked75bc0988b23a73f775b87bfbe202d10b175a359d;
merge tree1dcf44d7fc8a00318e9d429440f37470785b26b5 matches reviewed head.
Main CI41339429427/1 and audit41339429363/1 passed. All12 common CI jobs passed;
unchanged Windows adapter skipped. B/main-91d49cc04/receipt.json SHA
eb46eb4f8d2095e37b79b2c5104426f33277ac348c242c169a214f1514afbec8.
Candidate manifest454e6a0132e7e0cb02b6774080fc52bd485cad450ab8441495289674565ea059,
artifact13097336246,452662995B, transport SHA5d43b14bd1cd3cfd728e39d34c12ab4b2bcfef74ede041f5ecf48076415e22f8.
Producer assemble124948863014 passed; B/main-91d49cc04/producer-receipt.json
and root-producer-review.json retain producer evidence. No app downloaded locally.

G41341351547/1 accepted: commit and crash-before-commit native outcomes, matching
pair/source/provenance, live PID/heartbeat and cleanup all verified.
B/native-g/verification.json SHAb93064d26e43082398f45215d60cec362aa769951def4da88b749ef97eef0c32;
root-acceptance.json SHA00718e6faa8d2cb9c7228a889dc22e9c6744f55692a0f0544a78f98712825d05.
Retained initial checker refusal was corrected only for source-proven terminal
attestation refresh on unchanged old PID after rejected late commit; phases,
sequence, helper identity and within-heartbeat/final attestations remain strict.
Original checker/result and eleven trace controls remain in B/native-g.

### Product repairs already merged; do not repeat

PR453 (05c223c75ee0323d79798820ab078b1e20054e20): actual shared executor job
owns Geph recovery publication; cancelled callers/followers cannot cancel the shared
result. Three old-code regressions and eight focused tests; CI/audit passed.
PR454 (d79e78a33364800a4c702e68236ba017392fd1a9): owned restart drain releases
on every non-restarted/exception path, including successor lsof EMFILE. Five new
cases plus prior eight passed; CI/audit passed. No historical universal cause claim.
Evidence: output/continuation-20261101/geph-recovery-lifetime/ and drain-followup/.
PR455 bumps .34 and admission pins; version/admission41tests+5subtests passed.
Its one targeted PR lifecycle rerun addressed observed artifact-upload ETIMEDOUT
(after native Quit passed), not a protected R rerun. Original failure retained.

### Published baseline and remaining boundaries

Preview .33 is published at https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.33
(release430591253, source9eccd1ddf691aef5f76d493103513f2fada2fd5c,
CI41302269258/1, audit41302269288/1, manifest
e2e0e5432ea12208922c775c7a6d7ea5ab87f44491d45de94524df8c41193ba0).
Its G/P/R and actual public .32 -> .33 Cancel/commit/rollback are accepted under
OLD/public-next. Do not rerun that completed pair or alter its observer/checkers.
B/old33-reference.json retains candidate availability and OLD identities.
Stable v0.1.4 remains unchanged; .32 is only title-archived, not deleted.

B/publication/publisher-verification-preparation.json and B/readiness-r/acceptance-recipe.md
are preparation only. The only found old publisher checker is the .32 fallback,
with incompatible IDs/schema/timestamps/size: never execute it as a .34 proof.
After actual publication use the existing public-next source_binding contract;
it is not a private G/P/R source-override exemption.

No local native/Cargo/scanner builds, app downloads/installs, browser/live probes,
service/PF/DNS/proxy/PAC/VPN/account changes. Small authenticated report/log ZIPs,
Git/GitHub, guarded pure tests and disposable hosted CI are allowed. Preserve the
user's external Geph and workstation. Discord/YouTube remain local bypass.

## Current continuation — 2026-10-31, RSA-only remediation in progress

Draft PR433: https://github.com/aiwaki/slipstream/pull/433, first head
`0ceffd6076126c949c0547a363e34d472fcdc4d1`. Real-ref classifier replay passed:
PR source bootstrap allowed; push bootstrap refused. PR audit41154777207/1 passed; its verified merge SHA is
`8ca3359a5c4079668e4d697afbfc40b8c97cfe64`. App361 packages, Geph408 registry
+3 source-owned packages: blocking0, accepted exceptions0. The transported
review archive passes canonical current-date admission; this is not main/binary
qualification. Evidence: rsa-release-remediation/ci/41154777207-1/.
No merge or producer/publication dispatch while the new fixture gate is pending.

Main remains `9a02e262063f32415c28cb72263204168fdcb5a7` (PR432 merged;
ordinary main CI41146511419 passed). Release admission failed after the two RSA
exceptions expired at 00:00 UTC. Preview .32 is not published or installed;
protected readiness is still unqualified. This is incomplete work, not a final
product result and not an impasse while the prepared RSA-only repair is available.

The active branch is `codex/geph-rsa-only-remediation`, based on that exact main.
The separate retained candidate, rather than old PR384 wholesale, supplies three
embedded packages/20 files and three source transforms. All thirteen r3 source
edits remain identical. The tested Free/Plus auth-cache hunk is explicitly retained.
The reconciled lock preserves rustls0.23.46, rustls-webpki0.103.16,
webpki-roots1.0.10 and ctutils0.4.4. No rsa/blind-rsa-signatures package remains.
SOURCE SHA256: `69d5de39654dea018075469d20ea7892cc35f5af0466d19a7811ef3316b60df7`;
lock: `560504e697c28f2114ec16414e5dc372e1903df986ba36792aab9a12c34631cb`.
This is a static reconciliation, not fresh Cargo resolution/build evidence.

Fresh independent source review found no new concrete defect in the three packages;
all unchanged source bytes and retained causal auth evidence were checked. Two
current official OSV ancestor queries returned no findings. Registry/native AWS-LC
audit and combined-build evidence are still required. The new source-owned policy
removes the two old RSA exceptions; it does not extend them. Historical review/log
projections are labeled and cannot be mistaken for fresh test execution.

Canonical archive materialization and the production source-owned review passed:
16 transforms, 3 packages/20 files, no native SQLite descriptor. Core scoped tests:
199 passed, including five causal regressions; independent review confirmed all
23 changed core file hashes and six evidence hashes. Documentation tests: 8 passed.
The source-bootstrap classifier's 22 tests passed before its final file catalog
was frozen. Workflow commands are being checked against the actual CLI parsers.
These are static/mock checks, not a fresh Cargo build or installed-app result.
Core receipt: `output/continuation-20261031/rsa-source-owned-tooling/verification.json`
SHA256 `909e873433dacd5b44dae5256739d1cf844695f8ef4b823077c385da9c6daee1`.

Producer/consumer tests:55 passed; all ten workflow CLI callsites were checked.
Independent integration review passed and confirmed106 exact CI bindings.
Root found a separate release-coverage gap: the producer executes19 existing
session/cache fixtures but no new RSA/auth composition fixtures. The existing isolated runner now adds11 retained composition cases against an
exact current-source test copy. The legacy signing oracle has a separate lock
and synthetic public keys; it is not linked or shipped.16 static/mock tests passed,
including an old-code failure; source/lock remain unchanged after preparation.
Independent review passed. Fresh native execution of all30 cases is still required.
The separate three account-level cache regressions remain reused historical evidence.

CI41154777253 passed product/Chromium/Windows checks, but its final gate refused
seven existing blank EOF lines in immutable review source/transcripts. Exact-path
.gitattributes now preserves those bytes; trailing whitespace and ordinary EOF
checks remain enforced, verified in a disposable Git fixture. No global waiver.

NEXT: commit the fixture gate and121-file exact classifier catalog, rerun remote
checks for that head, then normal merge and producer build. Source review/audit
passes do not replace the pending fresh native and protected readiness gates.
Do not activate native SQLite, SDK/platform or
Telegram work. No local native build/browser/install/account/network-setting work;
preserve the working external Geph and workstation. No protected readiness or
publisher dispatch until the dependency and candidate gates pass.

Evidence: `output/continuation-20261031/rsa-release-remediation/`,
`rsa-only-feasibility/` and `rsa-upstream-review/` in the same continuation directory.
The old RSA-only policy/lock and PR384 remote5b80ff436 are historical inputs, not
current release authority. Source-owned helper code is ported onto current main,
preserving newer snapshot and UTC admission fixes.

## Verified Checkpoint

### Active: preserve Safari failure evidence, 2026-10-30

PR432: https://github.com/aiwaki/slipstream/pull/432. Secondary checkout
`/Users/aiwaki/.codex/worktrees/readme-humanizer/slipstream-codebase-audit-20260905`,
branch `codex/safari-startup-observation`, based on C5
`2984beb5a102930d6cede825d9ae393d680513b5`.
The final scope is seven files: four shared helper/test files, readiness workflow
sidecar retention and two documentation files. The standalone Safari experiment
is archived privately and removed from the PR; no experimental workflow ships.

R41134436278/1 failed before its long soak: Chrome4/4 opened, but Safari's first
session creation failed and three further attempts failed its process-absence
check. Navigation elapsed_ms=0 does not establish startup duration. The initial
exception was suppressed and driver log deleted, so its underlying cause remains
unknown. Owned-Geph baseline/outage/recovery, tray crash, KeepAlive and external
sentinel checks passed; partial Safari startup cleanup was not proved. The
1800-second soak and final attestations were not run. Release .32 is NOT_ADMITTED.

The retained fix preserves bounded, allowlisted startup/cleanup observations in
an optional sidecar, without changing strict live-sites schema2. Failed creation
without a recorded session ID/PID still verifies Safari absence. An inspection
failure cannot stand for successful cleanup. The default pageLoadStrategy=none,
30-second command timeout, release gates and protected budget are unchanged.
Two causal regressions failed on C5; 48 focused mocked checks passed. Receipt
`output/continuation-20261030/safari-startup-observation/verification.json`, SHA
`598226566c5c56e6d3558938b56b224ba2929a75540fd206688deadb2419227c`.

Disposable experiments created sessions and navigated about:blank with both
normal and none. They did not reproduce the original startup failure. Review
identified a separate race in the experimental harness: matching UID/executable
does not prove that a Safari PID belongs to its session. After removing Safari
signalling, run41143761559/1 refused cleanup for both modes, including the final
absence check after its own driver exited. Safe evidence does not distinguish
process residue from inspection failure. Do not call this a routing failure or
restore guessed-PID signalling to make it pass. The experiment is retained under
`output/continuation-20261030/safari-session-experiment-archive/`, archive receipt
SHA `c38aa87fb0c2d9fc03c28c0adeed070d952ecf27e3a9cc85f5e3cd97627930d2`.
The existing shared/live lifecycle helpers' UID/executable ownership assumption
remains a separate known limitation; this patch does not resolve it.

Reusable ordinary-CI baseline: PR head179fb533 passed CI41140189410/1 and
audit41140189428/1, with native Stop/Quit7/7, Chrome4/4 and Safari4/4, composed
CSS/JS/image navigation, clean uninstall, external sentinel and global PF
preservation. CI receipt SHA
`e0936f0ca4f54fccf15190d0051eaef5fc8af7ead93b3a551c4453c6a94bef1b`.
C5 main CI41128371044/1 and audit41128370866/1 also passed; its native
G41131209759/2 and packaged P41134440722/1 passed. These historical proofs do not
admit a new exact-source release or prove the public feed/tray/admin-dialog path.

Next: independent review of the narrowed seven-file scope and fresh exact-head
required CI, then normal merge. Do not repeat unchanged local suites. Protected
budget is 3/3 for October30 UTC: no additional account-backed dispatch or rerun.
Two RSA allowances expire October31 00:00 UTC; never extend or carry them forward.
No .32 publication or workstation installation. Preserve the working external
Geph and all apps/services/PF/DNS/proxy/PAC/VPN/accounts; no local native/browser/
build/live activity. Small mocked/static checks and disposable CI only.

### Previous: candidate producer readiness, 2026-10-30

Checkout: `/Users/aiwaki/.codex/worktrees/readme-humanizer/slipstream-codebase-audit-20260905`;
branch `codex/producer-readiness-job-proof`, based on main C4
`b5ce4942719055a3dc5c87268dc6bdd367b3ae3a`, tree
`9e0b4caed4d2e9e9d89a4bb10be615ed9130a35d`. PR430 merged normally after its exact-head
CI41116262592/1, audit and actual Chromium runtime review passed. Preview .32 is
not published or installed; preserve the working external Geph and workstation.

Main CI41118944722/1 exposed a readiness-observer refusal before notification UI.
After 12 polls/120.021 seconds, `last_pending_stage=run_pending`: aggregate run
metadata still said queued/null (updated20:01:10Z), while the same saved API triplet
contained a successful assembler completed20:16:43Z and the exact candidate
artifact created20:16:38Z within its verified producer window. Notification was
already in progress. Its workflow depends on successful assembly; there is no
dependency cycle or wait for the entire CI. The aggregate state alone added a
pending condition after the producer evidence had passed. The underlying cause
of GitHub's inconsistent metadata is not established.

The narrow correction treats queued/null as an unfinished aggregate, like the
already permitted in_progress/null state. Readiness still requires the unique
successful assembler and exact artifact, with all repository/source/attempt/
timing/digest checks. Incomplete producer proof stays pending; malformed or failed
proof stays invalid. The 120-second refresh budget and final complete-CI release
requirement remain unchanged. Two causal regressions failed on C4; all 158
notification-module tests passed after the fix. Independent review passed without
repeating the tests; collector and native-hook functions are AST-unchanged.
Local evidence: `output/continuation-20261030/notification-producer-job-readiness/`;
`verification.json` SHA256
`4e07533ed5233ae617a851e60b6fefcb7051e4189c163257a739d47e2cf5e934`,
`independent-review.json` SHA256
`a304d488b2ef73ac6e869158d6392b961e3d1b63199845b6c4be66021482341c`.

Evidence is in the primary qualification checkout's
`output/continuation-20261030/preview32-main/ci-corrected/`, including the saved
notification API/report files and `notification-producer-independent/verification.json`
(SHA256 `6f654c8da392911499b01477b96109a2fd3fd1c380655abb79c69edf1ef49542`).
Candidate13008956785 / manifest
`d45f22621f672921ae889d898faa9682883f54e1ee83bb3ee007d901f338a7f1` is retained,
not admitted. CI completed with failure at 20:25:18Z; signing, assembly, attestation,
source cold install and browser evidence passed. Native/lifecycle steps succeeded,
but their report bodies were not fully verified (native download returned HTTP 503).
Native/protected qualification has not been dispatched. Next: publish this reviewed
correction through a PR, then use fresh successful main
evidence. Protected budget remains 2/3 today UTC; RSA allowances expire at its end.

### Previous: PR430 release CI and observation repairs

Checkout: `/Users/aiwaki/.codex/worktrees/readme-humanizer/slipstream-codebase-audit-20260905`;
branch `codex/ci-artifact-attempt-identity`, based on main
`0860167bcb44a196fc18a2c98ccb0f67d98a95cf` (C3). PR429 merged normally;
C3 has the same tree `de281f7b388708157b1f07fafc3927289b370335` as reviewed/tested
PR head67f4c8e3. Preview .32 is not published or installed. Keep the working external
Geph and workstation unchanged. No native/protected retry is authorized by this
checkpoint.

PR430 head `e26b98470d78e7c0ab3e75b46c9a11e4b715368a` supplied new causal
evidence in CI41110796459/1. The source-only cold install timed out its hash-locked
pip command after five seconds: it inherited the short system-command deadline.
The outer lifecycle runner allowed 180 seconds. Frozen packaged installation
does not invoke this pip path. Source venv/pip now share one 90-second monotonic
budget starting at installation preparation; each command gets only its remainder.
An exhausted budget prevents another bootstrap command and follows existing
failure cleanup before launchd publication. Ordinary control commands keep five
seconds, including lock-FD inheritance and environment filtering. Two causal RED
cases and 13 focused checks passed; independent review passed without rerunning
them. Evidence: `output/continuation-20261030/source-bootstrap-timeout/`.

The retained browser record also shows Finder changing to UserNotificationCenter
at 1060–1087 ms, before worker invocation at 35585 ms. This run's focus change
therefore preceded the worker by about 34.5 seconds. Its 30-second LaunchServices
listener had already expired before invocation, so zero recorded events do not
prove worker invisibility. Fixture and broker preparation now finish before the
fresh baseline and recorder start. The unchanged 25-second worker/observation/
cleanup limit fits inside the unchanged 30-second recorder lifetime. Early recorder
exit, including status zero, is rejected before launch and after the final snapshot.
Setup, sampling and fixture-close failures still clean up owned resources. Eight
causal RED cases, 72 observer tests and one directly affected build-contract test
passed; independent review confirmed unchanged visibility acceptance conditions.
See `output/continuation-20261030/browser-observer-setup-order/`.
The earlier run without retained evidence remains unattributed. CI evidence is in
`ci-artifact-attempt-identity/pr430/diagnostic-head/` below.
Audit41110796855/1 passed actual current-UTC admission at18:57:32Z. Chromium
review41110797091/1 ran 15 helper tests and sandboxed version/DOM checks on macOS15
ARM64, with owned processes/files cleaned up. This runtime/integrity evidence is
not vulnerability clearance; Chromium OSV coverage remains unsupported.
CI41110796459/1 is terminal FAILED on the two causes above. Its seven native
Stop-and-Quit cases and packaged lifecycle checks passed with clean owned teardown
and preserved external sentinel/global PF. Lifecycle Chrome used its real binary
in headless mode; Safari used a real SafariDriver session. This is not ordinary
GUI Chrome qualification or real account-backed Geph qualification. Terminal
evidence is `diagnostic-head/terminal-verification.json` (SHA256
`3d3fd368c5cc1a1f33cc422f999a0d606eac047e26b11b78dfc6a30d1a0db7c7`).
Those two fixes subsequently passed exact-head CI41116262592/1 and were merged
normally in PR430; the current main observation above is the next unresolved gate.

PR430's first head `6660be1e8ee323f3a4100892be77f10ae6a0fc48` reached a separate
infrastructure blocker: CI41101705353/1 was cancelled on October 30 at 18:03:41Z.
Product, Chromium-contract and app-build jobs were cancelled without a runner;
their annotations identify the scheduled macOS 14 image brownout. Downstream app
qualifications did not run. Evidence: `ci-artifact-attempt-identity/pr430/` under
the output directory below. Audit41101704933 reports passed current-date admission,
but cannot turn the cancelled CI into a release gate.

This PR also moves all 13 retired runner labels in six active workflows to
`macos-15`, matching the two existing native-update workflows. GitHub documents
both old and new standard labels as ARM64; its [retirement announcement](https://github.com/actions/runner-images/issues/13518)
confirms today's 14:00–00:00 UTC brownout and November 2 removal. Application
targets/configured minimum and historical r3 inputs remain unchanged. The new
hosted runs must establish compatibility with this runner image; no existing
macOS 13 runtime qualification is implied.

After migration, PR430 head `6b898fbc557b55b4bc175771e8240dac12740bd9` ran on
macOS 15.8.2 ARM64. CI41105773284/1 passed build/product/Windows/Chromium checks
and all seven native Stop-and-Quit cases, with no cleanup errors. Lifecycle probes
using Chrome/Safari survived tray crash/restart; the external connection and global
PF state were preserved. Both app consumers downloaded the exact producer ID and
verified its digest. Audit41105773270/1 passed current-date admission. The separate
Chromium review41105773355/1 could not acquire a hosted ARM64 runner and produced
no runtime evidence; existing admission remains separate.

That CI still failed on browser visibility: before/after frontmost application
ASNs differed. The original guard discarded its in-memory snapshots/events on
failure, so the responsible process and timing could not be established. The
diagnostic correction retains a bounded, sanitized stderr record: frontmost
ASN/PID/bundle identity, observation and worker-invocation times, first differences
before/after/overlapping invocation, and owned LaunchServices event summaries.
Raw listings, paths, arguments, URLs and window titles are excluded. The same
visibility refusal and cleanup remain in force. Two causal failures and 58 focused
tests verify retained evidence and its bounds; see
`output/continuation-20261030/browser-visibility-diagnostic/`.
The next observation established the preparation-stage timing above. The
diagnostic repair alone does not close the visibility gate.

Main CI41090901062/1 failed because three macOS arm64 qualification jobs could not
acquire hosted runners. All three were cancelled without a runner or executed step;
GitHub explicitly reported capacity constraints. Build, signing, assembly and
attestation passed. Candidate artifact12994861913 has manifest
`860621073afe7c0bd73515da2bf14e702bec3fb43f16a79f649f837a91ac61df`, but its recorded
producer attempt1 did not pass the complete main gate. Do not dispatch native gates
with this candidate or treat a successful partial attempt2 as proof for attempt1.
Primary evidence is under
`/Users/aiwaki/.codex/worktrees/geph-route-continuity/slipstream-codebase-audit-20260905/output/continuation-20261030/preview32-main/observer-corrected/`:
`candidate/verification.json`, `candidate/retry-analysis/` and `queue-diagnosis/`.
No retry of this main run has been dispatched.

The retry investigation found name-only artifact selectors in CI signing/assembly
and two consumers. GitHub retains same-name artifacts across attempts; selecting
merely the newest or deleting old evidence is not acceptable. The CI repair passes
trusted upload IDs through job outputs, checks exact ID/name/digest/unexpired
source/run identity, and downloads those IDs in all ten internal consumers. Six
pre-download guards reject absent or malformed IDs because an empty action input
would download all artifacts. Existing signing-input/proof attempt checks remain;
a valid rebuild must start at the build/signing-input producer, not assembly alone.
The exact pinned download action extracts one selected ID directly into the stated
path and supports fail-closed digest verification.

Both real embedded Python verifiers first failed a two-attempt fixture. The repaired
verifiers and source-extracted shell guards passed 15 focused tests, including five
existing workflow checks. Three old text assertions were updated for exact-ID
selection and the attestation job's sole permitted data-format guard; downloaded
or repository code still cannot execute in that privileged job. Evidence:
`output/continuation-20261030/ci-artifact-attempt-identity/`.
The consumer fixes select one artifact inside the authenticated successful producer
job window, preserving source/run/attempt, malformed identity and ambiguity checks.
Their separate causal evidence is in
`output/continuation-20261030/artifact-attempt-consumers/`.
The consumer checks passed 179 tests and 54 subtests, including valid expired
records from prior attempts and rejection of expired current records. Both
independent source reviews passed; the combined review is in
`output/continuation-20261030/ci-artifact-attempt-identity-review/`.
Eight documentation tests and the project-state continuity check also passed.
Next: exact-head PR CI with retained visibility evidence, normal merge only after
required checks pass, then fresh main qualification. Product
routing, DNS, Geph, authorization and release policy are unchanged by these repairs.

Retained prior evidence: C2 main46ad4de4 passed CI41074846948/1,
current audit41074846640/1 and native-root41077842851/1. Readiness41079675772/1 failed
on the observer's stale cache shape before the browser matrix/soak; packaged
41079675441/1 passed pre-ACK rollback/cleanup but its committed case refused a busy
lock snapshot after real ACK and withheld cleanup. PR429 repaired both observers;
those failed C2 runs remain failed and its native pass does not qualify new source.
PR429 CI41084918267 attempt1's authorization failure remains unexplained. Its one
approved targeted retry passed all required checks and all seven Stop-Quit cases,
using the same immutable app artifact; this does not explain the first failure.

Two of today's three protected dispatch slots are spent: cancelled41063658872/1
on C41b946ed and failed41079675772/1 on C2. One remains. After normal review/PR/merge,
obtain a fresh exact-source main candidate and current audit, then run native-root
first. Only after native PASS may readiness and packaged gates run in parallel.
Do not reuse retired-source gates, bypass exact attempts or extend RSA allowances
(expiry October30 UTC inclusive). The earlier interrupted-soak cleanup observation
remains a separate deferred harness issue, not evidence against ordinary Quit.

Bundled Xbox-DNS retirement and historical-policy repairs are already merged.
User-managed DNS, local learning and protected Discord/YouTube routing remain
unchanged; no new live provider qualification is claimed. Broader PR376 recovery,
PR384 RSA/tooling and PR386 Telegram/H2 work remain separate. Historical workstation
403/reconnects, public auto-update and sustained workstation media remain unqualified.

### Published .31 — retained historical evidence

The .31 publisher/manual preflight missed Chromium155 admission expiring October29.
Public release notes were corrected; all twelve assets/tag remain unchanged. Historical
identity/gate evidence below does not retroactively establish current-policy admission.

[Preview .31](https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.31)
was published October 30 at 10:47 UTC by
[publisher41042305259](https://github.com/aiwaki/slipstream/actions/runs/41042305259),
attempt 1, release ID428916042. Independent verification passed all 24 conditions:
exact tag/source, signed manifest, all 12 asset sizes/digests, unchanged candidate,
previous `.30` archived by title only, and unchanged stable/latest identity/assets.
Actual release notes were updated and read back: manual DMG installation; public
preview auto-update and public upgrade/rollback explicitly remain unverified.
No new build, protected retry, or workstation installation was needed.

Exact-candidate evidence (all attempt 1; revalidated October 30):

| Gate | Result |
|---|---|
| CI40366566525 / audit40366566435 | Both passed on published source. Seven native Stop/Quit cases passed, four confirmed authorizations, no uncertain submissions or cleanup errors. |
| Readiness40370438338 | All five report attestations verified against the exact workflow/run/source. Four sites usable in Chrome/Safari; 1800-second background soak, stable daemon, advancing heartbeat and clean teardown. |
| Installed owned-Geph outage | Three requests closed without reaching the alternate system-route sentinel; owned HTTP 200 recovered. Disabled positive control reached the sentinel; settings restored and unrelated listener preserved. |
| Native-root40370445166 | Commit and crash-before-commit passed. OLD daemon restored after crash; late commit refused; terminal worker quiescent. |
| Packaged40372943574 | Real successor ACK commits. Pre-ACK stop/kill restores OLD app and daemon; watchdog exits and transaction paths are absent. All ten input pins and root prerequisite hashes match. |

Candidate artifact12670738202 remains available until November 9; manifest SHA-256
`9fcf9be84f199eed9dd178fa82333ae0bbc4cd2a4660df36052ef9513163a874`.
The OLD origin is the corrected **private** `.30`, source5385b89, run39465376685;
it is not the immutable public `.30`. These checks do not qualify public discovery,
ordinary tray/admin activation, sustained video/calls, or this new build on the user's Mac.
The historical Codex403 Ray remains unattributed.

Receipts: `output/readiness-preflight-20261026/post-pr424-main40366566525/`,
including each gate's `verification.json` and publisher notes/remote metadata.
Only small reports/manifests were downloaded locally. All full candidate authentication,
real network mechanics, and native update cases ran on disposable CI Macs.
The two used RSA exceptions were valid through October 30 UTC inclusive; future
release/audit work must revalidate policy rather than carry this preflight across expiry.

PR424 merged normally with tested/merged tree equality after PR/main CI. Its repair
accepts Darwin's legal initial `?` state without weakening ownership checks and retries
one fresh full census only for an otherwise validated ambiguous root basename. Unknown
still cannot authorize a signal or successful absence. Scoped checks: 98 root-stop,
12 affected cleanup/identity, 8 docs. Earlier main423 failed and is ineligible; its
exact historical census reason remains unknown. Details: ROUTING_RESEARCH.md and
`output/readiness-preflight-20261026/root-stop-census/verification.json`.

The continuation selected two unmerged PR376 repairs against current main:
the connection-race adapter could orphan its winner or skip later owned writers
when cancelled during cleanup; the HTTP completion parser treated a valid chunk-size
prefix ending in CR as unknown after EOF/timeout. Both now have causal failing tests
against the old source. The fix retains one shielded cleanup owner, transfers the
winner only after cleanup, and classifies a valid hex-plus-CR prefix as incomplete.
Malformed input stays unknown; no routing policy or cleanup deadline changes.
Focused results: 17 adapter/probe tests (including real loopback TCP), 11 parser
tests and 30 bootstrap classifier tests passed. Independent review found no blocker.
Initial PR426 source `a1b1cf32df7c958a0323c18f69171585b52a092b` passed
CI41046195098 (including packaged browser/lifecycle); its dependency audit failed.
This initial evidence is superseded by the current checkpoint above. Eight documentation checks
also passed (66 focused checks total).
No new installed or live-site claim is made. Wait for exact-head checks before merge.

PR reconciliation is complete: all three old heads conflict with main, but all
13 Geph session/SQLite edits from PR384 already shipped via PR388. Its remaining
scope is source/build/audit tooling, with a separate RSA-only candidate requiring
fresh review and qualification; native SQLite research is not its prerequisite.
Telegram 1.11.2/H2 remains unmerged in PR386. PR376 also still contains pending
removal of the bundled xbox-dns.ru provider and broader response-recovery changes.
Do not reimport any old branch wholesale. Reports and red/green logs are retained in
`output/continuation-20261030/`; see ROUTING_RESEARCH.md for the two concrete repairs.
No graph tool is available, so discovery uses bounded direct diffs and source reads.

Next: finish the selected transport PR, then continue the reconciled candidate work
and separate public-update/workstation gates. Do not repeat unchanged release gates
or mutate the working connection.

### Owned Geph route continuity, 2026-10-25 (merged; installed-path regression next)

The installed-source geo handler allowed system-route fallback during owned
Geph cooldown/circuit/drain/unready states, explicitly covered by the old test.
The new policy retains persisted owned opt-in through those health transitions,
including temporary ownership loss, and closes the new connection rather than
changing its route. Explicitly disabled/unconfigured/global-off/external cases
keep the existing fallback. Existing bounded recovery and committed-stream
handling remain; Discord/YouTube stay local. See the October 25 decision and
routing research section for scope and superseded historical rows.

Causal evidence: the final regression cases against the original `8979935f6`
`tproxy.py` give **9 failed / 4 passed**; failures demonstrate the alternate
route, including identity loss during an awaited Smart DNS attempt. The initial fixed
traffic/config/documentation selection gave **117 passed**, and the initial
Geph/geo/monitor run gave **129 passed / 452 deselected**. After integrating
PR415, the current traffic/config/documentation selection gives **118 passed**
and Geph/geo/monitor plus affected DNS gives **147 passed / 445 deselected**.
The merge retains neutral Smart DNS admission and samples Geph identity after
the Smart DNS await. Tests include real
loopback TCP first flights through success → failure → cooldown → recovery,
no replay after committed payload, optional fallback, saved config transitions,
private bounded reads and no cross-user intent inheritance. Evidence:
`output/geph-route-continuity-20261025/` (`verification.json`, red and green
logs, original source copy). Independent review found no blocker and its 27
selected cases passed. A follow-up malformed-config case reproduces an
uncaught JSON `RecursionError` below the file-size cap (1 red), now treated as
unknown intent; all 20 configuration/ownership tests pass after that repair.

Independent merge review of `c6860b31b` passed: seven DNS/Smart DNS functions
remain AST-identical to main, route continuity is preserved, and no unrelated
source edits remain. Both README updates are published through PR417/418.
The requested third-party adaptive module is deferred in ROADMAP until the
cross-platform application is ready; no SDK or licensing work starts now.

PR419 merged through normal branch protection on October 25 at 17:35 UTC.
Exact head `35bcda44cdc5b82a34fabc8abc3937f93ed61c47` passed CI40215981048
and audit40215981047; merged tree `28b3659f90fb02787cbf5a2ea73bb8d9c3176d20`
equals the tested tree. Main audit40217202497 passed. Main CI40217202470 failed
at the native `root_lock_failure` authorization stage, before the expected
privileged lock failure. SecurityAgent remained open; the harness recorded
197 button submissions as confirmations. The root service remained active and
Geph was disabled in this scenario. The same Git tree passed all seven native
cases in PR CI, but PR and main packages are not byte-identical artifacts.
The underlying reason for unaccepted authorization is not established. Repair
the harness's submission/acceptance distinction and repeated-submit loop before
another run; do not weaken the deadline or infer a routing regression.
Receipts: `output/geph-route-continuity-20261025/merged-419.json` and
`output/geph-route-continuity-20261025/main-ci-failure/result.json`.

Coverage audit found that the real owned-Geph lifecycle kills and restores its
client only after the installed-daemon browser phase; it sends no new geo
request during that outage. The current branch adds a scenario
to the existing account-backed installed-daemon phase: successful owned
payload, backend outage, repeated requests with a separately observed system
destination, then owned recovery. A disabled-preference positive control must
prove that the system-destination observation works. Use the real staged Geph
client and a local original-destination sentinel. A synthetic Geph replacement
would fail production TLS canaries and distort recovery, so it is not used.
No production hook or daemon trust change is part of this test.

The branch also replaces repeated SecurityAgent submissions with one submission
and read-only observation. A dismissed prompt is insufficient: each case still
requires its fresh operation-specific completion within the original deadline.
The auth failure's original cause remains unknown; the harness now distinguishes
submission, rejection, disappearance and completion without exposing dialog text.

Scoped verification: the changed route/coordinator/semantic/auth harnesses plus
documentation passed **164 tests and 24 subtests**. Final deadline review then
added a remaining-budget subprocess bound and rejects payloads arriving after
the 90-second recovery deadline; its focused rerun passed **21 tests and 3
subtests**. Changed Python files compile, actionlint and diff whitespace pass.
Independent review covered ownership/cleanup and macOS PF ordering. Actual PF
controls and account-backed recovery remain unexecuted and required in CI.
No production code is changed by this harness branch. Reuse PR419's green
production regressions; do not rerun the local full suite or native build.

PR420 merged normally on October 26 at 07:59 UTC as
`27262b3b8c4c2874cfea815e982691aab5f667f0`. Head
`001a485f10f78df0de7c93c6d818a76cd1321dba` passed CI40287460303 and
audit40287460319; merged tree `e226dfe9ddcb4f0d3bd59e193f189ad7c0784faf`
equals the tested tree. All required checks and independent review passed.
The new single-submit authorization scenario and full native lifecycle passed.
Main audit40289194471 passed. Main CI40289194469 failed its Rust tray unit
step: `terminal_refresh_resets_only_for_a_verified_process_birth` expected an
error at virtual time 1730, but the nonblocking wrapper returned `Ok(_)`.
The captured log does not distinguish `Ok(false)` (busy lock) from `Ok(true)`.
Product source is unchanged in PR420. The wrapper explicitly skips a busy flock
before checking the episode deadline; the neighbouring virtual-clock test
already holds one lock to avoid fork inheritance from parallel tests. A bounded
real Darwin probe reproduced a CLOEXEC descriptor inherited before exec: after
parent close the lock stayed busy until child exit. This proves the reachable
skip, not the historical result's exact value. The current branch isolates only
the generation/budget test under one verified lock and preserves separate
nonblocking concurrency coverage. No product behavior or deadline change.
PR421 merged normally on October 26 at 08:37 UTC as
`94e48878598c2a2382cee7a368a6b69c62130d49`. Tested head
`a8be84a7943c0859f1f6948f92ccd0ead59961bd` passed CI40291991178 and
audit40291991175, including the repaired test, all 243 Rust tray tests and the
native lifecycle. Tested and merged tree are identical:
`1655b867fb2fc831ab93eda26d68cc32107042fa`. Main CI40293622775 and
audit40293622651 passed on that exact source; current main was rechecked equal.
Both authenticated manifest/provenance and all required checks passed.
Receipt: `output/geph-route-continuity-20261025/pr-readiness/merged-421.json`.
Receipt: `output/geph-route-continuity-20261025/pr-readiness/fork-flock-reproduction.json`.
The test-only repair is independently reviewed: a held lock now isolates the
seven generation/budget steps. An additional public-wrapper call at the expired
virtual time explicitly proves `Ok(false)` with unchanged marker bytes while
the lock is busy; the locked path must then return the specific `exhausted`
error. Setup skips unrelated real-time refresh. The separate concurrency test
is untouched. Everything outside this one Rust test is byte-identical to main;
rustfmt parsed the file and diff whitespace passed. No local Cargo/Tauri build
was run; the changed Rust test passed in PR CI.

Main CI40289194469 is terminal failure solely from that unit test (242 passed,
1 failed in the tray target). Native lifecycle, browser qualification, signed
candidate assembly and update notification passed. Do not use the failed run's
otherwise-built candidate. No account-backed dispatch yet.

The exact successful main candidate is source
`94e48878598c2a2382cee7a368a6b69c62130d49`, CI40293622775 attempt1,
artifact12637133533, manifest SHA256
`17b649e6adbb046d35132ea978bce97221b2eb6237e88459e75b389abbe0635e`.
Exact ci.yml/source/ref/run/attempt attestation passed; only 1499 archive bytes
were transferred to obtain the small manifest, not the full application.
At 08:55 UTC daily account budget was 0/3 with no active runs. One combined
`release-readiness.yml` was dispatched as **40295745334**; this is the first
account-backed attempt today. Do not duplicate or rerun it. Native root update
qualification **40295788607** runs independently on the same exact candidate
and authenticated private OLD5385b89add415c531276ba43f5c06c50293ffb17/run39465376685.
Both commit and crash-before-commit must pass with clean teardown, then dispatch
packaged app qualification with the same eight pins and successful root run.
Root does not depend on the readiness receipt, so these run in parallel;
publication waits for all required gates.
Readiness40295745334 failed at the fixture's first root-to-local-origin positive
control: zero sentinel TCP connections and requests; the failure receipt omitted
whether the returned route was owned or closed. No actual backend-outage probe
ran. Fixture/coordinator cleanup passed; soak was skipped. Do not rerun unchanged.
One of three account-backed attempts is consumed today. The current branch
replaces unqualified UID/tag isolation with an exact source/destination/port
exception shared by protected and no-account fixtures. Console clients bind
`::1`; unbound root controls must observe the owned alias as the kernel-selected
source. Root route/source/counts are preserved before assertions. The existing
CI PF smoke now requires direct sentinel delivery, console capture with exact
production NATLOOK, and root forwarding through a second sentinel connection,
with unchanged rules and exact cleanup. Its IPv4/IPv6 baseline is unchanged.
Only test harnesses and docs change. Independent reviews found no blocker;
47 route/PF-harness tests and 8 documentation checks passed.
Two new regressions fail against the old helper (missing control receipt and
acceptance of a wrong default source); both pass after repair. This does not
prove the exact historical tag/UID failure cause.
PR422 merged normally at 09:44 UTC as
`e1ae2c6e6f7cb639e260467bd743f0b9025c0cc0`. Tested head
`d6b67b81ed69ef89aac127dd28ab92d84b8bf1b4` passed CI40299464400 and
audit40299464376, including all packaged native lifecycle/browser gates.
Merged tree `409f1509c71ab5eb7207992b7a14cbd21d65c409` equals the tested tree.
Receipt: `output/readiness-preflight-20261026/pr422/merged-422.json`.
Its actual no-account Darwin PF preflight passed in CI40299464400: unbound root
direct and forwarded controls both reached the sentinel from the owned alias;
the console client was captured from `::1`, production NATLOOK recovered the
exact alias/18443 destination, and exactly two sentinel connections arrived.
Anchor snapshots were unchanged; the private isolation anchor was removed,
lo0 alias/skip restored and global PF unchanged. IPv4/IPv6 baseline probes also
passed. Receipt: `output/readiness-preflight-20261026/pr422/native-pf-proof.json`.
New exact-main CI40301843338 failed at the packaged native Stop-and-Quit/
admin-cancellation/partial-stop/reopen step; audit40301843379 passed. Product/PF,
build/signing/candidate assembly/attestation, browser and update notification
passed, but the overall failed run cannot qualify the candidate. Exact native
case/report is under investigation; no unchanged rerun or protected dispatch.
No local PF/build/runtime action. Account-backed outage/recovery is not yet
qualified. After full main CI success, authenticate the new small manifest,
recheck the complete daily attempt budget, then dispatch one combined readiness
and the native-root exact-pair gate in parallel. Packaged follows successful
root; publication waits for all gates. Do not reuse the older archive as NEW.
Publisher review confirmed that build-app.yml itself only consumes CI/audit/
combined-readiness pins, not root/packaged receipts. The operator must verify
both fresh root cases and both packaged cases with the same exact OLD/NEW pair
and clean teardown before dispatch. This existing release condition is not
satisfied by the old 94e488 root receipt. The private corrected .30 pair does
not prove the public .30 discovery/tray/admin/rollback path; release notes keep
manual DMG installation and the absence of Apple notarization explicit.
After normal merge, require the new exact-main CI candidate; preserve successful
94e488 native-root evidence as a functional baseline, not proof of a new archive.
Native-root40295788607 attempt1 passed both cases with exact pair pins and clean
teardown: committed NEW with progressing same-PID heartbeat, and forced-worker
crash restoring exact OLD; late commit preserves aborted. Packaged follow-up is
held until fixture repair/candidate choice settles, to avoid obsolete work.
Receipts/input maps: `output/readiness-preflight-20261026/`.
The standalone owned Geph workflow remains diagnostic only; no duplicate run. Do not install or switch the user's
external Geph during this source/CI step. Native/browser and account-backed
behavior are not qualified by handler fixtures; the exact reported HTTP403
remains unattributed.

### Network and updater observer follow-up, 2026-10-25

Source qualification checkout:
`/Users/aiwaki/.codex/worktrees/readme-humanizer/slipstream-codebase-audit-20260905`,
branch `codex/network-updater-followup`, with merged dependency PR416
`8979935f6afa60ba90025d925127d7b997fbc58f` (tree-identical to reviewed
`1661c15e5fb147036aaba94f829567d4702b36e8`). PR416 CI39994944972 and
audit39994944831 passed. The installed private preview31 remains source
`1f3ddcfb6ed912a22fb4d0d1502e3879aee9ee36` (the exact source is recorded in the
completed lifecycle section below); follow-up source is not installed yet.

PR415 contains the follow-up. Initial head
`4d9af272df6dcef799e7abc45572d33db1a1514c` passed all CI39953414580 jobs.
DNS/observer head `58a655ecc5ecf8dfe0624f1662c9d91807b1226a` passed product checks,
the packaged build and browser qualification in CI39958585602, but its heavy
lifecycle job timed out at `after-tray-restart:chrome` after the existing
45-second observation. The same-stage HTTPS/status/PF checks and all seven
native Stop-and-Quit cases passed. GitHub uses the unchanged exact system
passthrough. Missing failure-time navigation/status evidence prevents assigning
the cause; cleanup stderr is not proof of a preceding browser crash. One
failed-job rerun on this same head passed as CI39958585602 attempt2. This
establishes a non-reproducing failure, not its cause. No timeout or gate was
relaxed. Evidence:
`output/network-followup-20261023/lifecycle-current/triage-receipt.json`.

Audit39953414800 and pre-integration audit39958585705 failed only the Geph vendor
gate: a new October 23 advisory, RUSTSEC-2026-0385, affects ctutils0.4.3.
Existing RSA exceptions remain accepted; this is not an expiry or an error
introduced by the DNS patch. Merged PR416 repairs the dependency without a
waiver. Main producer39996042090 passed at source
`8979935f6afa60ba90025d925127d7b997fbc58f` and published immutable
`geph-vendor-0.4.3-r3` on October 23 at 17:47 UTC. On October 25, its lightweight
tag, all eight downloaded assets, strict manifest, reviewed source/lock/license,
SBOM, historical audit and stored SLSA/SPDX attestations were verified against
that exact source. Both universal architectures passed. Receipt:
`output/network-followup-20261025/geph-r3-verification/receipt.json`.
Integrated consumer `658b3018f06937822baf862034ec436c0347835d` passed
CI40191917905 (including the authenticated r3 build, browser qualification and
heavy lifecycle) and dependency-audit40191917902. All review threads were
resolved. After README PR417/418 merged, branch protection rejected the merge
solely because the branch was behind main. One update to main
`59576368b8b84bd36aac8c384d3a9a3cd3ba7f89` brings only both README changes;
the application and tests are unchanged. The green 658b results remain the reused
functional baseline. The final head `112068961b570b79531c64ed488bb08a0439fa70`
passed CI40195315520 and dependency-audit40195315455, then PR415 merged normally
as `2210366fadeab258f614135c8b933ed28ed14d9a`, tree-identical to that tested head.
README PR417/418 are also merged. Evidence:
`output/network-followup-20261025/integrated-ci-state.json`.
No old r2 binary is substituted.

Two causal repairs are in source, with independent reviews clear:
- Supplemental system DNS can stall even with ready DoH/original addresses.
  Reuse the bounded child and existing 1.5-second budget/64-worker capacity;
  retain admission through actual worker completion after timeout/cancellation.
  Old-path and queue-growth regressions fail before the fix; 34 related tests
  pass. Receipt: `output/network-followup-20261023/dns-stall-receipt.json`.
  PR review then exposed shared Smart DNS callers treating capacity exhaustion
  as a backend failure. The neutral/unobserved result now preserves their health
  and half-open permit. Causal failure reproduced; 38 resolver/canary checks and
  19 traffic contracts pass, with one test-only state-isolation recheck passing.
  Receipt: `output/network-followup-20261023/smart-dns-admission-receipt.json`.
- The pre-ACK observer rejected a transient real flock after an earlier OLD
  proof. Wait only inside existing deadlines, retain the exact false snapshot
  and recheck OLD before cleanup. 181 focused and 124 adjacent checks pass.
  Receipt: `output/updater-daemon-identity/watchdog-observer-race-20261023/receipt.json`.
  This does not prove the cause of the historical missing-diagnostic run.

The following runtime observation is historical (October 23): daemon PID2853
was active, with heartbeat advancing through2424. Physical Safari navigation
loaded YouTube including visible thumbnails;
a short played with seek position24%→54%. External Geph remained present and
untouched. The new DNS patch is not installed, and this current observation
neither isolates the backend nor proves the historical DNS/HTTP403 incidents
fixed. See `output/network-incidents-20261023/browser-observation.json` and
[ROUTING_RESEARCH.md](ROUTING_RESEARCH.md). Browser automation had first been
blocked by the locked Mac; the user unlocked it. No login/logout was attempted.

On October 24, the user reported another ChatGPT HTTP403 with Ray
`a4f85e142883efdb-ARN` while owned Geph was working, then quit Slipstream and
enabled external Geph. Fresh read-only checks on October 25 positively found
both owned launchd jobs absent, no Slipstream processes and only external Geph.
Preserve that working route. Owned Geph logs from October 24, 10:34:47–10:42:59
UTC, record ChatGPT tunnels and later broker/tunnel timeouts; the HTTP403 cause
is not established. This ARN Ray is separate from the earlier FRA incident and
the historical DNS failure. The October 23 PID/runtime snapshot is not current.
Investigation evidence: `output/network-incidents-20261025/` (receipt in progress).

The completed installed full-Quit/reopen qualification below is reusable.
Next: bind any new candidate to canonical bundle/install verification before
browser qualification; PR415 source integration is complete. No application was
built or installed locally, and no live service was changed for the integration.
Public updater transition/forced rollback and the HTTP403 incidents remain open.

### Geph ctutils dependency source repair, 2026-10-23

Separate source branch `codex/ctutils-constant-time-fix`, physical checkout
`/Users/aiwaki/.codex/worktrees/geph-rustls-02345/slipstream-codebase-audit-20260905`,
starts from main `934476dab7c5ff2e0a50bbee47641483c25ef465`.
PR415 audit39953414800 found newly published RUSTSEC-2026-0385 on unchanged
ctutils 0.4.3. The r3 source contract pins minimum fixed 0.4.4, changing only
its lock version/checksum, SOURCE lock digest/revision and the two existing
RSA reason identities. No exception or expiry is added or extended.
Both Apple-target locked metadata resolutions, canonical extraction/transition
and 70 focused tests pass. One bounded local scan of all 423 identities passes
with zero blocking findings, two existing RSA exceptions and three informational
notices, including new tokio RUSTSEC-2026-0386. This is local input evidence,
not exact-head CI or a native build. The independent source/policy review found
no blocker. Full evidence: `output/ctutils-constant-time-20261023/`; details and
source hashes: `docs/ROUTING_RESEARCH.md`, ctutils constant-time repair.

PR416 merged as `8979935f6afa60ba90025d925127d7b997fbc58f`, with the same tree
as reviewed `1661c15e5fb147036aaba94f829567d4702b36e8`. CI39994944972 and
audit39994944831 passed. Producer39996042090 also passed and published r3; the
complete downloaded release and stored attestations are verified as recorded
above. The authenticated integrated PR415 consumer remains to be qualified.
No new application installation or live service action has been performed;
this dependency repair does not establish the cause of Safari/Codex failures.

### Full Stop-and-Quit continuation, 2026-10-23

Latest verification: PR412 merged normally as
`1f3ddcfb6ed912a22fb4d0d1502e3879aee9ee36`, tree-identical to tested
`cf5f51fffa86c8558a78f328b897e5526d26a19b`. PR CI39919315756 and
audit39919315789 passed; all five review threads were reconciled and resolved.
Main CI39921259477 and audit39921259555 also passed in full, including the
signed/attested candidate, seven native Quit cases, previous packaged lifecycle,
browser and update-notification gates. The exact-main candidate was authenticated
(production updater signature, exact GitHub provenance, canonical tree/modes and
codesign) and copied to `/Applications/Slipstream.app` as `0.1.9-preview.31`.
Installed canonical verification and strict codesign passed; retained Geph
configuration is byte-identical. Authentication and install receipts are in
`output/stop-quit-20261023/candidate-verification/authenticated-1f3ddcfb6ed912a22fb4d0d1502e3879aee9ee36/`
and `output/stop-quit-20261023/local-install-1f3ddcfb6/`.
The checkbox crash regression fails three cases on the old block and passes
all four after saving/readback of enabled=0 before cleanup. All 25 observer
tests and eight documentation checks pass. Evidence:
`output/stop-quit-20261023/geph-disable-crash-receipt.json` and `seventh-native/`.

Checkout at that completed qualification: `/Users/aiwaki/.codex/worktrees/readme-humanizer/slipstream-codebase-audit-20260905`,
then branch `codex/geph-quit-install-verification`, based on the merge above. The user
quit and deleted the old app because Geph remained. The private `.31` candidate
is installed and the real workstation lifecycle now passes:
- User selected Restart Proxy and confirmed macOS; `started-userland.json`
  validates the production userland attestation/witness, root PID91870 and fresh
  active health with heartbeat 683→685.
- User selected the real full Stop-and-Quit and confirmed macOS;
  `stopped.json` proves both owned launchd jobs absent, no owned-path processes,
  no stop residue, and durable `stopped` intent. No CLI stop or disposable
  harness was substituted for the actual menu action.
- Ordinary opening of the canonical Applications app resumed it;
  `reopened.json` validates a new root PID2853, fresh advancing heartbeat,
  the production attestation/witness and cleared stop intent.
- All four external Geph PID/UID/path identities were preserved throughout.
  Owned Geph was explicitly off; this local sequence does not qualify an
  account-backed owned Geph tunnel or its live shutdown. Disposable native CI
  separately covers owned listener and pre-listener cleanup.

Retained Geph configuration is byte-identical after the full cycle. Combined
receipt: `output/stop-quit-20261023/local-install-1f3ddcfb6/lifecycle-result.json`;
individual observations are in the same directory.
The root-only CI attestation function cannot resolve the protected runtime
path as the console user; the read-only observer instead uses the production
userland root receipt/hardlink-witness contract. CUA can launch the exact app,
but accessibility selection still times out (-10005); the user supplied both
real menu actions. That installed UI gate is now complete. Preserve state,
private evidence and backups; do not stop external Geph.
Historical Safari DNS and Codex HTTP403/reconnecting remain separate,
unresolved incidents; these lifecycle results do not establish their cause or
repair. The private `.31` installation is not a public release, public updater
transition/rollback qualification, or completion of the broader AUD-17 work.

### Completed implementation evidence (historical sequence)

The intermediate failures and follow-up actions below are retained history.
Current qualification and remaining work are recorded above and in
Next Verified Action / External Gates, not in those intermediate instructions.

Dependency PR413 merged as `922973ef38d5d6d7ae2659bb9c12dc96af6f3b94` with the
same tree as tested `e8d03e2aeb0d3a6ac853a804e41c39840353613d`.
CI39896354602 and audit39896354628 passed; independent patch review found no
blockers. Main producer39897443338 published immutable `geph-vendor-0.4.3-r2`.
Main audit39897443478 passed. Main CI39897443322 attempt1 reached package
fetch before the new release existed (HTTP404); only failed jobs were rerun
after producer success. Attempt2 passed, including the authenticated consumer,
native packaging, browser and lifecycle checks. Its consumer verifies
assets/provenance/SBOM/audit.
The source repair updates certifi and both WebPKI dependencies; it is not a
claim that the historical DNS/HTTP403 incidents were caused by certificates.

PR412 adds preserving root `--stop` under the existing lock, exact launchd and
owned-process absence checks (including pre-listener orphans), and bounded
post-KILL confirmation. Its ordinary Quit now waits for root then Geph stop,
records stopping/stopped intent, retains settings, and resumes on ordinary
opening after a completed stop. Login keeps the stopped state. Source review
caught and repaired dormant/VPN readiness and old login registration handling.
Root checks: 69 focused, 23 teardown compatibility and 11 updater cases passed;
12 isolated Rust lifecycle cases passed. Graph tools were unavailable; bounded
direct reads were used. Evidence: `output/root-stop-20261023/` and
`output/stop-quit-20261023/`. Integrated source `2b38afd2370aa7d53f6debff2c626033caf0e9a5`
passed CI39899304752 and audit39899304760, including native compilation,
packaged browser and the existing lifecycle checks. The new disposable native
smoke adds actual tray Quit, SecurityAgent Cancel, installer-lock failure,
partial cleanup failure, successful retry, stopped login and ordinary reopen.
First native run39901792294 at `ae35257fb` passed build, browser and the
previous lifecycle smoke, but failed the new case: native Cancel was not
observed. The report has no confirmed cases and cleanup passed; it does not
establish whether the product or accessibility observer failed. Preserve
`output/stop-quit-20261023/first-native/`; add bounded phase/UI diagnostics
before retrying. Audit39901792141 passed.
The diagnostic head `22a5fc27233971acffda6ab66302df59216bd3dd` passed
build/browser/previous lifecycle checks in run39904820801, but native Cancel
still failed. This time the receipt proves intent=stopping, a live owned tray,
one owned administrator osascript, and one SecurityAgent window with the exact
prompt plus unique Cancel and confirmation controls. The observer returned
absent despite that UI. Repair its traversal/matching to use the proven bounded
snapshot; do not call this a product failure or successful Quit. Evidence:
`output/stop-quit-20261023/second-native/`. Cleanup passed.
The observer now shares explicit indexed AX traversal and separated static
value/name collection with that snapshot, with exact prompt, unique window and
unique button guards. All 23 observer/containment tests, Python compilation,
three generated AppleScript syntax compilations and bounded review passed.
Native Stop-and-Quit runs before the unchanged packaged lifecycle smoke; both
remain mandatory. Run39906999203 at `7d593267614b0f17199424b73f867715c3158452`
passed native Cancel, real installer-lock failure, partial Geph failure, actual
menu Quit, native pre-listener orphan cleanup with the external sentinel alive,
and stopped login. It failed ordinary reopen: root `--install` returned success,
but production `wait_ready(false)` rejected readiness; the app retained the
pending intent and stayed open. No Geph restart was attempted. The receipt does
not identify the rejected predicate, so retain the same readiness requirements
and 45-second bound while adding a bounded final rejection reason. Evidence:
`output/stop-quit-20261023/third-native/`; cleanup passed. Other applicable
product/build/browser checks and audit39906999405 passed. The previous packaged
lifecycle smoke was skipped after the native failure, not newly qualified.
The next head adds a fixed readiness rejection label and bounded state/PID/seq
context to the final Resume error, preserving all predicates and the 45-second
bound. Failure-only snapshots retain selected status/attestation metadata before
cleanup; a fresh terminal Resume error ends the observer wait immediately.
Three actual-source isolated Rust cases, 24 observer tests, eight documentation
checks and focused formatting/compilation passed.
Run39910205318 at `fdfa52d25f43b76546d8ae1b74d9b75e237824fa` establishes the
reopen cause: `live-attested-state-mismatch`, retained dormant/PF=false versus
live active/phase=active on the same PID6218 with sequence28, then30. The six
preceding native cases and cleanup passed again. Product/build/browser checks
and audit39910205319 passed. Evidence: `output/stop-quit-20261023/fourth-native/`.
The targeted repair uses the existing root-published PF health sample and its
separate `health_updated_at`, rather than comparing live health to the frozen
install receipt. Runtime identity, label, heartbeat progression and the original
45-second bound remain required. The old helper failed the causal transition
case; the repair passes 18 actual-source isolated Rust cases, including both
health transitions, cached heartbeat rejection and missing PF/health through the
real projection. Eight documentation checks and focused formatting passed;
bounded independent review found no blockers. Evidence:
`output/stop-quit-20261023/health-transition-{red,green}.log`.
Run39912212960 at `531c1abd25f485e1548b896c504684a349e0a476` passes all seven
native cases, including ordinary reopen with a fresh daemon and retained
preferences; cleanup is empty. Product/build/browser checks and audit39912212924
pass. The following pre-existing packaged lifecycle smoke fails before spawning
Chrome: `ValueError: too many extra_groups` at pending-navigation:composed-original.
The harness passes the full `os.getgrouplist` result to CPython's bounded
`Popen(extra_groups=...)` API. The runner's before/after group membership was not
recorded, so do not attribute this to the temporary native-test administrator.
Product probe launches use an empty supplementary-group tuple and are outside
this failure. Evidence: `output/stop-quit-20261023/fifth-native/`.
The harness now explicitly clears supplemental groups, matching its tray and
production probe launches, while retaining the original UID and primary GID.
Its profiles belong to that UID, its password store is basic, and its signal
permissions depend on UID; directory group membership is not required. No
root trampoline or group slicing was added. The causal oversized-membership
regression and all 193 affected lifecycle/Chromium/live-site cases pass; Python
compilation and diff-check pass. Evidence:
`output/stop-quit-20261023/group-limit-{red,green}.log` and
`group-limit-receipt.json`. The later complete exact-main lifecycle gate
passed; see the current verification at the top. No repeat is pending.

Review then confirmed a separate pre-listener Geph orphan defect: the private
record exists before bind, but stop required the SOCKS listener. Stop now checks
fresh PID/UID/executable/config instead; the old guard failed its causal test,
then all 27 Geph lifecycle tests passed. A read-only native probe confirmed the
macOS process format. The smoke now also stops a real inert owned native child
without any listener through actual Quit; its 17 containment tests passed.
Evidence: `output/geph-orphan-stop-20261023/`. Geph networking is disabled in
this fixture, so it does not qualify an account-backed tunnel.

The native Stop-and-Quit smoke and the installed application cycle above are
complete for source `1f3ddcfb6ed912a22fb4d0d1502e3879aee9ee36`. Reuse them.
Public preview30 stays immutable. The old preview31 candidates with outdated
trust dependencies remain unsuitable; the new authenticated, privately installed
preview31 includes merged PR413 and its passing audit. This does not publish it
or close ordinary public update/rollback and remaining packaged observer gates.
The historical DNS error and Codex403 remain unresolved without live evidence.

### Earlier incident evidence (superseded status; retained for traceability)

2026-10-22: current incident work is in the physical checkout
`/Users/aiwaki/.codex/worktrees/readme-humanizer/slipstream-codebase-audit-20260905`,
branch `codex/geph-stop-doh-fallback`, based on
`e918906069dddc722aa0c6283b94c1a16af8954e`.
The user removed Slipstream after ordinary Quit left background processes.
Live read-only checks confirmed that `/Applications/Slipstream.app`, the owned
root and user launchd jobs, their plists, and StatusV2 are absent. Only the
separate Geph application was running. Do not reinstall or stop that external
application as part of diagnosis. Prior app/state backups remain retained.

Safari initially had a blank loading YouTube page and subsequently rendered
the homepage without an agent refresh. System resolution of the exact hostname
was successful at observation time. This does not establish the cause of the
earlier "Cannot Find Server" screenshot. Codex logs contain generic HTTP403
responses, but neither the block rule nor the historical route is established;
the screenshot's exact Ray ID was not found. Root daemon logs need administrator
access. Read-only evidence and focused DoH red/green receipts are under
`output/incidents-20261022/`. See troubleshooting notes for the separate failure
boundaries. Source fixes cover a failed DoH endpoint aborting the fallback loop
and unverified Geph shutdown being reported as off. DoH regressions reproduced
five failures before repair; all 11 focused Python cases then passed. Two old
Geph false-absence cases reproduced; the initial pure Rust boundary passed 11 tests.
PR412's initial head is `b95447010296f61e60ce39216c04992fd9557623`.
CI39828244399 passed product checks, native packaging, browser qualification
and packaged lifecycle. The independent audit39828244341 failed on newly
published emSign advisories in unchanged dependencies: `certifi 2026.6.17`,
`rustls-webpki 0.103.15` and `webpki-roots 1.0.9`; the latter two also affect
the pinned Geph source. Fixed versions are `2026.10.19`, `0.103.16` and
`1.0.10`, respectively. RSA exceptions were accepted on the evaluation date.
Do not repeat this unchanged audit or waive it. A separate coordinated
dependency/vendor update is required; the current source-bootstrap contract
does not yet admit the exact transition. The retained `.31` candidate contains
the same affected versions; its older green audit is not a review of these new
advisories and is not sufficient to resume publication. Evidence:
`output/incidents-20261022/ci-audit/analysis-receipt.json` and
`output/incidents-20261022/pr412-first-head-ci.json`.
Review follow-up adds the final process observation after its last wait and
guarded quarantine of malformed legacy ownership records. It covers both old
and current client layouts, preserves exact bytes and rejects unknown/live
process state, changed files and symlinks. The final-wait regressions reproduced
two failures before repair; all 23 Rust helper/filesystem tests pass, along with
formatting, diff whitespace and independent review. Logs are in
`output/geph-disable-20261022/`. A read-only native process census exposed
Darwin's signed rendering of some system UID values. The parser now normalizes
the signed 32-bit representation without skipping identity or completeness
checks. The same native probe then returned `Clear` across 544 process rows;
no process arguments were logged and no live cleanup was performed. Fixtures
also cover signed bounds, overflow and the current-process identity witness.
The unchanged DoH subset remains 11/11 green.
CI39835124312 also passed native product, packaged browser and lifecycle checks
at `3bac4b075850cac514b101c6a76c29a1238150e0`; receipt:
`output/incidents-20261022/pr412-second-head-ci.json`. The final signed-UID
correction at `a51383ba8b6b36b1186c1e8b71b7186eee090388` passed CI39837144364
(native product, packaging, browser and lifecycle checks). Its receipt is
`output/incidents-20261022/pr412-final-head-ci.json`. Audit39837144381 still
reports the same three affected dependencies, with both Rust dependencies also
in Geph; exact reports and summary are retained under
`output/incidents-20261022/final-head-audit/`. Installed
UI and the historical screenshots remain unqualified. Crash interruption before
the final preference save can retain enabled intent; no crash-atomic disable
transaction was introduced.
The menu-only exit now explicitly says routing continues; no full-stop action
was added. These fixes are not installed. Graph tools were unavailable;
discovery used bounded direct reads. PR412 is open and unmerged: required audit
remains red despite green product CI. Next: a separate coordinated dependency
update, preserving the Geph source and lock provenance contracts. Keep the
retained `.31` candidate and its outstanding observer gate separate. This final
post-CI checkpoint is local and uncommitted; production source is the pushed
`a51383b` head. Do not repeat unchanged green product checks merely to commit
this status update.

PR411 merged at `e918906069dddc722aa0c6283b94c1a16af8954e`; its tree matches
tested head `5fd85aa9dbe2176c3f2788fd5b3f60aad1d23174`.
CI39472457430/1 and audit39472457537/1 passed all required checks; review
threads were empty. CI receipt SHA256
`81debb249ae1834e9cdf43204c0e8fbccaf268fa8ccf0cabdf8c7c520b9bbf7e`,
merge receipt SHA256
`92c17eb5d972f706bd1cff1a638da2af45f162af3eccdc284b6284a531bd2734`,
both under `output/updater-daemon-identity/preview31-preparation/pr411-verification/`.
Exact-main CI39474188992/1 and audit39474189024/1 passed. The signed
`.31` candidate authenticated with full-tree verification and codesign; receipt
`main411-preview31-verification/receipt.json` SHA256
`6fe5cc986c42dcaabea871a7ce336994c6df8b780a14f937bee8f4e3f3434cf5`.
Manifest SHA256 `c972c8f3b731ad997fa9f6ace7155e639116808bc74a913ac2f7f617232d6d83`.
Native root run39477202342/1 and protected readiness39477208645/1 were
dispatched once from exact main at18:43Z. Inputs and the refreshed daily budget
are recorded in `output/updater-daemon-identity/preview31-pair/dispatch-receipt.json`.
The readiness run is the second account-backed dispatch of2026-10-20UTC.
Native root both cases passed and their authenticated proof receipt is
`preview31-pair/root/receipt.json`, SHA256
`52cdbd89180bbc488f49e22c6a992e384be2b29fdbcbad8ba469dff28c53ef1d`.
Packaged app run39478010009/1 failed its successor-kill cleanup with
`rollback watchdog is not terminal`; its commit case passed. Earlier events
showed terminal watchdog, restored OLD tree and progressing OLD heartbeat,
but the final false predicate was not persisted. Do not relabel this failure
as a pass or claim the proposed transient lock contention as its proven cause.
Authenticated receipt: `preview31-pair/app/receipt.json`, SHA256
`6f4f534d47a9a91a92745c94dea9e561c4178821281c00466b8b16efe231cb57`.
Protected readiness39477208645/1 completed successfully at2026-10-20T19:18:50Z,
confirmed through GitHub on October22. Its final artifact authentication is
still pending; do not repeat the account-backed run. No watchers remain active.
No publisher or packaged-pair retry has been dispatched. Publication remains
pending. Reuse retained candidates and unchanged proofs. Observer-only fixes
and production changes need separate evidence; do not overwrite the candidate.
Post-install runtime receipt:
`output/updater-daemon-identity/main410-fixed-origin-verification/installed-runtime-receipt.json`,
SHA256 `6be7b031348fa86fd54a94c2e56051dd6cc4b07a0ccbee3c0649b0eac3d4068f`.
It binds canonical installed verification to root attestation and its hardlink
witness, exact tray/daemon identities and active heartbeat202 -> 204.
This receipt records the October20 installation, not the current workstation:
the application was removed by the user on October22. The earlier tray CUA
timeout is historical; Safari UI access worked during the October22 diagnosis.

### Historical dependency-source checkpoint before PR413 merge

The active dependency checkout is
`/Users/aiwaki/.codex/worktrees/geph-rustls-02345/slipstream-codebase-audit-20260905`,
branch `codex/emsign-dependency-update`, based on main
`e918906069dddc722aa0c6283b94c1a16af8954e`. Earlier installed-state paragraphs
below are historical: the user quit and removed Slipstream on October 22
because its Geph processes remained. Last read-only observation found no
installed app or owned root/user jobs; standalone Geph is external and untouched.
PF absence was not established. Preserve all previous apps, state and evidence.

PR412 remains open at `a51383ba8b6b36b1186c1e8b71b7186eee090388` in the
separate `readme-humanizer` checkout. CI39837144364 passed native product,
packaging, browser and lifecycle checks. Audit39837144381 found new emSign
trust-store advisories in certifi, rustls-webpki and webpki-roots. Its code
fixes confirmed Geph shutdown and a DoH fallback exception boundary, but its
Quit label change does not implement full shutdown. Full Stop-and-Quit work
is separate and unfinished; neither that behavior nor PR412 is installed.

This source-bootstrap repair changes certifi 2026.6.17 to 2026.10.19 in all
three Python locks, rustls-webpki 0.103.15 to 0.103.16 and webpki-roots 1.0.9
to 1.0.10 in both affected Rust locks. Geph remains 0.4.3 with the same crate,
13 source edits, features and targets, advancing only to immutable revision 2.
Registry archives/hashes and the fixed certifi trust bundle were checked.
Locked metadata passed for the app and both Geph Apple targets. Five focused
TLS/context tests passed using the fixed wheel. An old-bundle control accepts
emSign ECC Root CA-G3; the fixed bundle rejects it while retaining three
unaffected emSign roots. These are local checks, not installed qualification.

Fresh static RSA review supports only the two existing rsa 0.8.2 client-path
exceptions through 2026-10-30, bound to exact r1/r2 SOURCE, locks and policies.
See ROUTING_RESEARCH.md. All163 focused source/audit/build-contract checks
passed, and the canonical source-transition verifier accepts the actual
base/current files. Fresh dependency audits, patch review and source PR
checks remain pending. After merge, authenticate `geph-vendor-0.4.3-r2` from
the main-only producer before packaging. The public preview30 stays immutable;
preview31 delivery, ordinary update/rollback and full shutdown remain open.

### Historical delivery checkpoint

### Historical delivery checkpoint


Delivery resumed on branch `codex/preview31-updater-delivery`, based on main
`5385b89add415c531276ba43f5c06c50293ffb17`, in the physical checkout below.
Its exact-main CI39465376685/1 and audit39465376697/1 are already green.
CI produced signed candidate `release-candidate-5385b89add415c531276ba43f5c06c50293ffb17`
(artifact12285485917). Authentication passed: pinned canonical verifier,
production updater signature, GitHub provenance, complete staged app tree,
archive modes and codesign. Receipt:
`output/updater-daemon-identity/main410-fixed-origin-verification/receipt.json`,
SHA256 `0db64df877713f51efc2e9d22bf521aea40caff70aed01847aa312a867b94caa`.
Manifest SHA256 `f73109946205e4b0ad11568850473feafe502ff46e8c523c30eecaa0d2983696`;
daemon SHA256 `e1eca39ef0b07f6b7890f35e86e225c03d32f6fcdcc294cbf7fe8ec685968e96`.
The ordinary `.31` successor changes version metadata, publisher admission
and the exact packaged pair admission (`.30 -> .31`) with matching reviewed
observer-source pins. Three version contracts and111 pair/source-proof tests
passed. No production behavior change beyond the daemon version constant.
No local native build.
The fixed origin is now manually installed at `/Applications/Slipstream.app`;
the copied canonical bundle verifier and codesign passed. Normal app startup
replaced the owned daemon. Fresh StatusV2 reported active PID80303,
heartbeat39; root attestation matched the fixed daemon SHA above. Tray PID80188
runs at the canonical path as uid502. These PIDs are observations only.
The actual previous public `.30` app and user state are retained at
`output/updater-daemon-identity/main410-fixed-origin-verification/local-install-backup/`.
Installation receipt: `main410-fixed-origin-verification/manual-install.json`
under the same evidence base. The ordinary updater transaction was absent;
the earlier root operation was durably aborted/quiescent with its worker exited.
This was a manual bridge install, not ordinary updater or normal Quit proof.
Next: qualify the exact pair and publish/test `.31` under the recorded release
gates. Private-bridge and public-pair evidence remain distinct. Preserve every
previous app/state backup and private receipt.

PR410 is merged at `5385b89add415c531276ba43f5c06c50293ffb17`, with the same
Git tree `4bfa0a784fc05d06985ab73a9c7cdd1001723591` as tested head
`f24dd9cc1f2fedb96044df976e6f69786173df4a`. CI39463378717/1 and
audit39463378736/1 passed all three required contexts, including packaged
browser/lifecycle and11 Rust adapter tests (all six new regressions passed).
Final independent review had no blockers; all three PR review threads were
resolved. Local evidence directory below contains `pr410-final-ci-receipt.json`,
SHA256 `e7dab40c2fe3c9e498f60a7d7413282b10f59d4a346c1bef034e4ce38a4a6f67`,
and `pr410-merge-receipt.json`, SHA256
`b1af8d9a14943f5ae810623658241231ded3309961f41780269a505bee535778`.
This final post-merge checkpoint is local; no further product change or repeat
of the green suite is needed merely to publish the checkpoint.

Public [preview .30](https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.30)
was previously installed at `/Applications/Slipstream.app` on the user's Mac by manual
replacement from its verified public artifact. Normal launch installed the
matching root daemon. Fresh StatusV2 reported version `.30`, active daemon
PID46244 and increasing heartbeat; launchd and the root attestation/witness
matched daemon SHA256 `364a138776fc4ffa0872426c105dfc5f8ffd86118442a1b20de4219ef6210069`.
Canonical full-tree verification and codesign passed. The tray is PID45868,
uid502, at the canonical path. Recheck live state before a new action; PIDs are
observations, not permanent identities. This is manual delivery, not successful
automatic update or physical browser qualification.

Private local evidence:
`output/updater-daemon-identity/local-attended-20261020-204654/installed30-runtime-receipt.json`,
SHA256 `ba9b27a5afaa006a2ab03d5f76f833771a904764c2b15e771070803f33e160e6`.
Direct root-runtime bytes were not reread as the console user; the proof binds
the verified app payload to root attestation, hardlink witness metadata,
launchd identity and two fresh heartbeat samples.

The public release source is `86dd9393f671120f9ad6adb887ebb0e29d56467b`.
CI39414812044/1, audit39414812025/1, root commit/rollback39417619778/1,
packaged app39418547089/1 and publisher39422953280/1 passed.
Readiness39417627050/1 passed eight Safari/Chrome cases, transport3/3 and a
measured1800.114-second soak with cleanup. All12 public assets passed canonical
hashes/signatures/archive/appcast checks; seven candidate files matched CI.
Public receipt: `output/updater-daemon-identity/preview30-public-verification/public-verification-receipt.json`,
SHA256 `1dd881ff2d34847b045a65d8717daa75ed7eb2f54732168ecf9dc622806590c0`.

PR409 is merged at `6ce1534714ba570eb374901c517bfb740c72c5fb`, with the same
tree as tested head `c16a2f901c21f380251a4b29ac331d404e1f33a2`.
CI39447367306/1 and audit39447367341/1 passed all three required contexts,
199 tray tests, packaged browser and lifecycle/crash checks. Reuse this baseline
for unchanged components. Receipt:
`output/updater-daemon-identity/archive-modes-fix/pr409-c16a2f901-ci-receipt.json`,
SHA256 `6890e2d547c0bcd262bb7eeccc157edec29cd077f4b5c2aa95830f9bc95a2da3`.
PR409's extraction-permission fix and the startup repair below are not in `.30`.

## Current Change

### Attended update and worker startup, 2026-10-20

Active physical checkout:
`/Users/aiwaki/.codex/worktrees/readme-humanizer/slipstream-codebase-audit-20260905`.
Branch `codex/updater-worker-startup-lease`, based on merged PR409 above.
The historical root checkout remains a locator with its dirty files preserved.
The user explicitly authorized this local attended check. No local native build.
Standalone Geph remains external and untouched. Original `.23`, actual `.29`,
user app-state and all earlier private backups are retained under the local
evidence directory above and at their previous locations.

The user's ordinary `.29 -> .30` update/admin attempt failed safely:

| UTC event | Observation |
|---|---|
| 16:05:07.281 | Root prepared operation, worker PID0. Administrator authorization succeeded. |
| 16:05:17.263 | App selected abort, sequence1, after about10 seconds. |
| 16:05:22.783 | Validated worker PID40061 appeared and accepted the abort. |
| 16:05:22.986 | Root terminal aborted, writer quiescent; `.29` daemon remained active. |
| 16:05:25.226 | App journal cleaned. No successor ACK or replacement occurred. |

Operation `7e495bea6b34a9ce8bfa8790bade5758` had an original deadline of
16:09:47Z: about270 seconds still remained when cancellation was sent. Source
confirms that prepare waited only10 seconds, while the worker publishes its
PID after sealed-runtime/app validation. The observed publication took15.5
seconds; individual hashing/signature costs were not profiled. No worker crash
or restart loop was observed. Retain `events.jsonl` and `observations/` in the
private local evidence directory. Its observer ended before manual `.30` launch;
the separate runtime receipt above uses fresh post-install samples.

The source fix gives preparation and validated worker startup the remaining
original lease, bounded by both its wall deadline and a monotonic deadline
anchored before sealing. It does not publish PID early, bypass signature/hash
checks or alter production Rust uncertain-authorization/abort handling.
Regression evidence: old source6 expected failures; repaired module115 passing,
adjacent lock/mailbox/native-root tests59 passing; strengthened terminal cases2
passing. Results were captured in tool output, not standalone log files.
Initial independent review found no blockers. [PR410](https://github.com/aiwaki/slipstream/pull/410)
head `06651c55f4462c7c8a5a7d17b985247b094ba173` passed CI39458986680/1 and
audit39458986897/1, including all three required contexts. Receipt in the same
private directory: `pr410-ci-receipt.json`, SHA256
`e83d0083fbe80325680e84ec591b4fbc9784eabcce69c1435e0b08dfaf2a8f38`.

PR review then found that the local monotonic bound did not survive handoff to
the worker: it recomputed a deadline after validation, allowing a backward wall
clock change to extend an undecided operation. Sealing could also publish after
the original monotonic budget expired. The follow-up persists a root-generated,
manifest-bound boot-session identity and monotonic deadline in the private
journal, checks them before publication and first activation mutation, and
preserves them across retries. A changed boot session or invalid/missing lease
aborts an undecided operation; durable commit/abort still completes. Legacy
terminal manifest hashes remain unchanged. Boot identity is not polled per tick.
The disposable packaged trigger also replaces its separate90-second timeout
with the remaining original lease and a distinct five-second cleanup bound.
Final focused verification passed136 daemon-update tests plus59 adjacent tests
(195 total,2.37s), with12 existing packaged-trigger Python tests and rustfmt
passing. Six new inert Rust trigger tests run in the existing CI adapter job.
The focused log is `output/updater-daemon-identity/worker-startup-lease-fix/private-lease-final-tests.log`,
SHA256 `3e958e5e479d537f8a7545ddaee9b0e8ae77cc4fefa336e38163f0cce8f5e4e7`.
Independent review of both follow-ups found no blockers. Final exact-source CI
passed and PR410 merged as recorded above; the initial-head receipt is retained.

The old `.23 --quit` returned without ending its process; only its verified PID
was terminated after owned service absence was established. `.29` was later
terminated only after its failed transaction was proven aborted/quiescent.
Neither action qualifies normal Quit. Native UI automation timed out; the user
performed Restart Proxy and the ordinary update/admin action. Do not repeat the
known-stalled unattended hosted authorization path. Public update/forced rollback
and normal Quit remain open; manual `.30` installation does not close them.

Next: carry merged PR409 and PR410 into a normally built originating
candidate before qualifying another public update. A successor alone cannot
repair the worker sealed from an older origin. Do not start another workstation
replacement or broad suite merely to restate these limits.

### Retained preparation record

PR403 merged the PF/status observation repair at
`01fcd4c7d91043e58d7c777ebfc4a94264caa5fa`. Its tree is identical to tested
head `8959af1bc75a896c1fea91dbd8e9719c12487c31`; whole CI39384063074 and
audit39384063098 passed, including installed lifecycle and packaged browser
qualification. All three required checks passed; review threads were empty.
Receipt `pr403-verification/receipt.json`, SHA256
`ed6e6f8edd49951065e4964ba66e1f908ccae02747381572f5ba427da9405c62`;
merge receipt SHA256
`2fec23ac4afecb4b16d83b8e7129e59a524b6a391343dbbaa8a74a5ede424307`.
Evidence paths here are relative to `output/updater-daemon-identity/`.

The corrected `.28` exact-main CI39385463713 and audit39385463601 are running.
One owner watches them and authenticates the signed candidate using source
helpers pinned to `01fcd4c7`, not the mutable checkout. Its final receipt is
not available yet. The earlier `.28` artifact from main400 predates this fix.

This change prepares the ordinary `.29` successor with `scripts/sync_version.py`:
VERSION plus the existing tray/daemon version inputs and generated metadata.
It changes no routing logic or dependencies. Preparing its PR and CI in parallel
saves a serial build wait; merge remains conditional on a fully qualified
corrected `.28` origin. Version equality or a green PR is not a signed-candidate
proof. Authenticate the `.29` exact-main candidate after merge, then run both
root modes followed by both app modes on the same complete pair at NEW source.
No native transition has passed for the corrected pair yet.

Retain the older candidates and authenticated receipts, without redownloading:
- corrected mailbox `.27`, `main402-verification/receipt.json`, SHA256
  `b2c031ec2e6eff9958b0d555e14e96452c1f92c5d48829c77e7282898fb43264`;
- pre-readiness-fix `.28`, `main400-union-verification/receipt.json`, SHA256
  `c43da2633929a249b27a61363524b916e119e72629157ada8317811fa6b3fc58`.

Native root run39381512115 attempt1 used this exact `.27 -> .28` pair at
pre-repair main `6eac5d34`. Crash-before-commit passed; commit failed in the read-only
observer after NEW readiness, before any commit request. Both cases cleaned
up without errors. The commit observer reported `daemon PF state mismatch`;
the run did not retain the two sampled values, so their direction is unknown.
Receipt `root27-to28-qualification/receipt.json`, SHA256
`763b8ab0d7cd01305e7278a35c1a69a00f0838087a1e581d61d37925ddc82585`.
This failed run does not authorize the app gate. Do not retry it unchanged.

Source review found a real observation race: status publication and PF changes
are separate, but both the observer and `_daemon_update_runtime_proof` reject
the first mismatched sample. A fresh cached status can describe the preceding
PF state. In the updater this can cause unnecessary abort/restore or a redundant
reinstall during committed recovery; this is a source-proven possibility, not
proof that every historical network interruption had this cause.

Merged PR403 repairs both readers. Only PF/status
mismatch may be resampled within the existing five-second readiness budget;
identity, ownership, witness, hash, listener and recovery failures still fail.
PID, root UID, process birth and command remain pinned across observations.
No transaction retry or lease extension is introduced. The observer retains
sampled health evidence and rejects permanent mismatch or late convergence.
Its 51 focused tests passed, including both transition directions, identity
change and permanent failure; independent observer review found no blockers.
The product regression file passed 108 tests; 11 existing installer/attestation
tests and 94 pair/workflow tests also passed. Project-state contract, actionlint
and whitespace checks passed. Independent product and observer review found
no blockers. The default installer keeps its prior slow-first-read semantics;
the updater also accepts a healthy first sample, but never late convergence
after a retry. Evidence: `readiness-product-fix/final-retry-budget.log`,
`readiness-product-fix/default-attestation.log`,
`root27-to28-qualification/readiness-after.log`,
`next-pair-admission-tests.log`. These focused results reuse the unchanged
green baseline. Exact-head PR403 CI also passed; corrected-origin main
qualification and successor CI remain pending.

The corrected originating product now needs a new normal `.28` main candidate,
followed by a normal `.29` successor. The previous no-`.29` plan applied only to
a harness change; the newly found product defect also lives in OLD's sealed
worker and cannot be fixed by substituting NEW. Include the observer, product,
pair admission and both app modes before building the corrected origin. Both
root cases and then both app cases must use the same complete `.28 -> .29`
pins at NEW source. Signed older candidates remain unchanged evidence.

No local Rust/native execution, workstation installation or routing change was
performed. Public `.24`, its signed assets, settings and learning are unchanged.

### Previous .27 implementation evidence

[PR398](https://github.com/aiwaki/slipstream/pull/398) merged at
`ddfca43ff9d34e8d917bab5cb68cec2b8ff9203b`. Its tested head
`df43790048123e8d709e99c33de7be5f8c408f94` has the same Git tree. Full
CI39264508089 and audit39264508049 passed, including packaged browser and
lifecycle checks; independent review found no blockers and review threads are
resolved. Receipt `output/updater-daemon-identity/pr398-verification/receipt.json`
SHA256: `a2a61efd6298edff4904284cbfa1a9a35d0db9d08a006b76dd63ec4a7b7b80de`.
Exact-main CI39266691016 and audit39266690990 passed. Its repaired originating
`.26` candidate (artifact12193253991) passed all seven file hashes, GitHub
attestation, updater signature and 897 archive mode checks; Geph is `0755`.
Manifest SHA256: `f81c42054519ab75a176ba279c70af67df52a0647671110e42c17fcde290ed63`.
Receipt `main398-verification/receipt.json` SHA256:
`b8d6d38c29ce9f2a0ccc2c4777768dcdda1f116eb256c8fc1e76e42ec9d873ab`.
The app payload was neither extracted nor executed locally.
This change bumps the normal source version to `.27`
using `scripts/sync_version.py`, so the successor has different compiled tray
and frozen-daemon version inputs. Neither candidate is a public release.
The older PR395/PR396 `.25`/`.26` pair remains retained evidence, but it cannot
qualify PR398: its originating daemon still contains the rejected comparison.
Five untracked adapter/observer drafts remain excluded. No workstation runtime
or privileged state is changed.

The `.27` change also repairs the initial app watchdog handoff. Production
preparation held its transaction flock while `RunAtLoad` could immediately start
the helper; a busy helper exits successfully and launchd need not restart it.
The handoff function now consumes the real lock guard, writes the LaunchAgent and retires
the old registration while locked, then releases the guard before bootstrap.
After handoff, a rejected or uncertain launch preserves the durable journal and
original root lease for normal recovery instead of cancelling from a stale
snapshot. LaunchAgent write failure also retains that evidence. Three hermetic
Rust regressions cover immediate launch, publication failure and all three
bootstrap-inspection outcomes. Hosted CI39270118315 compiled and passed all
three regressions (194 app tests total). Source review and rustfmt passed. The scheduling defect is established in source,
but no native occurrence has been attributed to it yet.
The same run passed packaged build and browser qualification, but failed at
`active-worker-uninstall:active`: the aggregate status-cleanup error did not
identify its component. Audit39270118342 passed. Retained receipt under
`pr399-handoff-verification/receipt.json` SHA256:
`f0f27ed0b2da6ea6946dd279a3a5a8014aad3873db8efbe537e29c619671c9c8`.
No unchanged rerun was requested. Hermetic reproductions then demonstrated
worker-cleanup rejection when a one-shot worker exits between launchd and `ps`,
or completes naturally while SIGTERM is sent. Cleanup now checks a fresh
terminal job result, accepts exit zero or an explicit known cleanup-safe worker
error, and retains evidence for unknown, changed or unclean states. Five fixed
component labels identify future status/attestation/socket/worker failures
without exposing paths or exception text. This is a source-proven repair;
the old native failure cannot be attributed to one of these branches.
Independent review and 32 integrated focused Python tests passed in 1.00s;
new exact-head packaged qualification is required before merge. The unchanged
194-test Rust result is retained; no local Rust build or native operation ran. The existing root `.26 -> .27` cases
have no active browser worker and keep their original scope; active-worker
teardown is covered by packaged lifecycle, not inferred from the root gate.

PR399's original version-only head `80fe59ffa2eb86380e4b4f36a028fde4af3ea79d`
passed CI39267467781 and audit39267467740; that baseline does not qualify the
new handoff repair. Receipt `pr399-verification/receipt.json` SHA256:
`c12231a62647c35d378bf565b4910490dd4b05c53552f813d8986f69c087e6f2`.

PR391 merged at `77ac92713760cd4996aa74204233889b7a77f8c6` after final-head
CI38768966095 / audit38768965965 passed. Its 14 updater tests and packaged checks
passed. Main CI38770908107 and audit38770908316 passed. The
pagination repair is not in the published `.23` or `.24` binaries.

The real public `.23 -> .24` attempt (run38763822390) stopped before activation
because no offer appeared; cleanup passed. Public upgrade/rollback remains
unqualified; use the published DMG. Evidence and separate source diagnosis are
in [TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-new-version-notification-does-not-appear).

[PR392](https://github.com/aiwaki/slipstream/pull/392) merged at
`2640fc451be279997d8d59ed63e3ca59e4c32f1f`. Exact-head CI38776833865 and
audit38776833749 passed; main CI38779030007 and audit38779029971 passed too.
The latter includes 166 app tests, 40 focused updater tests, browser/lifecycle,
signing, assembly, attestation and notification checks. Its 17 retained files
were rehashed on 2026-10-19; receipt SHA256:
`ab87e4f2662d7b1f3a76a19d286da50e3de5faa65c78ea5013f185b422ae3a8a`, under
`output/updater-daemon-identity/main-2640/`. Reuse this baseline; it does not
qualify the coordinated work below or change the published `.24` binary.

[PR393](https://github.com/aiwaki/slipstream/pull/393) merged at
`e2f728b006c22d0fcb233cadc834ce29c7d32fa8`. Final head
`b06299cc535120c7d279d4aed5a93d51b5d5b92d` passed CI39239577378 and
audit39239577363, including 191 app tests, Rust lint, Python/Windows checks,
packaged build, browser qualification and packaged lifecycle. The terminal
receipt P1 is resolved. Retained receipt
`output/updater-daemon-identity/pr393-green-b062-receipt.json` SHA256:
`7aebe7cb8d46b66219cbd843c98c6cc0057cac592f1c48dccbc64d3218a1cdd2`.
Main audit39241525729 passed. CI39241525733 exposed a timing-dependent test
failure: 190 app tests passed, while the virtual refresh-budget loop received a
valid transient lock-busy result. A bounded macOS fork fixture demonstrated that
a close-on-exec descriptor can retain its flock in a forked child after the
parent closes it. The exact CI child PID was not retained. Evidence:
`output/updater-daemon-identity/main393-product.log` and
`refresh-lock-inheritance-20261019.json` in the same directory. The test now holds
one lock across virtual time; the separate concurrency test still covers the
public nonblocking path. That fixture explicitly releases its own test lock and
waits at most two seconds only for inherited-FD contention. The required single
write and budget assertions remain intact. Independent source review passed.
Production lock/skip behavior is unchanged. All 191 app tests passed in hosted
CI39243566954 at `7300671f895ee529ee966229753ca4238f1a5bc4`; no local Rust
build/test ran. The failed main attempt
cannot qualify the old candidate. Full exact-source attempt2 of CI39241525733
passed and produced the verified bridge candidate. Its manifest SHA256 is
`2e0dfe677325376e9d9d6bdd34ca9289a4bd8146e0824d3d9e61ea220364d3ba`;
the seven retained files passed canonical manifest and exact-main hosted GitHub
attestation verification. Receipt
`output/updater-daemon-identity/main393-attempt2-verification/receipt.json`
SHA256: `e1225430bf8151afff68528ce96a05355181cc26f079a735cb65f2b098e9d521`.
No candidate payload was executed locally.

After daemon PID rollover, the exact mailbox can wake the exited root worker
without changing the durable decision. Its 330-second/33-attempt consumer budget
survives automatic watchdog restart and resets only for a verified new process
birth. Root tests passed 44 cases locally; seven new Rust regressions passed
in hosted CI. The same PR fixed a reproduced BSD `tail -c` concurrent-append
race in Geph log rotation; fixed-count copy now bounds the archive and preserves
the live log if publication fails. The unchanged Rust live-process test passed.

[PR394](https://github.com/aiwaki/slipstream/pull/394) merged at
`1fc6130ddecfde06895cf0102f5cb9d007bd4e04` after exact-head CI39243566954 and
audit39243567046 passed, including packaged browser and lifecycle checks.
The retained `output/updater-daemon-identity/pr394-green-730-receipt.json` has
SHA256 `61bf6de7de42c3b07d45671b21890c5ab9f2b7686ca80fc812e304da7939c87c`.
Main CI39245442918 attempt1 and audit39245442978 passed. The active
`readme-humanizer` checkout is now on `codex/packaged-update-observation`.
The merged change incorporates the reviewed disposable native driver,
materializer, workflow and 45 hermetic tests. Its normal source version is
`0.1.9-preview.25`; synchronization and scoped integration review passed.
The new source supplies a successor whose compiled tray and frozen daemon differ
from the main393 bridge candidate. Initial CI39240828886 was deliberately stopped
before packaging because strict main-base refresh required new exact-head CI;
audit39240828853 passed. The base refresh passed audit39241690945; CI39241690927
was superseded by the runner correction. Review found that GitHub is retiring
`macos-14`; the new native workflow now uses supported ARM64 `macos-15` while
retaining its architecture guard. Scoped workflow tests (8) and actionlint passed;
independent review found no macOS-14-only assumption. CI39242530303 is superseded
by the deterministic-test repair; audit39242530364 passed.
Native run39248727837 (attempt1, source1fc6130d) failed in both `commit` and
`crash-before-commit` before installation: `unsafe update file mode`. Both
results contain no transaction events and no cleanup errors. Read-only archive
inspection found the same single offending file in both ZIP/TAR candidates:
`Contents/MacOS/geph5-client`, mode `0700`. Under the build's `umask 077`, `cp`
followed by `chmod +x` creates that mode. The root updater correctly rejects it;
a root-owned retained executable must remain accessible to the console user.
The fix uses explicit `0755` before packaging and adds mode validation to the
existing `scripts/verify_updater_artifacts.py` boundary and early build check.
It does not alter candidate bytes, retained artifacts or production validation.
Evidence: `output/updater-daemon-identity/native-pair-file-modes.json` and
`native-root-39248727837/receipt.json`, receipt SHA256:
`309e87b195c445a9a23d1663db0ce46b7985bb50305245aeccb1f8bef9c6687e`.
Focused verification passed: 56 build-config tests with three mode subcases,
29 updater/release-verifier tests with 21 subcases, actionlint and whitespace
checks. An independent review found no blocking issue. Only the packaging-mode
fix, shared verifier, their tests and these docs belong to this change.
The old candidates remain intact but cannot qualify the native update. A new
normally built pair is required. No preview.25 release is published, and the
installed workstation app and public preview.24 remain unchanged.

[PR395](https://github.com/aiwaki/slipstream/pull/395) merged at
`d3efc1891cd501db1af40b7e21352dd1106b947c`. Final head
`74cdcfe2d9ba133d589b5c430e9721157e8a6e8b` passed CI39250716497 and
audit39250716533, including the new bundle-mode gate, packaged browser and
lifecycle checks. Receipt `output/updater-daemon-identity/pr395-green-74c-receipt.json`
SHA256: `8d07fe1de4c7390c4593ed7020c91ebd3bb3c3178fe7b5b3fa64ba4692abb656`.
Main CI39252308451 attempt1 and audit39252308394 passed for the fixed `.25`
bridge. Its seven candidate files passed manifest, hosted attestation, updater
signature and read-only archive-mode verification (897 entries; Geph `0755`).
Artifact ID: `12187190345`; manifest SHA256:
`6da2a455bac8f952f0e226e5811d2f1c6b33ba2b9aa7a1269ff3bc85159abc87`.
Receipt `output/updater-daemon-identity/main395-verification/receipt.json` SHA256:
`b36be15d555672d41928fd78c574d194960a10b5df2a6596e33dc5757303e426`.
The payload was not extracted or executed on the workstation.
[PR396](https://github.com/aiwaki/slipstream/pull/396) merged at
`0f26a274a5d26b778be470bc4ed5c73c65c32f03` after CI39252751017 and
audit39252750901 passed at `85cf8a6cd98a22805856479a0993bc02e2fdfacf`.
Receipt `output/updater-daemon-identity/pr396-green-85c-receipt.json` SHA256:
`0fc979f2cfe1ce417b04c272f398a6787ccfcd1601b96a1cb0982bb119bb4ae7`.
Main successor CI39254420455 attempt1 and audit39254420270 passed. Its seven
files, hosted attestation, updater signature and all 897 archive-mode entries
passed verification. Artifact ID `12186723921`; manifest SHA256:
`cdb58cf988035c72e3e7953b84a4294991b5d3cfefa82d6a4351a6da0514dd35`.
Receipt `output/updater-daemon-identity/main396-verification/receipt.json` SHA256:
`cf1f8851730948b6142f3bc428aec70deec3948cc89471d7d1d2a5673082bb11`.
Streaming the actual tray and daemon members proved both pairs differ. Pair
receipt `native-root-25-26-pair-receipt.json` SHA256:
`d609ca2d90a5ec4e18c175db597b7ba404a9646ebb1312b2182f58926bfe1ca1`.
The exact eight dispatch pins are retained in
`output/updater-daemon-identity/native-root-25-26-dispatch.json`; SHA256:
`87cb0987d21029889fadcb7e26476d465b6c30ef80bead3549f73a3e44ea789b`.
Parent verified main still matches `0f26a274` before dispatch. The merged
change contains only the normal `.26` version bump through
`scripts/sync_version.py` plus this checkpoint. It changes compiled tray and
frozen-daemon inputs; actual binary inequality passed as recorded above.
Version synchronization and the existing daemon-version regression passed.
The adapter/observer drafts remain untracked and excluded. The read-only commit
observer passed 67 hermetic tests and independent review; it cannot install,
launch, signal or clean up the transaction, and refuses fault mode. Native
execution and adapter compilation remain unverified. The test log is
`output/updater-daemon-identity/packaged-observer-tests.log`. Neither `.25` nor
`.26` is published; no workstation operation is requested by this change.

Native run39256896555 attempt1 at `0f26a274` authenticated and unpacked both
fresh candidates, then failed in both cases with `Refused: command failed: sudo`.
Only the two artifact-identity events were retained; there is no root-status
observation and both cleanup-error lists are empty. The driver captured but
discarded the failing command's return code/stdout/stderr, so the current
result does not distinguish installation from root preparation. This is not
sufficient evidence to change production behavior or claim rollback coverage.
Receipt `output/updater-daemon-identity/native-root-39256896555/receipt.json`
SHA256: `8117d8e25ed2f2120e930d1c3767d7b09496bd833da427b8bbdb475a3b1b4cb2`.
The driver change adds bounded native-command diagnostics and install/prepare
stage observations, preserving the primary failure separately from cleanup.
Authenticated GitHub commands, unknown commands and custom environments omit
output; only the exact generated root-proof command has its own explicit
allowlist entry. Forty hermetic driver tests passed in 0.08 seconds; log:
`output/updater-daemon-identity/native-root-39256896555/diagnostic-tests.log`.
No native command ran locally. Independent review found no blocking issue.
[PR397](https://github.com/aiwaki/slipstream/pull/397) merged at
`2f3b214e648e1e20e86e496f5c75ec8cf717cee7` after CI39259110244 and audit39259110230
passed on `18db0f2cf122ee79635fd6af3cb16ff2814db6d3`. Their Git trees are equal.
Receipt `output/updater-daemon-identity/pr397-verification/receipt.json` SHA256:
`6daaa75989c5a76de93e953445f04b5d48274bb764f6e564b50adff96bc68c11`.
No unresolved review threads remain. The five untracked adapter/observer drafts
are excluded. Active branch is now `codex/native-update-qualification`.
Reuse the unchanged signed `.25`/`.26` pair;
there is no reason to rebuild or modify these candidates for that change.

Native run39261398050 attempt1 failed in both cases at `prepare-update`:
the installed frozen daemon exited 77 with `daemon_update_no_operation`.
Old-daemon installation completed; no root operation was published and both
cleanup-error lists are empty. Retained receipt
`output/updater-daemon-identity/native-root-39261398050/receipt.json` SHA256:
`46dcb9a4c5d7dbefdcf120f7c497268353e1cbc72bfce4fbce88fcb0e6b83bc5`.
The originating source catches runtime preflight and bundle-sealing errors into
that code, so the native failure's precise cause is not yet established.
Source review found a concrete mismatch: the installed attestation records
historical `state`/`pf_active`, but the root runtime proof requires whole-record
equality after a healthy same-PID state transition. The Rust consumer already
separates historical health from stable identity. The production repair validates both historical and fresh health pairs, then
compares every other attestation field. Fresh OS readiness remains mandatory,
and the stored receipt is never rewritten to hide an identity change. The
readonly native observer uses the same pure comparison after its own OS checks.
Both same-PID transitions failed before repair; 89 root tests and 42 observer
tests now pass. The root tests include malformed health, stable identity drift,
actual temporary-file changes and injected CLI refusals. Independent identity
review passed. Logs: `attestation-health-red.log`,
`attestation-health-stage-green.log` and
`native-root-39261398050/observer-health-before.log` under
`output/updater-daemon-identity/`. Exit77 and its original stderr token are
preserved; a second line now identifies an allowlisted preparation stage without
exception text, paths or credentials. No native retry or local runtime operation
has been performed. Immutable `.25`/`.26` still contain the old comparison; they
cannot qualify a production repair in the originating daemon.

The implementation seals full app trees and the installed worker runtime in
root-owned storage, preserves the original authorization deadline, and waits
for verified new-daemon readiness before replacing the app. Rollback stops the
exact successor, restores and verifies the daemon, then restores the old app.
After durable root commit, recovery relaunches the new app and requires its
fresh ACK; it never rolls back to the old daemon. Both languages consume shared
full-tree and actual Python status vectors under `contracts/`.

Focused verification on 2026-10-19 passed: 38 new hermetic root-worker cases,
49 existing installer/launchd/attestation cases, 2 existing tree-replacement
cases, 2 real process-lock inheritance cases, and the existing system-command
runner case. Logs are retained under `output/updater-daemon-identity/`.
The process-lock test kills the lock owner and proves its still-running child
retains the installer lock; a no-inheritance control demonstrates the race.
Eighteen new Rust regression tests passed in hosted CI at head2462 and again
at head996e (the latter failed only the existing Geph rotation test). They were
not executed locally; format and whitespace checks passed. The reviewed cleanup crash window is closed by
a durable intent that pins each validated directory device/inode before removal.
Retries accept a partial original directory but reject a substituted slot.
PR393 passed full exact-head and main CI. Disposable native qualification
has not passed the native gate described above and remains open. The new workflow's 45 integrated hermetic tests,
actionlint and source/path wiring review passed. No local Rust build, privileged runtime test or workstation
installation ran. The unchanged release checks are not repeated.

| Milestone | Current boundary |
|---|---|
| M0 - Safe Base | Candidate cleanup passed; public update/rollback unqualified. |
| M1 - Autonomous Routing V1 | Hosted browser/soak passed; no new workstation qualification. |
| M2 - Contracts And Code | Corrected private .30 -> published .31 root/app pair passed commit and pre-ACK rollback; ordinary public transition remains open. |
| M3 - Release-Grade macOS | Preview .31 public and remotely verified; exact candidate passed hosted native/readiness gates. New workstation, stable and public updater gates remain open. |
| M4 - Cross-Platform Core | No new platform qualification in this change. |

## Next Verified Action

- Complete PR/CI/merge for the selected cancellation and chunked-prefix fixes on
  `codex/post-preview31-recovery`. Preserve the remaining PR376 scope; a source
  merge will not update the already published `.31` binary.
- First resolve current dependency admission: obtain the isolated Chromium review
  receipt, update exact runtime pins/review, verify scoped block-buffer disposition
  in fresh audit, and finish publication-time app/vendor expiry enforcement. Never
  renew a date without the required fresh evidence or overwrite published assets.
- Preview `.31` is published and remotely verified; documentation PR425 is merged
  with green PR/main checks. The exact candidate/readiness/native/packaged gates above
  are complete and reusable; do not rerun or redispatch them after resuming.
- Public preview `.30` is immutable and lacks origin-side updater repairs. The
  qualified private `.30 -> .31` pair cannot prove a public transition. Plan the
  next ordinary tray/admin and fully public update/rollback checks from compatible
  released origins; keep that gate open until observed. See [RELEASES.md](RELEASES.md).
- Historical Safari DNS and Codex403 incidents still need current user-visible
  routing/error evidence. The published lifecycle and route-continuity checks do
  not establish the cause of those earlier responses. Preserve external Geph and
  network settings; no workstation transaction in this continuation.
- PR376/384/386 remaining scope was reconciled October 30 (reports above). Verify
  new changes before the next action instead of repeating that inventory. RSA policy exceptions
  expire after October 30 UTC; do not extend or reuse them implicitly.

## External Gates

- Normal full Quit and ordinary reopen were qualified locally on the earlier private
  preview31 source1f3ddcf, with owned Geph disabled, preserving external Geph. This
  is not installed evidence for the newly published source3eb32bd. Native CI also
  qualifies owned inert listener/pre-listener cleanup. Account-backed owned
  Geph operation/shutdown is not established by that local cycle; the separate
  current hosted account-backed lifecycle and outage gate passed as recorded above.
- Ordinary public update/forced rollback remains unqualified. The earlier
  public attempt stopped on the short startup timer; source repairs and the
  later manual installation are separate evidence. Hosted updater authorization
  still lacks a successful probe. See [RELEASES.md](RELEASES.md).
- Stable publication still requires Developer ID signing, hardened runtime,
  notarization, stapling and the existing stable-channel gates.
- Native/source-owned work in PR384 and Telegram work in PR386 remain separate.
  Preserve the root checkout, user changes and all retained output.
- External DNS/proxy/PAC/VPN and PF owners are untouched. Discord, YouTube and
  Googlevideo remain on local bypass; this lifecycle checkpoint changes no rule.

## Resume Protocol

Verify physical checkout, HEAD, PR state and exact matching CI once, then take
the next action. This checkpoint is a locator, not proof. Read [DECISIONS.md](DECISIONS.md)
and [RELEASES.md](RELEASES.md).

## Update Rule

Update this file when the verified next action changes. Keep detailed
investigations in their topic docs and retained evidence.
