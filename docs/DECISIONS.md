# Decisions

<a id="windows-desktop-266"></a>
### 2026-12-21 — Share Windows adapter capacity between active streams

When UDP fills the adapter batch and another socket requests a slot,
defer the next UDP refill even if the last fragment emptied the queue.
Keep sending outbound datagrams. Resume receives after the waiting
sockets get a turn. A full batch containing only TCP, or an exact fill
with no blocked transmit, adds no pause.

Refine the [receive order](#windows-desktop-260) on a shared port.
If another receiver on that port already took a turn, put a partial
burst into the same FIFO as missed turns, ahead of later misses. If
the first receiver used all available space before completing a burst,
the missed receivers still go first. Keep the per-tick budgets, original
socket pairs and voice admission checks. See [the two load cases](ROUTING_RESEARCH.md#desktop-266).

<a id="windows-desktop-265"></a>
### 2026-12-21 — Spend the parallel Gateway delivery on one retry

An [independent delivery](ROUTING_RESEARCH.md#desktop-265) can protect
a reserved same-mode retry from an earlier connection's failure. When
the paired Gateway first uses that retry, consume any peer hint from
the same delivery. Compare delayed reports from the preceding ticket
against the first use time. Later opens on the same ticket must leave
fresh hints intact. Preserve the client-selected peer, separate Clear
and Outer histories, delivery thresholds and the active streams.

Recheck the Windows name inspection deadline even for a ready read.
An expired read contributes no name and all buffered bytes remain
available to the stream. At the 256-task relay limit, reclaim one
already finished task before rejecting a new connection. Keep the
existing handling of task errors in each runtime.

<a id="windows-desktop-263"></a>
### 2026-12-21 — Recheck an early paired Gateway upload before its first TCP timeout

For either [paired Gateway](ROUTING_RESEARCH.md#desktop-263), the
three-second check can observe data in flight before Windows records a
timeout or a full retransmission. If every other eligibility check passes
and a second pause is available, check again three seconds later. Discard
the early counters. Only a qualifying observation can start the five-second
confirmation interval. Require the same two independent observations of
retransmission without progress as before.

If the recheck is inconclusive, stop sampling until fresh progress and
keep the other pause. Otherwise charge the confirmation to that pause.
This keeps the limit at four snapshots per socket. Keep the existing
startup cutoffs, read priority and cancellation on activity. Never
replay data or switch an open stream.

For Windows TCP opens, recheck the deadline before handing a connected
socket to the relay. Reject a late success without dialing a second peer.
Keep the shared eight seconds on the original path and the existing
two and six second budgets for ranked attempts, including preparation.

<a id="windows-desktop-262"></a>
### 2026-12-21 — Retire queued Windows replies with their socket

In the Windows voice gate, a second pending datagram disqualifies a
held single socket. Release only that reservation. Keep its original
packets, the owner check budget and any two-socket check already in flight.

The adapter shares one output socket per peer port. Track the owner of
each successful enqueue in order, including empty datagrams. Retire
queued entries in place and invalidate any pending IPv4 continuation
before reusing a tuple. Apply the same rule when the native deadline
passes during an adapter flush. Determine batch pressure before filtering
expired frames. Preserve live neighbours and the 300 s idle budget.

For paired Discord assets the outer proxy controls the response deadline
while its upload remains open. On clean FIN, keep the same upstream read.
Bound the first byte and each partial record separately by 30 s of
waiting for the server. Keep the existing shorter gaps inside records.
Leave complete boundaries untimed. Silence alone cannot revoke evidence
of a working route. See [measurements](ROUTING_RESEARCH.md#desktop-262).

<a id="windows-desktop-261"></a>
### 2026-12-21 — Keep discovery and recent UDP activity separate in the Windows tray

For the [paired desktop session](#windows-desktop-session), keep the
30 s discovery window and discard the result and identifying keys at
40 s. Only the first matching reply accepted by the stack for a waiting
leg of the latest verified pair starts [activity reporting](../crates/slipstream-windows-adapter/src/bin/system/datagrams/activity.rs)
on that connected socket. A new approved pair clears both observations.
A new discovery send on a confirmed socket clears that leg. Never transfer
timestamps to a replacement socket or extend the 300 s idle timeout.

Keep two monotonic timestamps per confirmed socket. Count a full native
send and a successful enqueue separately. Ignore datagrams of eight
bytes or fewer, discovery frames and recognized STUN handshakes. Compare
each timestamp against ten seconds at read time. Report both directions
only when one socket has both. Keep split directions distinct.

Publish only a session-scoped state, with a separate fault marker.
Do not store packet contents or introduce identifiers, network probes,
ownership checks, routing decisions or learning based on this indicator.
It cannot establish present application ownership, playback or a call.

<a id="windows-desktop-260"></a>
### 2026-12-21 — Keep UDP receive turns and expire paired Gateway state by delivery

During an [adapter drain](#windows-desktop-246) preserve the UDP receive
order, including any interrupted lap. Use a separate send cursor over
the same live pairs. Give a newly approved pair both send turns even
during a drain. Remove expired pairs from every queue. Keep 512 operations
per tick and bursts of eight per direction.

On a shared destination port, let receivers skipped for lack of space
lead the next lap in order. Serve those whose burst was cut short next.
Keep ordinary rotation when all ports had room. Leave unread packets
on their connected sockets. Never replay a send or change its destination.

For an admitted paired Discord Gateway keep only the current mode for
five minutes from the last qualifying delivery. Use the existing live
256 KiB and clean 32 KiB thresholds and the monotonic delivery time.
Do not renew on an incomplete record, stale attempt or delayed close.
Expire peer hints and retry history at their original cutoff. Preserve
the separate histories and [one-retry rule](#windows-desktop-255).

<a id="windows-desktop-259"></a>
### 2026-12-21 — Bound slow partial replies during paired Gateway startup

Only for an admitted paired Discord Gateway, bound cumulative upstream
waits within one unfinished reply record. Use the existing 30 s I/O
budget. Start another interval on a new record or after 1 KiB more
arrives. This checkpoint grants time only, never evidence of success.
Exclude time spent writing to the client. Keep the existing 3 s and
5 s gaps as upper bounds for each read.

Shorten a read only below 32 KiB and within the first 60 s. Keep the
original deadline on a client FIN, including one received while the
read is pending. Never shorten an idle WebSocket between records. A
timed-out partial reply can affect only a new client connection. Keep
the original peer, admission proofs and separate Clear and Outer history.

<a id="windows-desktop-258"></a>
### 2026-12-21 — Resume a busy TCP sweep and account for Gateway half-closes

Windows polls each TCP pipe manually. On cooperative budget exhaustion
yield with the task waker and continue at the same socket and direction.
Keep ordinary backpressure nonblocking. After the sweep, check for stop
before forwarding frames or starting another relay. Keep the existing
flow limit, ring retry bound and UDP deadlines.

At clean upstream EOF on a paired Gateway connection, protect a pending
same-mode retry if the delivered reply meets the existing 32 KiB progress
rule. Compare the last delivery time with the reservation. Closing an old
reply cannot refresh it. Keep the upload open for its independent result
and preserve the 256 KiB threshold for live streams. This event alone
cannot install an address preference or prove Discord readiness.

<a id="windows-desktop-257"></a>
### 2026-12-21 — Group queued desktop media requests by exact endpoint

When a desktop media selection needs a new check, inspect at most the
backlog already in the channel. Skip cancelled callers and group live
waiters for up to two distinct (site, address) pairs. Defer the first
warm or third endpoint for revalidation after the batch. Keep connected
socket handoffs ahead of deferred work. Keep the fixed diagnostic's
one-request lookahead.

If all callers for an endpoint disappear before probing, skip that probe
without extending or retiring unrelated tickets. A DNS miss is still
negative evidence. Once a check starts, drain both checks and verify
cleanup before serving any waiter. An expired caller with an open reply
channel receives an interruption.

<a id="windows-desktop-256"></a>
### 2026-12-21 — Retire one failed media measurement in the Windows tray

Each measured desktop media result owns a separate retirement flag.
The worker retires it on a confirmed socket reset while writing the
first record. The relay retires it on an upstream reset or EOF inside
a TLS record, including after a large transfer. Neither a client error
nor a close on a record boundary proves a failed measurement. A complete
record alone cannot certify the file.

Reject outstanding tickets based on a retired result. The next open
needs a new measurement with both DNS checks for the same host and
peer. Ignore retired votes when ordering probes. Keep the 26 s renewal
window, the separate handoff deadline, existing streams and the fixed
diagnostic unchanged. Never resend the client's first record.

For adaptive CDN and paired Gateway delivery, account for each accepted
write before awaiting the rest of the block. Only a complete record can
establish fresh progress. A blocked next header cannot change the time
of a previous delivery. Preserve the single write deadline per block.

<a id="windows-desktop-255"></a>
### 2026-12-21 — Keep the delivery cutoff after a paired retry starts

The [paired Gateway retry](#windows-desktop-245) can be replaced only
until it is issued or protected by fresh delivery. Keep its reservation
time while the immediately preceding attempt can still report progress.
An older delivery processed late cannot install a peer preference.

On a live stream that already passed 256 KiB, another complete TLS
record delivered after reservation also protects a pending retry.
It confers no new address preference. Preserve the client-selected peer,
the separate Clear and Outer histories and the one-retry limit.

<a id="windows-desktop-254"></a>
### 2026-12-21 — Discard cancelled Windows Gateway owner checks

Treat the paired Gateway admission deadlines as absolute, including
queueing and delayed delivery of a result. Wait up to four seconds
for the paired launcher. Then allow two seconds for both TCP snapshots
and the process-tree check together, with at most 500 ms per snapshot.
Before each blocking read, check that the caller still needs the result
and time remains. Discard late results. A running native call can finish
but cannot start another stage after cancellation.

Keep the exact tuple, same nonzero PID on both reads, signed Discord
tree, DNS and live controller checks. The [tray markers](ROUTING_RESEARCH.md#desktop-254-owner)
follow the existing controller poll. Console output retains its own
five-second interval and final flush.

<a id="windows-desktop-253"></a>
### 2026-12-21 — Cancel a pending Discord restart while Windows retires adapters

If IP Helper loses an interface between reads, allow one fresh snapshot
only when every listed row was already verified detached and unchanged.
Check addresses and routes for every original identifier on both reads.
Every missing row must disappear. All survivors must still be detached
and identical. [Multiple rows still block startup](#windows-desktop-239).

Keep the tray's table reader separate from the worker that can request
elevation. Stop, confirmed shutdown and the shared six-minute deadline
can retire the request while Windows finishes a read. Discard its result
and reject overlapping reads until it returns. The elevated owner still
checks the adapter independently and retains its reservation through
cleanup. [Reproduction and tests](ROUTING_RESEARCH.md#desktop-253-restart).

<a id="windows-desktop-251"></a>
### 2026-12-21 — Keep paired media ownership checks off the Gateway queue

Use one TCP table reader for media per paired Windows session. Up to
256 waiting requests can share a fresh snapshot. Each needs its own
unique established tuple, the pinned launcher PID and a live pair.
Never reuse the snapshot for a later request. The 500 ms deadline
includes queueing. Drop cancelled and expired requests. Wait for the
blocking reader to finish even if every caller times out. Gateway keeps
its independent owner and DNS proofs.

Launch Discord only from the newest numeric version directory. Allow
three seconds for a missing or busy executable and at most one move to
a newer directory. Pin and verify again before launch. Reject redirects,
downgrades and failed signature checks. Only fixed failure codes pass
from the launcher to the tray.

<a id="windows-desktop-250"></a>
### 2026-12-20 — Allocate Windows UDP reply ports after reassembly

Keep IPv4 fragment state exclusively in the virtual smoltcp interface.
Drain one complete IPv4 UDP packet per ingress poll through a single
receive buffer. Validate the full UDP length, addresses, ports and
checksum before allocating a reply port. This replaces the per-port
fragment counter in [246](#windows-desktop-246). The new receive
buffer lives in memory and has no OS socket or transmit capacity.

Start a provisional pair on admission. Align its idle clock with
the native socket when opened, including any adapter flush delay.
Only a successful send or queued reply renews an existing mapping.
Keep the 300-second timeout, 256-pair limit, per-peer sockets and
existing voice ownership checks.

<a id="windows-desktop-249"></a>
### 2026-12-20 — Keep the paired Gateway retry tied to delivery

The [paired DNS reservation](#windows-desktop-248) covers both the
system relay and the separate runtime that checks a Discord media
endpoint before and after a desktop probe. They share the seven
background slots. Keep both address checks and the original deadlines.
Other modes retain their existing budgets.

In the paired Gateway session, a previous attempt can protect a pending
same-mode retry only with data delivered after that retry was reserved.
Compare delivery and reservation on the same monotonic clock. Neither
a delayed client FIN nor a delayed lock acquisition proves new progress.
Keep the existing thresholds for complete replies and live transfers,
the original peer and separate histories for clear and outer names.

<a id="windows-desktop-248"></a>
### 2026-12-20 — Distinguish the first paired Gateway attempt

In the paired Windows desktop session, allow up to seven concurrent
background lookups in the system relay. Gateway validation may take
the eighth slot. Keep the same total of eight, four remaining blocking
workers and the original 500 ms deadline across both queues. Hold
permits until the blocking resolver returns even on cancellation.

After both proofs, check the pinned launcher and Discord handles again
alongside the original controller. Never admit an exited pair using
an earlier TCP observation. Preserve the peer and isolated histories.

Record one outcome per session for the first recognized Gateway
request reaching the paired route before its upstream open. Concurrent
success or failure cannot replace it. The labels describe local
observations only and carry no addresses, request IDs or login data.

<a id="windows-desktop-247"></a>
### 2026-12-20 — Keep the original Windows Discord launch chain

On an explicit tray start, give a retiring Discord process three seconds
to exit. After seeing it, require two clear process snapshots 150 ms
apart. Check once more before elevation. Stop cancels the wait.
An active helper or an unreadable process list still blocks launch.

The desktop system helper must see both parent links from Discord to
the preview launcher and from the launcher to its own live tray before
and after opening process handles. Keep the existing identity, lifetime
and socket checks. An updater replacement requires a fresh tray start.

In the paired desktop session, release the upload side on empty or
truncated TLS EOF from the visible local Discord control origins
`updates.discord.com`, `discord.com` and single-label `*.discord.media`.
Keep clean half-closes, outer names, strategy selection and learning
unchanged. See [the reproduction](ROUTING_RESEARCH.md#desktop-247-restart).

<a id="windows-desktop-246"></a>
### 2026-12-20 — Drain complete Windows UDP replies across adapter batches

The smoltcp 0.13.1 interface has one IPv4 fragment buffer shared
by all sockets. Let each egress pass emit its continuation before
offering a transmit token for another datagram. Bound the work by
actual frames and the existing 512-frame limit. When a full batch
leaves queued UDP replies, drain them before reading more from native
sockets. Keep ingress behind the existing packet admission checks.

After an open failure, reconcile provisional pairs with the native
flow table once all opens in that batch have run. Keep ports with a
live pair, queued bytes or pending reassembly. Only completed fragmented
datagrams retire fragment starts. Expire incomplete starts using the
interface reassembly window.

In the paired desktop Discord relay, finish a failed voice-control
connection after delivering all bytes on empty or truncated EOF.
Preserve clean half-closes and the generic preview behavior.

<a id="windows-desktop-245"></a>
### 2026-12-20 — Recognize the paired Gateway across TLS records

Extend the [fragmented ClientHello rule](#windows-discord-fragmented-hello)
to the exact local `gateway.discord.gg` policy in the paired x64
system launch only. Revalidate the assembled message with the desktop
parser. Keep only the public name classification until the first read.
Keep clear and outer names in separate histories. The same owner,
controller and original public peer checks still apply. Preserve the
original bytes and peer even on timeout or failed admission.

Start the 500 ms address check before waiting for a DNS slot. Stop
waiting at the deadline. Skip queued work and further recovery if the
receiver has closed or the deadline has passed. An OS lookup in flight
keeps its slot until it returns.

An early failure can replace a pending same-mode Gateway retry only
for the same peer and immediately preceding attempt. Issuing that
retry or observing fresh progress closes the window. Never change a
live connection or replay its data.

If the last known detached adapter disappears during the binding
checks, allow one complete reread. Require an empty interface result
and clean IPv4 and IPv6 address and route tables for every watched
identifier. Keep the existing deadlines and reject ambiguous reads.

<a id="windows-desktop-244"></a>
### 2026-12-20 — Keep the UDP pair fresh under concurrent traffic

Use the [bounded Windows table reader](#windows-desktop-243) for voice
binds and sticker destination checks too. Validate only the reported
bytes. Consult the current process list after each UDP read and keep
conflicting ports visible through both snapshots. The name filter
cannot establish ownership. Count the final read and process checks
toward the existing 30 ms age limit within the 125 ms startup window.

Drain the UDP receive queues often enough to fit both the slot and
byte budgets even when every frame completes a maximum-size datagram.
Expire stale ports and pairs before admitting the first frame.
Keep the adapter's per-tick and per-flow limits. A successful send or
queued reply advances the live socket, mapping and port together.
Traffic cannot recreate an expired mapping through the reply path.

<a id="windows-desktop-243"></a>
### 2026-12-20 — Preserve Gateway admission and recovery across overlapping I/O

When an IPv4 owner table outgrows its buffer, allow up to 16 KiB of
headroom on the next read. Keep the three-read and 4 MiB limits and
require an exact unique owner on a complete snapshot.

In the paired Gateway paths, reserve the two TCP observation windows
for completed uploads after a reply. Idle replies and partial sends
cannot establish a stall. Keep the existing confirmation requirements
and startup limits.

An upstream write can report a broken pipe or connection reset while
Discord is still reading a previous reply. Apply the paired early
failure rule only while the client is open, after actual reply delivery,
before 60 seconds and below 32 KiB including buffered bytes. Finish
the pending delivery. Only a new client connection can use a different
strategy. Preserve peer selection, the one retry for independent
progress and [paired admission](#windows-desktop-238).

<a id="windows-desktop-242"></a>
### 2026-12-20 — Observe Discord startup and Wintun shutdown across restarts

The private Windows tray checks cancellation and the six-minute budget
again after reading interface tables. Discard a cancelled read. A late
result cannot trigger elevation. During Wintun shutdown check the creation
LUID in the interface table and in both families of route and address
tables. Only remove the exact IPv4 rows Slipstream created.

Start the tray's 90-second attachment window after the initial route check.
Only regular polling schedules a new process scan after a miss. While
waiting, a 100 ms controller tick can collect a completed match and
bring forward the next route check. Recheck the controller, deadline
and process lifetime before publishing the launcher. Keep the existing
owner and DNS checks and all trial deadlines.

<a id="windows-desktop-241"></a>
### 2026-12-20 — Bound the effect of prior Gateway progress on Windows

For a paired Discord launch, stop waiting as soon as either the DNS or
owner check fails. Record only observed failures. Both proofs and an
active controller remain mandatory for the [paired path](#windows-desktop-238).

On a confirmed failure of the current attempt, progress on another
Gateway peer protects one retry. Further protection requires new progress.
Count an early server EOF inside a TLS record under the same time and
byte limits as a reset when the client is still open and upload has
not failed. Leave clean short replies alone. Report a strategy change
after a successful first write on a new connection, including after an
empty response. Keep the original destination and never replay a request.

<a id="windows-desktop-239"></a>
### 2026-12-20 — Keep unverified Gateway traffic separate during startup

In a paired Windows launch, wait up to four seconds for the same
verified launcher used by media. Give the TCP ownership check its own
two seconds after attachment. DNS validation runs concurrently. Keep
the [238 admission checks](#windows-desktop-238). Rejected sockets
keep their original address and ordinary local handling with independent
feedback. Only admitted sockets may consume a verified retry.

On repeated restarts the tray can wait for several inactive rows to
disappear within the existing deadline. Reject additions, mutations,
renewed activity and leftover addresses or routes. Two or more rows
always prevent startup. The elevated owner checks again independently.

<a id="windows-desktop-238"></a>
### 2026-12-20 — Distinguish Discord Gateway sessions and detached links

For private Windows 238, keep the original peer during the paired tray
session. The [Gateway decision](../crates/slipstream-windows-adapter/src/bin/system/tray_gateway.rs)
requires one intact public Gateway name, a current matching DNS answer
and an established TCP tuple owned by the pinned Discord process tree.
The PAC sends this socket directly. The media proxy has a different role.
An ECH extension, including GREASE, selects separate outer-name history.
Do not infer an inner name or use this signal to select another peer.
A timed-out partial TLS record can now trigger the same bounded recovery
as an early reset. Record the changed strategy only after the new
connection's first write succeeds. Keep the existing time and size bounds.

During a paired restart, both the tray and the exclusive system owner
independently [check link retirement](../crates/slipstream-windows-adapter/src/bin/system/wintun/detached.rs).
Allow a new adapter while a single disabled row remains only after two
stable observations, with neither IP binding present, zero operational
flags and no addresses or routes for either family. Require the same
alias, GUID, LUID, interface index and byte counters. Never open or remove
the old device. Keep the full idle check strict for other modes.

<a id="windows-desktop-237"></a>
### 2026-12-20 — Restarting Discord and handling a failed Gateway open

The [Discord tray worker](../crates/slipstream-windows-adapter/src/bin/desktop/control.rs)
can wait up to six minutes before elevation if Windows still lists one
disabled Slipstream interface after exit. [Check once per second](../crates/slipstream-windows-adapter/src/bin/desktop/retiring.rs)
for the same LUID, index and byte counters, down with unknown media
state and no IPv4 routes or addresses. Stop cancels the request. Fail
on ambiguity, activity, a changed identity or a read error. Repeat the
process check and retain the elevated owner's exclusive preflight.
Never remove or adopt an interface based on its name. The limit covers
the [observed delay](ROUTING_RESEARCH.md#desktop-236-tray) with margin.

Only the system-wide Discord tray session on x64 extends the 230
Gateway rules. Require local Discord classification and an exact visible
`gateway.discord.gg` origin. This identifies a destination within a mode.
It cannot attribute a flow to a particular process. Keep the bounded
voice trial and ambiguous names on their existing paths.
For the first 60 s and below 32 KiB of reply, a server-side read reset
after a reply or a confirmed stalled upload can advance the existing
adaptive selector on the client's next connection. The client must
still be open. Use the existing [Windows TCP observer](../crates/slipstream-windows-adapter/src/bin/preview/relay/socket_observer.rs)
only at complete record boundaries starting at 16 KiB. Require two
consistent samples showing retransmission without delivery progress.
Silence alone never authorizes a disconnect. No automatic replay, extra
address selection, Geph or changes to voice UDP.

<a id="windows-desktop-geph"></a>
### 2026-12-16 — Optional Geph for a private Windows x64 system session

The [desktop controller](../crates/slipstream-windows-adapter/src/bin/desktop/control.rs)
offers a third, explicit start command. Setup, login, regular system mode
and paired Discord still leave Geph off. The installer contains neither
Geph nor a configuration. The user can prepare a separate matching private
[kit](TROUBLESHOOTING.md#windows-desktop-geph-setup). Only the regular-user
controller launches the pinned client. Only Geph reads its config.
Use the [Windows job list](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
at process creation for both the browser and the desktop. If assignment
fails, refuse startup. Never attach a running client after creation.
The controller retains all file pins through teardown. Stop can close
the job while the worker is waiting for UAC or route cleanup. Declining
elevation also releases that job. Never adopt a pre-existing listener.

The elevated component gets a controller lease and a child PID. It derives
the image path from its own location and verifies the parent, process
handle, image and loopback listener on port 9954 before adding routes.
Check the owner of the connected socket again before sending any bytes.
Keep the existing reviewed GeoExit policy for visible HTTPS names and
require an address match. For each such candidate, check the exact original
IPv4 connection owner. Geph's own transport uses the original destination
via the physical uplink. Reject ambiguous ownership and dead clients.
Keep this selection on failure to avoid direct retries or adoption of a
replacement process. Restart the session to select a new client.

No Geph route for Discord, YouTube, unknown destinations or UDP.
The tray reports process/listener status. A real external page is still
required to qualify a working exit. The V3 installer checks the tray and
system helper revisions together and retains the V1 Discord companion.

<a id="windows-desktop-direct"></a>
### 2026-12-16 — Detect incomplete HTTPS replies in both private desktop modes

Only a tray-owned system session can opt an ordinary TCP 443 connection
into the shared relay. Require a complete, unread, single-record ClientHello
with a visible name and an exact `Unknown/General` or
`DirectFirst/DirectFirst` policy. Keep the Windows destination and existing
uplink socket. Never issue a CONNECT, redial, resolve another address or
replay application data. Leave opaque traffic, ECH, direct passthrough,
GeoExit, protected services, CLI previews and UDP on their previous paths.

The first attempt stays plain. Allow 12 seconds without progress inside a
reply record after delivery to the application. Keep the stack's idle
budget at a record boundary and before the first reply. A failed transfer
with an incomplete record or no response can change local framing on the
next connection to the same host. A complete alert, a short whole reply
or a reset after whole records cannot. Reuse the 256-entry session cache.
Recycle ordinary entries first. When every slot is protected, still detect
partial replies without recording a new preference.

On private setup removal, delete only the tray's exact startup command
as a REG_SZ value. Check that it is gone before discarding the backup.
If that step fails, restore the program and shortcut and keep the uninstall
registration. Setup never enables startup.

<a id="windows-desktop-paired-media"></a>
### 2026-12-20 — Select a local media path inside the private Windows Discord session

The private V4 installer includes the hash-pinned WinDivert x64 files and
license alongside Wintun. This supersedes the earlier driver restriction
only for the paired Discord action. Keep one Wintun pump, the existing
voice logic and unchanged IPv4 coverage. General system mode, Geph and
the public installer do not activate this selector.

The paired proxy marks one live TCP transfer for `cdn.discordapp.com` or
`media.discordapp.net`. Require the controller, pinned launcher, exact
established socket, visible TLS name and matching public peer. Neither
the interface alias nor a shared IP grants access. Recheck ownership
before delivery. Keep Gateway, updates, login, UDP and Geph out of the
media selector. Do not retry a partially sent handshake.

Use the existing per-peer competition between Relay, Flight and Original.
Check DNS membership on both sides of each fresh public sticker test.
Require the complete expected payload. Past results may change probe
order or timing, never authorize a different peer. Keep at most eight
proofs per name. Refresh on the next request after 26 seconds. The
36-second admission limit includes setup. A cold paired request has a
30-second first-response budget. Record progress limits stay unchanged.

Retire a failed proof or closed TCP connection individually. Stop the
session on driver, route or cleanup failure. On stop, drain the worker
and check driver removal before releasing the adapter. See the
[physical comparison](ROUTING_RESEARCH.md#desktop-236-flight).

<a id="windows-desktop-session"></a>
### 2026-12-16 — Run either a system session or a paired Discord session from the private x64 tray

Keep the 300 s voice trials unchanged. Add a separate, opt-in desktop
session for the private Windows installer. Installation and login only
provide a tray entry. Starting a session requires the user's command.
The tray checks the adjacent binaries against SHA-256 values embedded at
build time, holds the files and requests Windows elevation only for the
system helper. Wait up to 60 s for its readiness.

* **System** uses the ordinary public IPv4 routes and a process-scoped
  `SystemReady` marker. It starts no Discord client and never arms voice.
  IPv6 and more specific Windows routes stay outside this session.
* **Discord** waits for `VoiceReady` before launching the regular-user
  proxy and signed Discord child. Preserve the 90 s limit to observe the
  paired client. Only this mode requires Discord to be closed first.

Neither active session has a wall-clock limit. The markers prove route
readiness only. Site delivery, audio and remote playback require direct
checks. The installer requires the second revision of both the tray and
system helper so an older helper cannot silently miss the new command.

The [controller](../crates/slipstream-windows-adapter/src/bin/desktop/control.rs)
creates a fresh stop event for every run. Each helper holds that event
and a handle to the original controller. Both stop on cancellation or
controller death. Session lifetime and UI indicators confer no permission
to use an endpoint. Only the verified Discord pair can enable the existing
voice logic. Bound the used-pair history at 183 pairs and retain a creation
time cutoff so eviction cannot readmit an old binding. No extra driver,
Geph, changes to external DNS, new destinations or retry strategies.

The controller waits for both helpers on ordinary stop. Never terminate
Discord or alter its saved settings. Its launch-specific proxy disappears
on stop, so restart Discord before using it independently. The installer
owns a separate per-user directory and refuses to replace a busy copy.
Only explicitly requested tray startup writes the matching HKCU Run value.
The public browser installer still excludes the private desktop components.

The private installer's Finish page offers to open only the tray. Skip
this handoff for a silent or elevated install. Check the installed files
again before releasing the installer lock and opening the tray. The
diagnostic snapshot shows the current mode, elapsed time and build
identifiers. The last session result stays in memory. Preserve any
available Discord failure on shutdown without waiting for a running
user client to close. Report both startup and cleanup errors.

### 2026-12-16 — Handle incomplete Gateway replies in the private voice trial

In [230](ROUTING_RESEARCH.md#x64-gateway-230), reuse two response rules
from the desktop check in the x64 `--trial-discord-voice-start` path.
Require a classified local Discord route with the exact Gateway hostname.
Keep the existing upstream connection. This classification does not
identify a process or an encrypted inner origin.

* During an early partial TLS record, allow five seconds instead of
  three after at least 16 KiB delivered including 8 KiB in complete
  records. Keep the existing 32 KiB early-response ceiling. Only complete
  records count as progress. No gap timer runs between complete records.
* After empty or truncated upstream EOF, finish delivering queued bytes
  and release both halves. Preserve pending uploads at a clean boundary.

This changes neither endpoint selection nor feedback rules. Keep the
90-second session's socket observer, special ACK handling, address retry
and driver handoff out of this path. No new requests, automatic replay,
Geph or changes to the ordinary launcher. Report Gateway outcomes even
before voice attachment. Diagnostic markers grant no authority.

### 2026-12-16 — Renew the private voice check budget across joins

Keep the five-minute lifetime, the signed child and fresh socket proof,
the original peer, and one preparation per binding. In [228](ROUTING_RESEARCH.md#x64-voice-228)
the active trial replaced its three checks per launch with three in any
five seconds. In [229](ROUTING_RESEARCH.md#x64-voice-229) it starts with
three credits and recovers three per five seconds continuously, up to three.
This permits brief bursts across joins. Charge each candidate pair before
ownership verification, including rejections. Never postpone excess
requests, retry old preparation or reset the budget on a peer change.

Retain admitted bindings for the full trial, even after a refill. A new
pair cannot reuse either binding. Keep at most one outstanding Windows
lookup and ignore expired results. Advisory progress markers carry no
authority. The passive observer keeps its original three-generation
budget. The ordinary system relay and installer remain unchanged.

### 2026-12-16 — Separate early login activity from a private voice pair

For the [private active trial](ROUTING_RESEARCH.md#x64-voice-227), expire
the previous candidate before matching a fresh arrival. Keep the 125 ms
limit. Within the latest 4.9 seconds allow at most one older wildcard
bind from the same verified child to be set aside. It must have been
created in the first six seconds of this launch on a distinct port,
more than 1.1 seconds before both new binds. Require a stable set across
both reads, both exact observed ports, and both new binds outside login.
Reject any other ambiguous group. Passive observation is unchanged.

### 2026-12-16 — Wait for the voice trial before starting Discord

Use one regular-user launcher in the private x64 voice kit. Verify both
executable hashes, elevate only the system owner with fixed arguments,
and wait up to 60 seconds for its per-process readiness marker. A denied
prompt, dead owner or missing marker must not launch Discord. The marker
coordinates startup only. It never grants socket ownership. Keep the
signed client check, 90-second attachment limit, 300-second owner limit
and separate media-only launcher.

### 2026-12-16 — Separate private x64 Discord voice startup trial

Following [223](ROUTING_RESEARCH.md#x64-voice-223) and the request to
adapt the local Discord voice profile, only the private media build's
explicit `--trial-discord-voice-start` permits the [225 prelude](ROUTING_RESEARCH.md#x64-voice-225).
Keep the existing no-extra-datagrams rule for the ordinary relay, port
retry, passive observer, `--trial-system-voice` and distributed products.
No second driver, external engine, global UDP rule, DNS change or Geph.

Use one fresh paired launch within 90 seconds of the prompt. Stop on
client exit or the fixed 300-second deadline. Builds 225–227 allowed
three pairs per launch. Later private trials use the renewable budget above.
Require new connected mappings on the original uplink. Both must
carry initial Discovery requests for the same public voice endpoint.
Require two recent unique wildcard binds in the same live verified
Discord child, both created before the corresponding observation.
A single candidate may wait up to 125 ms for its sibling and proof.
Unrelated traffic continues. Never reuse expired proof. Keep both
mappings in one scheduling turn. Each socket may send a single group
of up to six fixed 64-byte zero-filled datagrams before its first
request. Never copy or replay client data or change the destination.
No warmup retry. A failed warmup must still let the client send.
Count preparation separately from Discovery requests and matched replies.
No claims about bidirectional audio from packet counts.

### 2026-12-16 — Give the private system voice check time to reconnect

The explicit `--trial-system-voice` switch in the private x64 media
build uses the ordinary system IPv4 trial with a fixed 300-second
deadline. The user must initiate the check. No Geph, new routes beyond
the normal trial scope, extra packets, timer extensions or automatic
restart. The regular `--trial 90`, `--start` and the public build are
unchanged. An expired test is not evidence that the peer was silent.

### 2026-12-16 — Retain an outstanding reply across one Windows UDP port change

[222](ROUTING_RESEARCH.md#x64-voice-222) keeps the original connected
socket receive-only for up to two seconds after the existing eligible
retry. The active socket has priority. Only a valid delayed reply to
the outstanding request from the original peer may restore the old mapping.
Use that socket for subsequent traffic because the returned address refers
to it. Retire the candidate on inbound traffic on the active socket,
outbound traffic other than the same initial request, expiry or teardown.
One candidate per flow, no extra sends, replay, destination or route change.

### 2026-12-16 — Compare the complete Discord Discovery request on retry

[Physical evidence](ROUTING_RESEARCH.md#x64-voice-219) supersedes the
zero-port assumption in the [original rule](#windows-preview-udp-discovery).
For the existing one-shot Wintun rebind, require an empty 64-byte address
and identical nonzero SSRC and identical two-byte port field across requests.
Either port byte may be nonzero. Retain the port field only alongside the
in-memory SSRC until expiry. Never log it, use it for routing or compare
it to the server's mapped port. Keep the original silence, timing, queue,
destination, rollback and no-replay conditions. No new routes or packets.

### 2026-12-16 — Distinguish Discord startup sockets and request shapes

For the [private foreground observer](ROUTING_RESEARCH.md#x64-voice-219),
require a stable set across both reads. Ignore binds created in the first
six seconds of client startup for admission. Select only a unique pair in
the newest 4.9-second generation. Older background binds need not close.
The three-window limit and the physical interface scope are unchanged.

Recognize an empty 64-byte address independently of the trailing port.
A zero SSRC can count as a request but never match a response. These
observations do not relax the stricter Wintun rebind conditions.

### 2026-12-16 — Observe Discord setup on the Windows uplink

Only the private x64 foreground client can request this diagnostic.
Two recent, unshared IPv4 wildcard binds from one verified Discord child
may open a short receive-only WinDivert observation. Use the original
uplink and the media worker's existing exclusive driver lifetime.
Limit this to three generations per launch. Reject delayed or stale
samples. A waiting media request, shutdown or a changed generation ends
the window. Close the observer and owner before the next media operation.

The [filter](../crates/slipstream-windows-adapter/src/bin/system/media_engine/voice/window.rs)
selects only candidate Discovery and STUN datagrams for the two local
ports. The [parser](../crates/slipstream-windows-adapter/src/bin/system/media_engine/voice/wire.rs)
requires one public peer, and matches responses independently for each port.
Print aggregate counters only. A partial window cannot prove packet loss,
a working call or media delivery. No UDP injection, replay, new routes,
external executable, profile import or Geph fallback.

### 2026-12-16 — Attribute local UDP binds without changing routing

In the [private foreground session](#windows-discord-foreground), allow
read-only IPv4 bind counts for the pinned, signed Discord launch and its
live descendants with the same executable. Reject stale process chains,
reused or ambiguous rows and binds that predate the owner. A failed
socket sample clears the previous observation. It must not affect media
delivery. The original process lifetime checks still control shutdown.
Keep addresses, process IDs and ports out of output. These counts grant
no routing authority. See [the x64 checks](ROUTING_RESEARCH.md#x64-voice-213).

<a id="windows-discord-voice-control"></a>
### 2026-12-16 — Include voice control in the private Discord launch

[205–206](ROUTING_RESEARCH.md#x64-voice-206) isolated a timeout before
the voice server greeting. For the verified desktop process tree only,
select WSS on port 443 one DNS label below `discord.media` in the
process-local rule. CONNECT carries no scheme. Check the authority,
port, Discord group and protected local policy again in the relay.
Use the existing local transport. Do not send voice to Geph, extend
the media address preference to voice, change UDP or add system routes.
Keep the scoped browser gallery limited to the two image hosts.

<a id="windows-discord-media-burst"></a>
### 2026-12-16 — Share the first media address during a short burst

In [200](ROUTING_RESEARCH.md#x64-media-200), parallel connections
spread one request group over ten expired system measurements. For the
private two-host Discord launcher and scoped gallery, keep the first
speculative IPv4 choice per hostname for up to two seconds from the
first selection. Do not extend that window on hits. Rank only a
current, fully checked answer. Retain the remaining race candidates.

A learned preference wins. Do not reuse a failed or missing address,
change the rotation when all addresses failed, or promote a speculative
choice to a learned one. A completed first TCP failure can release only
its own selection. Keep the regular browser and system policy, per-peer
measurement lifetimes and gallery deadline unchanged.

<a id="windows-discord-foreground"></a>
### 2026-12-16 — Keep the private Windows media route with its Discord launch

[197–198](ROUTING_RESEARCH.md#x64-media-198) showed why the timed
check is unsuitable for an interactive client. Keep all existing trials,
ordinary `--start` and the installer unchanged. Only the private x64
`--start-discord-desktop` mode waits up to 90 s from readiness for
a new preview launcher in the same folder and its direct Discord child.
Hold the original handles. End the foreground session if either exits,
the user cancels or observation fails. Never terminate Discord.

The handles determine lifetime only. Preserve the signed client check,
connection ownership and [two-host rule](#windows-discord-media-client).
No changes to the initial selection, address sets, route checks or driver
leases. The initial login and gateway windows still expire at 90 s.
After idle, require a new measurement on demand for each expired media
peer. Keep 26 s for refresh, 36 s for admission and bound each foreground
handoff to 90 s from that proof. Preserve transfer and cleanup verdicts.

<a id="windows-discord-media-client"></a>
### 2026-12-16 — Give the private Discord client its own two-host rule

[Installed Discord on x64](ROUTING_RESEARCH.md#x64-desktop-189)
could reach READY with missing stickers. A system route can select a peer
without revealing which host on that peer the client requested. Never
infer a hidden name from an address or assign an unmatched failure to
a particular image.

Keep the private `--discord-client` launch separate from the elevated
[desktop session](#windows-desktop-174). Require a regular user, a
closed stable client and a verified Discord publisher on the latest
numeric installation under the user's local Discord directory. Do not
take an executable path or forward extra arguments. Do not change
shortcuts, profiles or Windows settings.

Supply a process-local rule for HTTPS on `cdn.discordapp.com` and
`media.discordapp.net`. The only additional desktop case is
[voice control](#windows-discord-voice-control). Accept CONNECT only
on 443 from the launched process tree. Use the existing local transport,
including system handoff when present. No Geph path. All other origins
use DIRECT in this rule and retain their existing system routes.

The system trial still ends at 90 s. The separate user relay lives
until the client exits, including time in the tray. Never terminate
an interactive client to finish a test. Keep the two-host traffic
threshold, origin checks, relay errors, cleanup and in-app observations
separate. A scoped Edge check must record a system handoff for each host.

<a id="windows-desktop-174"></a>
### 2026-12-16 — Check Discord login and gateway delivery separately on x64

Only `--trial-discord-desktop` adds the login check to the
[private gateway trial](#windows-gateway-169). Reuse its session deadline
and existing address sets. Allow up to eight new exact `discord.com`
outer-name connections in total during the session. Use the same
single-record eligibility and peer revalidation as for the gateway.
Keep preconnected sockets and unknown names on their existing paths.
No inference about the encrypted name. Preserve the client bytes and
peer. Never copy a live request to a second connection.

On a confirmed upstream failure, stop granting new login handoffs to
that peer before waiting for a client write. Other peers and already
granted connections keep their decisions. Do not retain this state
across sessions. Count bytes delivered to the client separately for
login, gateway, updater and media. Require a reply on both tested origin
paths for the desktop check. Bytes alone do not prove that the Discord
client finished loading. The ordinary launcher, installer and system
start keep their previous behavior.

After a failed desktop trial, the private launcher runs
`--check-discord-idle` once in a new process. Check exclusive access,
the preview link, the reserved IPv4 address and driver conflicts before
any driver load. Never change routes or retry the trial. A later
snapshot cannot establish when the owner's link disappeared or prove
restoration of prior routes. Always return the original exit code.

<a id="windows-gateway-169"></a>
### 2026-12-16 — One live gateway handoff in a private Windows check

`--trial-discord-gateway` is a separate x64 diagnostic with the same
limits, address sets and checks as the [90 s session](#windows-discord-session).
Allow one new connection to the original peer on the local Discord path.
Require its original and current DNS membership, an untouched single TLS
record with an exact outer `gateway.discord.gg` name, a well-formed ECH
extension and a valid split. Never infer the hidden name or replace an
open socket. No synthetic request to the gateway. Serialize with the
existing driver owner, recheck the socket and routes, send the original
record once, then relay the remaining bytes on the same connection.
Keep the original first-reply deadline. Do not learn a media choice from
the gateway or count this connection as media. Require exactly one
handoff in addition to the existing checks. See [169](ROUTING_RESEARCH.md#x64-gateway-169).

### 2026-12-16 — Discord updater on an existing Windows login route

During the private 90 s session only, admit `updates.discord.com` to
the ordinary Discord local relay when its clear name and original peer
match both its own DNS answer and the pinned login addresses. Recheck
the full answer before activation. Do not add routes, move the peer,
or treat an ECH outer name as proof of the updater. Keep its opening
and delivery counters separate from login, gateway and media. Other
traffic retains its existing path. See [163](ROUTING_RESEARCH.md#x64-updater-163).

### 2026-12-16 — A gateway reset during an upstream write

In the private 90 s Windows session the next independent connection
can advance the existing mode on the same gateway peer after a reset
on write, just as on read. Require a failed upstream write, an open
client input and reply bytes actually delivered. Exclude a shutdown
after client FIN, a client error and a reply still entirely queued.
Do not mark an address stall. Keep concurrent progress, stale attempt
and separate outer-name guards. See [test 150](ROUTING_RESEARCH.md#x64-write-reset-150).

### 2026-12-16 — A late upload after the initial gateway reply

[154](ROUTING_RESEARCH.md#x64-late-upload-154) showed a completed upload
35.991 s after the last delivery. Its first quiet sample could never
start the comparison below. In the same private x64 session, keep the
original 30 s rule for connections with subsequent replies past the
first five seconds. If the last delivered reply is still within those
five seconds, allow both samples until 60 seconds from opening. Require
a completed upload after that reply in both cases. The earlier minimum
of 30 s between reply and upload left a gap when the two samples
straddled 30 s ([163–164](ROUTING_RESEARCH.md#x64-gateway-164)).
Use time from opening for both samples. Neither progress nor a retry
moves that cutoff. Keep the existing two-pause budget, all TCP guards
below and the same five-second confirmation interval. Ordinary relays,
the 90 s session deadline and gateway addresses are unchanged.

### 2026-12-16 — Bound an outstanding Windows gateway write during startup

[Session 138](ROUTING_RESEARCH.md#x64-outstanding-138) reproduced a
stalled outbound write between complete inbound records. During the
first 30 s of an outer gateway socket in the private 90 s x64 session,
or the narrowly bounded late upload above, check for a second outstanding write sample five seconds after a
qualifying sample. This is the only exception to passive observation
below. A single sample never changes the connection.

Require 16 to less than 32 KiB of complete delivered records, a completed
upload since the last delivery, no pending upload prefix, an established
socket, open windows, an empty receive queue and agreement on total
incoming bytes. The first sample must already show a retransmission
timeout and at least the outstanding amount retransmitted. The second
must still have the same unacknowledged amount, unchanged reordering
and at least that many additional retransmitted bytes. Require the entire
growth in total sent bytes to be explained by retransmission. No action
on a missing counter, FIN, partial record, new data or silence alone.
Poll a real read first. Never generate traffic to test a connection.

End that relay as a timeout. Report the count separately and retain
the failure. Advance only its independent strategy history on a new
client connection, as for a fixed gateway reset. No address change,
automatic retry, replay, new route, ordinary browser or installed change.


### 2026-12-16 — Passive sample during Windows gateway silence

For a private 90 s Discord session gateway only, the upstream reader
may collect one Windows TCP_INFO and queued-byte sample per pause,
at most two per socket, while the real read is pending. The second
sample requires new progress after the first. Require at least 16 KiB delivered in complete TLS
records, open client input and three seconds since the last delivery or
accepted upload bytes. Count the prefix even if a later write stalls.
Poll the real read first. Never peek or alter the socket. New progress
in either direction invalidates the sample. Only report it with
a read reset on that same pause if it is the largest reset of the run.
No endpoints or payloads, no persistent stats, no change to the idle
timer, route, retry policy or trial result. A sample describes a single
instant and cannot establish application delivery or identify the peer
that produced the reset.

When Wintun creation returns no usable interface identity, always
release the creation handle and report removal as unconfirmed. Do not
substitute a lookup or deletion by name.


### 2026-12-16 — Do not overlap Windows Discord test adapters

Only for the private x64 90 s Discord session, check the IP Helper
interface table once under the instance reservation before media
selection. Refuse a new session if any exact preview alias remains,
even a disabled link without IPv4 state. A name can veto a test. It
cannot prove ownership or authorize changing an existing interface.
Keep the address check, removal deadline and regular activation unchanged.

For the largest gateway read reset with a reply, report whether the
client input had ended, the time since the last successful reply delivery
and the time since the last progress in either direction. Keep these
relative intervals together with the sizes from the same socket. The
report contains no endpoint, payload or wall time and cannot influence
routing. Two separate connections may share a gateway. Do not attribute
a reset to a desktop status interval based on byte counts alone.

### 2026-12-16 — Windows UDP fairness across ticks

Keep the existing 512-operation budget and eight-datagram bursts.
Continue an unfinished round at the first unvisited pair. Advance the
leader after each full round even when it spans several ticks. Remove
expired mappings from both queues before admitting new ones. Preserve
whole datagrams and the existing discovery and socket replacement rules.
See [the shared-port reproduction](ROUTING_RESEARCH.md#windows-udp-rounds).

### 2026-12-16 — Late tail during a private gateway connection

Originally for the 90 s session, also used in [230](ROUTING_RESEARCH.md#x64-gateway-230).
Allow the existing five-second gap inside
a local gateway record after 16 KiB delivered with at least 8 KiB of
complete records. This only replaces the early three-second deadline.
Keep the ordinary browser, complete-record idle policy, learning and
all other limits unchanged. A partial record cannot prove progress.
See [the delayed-tail control](ROUTING_RESEARCH.md#windows-udp-rounds).

### 2026-12-16 — Check the Windows receive queue at a gateway gap

In the private x64 session only, sample the upstream socket once
after a local gateway relay expires inside a record. Both pumps must
have stopped and the socket must still be open. Use the same Windows
TCP counters and queued-byte count as the media diagnostic. Do not
peek or record addresses or payload. Keep one line for the largest
affected transfer, including the number of bytes delivered by that
relay. Record the selected framing cap on the same line. It identifies a
mode, not a process or an actual TCP segment size. Compare the socket
counters with bytes returned by successful reads, even when a client
accepts only part of a block. Report the
sample at the end of the trial, outside persistent stats.
A failed query yields an error code. The sample cannot affect routing,
deadlines, retries or the trial verdict.

<a id="windows-discord-session"></a>
### 2026-12-16 — Separate Windows Discord continuity check

The private x64 feature adds `--trial-discord-session` for 90 seconds
on exactly the same four address sets as the [combined check](#windows-discord-application-trial).
Require the same fresh complete selection before routing. Never extend
the existing 26-second trial, a 36-second proof or a driver lease.
Keep ordinary `--start` and the packaged previews unchanged.

After a clean pump shutdown, worker join and verified driver cleanup, allow
up to 150 seconds total to **observe** Wintun removal in this session.
Poll every 100 ms for 15 seconds, then every 200 ms within that bound.
See [the 82.6 s and 131.55 s traces](ROUTING_RESEARCH.md#x64-link-126).
The ordinary
five-second limit still applies unless every sample shows only the
original down link, with a known matching index, unknown media state,
unchanged byte counters, no IPv4 address and no routes. Stop waiting
on cancellation, a read failure or a change during the extra interval.
Only a final snapshot with all three rows absent proves removal.
During the extra interval only, a successful [GetIfEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifentry2)
on the creation LUID can show that the row is still present. Recheck
identity, status and traffic. Keep checking both IPv4 tables on every
poll. Any missing row requires the full interface table check too.
Use the full table unconditionally at the deadline. No targeted
lookup can grant success. [Trial 176](ROUTING_RESEARCH.md#x64-desktop-176)
avoided repeated enumeration of unrelated links but still timed out.
An unsuccessful transfer still fails the trial independently. A worker,
pump or driver cleanup error keeps the shorter limit. No extra packet
processing, deletion request or driver time.
See the [independent IP Helper measurement](ROUTING_RESEARCH.md#x64-removal-observation).

For a new transfer after 26 seconds from the matching response, qualify
that exact name and peer again on demand. Check all four DNS sets and
the active routes before and after measurement. Replace only that
peer's proof and use the time the public file finished. Other requests
for the same peer can use the new result. Confirm the ticket again
after TCP open, including the adapter deadline and original uplink.
An admitted connection continues copying data while proofs age.
Do not replay requests or refresh idle peers in the background.

A separate worker serializes driver ownership and initial deliveries.
Its 32 queue positions split evenly between selection and TCP handoff.
Shutdown comes first, then pending confirmations and deliveries, then
new selections. One selection creates at most one handoff. No handoff
can enqueue another selection. An active owner always finishes cleanup.

After [the late mirror timeout](ROUTING_RESEARCH.md#x64-renewal-burst),
allow two adjacent, already queued stale requests to overlap their
ordinary checks. Never wait to fill a pair. Use one shared driver gate,
as in preflight. Coalesce only an exact duplicate. If the next proof is
still fresh, defer that request and check its age again after pending
handoffs. Drain both probes and verify driver absence and scope before
issuing either ticket. Several bare interruptions count as one only on
a requested stop. Report any other failure, including cleanup errors.

Keep the verified per-site timing history for the life of this session.
Use the same probe order and bounded initial wait as during preflight.
An old measurement can order a new check but cannot authorize a socket.
Only a fresh, successful check replaces the exact name and address in
the table. A late ordinary win restores the default initial wait.

Open a short-lived owner only when the selected method needs one. A reset
can cancel a client waiting for the worker. It cannot take away ownership
of cleanup. Only a connection reset from a media socket write may
fail just that request and leave the worker running. Preserve it in the
final verdict even when the client drops its reply. A driver error,
timeout or failed cleanup still stops the worker. Never replay a write.
On shutdown join all remaining flow tasks and report unexpected panics.
Stop and join the worker before adapter teardown and fail
the check if the driver remains. The diagnostic requests four additional
APNGs at least 40 seconds after readiness. Require fresh measurements
for both names, all hashes and normal cleanup.

After [the origin resets in 73](ROUTING_RESEARCH.md#x64-discord-catalog),
include the public sticker catalog before and after the wait. Request
compression first and identity second. Require HTTP 200 on the trial
adapter and a complete JSON document containing the public Wave sticker.
Count these two additional origin requests separately from the media
minimum. Neither this control nor discovery uses account data.

### 2026-12-16 — Late Discord connections and the Windows preview client

A client can reconnect during the media checks after a clean preflight.
For the 90 s session only, take a media idle snapshot after measurement.
If TCP is still busy, let sockets drain while Windows prepares the
unrouted adapter. Keep the original proof times and reject unreadable
state, cancellation or a changed route. Always repeat the combined
idle check before the final address and route checks. Wait only on a busy TCP snapshot, while
no capture routes are installed. Recheck the uplink, cancellation and
the original selection deadline. Do not renew a proof or a lease. Once
installation starts, fail on newly busy remaining addresses as before.

In this session `-PreviewGallery` with the verified release client
replaces only the optional Edge control. Never combine with
`-PinCurrentAnswer`, `-SessionEdge` or `-RepeatPreview`. Require both
cold galleries, all five native pairs per host and both catalog checks.
Add all client connections to the minimum expected from the system owner.
Retain the same freshness checks, deadline and overall failure rules.

For the [two-origin Browser Preview proof](ROUTING_RESEARCH.md#x64-gallery-147)
require every avatar and thumbnail URL in its expected slot. Check the
requested APNG URL per site and require two independent nonempty blob
URLs. The script shared by both Edge checks compares the final response
URL to the requested APNG URL before counting a hash or decoding frames.
Do not print the URLs or other dynamic DOM values in failure summaries.

<a id="windows-cold-session-edge"></a>
### 2026-12-16 — Render public media across the session refresh on Windows

Optional `-SessionEdge` in the private `-BothSites -WindowsCurl
-DiscordApplication -DiscordSession` check adds two independent cold
Edge profiles. Require the first gallery to finish before 40 seconds
and the second to start at least 40 seconds after readiness and
27 seconds after the first finished. The second profile runs before
the repeated native downloads so that it can trigger a fresh selection.
The 90-second owner deadline does not move. Require both galleries,
both hashes on each animation, the original native checks and fresh
proofs for both sites.

Only with `-SessionEdge` may this combined check also use
`-PinCurrentAnswer`. Check the original two preferences against their
own current answers before each Edge launch. Only disposable profiles
receive these per-name rules. Curl and the installed client use their
ordinary resolution. Count seven animations per site across the session
and at least two on each preferred peer in the pinned comparison.
Connection and byte counters cover all callers and cannot attribute
a particular download to Edge. Keep the separate two-profile test for
isolated browser measurements. A browser result does not certify
Discord's own UI, a call or video. See [physical evidence](ROUTING_RESEARCH.md#x64-cold-session-edge).

### 2026-12-16 — Keep fixed login feedback separate

Only in the 90-second session, classify an outer `discord.com` with an
ECH extension before checking for a preconnected socket. Keep the
original peer and use separate, session-local history for these
transfers. They can never seed, demote or revoke an address preference
for a visible login. Include both paths in error totals. There is no
assumption about an inner name. No new address selection or extra
connection. See [loopback controls](ROUTING_RESEARCH.md#x64-login-isolation).

### 2026-12-16 — Login preference in the 90-second trial

[The catalog checks](ROUTING_RESEARCH.md#x64-discord-login-choice)
justify one exception to original-peer delivery. Only in the 90 s
session, the visible, single-record, local discord.com origin may use
the ordinary local login preference before opening its upstream.
Require the original in the same complete public IPv4 answer, recheck
that set before changing peer and bind every dial to the original uplink.
Share one bounded public login check across parallel opens. With no
login hint, DNS drift, ECH, a preconnected socket or a shorter trial,
keep the original login peer. Allow fallback only during TCP open, never
after sending client bytes. The media selector and proofs are separate.

### 2026-12-16 — Independent outer gateway history

Use the same separation as login for a gateway with an ECH extension
in the 90 s session. Keep the original peer and the existing failure
counters, including for a preconnected socket. Feedback from a visible
gateway cannot affect the outer gateway and vice versa. The separate
in-memory table is keyed by host. No additional open or request.
See the [reset regression](ROUTING_RESEARCH.md#x64-client-session).

Start both histories from the normal local policy. A changed mode
preceded READY in 117. [Subsequent starts](ROUTING_RESEARCH.md#x64-link-126)
did not reproduce the improvement when starting with the second
candidate. Advance only the affected history after a qualifying failure.
Count noninitial writes relative to policy. Never interpret an outer
name as proof of an inner name or substitute another address.

### 2026-12-16 — Gateway reconnect after a partial record

Only in the private 90 s session, a confirmed partial-record deadline
on `gateway.discord.gg` may affect a later independent connection from
Discord. Require a current demotion of that exact peer in the session.
Keep the error in the report, including on successful recovery.

Do not probe the gateway. Use the original peer on cold starts,
preconnected sockets, ECH, incomplete names, changed DNS or missing
alternatives. Require the same complete gateway IPv4 set containing
the original. Select only an address without a current failure,
preferring prior progress for that gateway. Retain TCP fallback only
before delivery of any client bytes. No application request replay,
new timeout, shared login hints, persistent state or changes to voice.
Apply the same eligibility checks when recording a stalled gateway.
A transient TCP refusal can demote a replacement only if the recorded
attempt and concurrent progress are unchanged. Route or bind failure
provides no evidence against that peer.

### 2026-12-16 — Fixed gateway connection in the private Windows session

The one additional attempt with unchanged framing assumes the next
connection can use another peer. When a gateway socket in the 90 s
trial is fixed (including a single distinct IPv4 address), skip
that allowance on a partial-record deadline
or upstream reset after response data. Keep the existing rules for
concurrent progress and stale reports. Apply the choice only when
the client opens a new connection. The address stays fixed. No new
address hint, probe, replay, deadline or persistence. Preserve the
first failure and count subsequent noninitial writes separately.
The [recording](ROUTING_RESEARCH.md#x64-gateway-reopen) distinguishes
the loopback regression from the desktop client result.

### 2026-12-16 — Release a broken gateway connection on confirmed EOF

In the private session, when the server has sent FIN inside a TLS
record, finish forwarding the bytes already read and release the
connection even if the client keeps writing. Advance the mode on
the next independent open under the same guards as a reset after
data. The failed EOF cannot authorize a new peer. A FIN before any
reply after a request also releases the socket. Keep half-close
semantics for complete records, unused connections and ordinary
relays. Preserve one failure event without waiting for another read.

### 2026-12-16 — Concurrent replies on the trial gateway

In the [90 s session](#windows-discord-session), two short, complete
responses with clean server EOF must leave the gateway ticket valid.
A concurrent reset may still need to report against it. Retain the
normal stale-ticket and concurrent-progress guards.

A reset after reply data does not authorize address selection, even
when the original gateway name has several eligible answers. Skip the
same-mode retry in this case as well. Only a partial-record deadline
on an eligible connection can mark a new gateway stall. Preserve the
error in the result, the fixed-socket counters and the idle connection
between complete records. See [regression tests](ROUTING_RESEARCH.md#x64-gateway-concurrent).

<a id="windows-discord-application-trial"></a>
### 2026-12-16 — Concurrent Windows Discord discovery, gateway and media check

The internal x64 `--trial-adaptive-discord` adds the public IPv4 answers
of `discord.com` and `gateway.discord.gg` to the [paired 26-second
trial](#windows-flight-trial). The selector still receives only the two
original media names and their own routes. The adapter sees the union
of at most four independent sets of eight addresses. Recheck all four
sets, the interface, the original routes and the idle destinations before
routing. Do not extend any selection or adapter deadline or accept an
external address.

For this combined check only, allow up to 32 seconds from the first
lookup for outstanding connections to drain before selection. Poll
only on a positive busy result, never closing existing sockets. Recheck
all four DNS answers after waiting and refuse a changed answer, route
or interface. No driver, probe or adapter during this wait. A relay
failure must count against the trial at its first report, even during
shutdown after the client has received part of a response.

Require a local Discord policy, a complete visible name and membership
of the original peer in the corresponding answer. Only the two media
hosts can use verified media delivery. Use the ordinary local relay for
login and gateway on their original sockets. Keep unmatched traffic on
its existing pass-through path. Never count an origin toward a media
digest or infer a hidden name on a shared address. No Geph, DNS change,
credentials, client restarts, or interaction with the user account.

Require a connection on each application origin and keep the existing
per-site delivery and cleanup checks. The Windows client additionally
checks the public gateway URL, the HTTP response at the gateway root,
both Wave representations, two complete APNG transfers per site and
a parallel 17-file gallery. Require at least eight media connections
after excluding all login and gateway connections. Count partial-record
timeouts separately for the local gateway, reporting only the count
and received and complete byte totals for its largest timed-out stream.
Desktop readiness and visible rendering require separate evidence.
The new switch is absent from the regular binaries and `--start`.

<a id="windows-media-selection"></a>
### 2026-12-16 — Small Windows Discord login handshakes

On local `discord.com` only, use the existing paced header in the
initial mode for a framed first flight of at most 512 bytes. The
[paired check](ROUTING_RESEARCH.md#x64-login-open) measured 468 bytes.
The cutoff limits the change to short writes. It is not a client
identifier. Leave larger flights and the other modes unchanged.
This narrows the December 13 exclusion for the web login origin.
No additional connection, packet driver, retry or handshake content.

### 2026-12-15 — Windows media strategy feedback

For the two exact local Discord asset hosts, keep a separate history of
framing modes with at least 256 KiB of complete TLS records delivered.
An observation lasts five minutes at most. A failed transfer can revoke
only its own observation. Finish each sweep before reconsidering an
exhausted mode. Prefer a recent alternative once, then require fresh
progress. Keep DNS ranking separate. A short response cannot renew the
mode or certify a complete image. No extra request or replay.

<a id="windows-flight-trial"></a>
### 2026-12-15 — Windows x64, separate internal sticker trial

Keep the [original experiment](#windows-media-engine) unchanged. In the
same internal feature, `--compare-discord-flight` compares the ordinary
relay with an independent implementation of the first-flight combination
from [the reference](ROUTING_RESEARCH.md#alt11-windows) on the same
public sticker. Only this diagnostic can use a generated test record.
Use fresh local rustls data with a fixed public test name from the
reference sample. It has no DNS lookup or connection of its own. No Flowseal
binary fixture, service, lists, external application flows or configurable
destination. Require the exact owned interface, socket and handshake,
bounded segment sizes and the supported negotiated timestamp layout.
Return an error on mismatch. The same driver owner, cancellation,
post-checks and two full single-response checks apply. No new driver in
either preview. A laboratory result alone cannot enable a strategy in
the system relay.

The internal x64 `--trial-adaptive-media` uses that same selection logic
only for the two reserved Wintun clients in the [sticker trial](ROUTING_RESEARCH.md#x64-wintun-media).
Before adding a route, give the ordinary public sticker request a 650 ms
head start. If still pending or incomplete, qualify Flight on a fresh
connection, then Original only if needed. Let a pending ordinary request
finish concurrently. Always finish driver cleanup. Only the disposable
unverified relay probe can close early on a verified alternative.
Choose only after verifying the full response and matching hash. Setup,
cancellation, route drift and cleanup errors stop selection. Only in
automatic selection, a temporary TCP open failure of an alternative
counts as a failed sample, preserving a concurrent ordinary success. No generic
target, persistence or use by `--start`. The selection covers one peer
and uplink for this trial. Shut the observer before HTTP. Join relays
before removing the adapter and checking both cleanup results.

For a cancelled or incomplete public measurement, request immediate
close on the disposable socket. The engine retains its exclusive
reservation through observer and owner cleanup. Preserve normal TCP
close for a verified response. Never apply this rule to a client stream.
See the [loopback test](ROUTING_RESEARCH.md#x64-disposable-probe).

After the probes, wait only while a full trial still fits in the oldest
proof lifetime and only when the TCP table reports a busy destination. Abort on unreadable state or a changed uplink. Repeat
the strict idle check immediately before routing. Hold one instance
reservation through selection, Wintun, driver teardown and route checks.
The internal `--trial-adaptive-parallel` uses the same two exclusive
clients and one peer. Both clients must connect before either starts
downloading the sticker. Each response needs its own full verification.
Serialize only access to the shared observer during handshakes.

The internal x64 `--trial-adaptive-gallery` reserves 16 exclusive sockets
on that same public peer. Connect the three avatar and twelve thumbnail
clients before starting their requests. Follow them with one large sticker
request. Require every response length, digest and local flow counter.
These are Slipstream clients. Edge rendering is a separate check.

The internal x64 `--trial-adaptive-desktop` checks a browser on the
verified IPv4 set of one site for 26 seconds. Use one to eight distinct
public answers. Refuse ambiguous truncation at the connector cap.
Require a full probe for each address and keep each selection separate.
Recheck the complete set and original uplink, then check all remaining
addresses are idle before adding each /32. Stop on any change and remove
partial routes. These routes affect every client of the corresponding
IPs during the window. Only a clear single-record
ClientHello with the exact public Discord CDN name on the verified peer
and local policy can reach the selected relay. An outer ECH extension
can be GREASE. Preserve the entire opaque extension and never infer an
inner name or authorize a different peer. Forward other public names,
unknown streams and malformed records unchanged to the original peer.
Validate the whole record against the same two-MSS budget. Finish
sending a large hello on the ordinary socket after closing the active
observer. Keep UDP forwarding and the reserved trials unchanged.
No user profile, system DNS or proxy change. Report counters only after
the adapter and driver are gone. Require the ephemeral Edge profile to
load all 16 public assets and verify the full sticker hash.

The separate `--trial-adaptive-mirror` uses only the same public
sticker on `media.discordapp.net`. Bind DNS, TLS name, HTTP Host,
strategy selection and subsequent admission to one exact site and
peer per decision. Do not reuse a CDN observation on the mirror or vice
versa. Count exact, unmatched outer ECH, other and unclassified names
without recording any names or client data. Report aggregate encrypted
reply bytes per peer on admitted connections. The browser check defaults
to ordinary resolution. A disposable single-answer run is a control.
Compare all 25 APNG frames and the file digest in both modes.

The internal `--trial-adaptive-pair` runs the same check for both fixed
names together. Qualify each (site, address) once, allowing two ordinary
probes to overlap. Serialize access to the driver, join both probes and
check cleanup even on error. Use each distinct /32 only once and recheck
each name against its own DNS set. No shared decisions. Require at least
471,047 encrypted reply bytes per name, zero relay errors and separate
browser proofs for the two original files. The byte counts alone cannot
establish completeness. No additional domains or global settings.

For a multi-address trial, start the next check as soon as either of
two workers finishes. Use only completed transfers on that host and
uplink to order subsequent probes. Recheck the uplink before each new
address. A failed or stale result stops further admissions. Drain the
other worker and check the owner and routes even on error. Keep driver
access serialized. Each distinct verified peer has one
vote. Order the observations by the instant each response was verified,
including when driver cleanup finishes out of order. An older response
cannot replace newer evidence for the same peer. If the last two distinct
peers agree on a fallback, try it first
among the alternatives, even if an older method was faster or had more
wins. An ordinary win breaks that streak. Otherwise order alternatives
by wins, then by shortest successful transfer, keeping the initial order
on ties. The ordinary request always starts first. When at least two addresses agree on an alternative and
no other method has won, give the ordinary request the fastest observed
transfer time bounded to 125–650 ms before overlapping probes. Restore
650 ms on disagreement or an ordinary win. Keep all probes and verdicts
independent per address. Discard this history with the trial.

Stamp each response at completion. Driver teardown or waiting for the
other check must never renew a result. The oldest winning proof must
still be less than nine seconds old after the final selection check.
After waiting for idle peers and again immediately before route setup,
require the entire 26-second window to fit strictly within 36 seconds
of that proof. Preserve this condition for ordinary-only selections,
which need no driver lease. The independent DNS and route checks still
apply. An expired selection cannot authorize a shorter or renewed trial.

For the diagnostic paired Edge control, rank complete verified transfers
by measured transfer time within each site, preferring ordinary delivery
on a tie. A pending probe waiting for the shared driver can leave the queue
if its ordinary transfer succeeds. Once started it must finish cleanup.
Only `-BothSites -PinCurrentAnswer` may give the disposable Edge profile
two per-name addresses after checking each against its own current Windows
DNS set. Require both proofs. Preserve the unmodified default test and
record its result separately. No system or installed-profile setting.
Require per-address delivery for the selected pair. Two independent
profiles must each decode both galleries and together deliver at least
942,094 encrypted bytes per selected endpoint within the same window.

The [two-profile test](ROUTING_RESEARCH.md#x64-edge-readiness) observes
the desktop ready marker only after 3.2 seconds of packet processing and
a fresh route and cancellation check. Include this interval in the 26 s
window. Never delay traffic, shutdown or other modes. Keep both ordinary
DNS checks separate from the per-profile address control. The Windows
curl check requires two fresh full responses from each host using the
Wintun local address and matching SHA-256.

Treat an ordinary win as an explicit decision for exactly that name,
address, uplink and trial lifetime. Check again after opening the socket.
Use the same fresh relay framing as the verified probe without consulting
or updating another peer's host history. A missing decision cannot select
ordinary framing. Keep unmatched TLS on the original pass-through path.
For the paired curl control, also require the Wave JSON digest under both
compressed and identity delivery and six independent local connections.

### 2026-12-16 — Verify the Browser Preview executable itself

Use the [actual client](ROUTING_RESEARCH.md#x64-client-gallery) with the
exclusive `--check-discord-gallery` command. It opens a disposable
headless browser with the same process ownership checks and local
listener as the interactive preview. Never start Geph or change routing
from this command. Require the complete paired gallery and matching
system media counts before returning success. The caller must separately
check the system owner, routes, errors and cleanup. Embed only the
fixed JS proof, never the PowerShell runner. No test executable in
the bundle. Keep the internal system owner separate from public packages.

<a id="windows-browser-media-handoff"></a>
### 2026-12-15 — One framing decision for a browser and system relay

For the two exact local Discord media names, check the browser relay's
already connected HTTPS socket. Preserve the original TLS records on
the browser leg only if the local address is the preview address, the
observed public peer has a matching Windows source and non-loopback
host route, and the interface alias matches the generated adapter format.
Read the [alias by LUID](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-convertinterfaceluidtoalias).
The hint grants no authority to open, redirect or change a route. The
system relay must still verify the exact visible host, peer and policy.
A missing observation leaves the ordinary browser strategy in place.

Validate the first handshake and keep the same record accounting.
Never attribute system success or failure to a browser split mode.
Keep the opaque extension and independent browser TLS validation.
Never infer a hidden name from an address, change DNS or require a
second application for the native trial.

Only when the exact Discord asset connection passes the system handoff
checks, allow the browser relay the standard 12 seconds for the first
response. This includes time spent in the [renewal queue](ROUTING_RESEARCH.md#x64-client-session).
Keep the ordinary local first-byte limit at five seconds. Never extend
a partial-record deadline, a proof or the adapter window.

<a id="windows-adapter-pressure"></a>
### 2026-12-15 — Windows Wintun send capacity

On a full [send ring](ROUTING_RESEARCH.md#x64-tun-output), wait once per
existing batch before retrying only the unallocated packet. Stop on
cancellation or device failure. After the wait, count exhausted allocations
as drops and give later packets their normal turn. Track adapter waits
and losses separately from TCP admission and UDP socket counters. No
additional queue or change to packet contents, order, routes or uplink.

<a id="windows-udp-capacity"></a>
### 2026-12-14 — Windows UDP capacity and preconnect handoff

Leave inbound datagrams on the connected socket if its shared port
cannot queue a complete reply. Reserve one slot and enough contiguous
payload space for the largest accepted datagram. Resume after draining.
When Winsock returns [WSAEMSGSIZE](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-recv)
for an oversized reply, drop the datagram without forwarding a prefix.
Preserve the port on subsequent discovery retries as for any incoming
traffic. Rotate the leading pair after each complete pass. A partial pass resumes
at the first unvisited pair. Keep existing flow expiry, stale mapping
rejection, per-pair burst and total work limits. No extra queue or retry.

For a TLS ClientHello, [recheck the speculative connection](ROUTING_RESEARCH.md#x64-media-queues)
even if no usable SNI was found. Discard an empty closed socket before
the first write. Keep pending replies and the original destination if
no policy applies. This check cannot grant a new route.

<a id="windows-discord-fragmented-hello"></a>
### 2026-12-14 — Windows Discord media across TLS records

System Preview can recognize [one fragmented ClientHello](ROUTING_RESEARCH.md#x64-media-fragments)
only for the existing local Discord asset policy. Keep the two-second total
deadline, at most eight nonempty handshake records and 16 KiB of combined
payload. Require a complete message with one valid SNI. Other fragment
sequences get no routing hint and cannot newly authorize Geph. Forward
the original input, including any partial record on timeout. Keep the
existing public peer and DNS membership checks.

Both previews preserve a handshake header spread over records. Read
through the fourth header byte before forwarding whole records. Leave
following records to the ordinary relay. No new requests or TLS termination.

For Discord IP discovery, recheck for a queued datagram immediately after
opening a replacement socket. If data arrived during the open, retain
the old mapping and let the ordinary receive loop deliver the reply.

<a id="windows-media-engine"></a>
### 2026-12-14 — Windows x64, isolated Discord media engine

Separate the internal `media-engine` feature from the existing reference
lab and ordinary releases. Use only the official pinned WinDivert x64 DLL
and signed driver alongside Wintun. No reference executable, profiles,
synthetic packets, proxy or DNS edits. The driver owner exits on parent
death, pipe close or lease expiry. Qualify cleanup after normal and forced
parent exit in disposable Windows before running on a physical machine.
This does not cover simultaneous death of both owner and parent.

`--compare-discord-engine` owns its four connections to one public
sticker on a freshly resolved peer. Verify the local relay and the new
engine in both orders. Limit the active driver handle to the reserved
socket on the original uplink. The engine bounds each of two writes by the measured socket MSS and
1,460 bytes. It validates both TCP payloads
against the generated ClientHello and requires adjacent sequence numbers.
It returns those original segments in reverse order with completed checksums.
Close that handle before the HTTP request. A separate receive-only handle
counts inbound bytes, gaps and overlaps for comparison with Windows TCP
counters. Check for an exact selective acknowledgment passively, without
delaying delivery. These are bounded observations, not proof of network loss.

No URLs, account access, packet logs, retries, Geph or live adapter. Fail
the experiment on a missing delivery or cleanup error. Require both
engine responses to pass full HTTP 200, length and SHA-256 checks before
considering use in the system relay. Leave other connections unchanged.

### 2026-12-14 — Windows Discord asset retries

If two asset transfers passed 256 KiB and the preferred one fails,
the other can [regain preference](ROUTING_RESEARCH.md#x64-media-parallel-hint)
only after delivering another complete record. Use the existing one-ticket
window for parallel progress. No replacement of a newer hint, promotion of
a failed peer, change of strategy or extension of the original expiry.
If a new TCP open withdraws that exact preference before a relay starts,
allow [the same recovery on the current ticket](ROUTING_RESEARCH.md#x64-media-open-progress).
Count a withdrawal separately from a strategy switch.

For local `cdn.discordapp.com` and `media.discordapp.net` only, rotate
parallel selections when every address in the fresh answer has failed.
Keep actual failures in order. A fresh address or live download retains
priority. The rotation never starts another request.

In either preview a refused, reset or OS-timed-out TCP connect can
withdraw the exact live preference used to choose that address. Match
the host, peer and progress ID under the learning lock before expiry.
Keep the strategy and later progress intact. Losing a browser race or
reaching its shared deadline gives no such evidence. In System Preview,
allow up to two seconds for a higher-ranked alternative, then six on the original
address after a transient connect failure. A route check or bind error
stops that attempt. Never resend client data. See the [x64 results](ROUTING_RESEARCH.md#x64-media-browser).

On either local asset host, a confirmed upstream EOF before a requested
reply or inside a TLS record ends the relay after delivery and client
writer shutdown. A clean record boundary still allows a half-close.
In the system stack an exited worker whose reply and FIN have been
acknowledged uses the existing 30-second final flush allowance. A live
reader can still accept data. [Tests and limits](ROUTING_RESEARCH.md#x64-media-lifetime).

### 2026-12-14 — Windows Discord comparison in both orders

Use [`--compare-discord-media --both-orders`](ROUTING_RESEARCH.md#x64-both-orders)
to compare control, relay, relay and control in one process. Resolve the
public sticker host once and pin one validated CDN address and uplink for
all four sequential requests. Separate `--ab` and `--ba` invocations can
choose different addresses. Use fresh TCP and TLS sessions for each request
and check routes before and after each. A pass requires four complete
HTTP 200 responses of 471,047 bytes with the expected SHA-256.

### 2026-12-16 — Windows Discord gateway progress

After [run 71](ROUTING_RESEARCH.md#x64-discord-continuity), apply the
same five-second read window below to the exact local Discord host
`gateway.discord.gg` after 16 KiB of complete records. Do not classify
this origin as media or change its routes. Cold starts, login, updates
and silence between complete records retain their existing limits.

### 2026-12-14 — Windows Discord media read timeout

Both Windows previews use the [tested read timeout](ROUTING_RESEARCH.md#media-record-resume)
on the local paths for `cdn.discordapp.com` and `media.discordapp.net`.
Within the first 32 KiB of a reply, allow five seconds of silence inside
a partial record once the client has accepted at least 16 KiB of complete
TLS records. This count includes TLS overhead. Other early Discord reads
still get three seconds. Beyond 32 KiB the existing twelve seconds apply.
The timer starts on the next read after a successful write. It never runs
at a complete record boundary. A genuine stall in this narrow interval
can now take two seconds longer to report. No request is replayed.

### 2026-12-14 — Windows Discord media TCP opens

In System Preview, if the original IPv4 address ranks first for a local
`cdn.discordapp.com` or `media.discordapp.net` connection, allow one
other address on a refused, reset or OS-timed-out TCP open. Both must be
distinct public IPv4 endpoints on 443 in the same freshly checked answer.
Revalidate and bind the same uplink for each socket. Share the original
eight-second deadline. Never retry a setup error, an existing connection
or a transfer after any client bytes. Keep the existing two plus six
second path when another address ranks first.

The ordered A/B diagnostic must keep the original peer fixed. Record
these TCP errors and its own connect deadline as failed samples and
continue the pair. A route change, bind failure or endpoint mismatch
still invalidates the run. The separate lab path retains its own checks.

### 2026-12-14 — Windows system mode requires a native host match

Check both outputs of [IsWow64Process2](https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2).
The process value alone does not distinguish [x64 emulation on Windows ARM64](https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation)
from native x64. Require a matching native machine before driver checks,
trial or activation. Keep read-only package verification and the explicit
driver-free media commands available under x64 emulation. Label those
results as diagnostics only. Reject unknown hosts and failed queries.

### 2026-12-14 — Isolated Windows x64 sticker check

Keep the experimental `packet-check` feature out of ordinary previews.
Only the explicit `--check-discord-packets` mode can test one app-owned
connection to the fixed public sticker. No arbitrary URLs, traffic from
other apps, packet logging, TLS termination, request replay, Geph, UDP,
adapter creation or route changes. Require an elevated interactive test
and explicit owner approval for temporary driver use.

Use the two pinned input archives offline. Verify hashes and the driver's
signature before activation. Refuse an active reference service and any
existing WinDivert registration or device. Control only a service created
by this invocation through its original handle. The child belongs to a
private job from process creation. Check shutdown and baseline restoration
on the way out. Never stop the user's service from the diagnostic itself.
No redistribution of lab binaries as part of this decision.

The optional `--abc` and `--cba` orders on `--check-discord-packets`
add one control and one Slipstream request outside the driver lifetime.
Only the reference leg may start the driver, once per explicit invocation.
Ordinary `--compare-discord-media` retains the concurrent pair. Its
`--ab` and `--ba` orders run only the control and relay, sequentially.
An ordered series resolves once, pins the same validated peer and uplink,
uses new sessions, and checks routes before and after each request.
Treat a setup, endpoint or cleanup error as an invalid series. Report
transfer failures without passing an incomplete series.

### 2026-12-13 — Paired Windows media diagnostic

Only the explicit `--compare-discord-media` command starts two independent
Rustls requests for the fixed public sticker. Use one validated public CDN
IPv4 address and the same uplink for both. One app-owned control sends
unmodified TLS, the other uses the local relay. Both must verify the full
length and SHA-256. No listener, caller-supplied target, Geph, Wintun
activation, production fallback or persistent learning. Keep the existing
single-request gateway check and the desktop qualification separate.

<a id="windows-media-writes"></a>
### 2026-12-13 — Unacknowledged writes on Windows Discord media sockets

Only for local Discord routes to `cdn.discordapp.com` and
`media.discordapp.net`, request a four-second
[TCP_MAXRT](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-tcp-socket-options)
on the upstream TCP socket in both Windows previews. A provider that rejects
the option keeps its default. This bounds TCP retransmission after a write
loses acknowledgements. Leave healthy idle connections, the first-byte
timer and incomplete-record deadlines alone. Only the client can decide
whether to retry. Do not force a protocol or add keepalive traffic.
See the [Windows measurements](ROUTING_RESEARCH.md#windows-discord-reused-connections-2026-12-13).

### 2026-12-13 — Windows public media recovery

Keep the single-response Discord check and its exit status independent
from the opt-in `--save-discord-media` command. Only the latter owns
range requests. It uses the same local-only HTTPS gateway. No account,
application replay, listener, Geph or changes to network state.
Accept only public sticker and emoji IDs or built-in avatars on the exact
CDN host. For multiple responses require a consistent strong ETag,
If-Range, exact byte boundaries, type, length and total. Accept a full
200 only if the first request can hold the entire small image.
Use three concurrent reads at most, one retry per transient short read,
8 KiB ranges, a 2 MiB total limit and a 65-second network deadline.
Never use a saved image as evidence for desktop or direct download success.

### 2026-12-13 — Windows Preview 0.1.8, preconnections and parallel transfers

Only a nonempty server greeting takes precedence over a delayed client.
If the speculative TCP open fails or the server closes before any client
data, keep the same first-byte deadline. A later client request enters
normal classification with no stale socket. Never replay a client byte.

For a parsed TLS host, [recheck an idle speculative socket](ROUTING_RESEARCH.md#x64-media-late-close)
at handoff. A peer can close during hello assembly after the greeting
check has ended. Discard a closed or failed socket before any upstream
write. Keep a live socket and leave any pending reply untouched.

Tie each live Discord address preference to the transfer that provided it.
If another address fails, that preference may outlive its strategy ticket.
The owner's later failure can withdraw its own preference. Stale feedback
cannot displace newer progress, demote a peer or change strategy.

Only the explicit `--check-discord-media` command initiates the standalone
sticker check. Use one fixed public HTTPS GET through the local gateway
with normal certificate verification. Require the exact full file and
reject redirects or partial responses. No listener, Geph, Wintun activation,
account, driver installation or persistent learning. Keep normal preflight
offline with respect to the Discord CDN.

### 2026-12-13 — Windows Preview 0.1.7, Discord gateway and TLS feedback

For the first local mode (cap 5) only, apply the updater's 100 ms
first-header wait to the exact host `gateway.discord.gg` as well.
The [gateway comparison](ROUTING_RESEARCH.md#windows-discord-gateway-and-sticker-thumbnails-2026-12-13)
tested the server greeting without identifying a user. This does not
change the login host, voice hosts, UDP, Geph eligibility or DNS.
Do not force HTTP/1.1 in the browser or desktop client.

Separate a read failure on the uplink from backpressure writing to the
client. A client write timeout after a partial record cannot demote the
peer. Stop waiting for the first server byte when the socket returns
data. Only count bytes once the write completes. A client FIN only
ends the upload. A subsequent upstream read failure or EOF inside a
record still counts as a failure, even after 32 KiB.
Never use an incomplete record at close as evidence of progress.
Keep the existing silence budgets and the live 256 KiB signal. System
Preview reports aggregate termination counters without hosts or payloads.
No new route, active check or replay is authorized by these counters.

### 2026-12-13 — Windows Preview 0.1.6, delayed TLS and Discord media

Count the two-second ClientHello assembly window from the first byte on
system TCP 443. After two seconds of silence the original TCP connection
can open for a server greeting. Continue reading the client while it opens.
Keep the normal address if already connected locally. For a reviewed
geo-exit discard that socket and require the existing address check before
sending any client data. Never replay a request on another connection.

On the two local Discord asset hosts below, both Windows previews may
collect short writes once, immediately after ClientHello. Use the existing
buffer, stop gathering at 4096 bytes or six milliseconds, and forward
buffered bytes before EOF or an error. No delay on downloads or later
writes. No changes to UDP, DNS, external proxies or Geph eligibility.

### 2026-12-13 — Windows Preview 0.1.5, Discord media

In the Windows previews, only local Discord policy for `cdn.discordapp.com`
and `media.discordapp.net` adds the updater's 100 ms delay after the
first record header in all three split modes. This supersedes the
updater-only rule below. Keep the existing updater and login behavior.
No new active probe, proxy, DNS source, TLS termination or replay.
The media origins can return small complete files. Ignore a clean short
close at a record boundary for these two hosts. A real failure still
demotes the address. Keep the initial framing for one address change
even on zero received bytes, then allow the next mode.

<a id="windows-preview-udp-discovery"></a>
In System Preview, observe [IP discovery](https://docs.discord.com/developers/topics/voice-connections#ip-discovery)
on each connected UDP socket. Count requests, sends, matching replies,
replies accepted by the stack and successful socket replacements. Keep
only the latest request's four-byte SSRC and time for up to 30 seconds.
Print aggregate counters only. A matching wire format cannot identify
a process or confirm audio delivery.

Only a repeated, zero-padded discovery request with the same nonzero
SSRC on a previously silent mapping can trigger one fresh local port.
Require at least 750 ms since the last send and no other traffic or
pending reply. Check for other traffic across the entire pending
batch, including a different packet discarded due to queue capacity.
Preserve the existing mapping for mixed traffic. Use the same uplink,
address and port at the server.
Keep the original socket if allocation fails. Do not generate any
datagrams or resend application data. A received packet ends eligibility.

### 2026-12-13 — Windows Preview 0.1.3, first Discord connection

Both previews can check the public login page once per relay session.
Only the first eligible `discord.com:443` request with local Discord
policy and at least two validated public addresses qualifies. In System
Preview the original IPv4 destination must belong to the current answer.
Use the existing uplink binding. Never issue checks for other origins,
during startup, through Geph or with any client data.

Use independent TLS connections with certificate verification, a fixed
`GET /login`, no credentials and no redirects. Try up to five addresses
from the answer at 100 ms intervals within one 1.6 s budget. Concurrent
requests share that budget. Stop on the first HTTP 200 HTML response with
32 KiB of data after the headers. This only influences address ordering.
On timeout, error or cancellation keep the usual learning rules. Never
terminate the application's TLS or retry its request.

For the exact login origin, a [failed socket open](ROUTING_RESEARCH.md#x64-login-open)
can release only the address preference selected at the start of that
open. Count a completed refusal, reset or OS timeout. Ignore socket setup,
cancellation and the shared deadline. Keep the current TLS attempt and
retry budget, the one login sample per session and separate asset counters.

Discard a hint on newer evidence, expiry or removal from DNS. If a
Discord failure only changed the address ordering, one large transfer
from a different, non-demoted address on the immediately preceding attempt
can still inform the next connection. Ignore stale failures and never let
late progress override a newer good address or a change of mode.

### 2026-12-13 — Foreground Windows System Preview

The `system-preview` binary is a separate, optional user-initiated test
path. It runs in the foreground with elevation for `--trial 90`,
`--trial-discord-media` or `--start`. The no-argument command and `--check` only verify artifacts
and inspect the uplink. No activation by the service, at login, during
installation, or after a crash. Never open an existing adapter or remove
the shared driver. Require one native image of the right architecture,
the pinned Wintun archive, DLL, publisher and license, and a single owner.

The [Discord media trial](ROUTING_RESEARCH.md#x64-wintun-media) is opt-in.
Reserve two exclusive source ports and one otherwise idle CDN IPv4 address
reachable through the default uplink. Refuse an existing more specific
route, route drift or competing traffic to the address. Admit only those
two TCP connections. No other destinations, automatic retries of requests
or Geph. Limit the transfer window to 26 seconds. Report a pass only after
the adapter is gone, the route baseline matches and both bodies verify.

On an unambiguous IPv4 uplink install only temporary, disjoint public
prefixes. Keep existing more-specific routes, exclude nonpublic space and
leave proxy, resolver, VPN configuration and IPv6 alone. Bind local TCP
and UDP sockets to the original source and interface. Check the constrained
route and watch for routing changes. Close on drift. Remove owned rows by
identity, close the adapter and verify its disappearance and the baseline.
This preview supports outbound TCP and UDP only. It is not a full VPN.

For TLS on TCP 443, inspect only the first ClientHello, subject to the
[record bounds](#windows-discord-fragmented-hello). No certificates,
TLS termination, decrypted traffic, account material, or application replay.
Unknown or opaque traffic keeps the numeric destination. Only consider
alternative Discord addresses when a fresh public answer contains that
destination. For protected local services always exclude Geph. UDP keeps
its original peer including port 443. A separately enabled, verified
loopback Geph may serve a reviewed GeoExit host on TCP 443 only with a
matching address. Unlike CONNECT, a system socket already has an IP.
Do not treat this mode as DNS privacy or as a kill switch.

For both previews, spread concurrent cold Discord connections over current
validated candidates. If a download stalls inside a TLS record in the first
32 KiB of a Discord session, stop waiting after three seconds of silence,
subject to the [December 14 media exception](#2026-12-14--windows-discord-media-read-timeout).
This shorter deadline never applies at a complete record boundary.
Retain the normal timeout for large transfers and other services.
Only on `updates.discord.com` in the initial Discord mode, write the
first record header separately and wait 100 ms before the rest. The
comparison for this origin did not generalize to the web login page.
Keep the application's handshake bytes and never replay a request.

### 2026-12-13 — Windows Browser Preview 0.1.1

This changes admission and resolution **only for the optional browser
preview**. Use the same first-match domain policy and service groups
as the rest of Slipstream. The Windows preview has a user-space transport
for protected local routes. It can split the first handshake record while
preserving all handshake bytes ([RFC 8446 §5.1](https://www.rfc-editor.org/rfc/rfc8446#section-5.1)).
It cannot inject the fake packets used by the macOS transport. The preview
maps `LocalBypass/FakeOnly` to local split modes only. No ordinary direct
fallback for those routes. This is a separate preview capability, with no
change to production FakeOnly policy or Windows service admission.

Discord and YouTube control hosts start with a split. Googlevideo starts
plain and may use a local split for up to a minute after failure. The
protected service group always excludes Geph, regardless of route class.
Other direct-first and unknown hosts may change local framing, never their
route class. Direct passthrough stays plain. Local failure affects only the
next CONNECT to that exact host. No midstream switch or replay. Record
framing, early closure and timeouts are transport signals. They do not prove
page or video completion. Retain up to 256 hosts for five minutes in memory,
with generation checks against stale feedback. Discard state on exit.

The initial split is five bytes on Discord and 64 on YouTube. Expect
the first downstream byte within five seconds for local control routes.
Allow 12 seconds of silence inside a TLS record and five minutes at a
record boundary. Prefer a peer that has delivered at least 256 KiB in
one tunnel and move recent failed peers to the back of a new DNS answer.
Only reorder candidates after validating the full answer. Never add a
cached address to it. On the first substantial local control reply that
stalls, try another peer with the same framing before changing both.

Windows 11 returned a name error for the YouTube homepage while its
configured DNS server returned public addresses over TCP. If normal system
resolution returns no addresses for a protected host, allow one Windows
DNS Client IPv4 query over TCP for the same absolute name, within the
original six-second budget. Never combine both answer sets or replace
a result containing unsafe addresses. Keep the system server selection.
No new resolver, DoH, hosts file edits, or changes to adapter settings.

Only reviewed `GeoExit/Geph` destinations can use the opt-in loopback SOCKS5
client. Verify the selected image path, live process and listener, then check
the connected server socket before sending a hostname. No local DNS or
direct retry for these destinations. An explicitly supplied config starts
a private child in a [Windows job](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
that closes with the session. A separately launched client stays external.
The installer does not install or activate Geph, copy an account, change
system networking, or grant production service approval.

### 2026-12-13 — Windows Browser Preview 0.1.0 (admission superseded by 0.1.1)

The optional `browser-preview` binary serves one explicitly launched Edge
or Chrome profile. A random loopback port and per-session dashboard path
expire with the browser. The listener checks the local TCP owner and
browser process ancestry before serving a request. Aggregate session
counters stay in memory. The browser handles TLS and certificates.

CONNECT provides a hostname, without original packet destination evidence.
Keep this path separate from transparent packet admission and the no-network
SCM host. Use the bundled core classifier and address planner. Only public
HTTPS names on direct, direct-first or unknown routes are eligible for a
direct attempt. Reject protected local groups and geo-exit routes before
resolution. Resolve once using the system resolver, reject mixed public
and nonpublic answers and dial only the checked numeric results. Race up to
three attempts per request with a 200 ms stagger and an eight-second budget.
Never replay a tunnel after acknowledging CONNECT. No changes to host network
configuration, production routing gates or existing browser profiles.

### 2026-12-03 — protected release-readiness runs

The owner reserved positions four and five for the Safari investigation and
its fix in .37, then authorized one additional release-readiness run at
position six for the signed .38 candidate. Only the release-readiness workflow
can use these positions. The diagnostic workflow has three positions, and
both workflows count the full dispatch history. The ordinary combined limit
of three resumes on December 4 UTC.

### 2026-12-01: wait for one GitHub quota reset on the same macOS runner

The public `.35 → .36` test uses the same macOS runner for release discovery
and the update. Before launching .35 it makes one anonymous feed request. If
GitHub returns 403 or 429 with zero quota, the runner may wait once until one
second past reset or until Retry-After, whichever is later. GitHub applies
the hourly anonymous quota to the originating IP.
[GitHub REST rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)

The observer requires complete, unique quota headers and a fresh server Date.
It accepts canonical unsigned decimal Retry-After values and IMF-fixdate dates.
Invalid headers, clock discontinuities, excessive oversleep and a second refusal
end the attempt. Each probe has a 10-second deadline. An owned POSIX interval
timer interrupts blocked reads. An unavailable or already occupied timer
prevents admission.

The `one_hour_reset_v1` policy permits a wait of up to 3,605 seconds, with
3,650 seconds for the feed check and 3,655 seconds for its subprocess. The
native transaction keeps its own time budget. The offline checker validates
the recorded policy, samples, order and observed times. A positive final
response permits the real app test to start. Only the app can demonstrate
discovery, Cancel, installation and rollback.

Runs 44711034559 and 46678220790 stopped before starting .35. The second
runner had 755 seconds until reset, beyond the previous 60-second policy.
Keep both original reports. A new attempt requires the reviewed observer
and matching checker and source pins.

### 2026-11-10: repair bundled SQLite without opening the native SQLite lane

Geph 0.4.3-r5 keeps the existing SQLx0.8.6 runtime and adds one exact local
manifest derivative of sqlx-sqlite0.8.6. All51 Rust files and both original
MIT/Apache license notices must match its canonical crates.io archive. The only
manifest changes select registry libsqlite3-sys=0.39.1, explicitly enable
column_metadata, and disable publication. SQLite3.54.1 contains the fix for
CVE-2026-119375. No assumption about an attacker being unable to modify the
private DB/WAL substitutes for that code fix. No advisory exception is added.

The source and SPDX contracts accept either the unchanged historical three-package
closure or exactly those three plus this driver. The official wrapper remains a
registry component subject to the complete audit. Source review binds the third
ancestor, exact source/lock/files, actual fix/positive-control evidence and its
existing December10 expiry. The native SQLite lane remains disabled; the October31
separation decision continues to apply. No old PR384 implementation is imported.

New source-owned reviews use schema2 with explicit ancestor query, raw-response
and receipt references. Admission checks the official endpoint/status, exact
query coordinates, response size/hash/path, optional retained request bytes and
lossless advisory ID/alias equality with the ancestor projection. Missing,
malformed, errored or paginated evidence fails closed. Nonempty results require
the existing explicit inherited finding dispositions; they are not discarded.
Schema1 survives only for the exact published r4 policy/review binding and its
original November7 expiry, so it cannot be used to downgrade fresh admission.

The PR-only bootstrap admits only the complete pinned source/tooling/review delta.
It still runs product checks and both dependency audits. Main must build and attest
the new immutable Geph revision before ordinary app packaging and qualification.
The same producer test build retains thirty cases and adds three exact-engine,
cache/WAL, transaction and error-recovery cases. Historical r4 verification remains
valid for its recorded evaluation date. No route, system DNS/proxy/PF, external
Geph, app update transaction or workstation state changes are authorized by this
source repair alone.

### 2026-11-06: owner-authorized renewal of the account-backed CI budget

The owner explicitly requested a forced budget renewal after today's three
account-backed runs. For UTC 2026-11-06 only, the shared limit is six dispatches:
the usual three plus three additional slots. Existing run history and positions
are retained. The exception expired at 2026-11-07T00:00:00Z. It superseded the
three-position limit in the August 24 contract only for its authorized date.

Both exact workflows still share one ordered inventory. Reruns, incomplete API
evidence, non-main execution and an exceeded effective daily limit still refuse
before account-secret access. This changes our CI allowance, not any upstream
Geph quota. It does not authorize blind retries, weaker browser acceptance or
workstation changes. Use the newly instrumented candidate for one diagnostic
readiness attempt, then base further work on its actual evidence.

### 2026-11-06: preserve verified ownership through Geph liveness hysteresis

A negative control-RPC liveness sample is not loss of process ownership. If the
same owned listener PID and exact command are verified before and after that
sample, keep ownership for the previously selected port while the existing
three-miss reducer decides readiness. A cold-start miss does not create a
selected port or ready backend. Loss or replacement of the sampled owner during
the RPC invalidates its result, including a positive liveness result; an owned
successor cannot inherit that sample's proof.

The handler still requires route intent, readiness, cooldown/circuit admission
and the existing first-payload proof. This change adds no dial, retry, restart,
foreground wait or fallback to another exit. Explicit external-port behavior,
Discord/YouTube local routing and user-owned network settings remain unchanged.

### 2026-11-05: retire a proven dead PF receipt only after installed writers stop

Local source change, pending review and disposable qualification. The installed
stop/update cleanup path may retire its persisted PF token after `pfctl -X`
fails only when the owned job is absent and disabled, the owned process census
and listener set are empty, and a successful `pfctl -s References` explicitly
reports no starter references. The exact receipt must still match the failed
release token before removal. This is a narrow exception to retaining every
failed-release receipt: the reference is proven absent, even if PF remains
enabled. The global enabled state and external rules are never changed.

Missing, failed, malformed or nonempty reference observations, unfamiliar
diagnostics, a changed token value, or uncertain quiescence preserve
the receipt and report incomplete cleanup. Active-daemon acquisition/teardown
continues to use its existing rules. Retirement explicitly requires the installer
lock context; unlocked foreground cleanup cannot use it. The lock and drained daemon
exclude a concurrent owned acquisition in this cleanup path. No workstation
reinstall or new update is authorized merely by this source change.

Both disposable installed-lifecycle lanes exercise a synthetic dead receipt
through the normal source/frozen `--stop` command. The kernel must first reject
that reference; successful cleanup must preserve the complete global PF snapshot.
The fixture requires an absent owned job and an empty reference list, acquires no
reference and never globally enables/disables PF. Its native result is required
in addition to effect-free refusal and race tests.

### 2026-11-01: reject incomplete DNS input and finish accepted IPC cleanup

An app-owned DoH response must satisfy its HTTP framing before its DNS answer
can be accepted. A sized `HTTPResponse.read` can return an early EOF without
raising `IncompleteRead`; a remaining declared Content-Length therefore rejects
the response. DNS replies with the TC bit set are also rejected before parsing
answer records. Complete length-delimited, chunked and EOF-delimited bodies keep
the existing size bound, verified TLS, provider fallback and cache policies.
This adds no resolver setting or routing-policy change.

The semantic IPC handler owns its accepted writer from frame reading through
dispatch, encoding and writing. Every exit closes that writer and bounds
`wait_closed` by the existing two-second write timeout. Cancellation propagates;
existing framed error responses and dispatch behavior remain unchanged. These
are separate stage budgets, not a new whole-request deadline. Writer cleanup
does not revoke an already dispatched thread effect or establish a new listener
generation boundary.

The lazy browser worker publishes and starts its thread under the same lifecycle
lock. It rechecks shutdown after acquiring that lock, so close cannot observe an
unstarted published thread or admit a notification after shutdown. Start failure
clears that exact thread reference before releasing the lock. The worker's stop
checks and bounded join remain in place; no browser or route is selected by this
lifecycle rule.

### 2026-11-01: recovery work owns its lifetime and result

A shared DoH or app-owned DNS lookup belongs to its executor completion, not the
first client waiting for it. Cancelling any caller must leave the one inflight
lookup and other callers intact. Completion removes only its own inflight entry;
a worker failure is observed even when every caller has left. Existing resolver
queries, cache bounds/TTLs and `None` versus `[]` meanings remain unchanged.

Owned-Geph replay recovery follows the same lifetime rule. Its shared future is
the executor's actual queued/running job; no client owns publication of the
result. Each caller has an independent shielded wait and the existing timeout,
including queue time. Cancellation or timeout cannot cancel the shared job or
admit a second one before it finishes. Expected recovery failures return false;
unexpected exceptions reach remaining waiters and are observed even after all
waiters leave. This does not interrupt blocking native operations, change restart
admission or extend the existing shutdown guarantees.

Once an owned-Geph restart reserves the idle-backend drain, its executor releases
that reservation in one `finally` on every unsuccessful return or exception.
Only a normal `restarted` return transfers the still-held drain to the caller
for successor payload qualification. The explicit `active_sessions` injection
does not own a drain and cannot release somebody else's reservation. Ownership
validation, existing statuses, timeout diagnostics and exception propagation
remain unchanged; failure cleanup does not bypass restart admission.

Runtime circuit admission creates a once-only permit for the admitting task and
registry generation. A late result from an older phase, expired/evicted key or
cleared registry cannot finish another probe. Task completion abandons unfinished
permits neutrally: no success, failure, backoff or new route is inferred. Closed
health evidence without admission remains supported, but it cannot complete an
owned HalfOpen probe. Repeated completion in the same task is not independent
evidence. A separately authorized Geph replay captures its own Closed-generation
observation before dialing. Its successful payload may clear that same Closed
failure counter, but cannot complete a newer probe; an inert observation does
not prevent the already authorized replay. Generation storage stays bounded with
circuit storage, and completed task entries retain neither registry nor token.

An owned browser-probe listener has its own revocable runtime authority. Closing
it prevents new queued work, closes accepted writers and drains both client tasks
and already admitted callbacks before allowing a replacement listener. Effects
run outside the short authority lock; the event loop waits asynchronously. A
bounded drain timeout is a failed close, retains the old supervisor handle and
cannot authorize a successor generation. Concurrent/cancelled callers share the
close operation; retry must handle prior failure or cancellation explicitly.
Socket removal still requires the original device/inode identity.

The pure route-circuit v1 reducer and shared Rust contract stay unchanged. These
are ownership boundaries around existing runtime attempts, not new recovery
routes; external Geph and protected Discord/YouTube policy remain unaffected.

### 2026-11-01: pinned Telegram source with retained transport ownership

The bundled Telegram transport advances from tg-ws-proxy 1.8.1 to the reviewed
1.11.2 source commit `307a384ab7f522e34bb1a045884d0bd90f40bee5`. The 1.11.3
release notes recommend this base pending TLS compatibility repair; an
unreleased upstream snapshot is not substituted for a qualified release.
`SOURCE.json` records original upstream input hashes, while the enclosing
Slipstream commit and `LOCAL_CHANGES.md` identify the patched implementation.

Local ownership of setup, refill, rotation, accepted clients and shutdown is
retained. An empty CF worker pool schedules the same coalesced refill as a hit;
cancellation reclaims completed but unclaimed sockets. HTTP/2 remains upstream's
CF media fallback, not a new route through Geph. Ordinary TLS verifies the chain
and hostname; explicit fronting retains upstream's chain-only hostname policy.
No system DNS, proxy, PAC or VPN setting changes are part of this update.

### 2026-11-01: no circuit admission or outcome without a backend attempt

Initial Geph unreadiness and a refused session reservation during drain must not
call the route circuit's admission or result functions. They are availability
gates, not completed backend attempts. In particular, an expired Open circuit
must keep its probe available for a real request after readiness returns; a
no-dial request must neither acquire that permit nor reopen the circuit.

The handler keeps the order session reservation, circuit admission, then backend
helper, and releases the reservation in `finally`. Actual unsuccessful attempts
still record failure and retain their existing backoff. This does not change
route classification, the one-second circuit interval, or cancellation recovery.

### 2026-10-31: route admission refusal is not a Geph transport failure

The shared Geph suspension after a request is gated by a completed unsuccessful
backend helper attempt. A circuit rejecting one service group must not mark the
whole Geph backend down or start its30-second cooldown. Other groups may continue
using the healthy backend. Initial not-readiness still prevents dispatch, but a
request that did not run the helper must not add a new transport-failure cooldown
that outlives the monitor's recovery. Genuine SOCKS/first-payload failures retain
the existing backoff and cleanup, including the separate early external-Geph
failure path.
A helper can fail because its port disappeared before connecting; this rule does
not assert that every failed attempt sent bytes on the wire.

### 2026-10-31: rejected requests do not renew circuit inactivity

The bounded route-circuit registry updates its idle TTL and LRU activity only
for admitted requests (`Allow`) and recorded outcomes (`Record`). Rejected
requests and ignored stale completions still advance the registry's monotonic
clock, but do not renew an existing entry. An abandoned half-open probe therefore
expires under the existing five-minute idle TTL even when clients keep retrying.
This rule is identical in the Python runtime and shared Rust implementation.

Expiry removes this circuit's suppression for the selected backend; normal
backend-readiness gates still apply. It does not change route classification,
grant Geph to Discord/YouTube, or replay committed traffic. This restores bounded eventual recovery; immediate permit release on
cancellation and generation-bound late completions remain separate work.

### 2026-10-31: separate RSA client replacement

Continue the existing RSA-only candidate independently of native SQLite research.
The exact Geph 0.4.3-r4 source preserves all thirteen r3 session/cache edits and
adds the reviewed client-only Mizaru, broker protocol and AWS-LC adapter packages.
Keep the candidate's separately tested Free/Plus cache invalidation repair explicit.
Preserve the current rustls, webpki, trust-root and ctutils fixes when reconciling
its older lock. Do not import PR384 wholesale or activate its native SQLite lane.

Remove the two rsa 0.8.2 exceptions only together with the dependency's removal.
A new exact source-owned review covers the three embedded packages; it does not
clear registry dependencies, native AWS-LC, a compiled binary or installed behavior.
Retained fixture results remain historical. Portable projections of older evidence
must identify the original hash and transformation. Source and lock identities,
package/file closure, fresh ancestor queries and review expiry remain mandatory.

Historical artifact verification uses its recorded evaluation date. Publication
admission separately rechecks every used allowance/review against the current UTC
date. Neither an old passing audit nor an immutable archive renews admission.
Source bootstrap remains PR-only, bound to the reviewed file changes; both fresh
dependency audits and product checks run. Main must build and attest the immutable
Geph revision and pass all app/package/readiness gates before an app is published.

The producer also executes eleven retained RSA/auth composition fixtures against
an exact current-source copy, alongside the nineteen existing session/cache tests.
Only test-only wrappers and the broker mock hook are inserted into that copy.
The legacy signing oracle has its own frozen test lock and deliberately public
synthetic keys; it is never linked or shipped and does not restore an RSA allowance
to the production policy. All runtime fixtures retain the existing network/private
file sandbox and owned-process cleanup. Native execution must be fresh in CI;
static preparation and retained logs are not a substitute.

### 2026-10-30: retire bundled Xbox DNS and its cached routing authority

At the user's request, Slipstream no longer bundles or contacts `xbox-dns.ru`.
The exact-host fallback is now `app_dns`: binary RFC 8484 POST requests to
Cloudflare (`1.1.1.1`, verified TLS/SNI `cloudflare-dns.com`) and then Google
(`8.8.8.8`, verified TLS/SNI `dns.google`). These fixed addresses bootstrap the
resolver connection; they are not country or site allowlists. The adapter keeps
its bounded response/cache, two-endpoint fallback and per-provider socket timeout.
This migration adds neither a new whole-lookup deadline nor a transport layer.

The existing system → app-owned DNS → distinct local-strategy evidence sequence
is unchanged. Public DNS supplies addresses for local attempts, not a geo exit.
The retired provider's system addresses remain visible as read-only generic
configuration and cannot enable Smart DNS, even with stale canary timestamps.
Existing external DNS/proxy/PAC/VPN settings and the original system-selected
connection address remain untouched. An unobserved system lookup (`None`) still
has no failure authority; a completed empty result (`[]`) remains distinct.

Persisted automatic Geph authorizations now require the exact version 2 envelope
`{"__v__": 2, "routes": {...}}`. Bare legacy routes and other versions no longer
restore cached authority; routes must pass the current exact-host authorization
rules again. In staged zero/partial-payload recovery, `app_dns` is mandatory and
an old `xbox_dns` observation cannot satisfy it. Existing independent semantic
and response-framing admission paths are unchanged; they do not acquire an extra
DNS-stage requirement. Only the old authorization cache is invalidated; learned
local strategy winners are preserved. Protected Discord/YouTube/googlevideo,
static/direct policy, owned-Geph verification, network-wide noise guards and
first-payload/no-replay rules remain unchanged.

This supersedes the provider-specific Xbox DNS parts of earlier recovery/Smart
DNS decisions, not their local-first or ownership invariants. Endpoint identity
and API choices are documented in ROUTING_RESEARCH.md; mocked contract tests do
not claim live resolver reachability or workstation qualification.

### 2026-11-06: commit payload recovery before reopening owned Geph admission

A successful owned first-flight recovery must clear the backend hold before it
releases the restart drain. The existing payload probe and final owned-PID check
authorize this transition; listener liveness alone does not. The existing
background payload-canary batch may also clear the hold after verifying the same
owned PID before and after its probes. No additional network probe, navigation
retry, restart or foreground wait is introduced.

Every backend suspension advances an in-memory generation, even when its reason
and deadline are unchanged. Recovery and background canaries capture that
generation before probing. Their result cannot clear a later hold; a stale
canary failure cannot recommend restarting a replacement backend. Hold expiry,
suspension and these result commits use the same short lock. Shutdown, identity
drift or missing payload preserve the hold. This refines recovery admission;
the existing local-bypass, owned-route intent and committed-stream rules remain.

The same generation binding applies to regional-denial and incomplete-response
confirmation, stable exact-host learning, and all preflight proofs (TLS, browser
and bootstrap asset). Capture it before the corresponding payload probe or batch,
including after an owned restart. A positive result from a prior generation may
neither clear the current hold nor persist new route authorization. Validation,
hold clearing and in-memory learning are one short critical section; persistence
runs after releasing the hold lock. A failure arriving during persistence must
retain its newer hold. No payload-based hold clear accepts an unbound generation.


### 2026-10-25: preserve an opted-in owned Geph route during an outage

For a captured TLS connection classified as geo exit, a saved enabled preference
for Slipstream's owned Geph remains route-selection intent while its listener,
monitor, circuit, restart drain or first-payload check is unavailable. After the
existing proven Smart DNS candidate, an unavailable opted-in owned route closes
the new connection without sending its ClientHello through the system route.
Availability is not an implicit opt-out. Existing bounded/coalesced recovery may
retry an uncommitted first flight once through a payload-qualified successor;
a committed stream is never replayed. Held requests do not add another restart,
wait or extend an active backend cooldown. Local bypass stays armed.

The daemon reads the existing owner-private `geph.json` string preference from
the console user's app configuration, with regular-file, owner, mode and size
checks. It does not read the keychain or test an account. Missing configuration
or an explicit disabled preference releases the choice; an invalid/unreadable
sample retains only the last confirmed choice for the same console user.
Transient loss of console identity also cannot revoke that choice. Another
console user does not inherit it. No opt-in is guessed on a fresh unknown read.
A global disabled Geph setting or explicit external-port configuration keeps
the previous optional system fallback. Transport health never becomes ownership
authority when the owned listener's identity has been lost.

This supersedes only the **2026-07-19 optional geo-backend** decision's system
fallback during an opted-in owned outage (including the next client retry),
and the **2026-08-10 geo-exit first-payload** row's statement permitting direct
replay after owned first-payload failure. The latter statement was already
stale relative to the pre-change first-payload recovery implementation. Their
local-engine independence, external ownership and first-payload bounds remain.
Proven user-managed Smart DNS, disabled/unconfigured Geph and external Geph
retain their existing behavior. Discord/YouTube never select Geph; no DNS,
proxy, PAC, PF-owner or QUIC policy changes.

This is a scoped routing-continuity rule, not a device-wide VPN kill switch or
a promise to prevent every HTTP 403. It applies to new captured geo-exit TLS
connections with a classifiable host. It cannot guarantee a service accepts a
Geph exit IP, recover an already committed stream, or establish the cause of
the reported October 24 Codex Ray. Native/account-backed qualification remains
separate from deterministic handler evidence.

### 2026-10-23: ordinary Quit stops owned services and preserves configuration

`Stop Slipstream and Quit` is the ordinary Quit action. Persist an owner-private
`stopping` intent before requesting administrator authorization. Under the
existing installer lock, disable the exact root job, clear only the private PF
anchor, drain and stop owned runtime processes, and confirm job/listener/process
absence. Keep the installed runtime, learning, settings and credentials. Only
then stop the owned Geph LaunchAgent and confirm its process census is clear.
An unreadable or ambiguous observation is a failure, never proof of absence.
An orphaned client may not have opened its listener yet: stop permission comes
from a private ownership record and fresh exact PID/UID/executable/config
identity before each signal, not from a mandatory open port. Foreign processes
and unknown identity never authorize a signal.
Refresh an existing enabled app-owned login registration with `--autostart` and
verify it before persisting `stopped` and exiting. A disabled login preference
remains disabled; the separate menu-only exit explicitly keeps routing running.

A service-action lease excludes watchdog, update, repair and Geph mutations
through the administrator prompt and completion. Do not reinterpret updater
handoff exits as Quit. A cancelled, failed or uncertain operation leaves the
menu open with the phase error and retains the pending intent. On reopening an
interrupted operation, finish stopping; never silently restart half the stack.
A normal user opening after a confirmed stop resumes saved configuration:
install/start root, observe matching progressing fresh status, start configured
owned Geph, confirm readiness, then clear intent. A confirmed dormant daemon
under an external VPN is valid settled service state, without claiming active
interception. The retained install receipt binds runtime identity; its active or
dormant health snapshot must not freeze the later live state. Resume uses a new
root-published health sample with observed PF state, alongside progressing
heartbeat and the same attested, owned PID. A heartbeat that only republishes
cached health is insufficient. Missing or inconsistent PF evidence cannot prove
readiness. Login launch with `--autostart` keeps a stopped installation stopped.
External Geph and user-managed network configuration remain outside this action.

### 2026-10-23: Geph disable intent precedes observed shutdown

An unsuccessful launchd query is unknown, not proof that Slipstream's Geph job
is absent. Confirm the exact user job after stop requests, preserve ownership
on unreadable process state or a surviving owned process, and report failures
to the user. Persist and read back the disabled preference before attempting
owned cleanup. If that save fails, do not begin cleanup. The checkbox reflects
this saved intent; it is not proof of process absence. Cleanup failure keeps
the disabled intent and reports that the client may still be running. Existing
startup reconciliation retries owned cleanup when that preference is disabled,
so a crash during stop cannot restore the previous enabled intent. Stop requests
target only Slipstream's label, never a job selected by an unchecked plist.

Malformed legacy ownership records must not permanently block startup or
cleanup. Preserve their exact bytes in a private quarantine only after two
observations of the absent exact job, separated by a successful full process
census for the current user. The census must cover both the old app-bundle
client using the private config and the current private runtime/launcher.
Require the same regular, user-owned record before and after moving it; read
errors, symlinks, changed files, live candidates and unknown process state
cannot authorize recovery. Never infer a PID to signal from malformed data.
Bounded process-stop waits include an observation after the final delay.

The persisted preference and process stop are separate steps. Interruption
after the preference save does not prove completed cleanup; report a completed
stop only after the exact job and owned processes are confirmed absent. Keep
the shared service-action lease across preference changes and cleanup so a
concurrent enable or exit-setting action cannot overwrite the user's choice.

The existing menu-only exit remains non-disruptive, but its label must say that
routing continues. It is not a full stop, and the process list after that action
alone does not prove a leak. The full Stop-and-Quit action above retains
the existing order: quiesce private interception and drain the owned daemon
before stopping its Geph backend, preserve settings, and leave external Geph
and network configuration untouched.

### 2026-10-20: deliver the updater startup repair through a fixed origin

The ordinary public `.29 -> .30` attempt authorized successfully but aborted
before replacement because the validated worker appeared after the old
ten-second startup wait. PR409 and PR410 repair extraction permissions and that
startup lease. Both must be in the originating app and daemon.

Reuse the normally built, signed exact-main candidate at
`5385b89add415c531276ba43f5c06c50293ffb17` as a private fixed `.30` bridge after
candidate authentication and installed-runtime verification. Its source and
payload identity differ from public `.30`; retain that distinction in receipts.
Never replace, relabel or republish the existing public `.30` assets.

Build an ordinary `.31` successor and qualify the exact fixed `.30 -> .31`
pair with both native root cases, then both packaged app cases. Publish `.31`
only after its existing exact-candidate CI, dependency audit, protected
readiness and publisher checks pass. The local tray/admin update from the
private bridge is an installed product check; it does not establish an update
between two publicly released builds. Public-pair update/forced rollback
remains unverified until a later released pair passes. Reuse unchanged passing
checks, but do not transfer pair-specific or exact-candidate evidence.

### 2026-10-20: validated updater startup uses the original lease

Preparation, sealing and worker startup share the immutable operation deadline.
Do not add a shorter independent startup timer: the worker publishes its PID
only after verifying sealed runtime and application files. Bound the remaining
wait by both the original wall deadline and a monotonic deadline anchored before
sealing. Persist the root-generated monotonic deadline and kernel boot-session
identity in the private manifest-bound journal, and carry that same bound across
sealing, worker validation, retries and decisions. A backward clock change must
not renew it. Reject publication or first activation mutation after expiry.
A missing/invalid lease or different boot session selects abort for an undecided
operation; durable committed or aborted decisions still finish, including legacy
journals with their original manifest hash. Reject a nonterminal worker first
observed at expiry. Keep all file/signature validation and existing
uncertain-authorization cancellation behavior; a longer valid startup is not
permission to publish readiness early or extend the transaction. The fix must
be present in the originating daemon that supplies the sealed worker.
The disposable packaged trigger uses the same original deadline, with a separate
bounded grace only to terminate/reap its child after an uncertain outcome.

### 2026-10-20: measure steady idle after startup work

The disposable pending-navigation lifecycle check uses existing StatusV2 health
snapshots to wait for completed startup canaries before its one CPU observation.
The first `active` publication and broker socket can precede the network
monitor's Scapy initialization and canaries/DNS diagnostics. Heartbeat freshness
alone is insufficient: `health_updated_at` governs health age, and cached
`next_due_in` must be reduced by that age before reserving the observation window.
Keep the original three-second observation and one-second total CPU ceiling;
never repeat CPU samples until one passes or scale the ceiling after a delayed
sample. Bound waiting for that first batch to 120 seconds; a timeout proves missing
readiness, not high idle CPU. This milestone does not assert that every unrelated
background task has finished. Preserve exact daemon identity and worker
invisibility, reject CPU counter resets, and retain actual elapsed and CPU
values on success and failure. This changes measurement, not production routing
or readiness. A startup overlap is established by source; the existing failed
sample does not identify which startup operation consumed its CPU time.

### 2026-10-20: app lifetime after updater cleanup

The shared updater launch command starts both the successor and restored OLD
app in a new process group. Keep normal launchd cleanup for the watchdog;
do not set `AbandonProcessGroup` for the whole job. Apple documents that
[launchd terminates remaining members of a finished job's process group](https://github.com/apple-oss-distributions/launchd/blob/main/man/launchd.plist.5).
The tray must survive that cleanup, while rollback still controls the exact
successor PID and birth identity. Real subprocess tests must verify the child
group, and packaged commit/rollback must independently prove a surviving app.
A successful spawn or ACK before watchdog exit is insufficient. The updater
is sealed from OLD, so this repair requires a corrected originating candidate.

### 2026-10-20: observer repair with unchanged packaged candidates

The packaged app observer may run from an audited main descendant of candidate
NEW when `verify_packaged_observer_source.py` proves a clean exact workflow
checkout and restricts the complete diff to its explicit observer, driver,
focused-test, app-workflow and documentation paths. Deletions, renames, mode
changes and changes to product code, dependencies, build inputs, candidate
authentication, materialization or the OLD trigger builder are refused.
The allowlisted driver and app workflow also contain candidate handling, so
their changed Git blobs must match explicit SHA256 pins for the reviewed wiring.
Any future edit to those files requires review of a pin update; the allowance
does not permit arbitrary changes to authentication, installation or cleanup.
This guards against accidental reuse, not malicious changes to reviewed main.
Missing ancestry in the bounded checkout is a failure. Verify before dependencies or
candidate handling, then again immediately before installation; retain harness
SHA, tree, run/attempt and diff separately from the signed candidate source.
The successful root prerequisite must still match exact candidate NEW and both
complete immutable candidate identities. An observer repair does not authorize
relabeling candidates or transferring root evidence to another payload.

Production removes the watchdog LaunchAgent plist and transaction files before
best-effort self-bootout. Terminal observation may therefore accept either
proven job absence or the exact previously observed watchdog's loaded but
successfully exited job. Require its PID gone, captured `SuccessfulExit=false`
policy, exact program/arguments, no launchd PID, zero active count/exit code,
completed runs, absent transaction files and the existing private transaction
lock available. Root terminal and real successor ACK/restored OLD proofs remain
separate requirements. Preflight still requires no preexisting watchdog.
Retain decisive completion diagnostics; an observation timeout alone does not
establish a product cleanup failure.

A watchdog identity refusal retains bounded diagnostics from the same process
and launchd samples that caused it. Command classes and nullable launchd identity
matches must not retain raw arguments, paths or transaction values, trigger extra
native queries, or change the original short-circuit identity/hash check. Missing
or ambiguous diagnostic fields mean unknown, never ownership. Diagnostic parsing
or storage failure must preserve the original refusal. A command mismatch alone
does not establish a transient launchd process or justify accepting it.

### 2026-10-19: updater mailbox ancestry

Both updater protocol sides use `/var/db/dev.slipstream-update/requests`. The
root-owned parent is created under the existing installer lock; each operation
mailbox remains private to the selected console UID. Keep strict root ancestry
and non-writable-group checks. `/var/run` can be root:daemon0775 on macOS and is
not accepted by that policy. Do not chmod a system directory, weaken ancestry
checks, or silently adopt a legacy mailbox to make preparation succeed.

An immutable originating daemon executes preparation and supplies the sealed
root worker. A repair to the successor alone cannot qualify that origin. Native
root and app gates may use the same normally built, byte-distinct pair when both
full candidate identities and the exact successful root cases are bound. This
does not qualify public discovery, ordinary tray/admin flows or app rollback.

### 2026-10-20: corrected-origin qualification and preview .30

The tray process-group repair must be present in the originating `.29`
watchdog. Qualify that normally built origin and an ordinary `.30` successor
with complete exact-main CI and candidate authentication, then run both root
and packaged app cases on the same pair. Earlier `.28 -> .29` receipts cannot
authorize different payloads. Prepare the `.30` publisher admission in that
successor source so its qualified candidate also feeds protected readiness
and publication without a later publisher-only rebuild.

Publish preview `.30` after those packaged checks and its exact-candidate CI,
dependency audit, protected readiness and publisher verification pass. Public
discovery, upgrade and forced rollback remain post-publication qualification;
until they pass, use the DMG and describe public auto-update as unverified.
The historical `.23` publisher-repair override and existing release gates
remain unchanged. This records the next required evidence, not a passing run.

### 2026-10-15: preview publication before public updater qualification

Publish preview `.24` after its existing exact-candidate CI, dependency-audit,
packaged/native, protected readiness and publisher verification gates pass.
The user-authorized order is publication first, then a real public `.23 -> .24`
upgrade and forced rollback against those immutable released assets. That
post-publication qualification must retain the notification, signed-install,
successor-health, rollback and invisibility requirements below. Until it passes,
do not describe preview auto-update or public upgrade/rollback as verified.
This ordering changes no other release gate and does not authorize an
unattended installation.

### 2026-10-15: coordinated dependency delivery

One source-bootstrap PR may carry the reviewed Geph source transition, exact
app TLS/QUIC repairs, and the exact Chromium/audit-helper update bound in
`scripts/ci_scope.py`. This exception reads committed base/head bytes and
requires the entire bound file set with its tests; it is not general permission
to skip packaging for app or audit policy edits. Both dependency audits and
product/Chromium checks remain mandatory. Main always runs packaged checks.
The main-only Geph producer must publish its immutable artifact before main
packaging can finish; a pre-publication404 is not a successful package gate.
The source-owned/native migration and historical Chromium research are deferred
from this deliverable. Existing exact RSA and Chromium reviews retain their
scope, expiry and explicit limitations.


### 2026-10-15: exact reviewed RSA policy transition

The ordinary Geph0.3.9-r5 ->0.4.3-r1 source transition may carry the two
reviewed rsa0.8.2 reachability renewals documented in ROUTING_RESEARCH.
Admission binds the complete previous/current SOURCE and lock digests and both
canonical policy digests. It is not a generic expiry-extension rule: a missing
binding, different graph, altered reason/date/scanner/rules or partial renewal
rejects. Source/lock verification runs before this admission. Fresh audit,
expiry enforcement, main-only publication and immutable vendor evidence remain
mandatory. The native/source-owned migration is separate.

### 2026-10-15: current Stable headless runtime and explicit audit gap

Bundle the reviewed Chrome for Testing headless-shell155.0.8059.79 archive,
not a floating download. SOURCE, application runtime constants and integrity-only
policy bind the same exact version/hash. The latter expires2026-10-29 after a
fresh pinned-scanner mapping check confirmed that generic Chromium remains
unscannable. This accepts a documented coverage gap, not a vulnerability-free
claim; mismatched identities and reported vulnerabilities still block. Keep
hosted full-Chrome qualification pins separate. The standalone historical-CVE
research is not an adopted release gate; do not silently turn that investigation
into a requirement to classify every historical advisory before this update.

Stable decisions and invariants for Slipstream. Add entries when a rule should
survive across sessions and agents.

> **P0 supersession scope (2026-08-13):** every historical row below that
> describes a production Aqua/LaunchServices worker, installed Google Chrome,
> extension-driven reload, or transport-idle browser admission is superseded by
> the first three P0 rows. Its measurements remain historical evidence, not
> current production behavior or an open implementation requirement.

| Date | Decision | Status |
|---|---|---|
| 2026-08-24 | The current guarded account-backed workflows permit at most three fresh `main` `workflow_dispatch` runs per UTC day across `release-readiness.yml` and the diagnostic-only `owned-geph-qualification.yml` combined. Every dispatch counts regardless of status, conclusion, input, or whether it reaches broker authentication. A no-environment preflight with only the read-scoped ephemeral GitHub token and no protected account/broker secret must retrieve the complete date-filtered run lists for both exact workflow paths, require the current run exactly once, rank the combined runs by UTC `created_at` and run ID, and admit only positions one through three. Their shared `queue: max` concurrency group retains simultaneous dispatches for serial processing instead of silently replacing an older pending slot. The broker execution day is sampled from the preflight's UTC clock: a run still queued across the day boundary is deliberately absent from the new day's view and fails before protected-secret access, so the next day requires a fresh dispatch rather than spending a token under yesterday's rank. Current-definition workflow reruns (`GITHUB_RUN_ATTEMPT != 1`), incomplete or malformed API evidence, and the fourth or later dispatch fail before candidate download, the protected environment, or account-secret access. GitHub reruns replay the historical workflow source, so a run created before this guard cannot be retroactively protected by repository code and must never be rerun; eliminating that platform escape requires rotating the credential into a new protected environment. The cap is a safety budget, not a promise that the upstream broker will issue three tokens and not authority to blind-retry an unchanged failure, skip deterministic checks, weaken the live-site matrix or cleanup, or shorten/reuse the measured release soak. | Active post-`.23` account-backed workflow contract. |
| 2026-08-23 | A test of prepared updater recovery may not treat `Ok(true)` as proof that unload/bootstrap effects occurred when a nonblocking transaction lock can also return that value for legitimate deferred recovery. Bootstrap-failure retention/retry and loaded-watchdog unload/rebootstrap use separate fresh journal/lock fixtures; production lock and recovery behavior remain unchanged. A passing rerun of the same conflated fixture is not exact-main evidence. | Active deterministic-evidence contract after exact-main CI `32624011525` intermittently returned deferred recovery before the old test's third back-to-back effect assertion. |
| 2026-08-23 | A protected packaged soak may report success only after cleanup through the root-owned installed daemon and stable absence of every exact product-owned system resource. Cleanup never depends on the non-root harness traversing the root-owned `0700` installed runtime: it invokes that installed daemon's idempotent uninstall exactly once through `sudo`, without a user-level path probe or a mutable candidate executable at the privilege boundary, and requires three consecutive clean samples for launchd, both loopback listener families, private PF anchors, installed runtime/attestation, tokens, state, and browser sockets/runtime. Persistent residue remains release-blocking rather than being repaired into a pass. Diagnostics expose only allowlisted symbolic residue or probe classes. An always-preserved soak report is bounded diagnostic evidence and cannot replace same-attempt qualification/readiness proofs or attestations. | Active release-cleanup contract after run `32619377051` passed the full matrix and completed 30-minute sampling but skipped uninstall when the non-root installed-path probe raised `PermissionError`. |
| 2026-08-22 | Obscura is an independent headless browser/rendering engine, not a geo-exit transport or authenticated proxy service. It may be evaluated later as an optional targeted browser diagnostic, but it cannot replace owned-Geph payload evidence, real Safari/Chrome behavior, the fixed live-site matrix, or a release-readiness proof. A CAPTCHA difference observed only in Obscura is diagnostic evidence, never route-learning or publication authority. | Active release boundary; no Obscura integration in the `.23` critical path. |
| 2026-08-20 | macOS update alerts use the supported `UNUserNotificationCenter` path shared by production discovery and exact-candidate qualification. A newly discovered update may request only promptless `Alert | Provisional` authorization when status is `NotDetermined`; it never opens Settings or triggers the ordinary authorization prompt. `Denied` or disabled notification surfaces leave the explicit tray offer usable. Submission is accepted only after the bounded native completion succeeds. Qualification additionally requires the exact capability-derived request identifier to appear exactly once in this bundle's delivered notifications, removes only that identifier, proves its disappearance, and measures zero Dock/window/frontmost/activation change. It verifies the runtime main-bundle identifier, not only static metadata. A denied/suppressed outcome never satisfies release delivery qualification, and private `usernoted` storage is OS-specific secondary diagnostics rather than authority. Legacy `notify-rust`/Tauri toast success is not delivery evidence and remains only for non-update status toasts until separately migrated. | Active macOS update-notification contract; exact packaged evidence is still required before `.23`. |
| 2026-08-20 | Preview `.23` owns update replacement as a durable local transaction rather than calling Tauri restart after an in-place swap. The signed archive is first bound to the exact bundle identifier, executable, internal version, `LSUIElement`, and packaged updater key. A separately signed non-AppKit watchdog then fsyncs an owner-private journal, same-volume stage, and verified sibling backup; its launchd state is resumable across a crash before bootstrap. It launches the successor directly without `open`, binds PID, UID, process birth, command, target and digest, and accepts the new app only after exact version/tray startup plus an owned daemon heartbeat that advances from the successor baseline. A timeout, early exit, wrong acknowledgement, or identity drift restores and relaunches the exact old bundle; the backup is not deleted before acknowledgement. Background discovery and a native notification never install unattended: the tray action remains the explicit authorization. Exact-main CI additionally isolates the production updater key in a pinned no-checkout signer job, verifies the signed archive offline, and runs a main-only macOS attribution/invisibility qualification against the immutable candidate. Source and fault tests establish mechanics, not OS delivery: that exact packaged gate must pass before `.23`, while the first real public `.23 -> .24` success and forced rollback remain mandatory after `.24` publication and before preview auto-update is described as verified. | Active P0 updater and release boundary. Supersedes the open durable-rollback portion of the 2026-08-13 updater row below. |
| 2026-08-13 | Preview auto-update starts with package version `0.1.9-preview.23`; the GitHub tag is the same exact semver prefixed by `v`. The older `.22` bundle reports `0.1.9`, so `.22 -> .23` is deliberately a manual install rather than a custom downgrade-comparison exception. Preview discovery is local and background-only: after a delayed startup check it reads a byte-, item-, redirect-, host- and time-bounded GitHub release response, accepts only a non-draft prerelease with exact immutable same-tag `latest.json` and updater archive assets, and never changes the stable `releases/latest` feed. Discovery only offers the version and submits one bundle-identified native notification; download, signed install and restart require an explicit tray click. Notification/highest-seen state is owner-private, persisted per channel, never advances on a failed native submission, and rejects an older offer after a newer one was seen. Installation rechecks the immutable metadata, uses an HTTPS/host/redirect/size/deadline-bounded download, verifies the minisign signature against the packaged updater key, and binds the same signed archive to the expected bundle identifier, executable, exact internal version and `LSUIElement=true` before installing those bytes. A MockRuntime installer test is mechanics evidence only. Native notification identity/submission without activation and durable rollback plus successor health acknowledgement remain exact packaged requirements. The real released `.23 -> .24` upgrade and forced rollback are post-publication qualification; no release may describe preview auto-update as verified until that qualification passes, or treat unit tests as its proof. | Active P0 updater contract. `.23` is the first capable preview; publication remains gated on exact candidate evidence and packaged rollback/native gates. Public upgrade and forced rollback are qualified after publication under the 2026-10-15 decision above. |
| 2026-08-13 | Exact-host pre-routing may start only from a newly accepted TLS stream whose peer is repeatedly bound to signed foreground Safari/Chrome and recent user input. The original ClientHello stays uncommitted while one browser-free system/local probe runs. Strict semantic denial or framing-aware incomplete evidence may admit the pinned headless owned-Geph comparison; a complete usable service root may additionally inspect one bounded critical JavaScript bootstrap object, but can learn only from direct incomplete plus an independently complete same-object range proof through owned Geph. One absolute eight-second deadline, a shared 500-ms healthy first-contact budget, exact-host coalescing/cache, process-tree ownership, and a circuit breaker apply. Fixed outcomes carry no path, query, cookies, DOM, Ray ID, or page text. A raw timeout, login, CAPTCHA, ordinary 403/429, partial response, equal denial on both routes, or successful headless result without the independent direct evidence cannot learn. ECH/no-SNI traffic preserves the exact system destination; an address shared by a CDN is never hostname or route authority. Discord, YouTube, and Googlevideo remain excluded from Geph. | Active P0 contract on `codex/p0-macos-reliability`; exact packaged/live/readiness gates are still required before release. |
| 2026-08-13 | Status publication has an independent two-second heartbeat and does not rerun Geph, DNS, PF, or canary checks. A stale health snapshot while the exact daemon PID/listeners remain live is `recovering`, not `off`; the tray requires three failed liveness checks and confirmed absence before showing `Off`. Sleep/wake comes from system power events and monotonic time, never from a delayed monitor loop alone. | Active P0 status contract. |
| 2026-08-13 | Production pending-navigation observation uses the app-bundled, version- and SHA-256-pinned Chrome for Testing headless shell through direct process execution. It must not launch installed Google Chrome, an Aqua LaunchAgent, or any visible AppKit process. Chromium's macOS headless shell itself uses `NSApplication` and registers a hidden `BackgroundOnly`/`UIElement` LaunchServices lifecycle; this registration is allowed only for the exact digest-attested bundle path and owned process-group root, with zero show/activate/frontmost, Dock, CoreGraphics-window, GUI-Chrome, or surviving process/registration evidence. Every unknown event, other path/PID, incomplete exit, or pre-existing registration fails closed. The observation entry point is a separate non-Tauri Cargo binary at `Contents/MacOS/slipstream-browser-probe`, signed inside the application bundle; the tray remains the sole `CFBundleExecutable`, declares `LSUIElement=true` before process launch, and retains runtime `Accessory` as a second guard. The helper may link no AppKit, Cocoa, or WebKit framework. The runtime, upstream license, archive identity, and executable digest ship under `Contents/Resources/chromium-headless-shell`; the helper streams and compares that digest inside the same absolute deadline before launch, and one bounded worker tree is the maximum. | Active P0 decision. Supersedes the 2026-08-12 headed/branded-Chrome production worker decision below after workstation logs showed 271 worker jobs, 184 GUI Chrome processes, focus changes, and background launches. The exact PR gate on 2026-08-13 and a local `lsappinfo` trace proved the pinned shell's hidden 15-event lifecycle, so zero LaunchServices registration is not a valid Chromium-headless invariant; zero visible/activating behavior remains mandatory. |
| 2026-08-13 | The application is built once by required exact-main CI as one immutable `release-candidate-${SHA}`. Packaged lifecycle and browser qualification consume parallel copies without rebuilding; only their joint success makes that candidate eligible for the protected gate. Its manifest binds repository, commit, Git tree, deterministic source-archive SHA-256, deterministic `.app` tree SHA-256, workflow run, target, SBOM/audit metadata, and every candidate file digest. One protected release-readiness run consumes that exact candidate and holds one account-backed owned-Geph process across the deterministic Chromium semantic gate and the fixed Safari/Chrome live-origin matrix before exact cleanup; it then requires dual-stack PF/NATLOOK and QUIC v1/v2 transport mechanics plus the measured 30-minute invisibility soak. Separate attested qualification and readiness proofs bind all of that evidence to the same candidate manifest and workflow attempt. Publication verifies exact main-CI, audit, the one protected signer/run, stored provenance/SBOM attestations, manifests, and both proofs, creates only tag-specific metadata, and never reruns PyInstaller, Cargo/Tauri, lifecycle, browser, owned-Geph, live-site, or soak qualification. The legacy standalone owned-Geph workflow is explicit diagnostic-only work and cannot produce release evidence. | Active release supply-chain contract. Supersedes only the former two-run protected composition after run `32590146466` proved that two ephemeral runners duplicate broker authentication. Stable remains blocked until Developer ID signing, notarization, and stapling. |
| 2026-08-12 | The 64-KiB QUIC Initial CRYPTO cap is an aggregate retained-byte budget for one exact flow, not a per-fragment end-offset check. Every uniquely retained fragment consumes that budget even when its range overlaps another fragment; an exact duplicate consumes no additional bytes. Retained fragment objects are separately capped at 128 so zero-length or highly fragmented input cannot evade the byte budget through container overhead. A conflicting duplicate or either aggregate overflow drops the exact observation state and fails open without a response. | Fresh review of PR #338 head `fcdad632d8` exposed the overlapping-offset retention boundary. Exact byte- and object-bound regressions and the full 1,210-test Python suite pass locally; fresh PR gates remain required. |
| 2026-08-12 | A CDP redirect for the synthetic top-level document must be correlated by its reused document request ID before comparing the event URL with the original synthetic target. Chrome places the destination URL on the redirecting `Network.requestWillBeSent`; its later `Network.loadingFinished` must never convert the redirect into same-route completion. | Fresh review of PR #338 head `fcdad632d8` exposed the ordering boundary. The exact Rust regression and all 102 tray tests pass locally; fresh PR gates remain required. |
| 2026-08-12 | A reviewed `geo_exit` hostname that attempts HTTP/3 must not bypass Slipstream's TCP-owned Geph route through UDP/443. The daemon may observe only outbound QUIC v1 Initial packets, derive their standardized public Initial keys, reassemble at most 64 KiB of CRYPTO under a 4,096-flow/five-second bound, extract only TLS ClientHello SNI, and reclassify it through the active shared policy. Version Negotiation is allowed only while the private PF route, startup baseline, and verified owned Geph are all active and the exact SNI is `geo_exit`; a user VPN, competing filter, dormant backend, unknown, direct, Discord, YouTube, and Googlevideo remain untouched. Response state is one per exact flow for ten seconds, the log contains no hostname, and malformed, encrypted, unsupported, ambiguous, or non-Initial traffic fails open. There is no global UDP/443 block or DNS, proxy, PAC, VPN, PF-owner, browser-profile, or external-Geph mutation. `xpersonatoy.com` is a reviewed generic geo-exit suffix because repeated controlled artifacts and direct controls proved local partial/stalled delivery while the same owned-Geph listener repeatedly returned a complete roughly 1.1-MiB response. | Transaction `AC4ADF6E-A636-4980-A307-9CF0C9512A70` launched the real tray and ordinary headed Chrome without disabling QUIC. The daemon logged the scoped TCP fallback; Chrome completed over h2 with a 1,089,537-byte DOM and real StarrToy content while StatusV2 remained active and owned Geph carried two sessions. Exact rollback restored the prior app and removed root/private-PF state. PR #338 review required the active-route gate and exact-relay revalidation before reset; focused tests cover both boundaries. Full gates and an exact qualified artifact remain required. |
| 2026-08-12 | Pending-navigation admission covers a same-relay complete-record payload idle up to the existing 512-KiB independent incomplete-response cap, not only the old sub-8-KiB handshake shape. Larger or TLS-invalid traffic remains ineligible. A bounded partial-payload job is local queue priority because it represents a user-visible response already in progress, but it cannot skip evidence: its exact activity, stage, host, public IP, TLS framing, idle period, and route eligibility are revalidated when claimed. Claim age is at most fourteen seconds, leaving the existing sixteen-second minimum capability budget. One production Aqua worker drains the burst and waits fifteen seconds for the next route stage, under one concurrent worker and a 100-second child budget; disposable CI remains one-job. This removes rapid per-host LaunchAgent churn and stale background-job starvation without adding a hostname rule or a direct Geph shortcut. | Transactions `1F8B6F1D-C7FC-4409-8270-7E1D5A2AC616` and `26918BAB-0E1C-4069-A75A-B60CF0E5E357` proved, respectively, rapid one-shot relaunch failures and the exact `claimed_job_invalid` backlog after the former 5-second claim age. Isolated Chrome proved `xpersonatoy.com` stayed at `about:blank` and was previously excluded above 8 KiB, while an exact synthetic observation remained pending. Focused tests pass; final controlled workstation proof remains open. |
| 2026-08-12 | Receiving the exact top-level document's HTTP headers is not completed navigation. The local worker must ignore `Network.responseReceived` and continue observing that same `Document` request. `Network.loadingFinished` reports `navigation_complete` and resets only the already-stuck exact client stream so the browser can retry the same route. A document still unfinished after the existing eight-second bound reports `navigation_pending`; an independently observed load failure reports `navigation_failed`; both may advance only the already-authorized local evidence ladder before the same exact-stream reset. Redirects are treated as independent failure because the exact synthetic target did not complete. This distinction does not inspect content and adds no URL, path, browser error, request ID, IP, or remote transport. | Protected transaction `7CA316C7-B043-49FF-BE20-3C181B50D7CA` and local transactions through `41E16A97-5F43-4DED-943A-6D21426E6D9A` all rolled back exactly. Privacy-safe diagnostics proved the failed worker stopped at `Network.responseReceived` while the original relay stayed unfinished. Transaction `AC4ADF6E-A636-4980-A307-9CF0C9512A70` later proved the complete corrected installed-tray path, and full local Python/Rust verification passes; PR, exact-main, and protected release gates remain required. |
| 2026-08-12 | The lazy production browser observer must match the ordinary branded-Chrome rendering surface while remaining invisible: launch installed signed Google Chrome through LaunchServices with `open -j`, a fresh owner-private profile, sandbox enabled, extensions and QUIC disabled, and no `--headless` or visible window. The exact worker still observes only its synthetic top-level hostname through loopback CDP, retains the same one-shot relay capability and timing bounds, and must remove its exact browser family/profile before exit. This supersedes unified-headless production worker mode because controlled workstation evidence showed headless Chrome returning terminal observations while the original ordinary headed navigation remained uncommitted. It does not add a browser to the normal path or change route policy, Geph authority, DNS, proxy/PAC/VPN/PF, Discord, YouTube, or Googlevideo behavior. Separately, a newly bootstrapped Aqua job may transiently appear as `xpcproxy` or as the exact command under UID 0 before credential transition. The launcher may wait for the final exact console UID and command only within its existing five-second start deadline; a different command/UID remains an immediate identity mismatch. | Controlled artifact `9137909918` transaction rolled back after the real `xpersonatoy.com` smoke timed out at 75 seconds. Passive repeat captured `xpcproxy`, exact-command UID `0 -> 502`, terminal observations, and stale claim failures. Branch `codex/macos-hidden-browser-worker` passes 1,199 Python tests plus 54 subtests, 96 Rust tests, an arm64 package/signature check, and a 12,712 ms hidden packaged observer run with sandbox enabled and no visible window. Review, exact-main gates, protected qualification, and a fresh exact-artifact workstation transaction remain required. |
| 2026-08-12 | An install attestation proves the exact initial installation transaction and remains immutable across a qualification-only LaunchDaemon restart. A protected harness that needs frozen disposable browser overrides must validate the complete install payload and attestation before bootout. After bootstrap it must require a fresh active PID distinct from the attested PID and separately prove that replacement process uses the exact installed command; it must not weaken or rewrite the install record to make the new PID match. | Merged in PR #335 as exact main `fcbcedaa4e812e5080a00ce3d7f4bb8e89c6aff5`; all PR and exact-main gates passed. Protected run `31587594114` crossed the corrected restart boundary and passed the complete gate. |
| 2026-08-12 | The protected owned-Geph gate must qualify the packaged extensionless automatic browser path independently of its unpacked-extension semantic scenarios. On one exact built app it must install the product, restart only that disposable runner's exact owned LaunchDaemon with the frozen browser override allowlist, and require `original -> worker -> original`, complete styled resources, no extension or manual reload, exact worker/browser/profile cleanup, continued account-backed owned-Geph payload, complete uninstall, and unchanged external DNS/proxy/PAC/VPN/PF ownership. Both hosted paths use the already qualified complete Chrome for Testing `151.0.7922.77` bundle; floating `stable` cannot supply reproducible LaunchServices identity. A branch run, an older protected artifact, or unpacked-extension success is not installation authority. | Qualified on exact main `fcbcedaa4e812e5080a00ce3d7f4bb8e89c6aff5` by protected run `31587594114`. Artifact `9137909918` passed automatic and semantic browser paths, account-backed owned-Geph lifecycle, cleanup, checksum, and ZIP integrity; it remains uninstalled. |
| 2026-08-12 | A pending-navigation worker must submit its bounded observation immediately after the eight-second browser check, before potentially multi-second Chrome and profile cleanup can outlive the exact relay capability. Cleanup still runs unconditionally before worker exit; a cleanup failure remains a worker failure even after a successful submission. An accepted result keeps its exact-host guard until the one-shot launcher positively confirms that the exact worker and Chrome/profile cleanup have completed, even when cleanup crosses the capability expiry; only that confirmation invokes the callback that releases the accepted guard. Every Aqua launch has a random local 64-bit ID in its exact LaunchAgent environment; the owner-only claim and submit envelopes carry it, and claimed/accepted guards are keyed by the exact capability/launch pair. Launcher bootstrap/start/wait/disappearance/PID/identity failures, worker-reported `chrome_cleanup_failed` or `profile_cleanup_failed`, and an unknown/crashed worker exit retain that launch's guard fail-closed even if a later `bootout` succeeds. A later successful launch cannot release it; confirmed cleanup releases only its own pairs so the next legitimate eight-second stage remains prompt. Stale cleanup accepts the preceding release's otherwise exact owned LaunchAgent environment only in its precise legacy shape without the new ID, while all newly created workers and claim/submit envelopes require the ID. The owner-only broker records an exact job claim before delivering it. A claimed capability that expires, is rejected, is explicitly revoked, or loses its relay while that worker remains active is promoted to the same cleanup-bound guard; an equivalent unclaimed capability remains guarded only through its original 30-second expiry. Qualification logs only a static rejection class without host, URL, content, browser identifiers, or launch IDs. A job rejected before enqueue has no possible worker and is removed without a guard. After a false notification, queue discard and the no-worker proof must share the worker lifecycle lock; a claimed or restarting worker prevents discard and keeps its capability guarded. A notification exception remains guarded because launch completion is unknown. Capabilities and guards share one 32-entry process-local admission bound, and a new job is rejected at capacity rather than evicting live authority or an unexpired guard. The composed disposable gate admits a worker job only for the same exact host, public IP, and port-443 tuple already authorized for its loopback fixture, preventing unrelated runner traffic from consuming the closed CI browser origin; production admission is unchanged. Thus successful recovery and proven-unstarted retry stay prompt, while rejected evidence, ambiguous teardown, expiry, host churn, and qualification noise cannot recreate or starve a stale worker job. Expired unclaimed capabilities add no guard. No browser is added to the normal path and no route, PF, DNS, proxy/PAC, VPN, Geph, Discord, YouTube, or Googlevideo policy changes. | Merged in PR #332 as exact main `b5514a693cfa412650d54878c0ccee8d8b664a07`; its tree matches reviewed head `0d30a3712a5d5ae069ce09076658abc4fa65ea83`. Fresh exact-head review found no major issue. PR run `31579340393` passed all six checks, including packaged job `94058618509` and repetition `94060386147`. Exact-main CI `31580485874`, audit `31580485872`, and native Windows run `31580485841` all passed; packaged job `94062155231` proved `original -> worker -> original`, styled readiness without extension/manual reload, clean exact cleanup and uninstall, preserved sentinels, and unchanged global PF. |
| 2026-08-12 | Active-worker uninstall qualification must start from a fresh installed exact fixture, keep the original extension-free Chrome navigation pending, and prove one correlated worker request plus one matching live LaunchAgent PID, packaged worker process, owner-private runtime, and exact live `--user-data-dir` browser profile before invoking the normal installed uninstall. The profile root is not assumed to be `/tmp`; it is accepted only from a matching non-root Chrome process, canonical random worker basename, exact owner, and mode `0700`, then its saved path must disappear. A separate disposable uninstaller may validate the worker plist's persisted fixture environment only when the current process retains all three exact CI markers, every persisted extra key belongs to the frozen browser-worker allowlist, and every value retains the original nonempty, length, and NUL constraints; production remains exact-base-only. Its pinned worker executable may be recovered only from the still-present root-owned, nonsymlinked, mode-`0644`, size-bounded LaunchDaemon plist after validating the exact label, installed-daemon command/port, working directory, and canonical app layout. The hidden worker catches `SIGTERM` as a termination flag, exits its bounded DevTools wait, and completes its existing exact-owned Chrome/profile cleanup; stale cleanup waits at most eight seconds for that verified worker before `bootout` and otherwise fails closed. Success requires the LaunchDaemon, broker, installed payload, worker LaunchAgent/process/profile/runtime, and qualification Chrome capture all to be absent or stopped while the sentinel connection/state and global PF snapshot remain unchanged. The gate adds no production trigger, browser dependency, or normal-path work. | Merged in PR #331 as exact qualified product-code main `aa10f16409ab8775647749517f79faea7b066926`; exact-main CI, audit, packaged lifecycle, Chromium, Windows adapter, and both native Wintun jobs passed. Packaged job `94017024721` proved the active worker/profile/runtime/LaunchAgent, exact cleanup, absent install, preserved sentinel, and unchanged global PF. |
| 2026-08-12 | Complete pending-navigation qualification must exercise one original extension-free Chrome navigation through the installed PF/daemon, a separately pending packaged worker request, the relay-bound local-stage transition, Chrome's automatic retry of the unchanged original URL, styled resource completion, and exact worker cleanup. The deterministic upstream mapping is admitted only when all three disposable GitHub Actions markers are exact, one configured hostname remains `unknown`, one configured IPv4 address is globally routable, the destination port is 443, and the loopback fixture port is canonical; the worker receives only its separate closed override allowlist and production keeps fixed browser/socket/upstream behavior. Before the first job, the installed gate must also observe an owner-only mode-`0600` broker, no worker process or profile, an empty worker runtime, and bounded daemon CPU. A frozen packaged install derives its worker only from the exact sibling `Contents/MacOS/slipstream`, rejects a missing, symlinked, non-executable, or group/world-writable executable, and pins that XML-escaped absolute path into the root-owned LaunchDaemon rather than assuming the app lives in `/Applications`. | Merged in PR #330 as exact live main `9b500a40af3f8ddbc8dff7301b88aca82a7b3484`; exact-main CI, audit, packaged lifecycle, Chromium, Windows adapter, and both native Wintun jobs passed. Packaged job `94001999674` proved `original -> worker -> original`, styled readiness, bounded idle cost, exact cleanup, unchanged global PF, and clean uninstall. |
| 2026-08-12 | The pending-navigation observer is production-composed only behind the existing exact public unknown-host relay gate. After one complete TLS record and eight seconds without downstream progress, the daemon mints one relay-bound capability, enqueues its privacy-bounded job, and wakes a single lazy console-user worker through an owner-only mode-`0600` Unix socket. No browser or lifecycle thread exists on the normal transport path, and the worker's same-host navigation cannot mint a recursive job while the original capability is live. Failure to enqueue or start revokes both queue state and capability without changing routing. A valid pending result advances only the bound relay's existing local stage and closes that relay; the browser remains responsible for retrying the original top-level navigation. Daemon shutdown, reinstall, and uninstall may stop or remove only an exact owned worker label, UID, command, plist, environment, private files, and runtime directory; any mismatch fails closed. | Merged in PR #329 as `a2312a54949102be5a5fc2abb4a341078f591b55`; exact-main CI, audit, and Windows qualification passed, while active-worker uninstall and complete composed original-navigation qualification stay open |
| 2026-08-12 | Both hosted Chromium qualifications are reproducibly pinned to Chrome for Testing `151.0.7922.77`, the exact version whose LaunchServices startup, worker readiness, native messaging, incomplete-response event, reload, styled completion, and physical footprint passed. Moving `stable` to `151.0.7922.138` made the unchanged MV3 service-worker target disappear in two independent jobs and its macOS archive lacks the outer bundle `CodeResources` required by LaunchServices after full private materialization. Ad-hoc re-signing is not an acceptable substitute for production identity. The runner's signed Google Chrome created the exact owned main process but silently failed to publish DevTools within the fixed ten-second startup budget. These hosted-browser conditions must not make the old extension contract nondeterministic or push the product back toward Chrome Web Store publication. Current production compatibility is instead retained by the exact local signed-Google-Chrome path, which passed two pending observations and complete cleanup on Chrome 151; the disposable hosted jobs qualify packaging and observation deterministically on `.77`. | Active correction in PR #328; both pinned hosted gates passed on `c9720bb58482ce37ded2dc37f3d8fea0cc39bb10`, and local signed-current-Chrome evidence remains required |
| 2026-08-12 | The local pending-navigation observer is a hidden exact-argument mode of the existing packaged Slipstream executable, not a Chrome extension or a second bundled browser engine. The root-side launcher may start it only as the current non-root console user through one owner-private, randomly labelled Aqua LaunchAgent. The worker asks LaunchServices to open installed Google Chrome in sandboxed unified-headless mode with a new owner-only disposable profile, extensions disabled, and no `--no-sandbox`; the production app must be owner/root controlled, not world-writable, pass macOS code-signature verification, and have exact Google bundle ID `com.google.Chrome` plus Team ID `EQHXZ8M8AV`. Production browser and socket locations are fixed, while executable, socket, origin, resolver, and certificate overrides exist only under the complete disposable-GitHub-Actions gate. The hosted packaged gate may materialize only the pinned complete Chrome-for-Testing `.77` root into its private `.app`; production never adapts an extensionless root. CDP observes only the exact synthetic `https://host/` main-document request. An outstanding `Network.requestWillBeSent` for eight seconds reports `navigation_pending`; response headers, load failure, redirect, or navigation error report `navigation_terminal`, which consumes the capability without a route effect. No path, query, content, cookie, browser error, request ID, or IP crosses the worker IPC. The result is submitted immediately after observation; Chrome, its exact profile-owned helper family, the LaunchServices waiter, the LaunchAgent, and the profile must still be absent before worker exit. This closed observer does not yet create the production socket or connect itself to daemon runtime. | Implemented on `codex/sandboxed-browser-probe-worker`; packaged CI passed on `c9720bb58482ce37ded2dc37f3d8fea0cc39bb10`, while review, merge, and original-navigation completion remain required |
| 2026-08-12 | The pending-navigation browser worker lifecycle is lazy and single-flight. No worker thread or browser exists until the bounded broker contains a live job. One blocking worker may run at a time; a crash or disappearance may be retried only after the existing five-second claim lease and only while the original capability remains live. The worker client accepts only the exact owner-owned mode-`0600` Unix socket, little-endian bounded frame, and versioned claim/submit response. While any capability for one normalized host is live, no other relay for that host may mint a worker job; this structurally prevents the worker's own synthetic navigation from recursively spawning workers. The worker submits the observation before cleanup can invalidate the original capability, then must close its browser, launcher, and private profile before exit. This closed lifecycle seam does not authorize a synthetic page or compose a browser/process launcher by itself. | Merged in PR #327 as `86966e9e93b6344c13c5704f311e5468be17a35c`; exact-main CI, audit, and Windows qualification passed; real observer and original-navigation completion remain separate gates |
| 2026-08-12 | Pending-navigation worker jobs and results use a dedicated owner-only local IPC protocol, not the extension native-messaging protocol and not a remote service. Its future production path is `/var/run/slipstream-browser-probe.sock`, owned by the active non-root console user with mode `0600`; the current closed seam proves the same ownership and exact socket cleanup on a temporary path without creating the production socket. The broker accepts only exact versioned `claim` and `submit` envelopes under a 2 KiB frame cap, copies only the privacy-bounded capability job, retains at most 32 jobs, derives expiry once onto a monotonic clock, and rejects jobs issued in the future, older than five seconds, malformed, duplicated, noncanonical, or outside the frozen 30-second capability lifetime. A claim leases one job for five seconds so another worker cannot duplicate live work, but an abandoned lease may be redelivered before capability expiry. Submit removes the queued copy and delegates all authority to the existing one-shot relay capability reducer; broker acceptance cannot select a relay. Semantic signals v1/v2/v3 remain separate and unchanged. Shipping this module in the script payload is not runtime composition: no socket, polling, worker launch, browser, route action, or normal-path cost is activated until the lazy worker and self-probe loop-suppression gate passes. | Merged in PR #326 as `2f37488d3c55f3ca29a622f6cc00455267ce1028`; exact-main CI, audit, and Windows qualification passed |
| 2026-08-12 | A separate local browser worker may affect a pending navigation only through a daemon-minted one-shot capability bound to the exact already-live relay object, normalized host, browser-request start, and local recovery stage. Minting is allowed only after that original public unknown-host relay independently passes the existing eight-second idle, low-byte, valid complete-TLS-record, route-policy, and protected-host exclusions. The capability is a random 128-bit value, never a URL/header/query or remote-network value, expires after 30 seconds, and shares a 32-entry process-local bound. A worker result must retain the exact host and original request start, report its own `navigation_pending` observation no earlier than eight seconds after issue, and arrive before both monotonic and wall-clock expiry. Wrong-host, early, expired, malformed, re-bound, or replayed results fail closed; presentation of a valid capability consumes it even when the result is rejected. Acceptance calls the existing local-stage reducer directly on the bound relay rather than selecting a same-host relay again. Relay teardown revokes its capability. Existing browser-owned v3 correlation remains unchanged. The capability seam is not runtime-composed until owner-only job/result IPC, lazy worker lifecycle, loop suppression, and installed-package qualification are separately proven. | Implemented as a closed correlation seam and two-same-host original-relay completion fixture on `codex/owned-browser-probe-correlation`; full validation, review, and exact-main qualification required before runtime composition |
| 2026-08-12 | Slipstream's product invariant is `install Slipstream -> sites work`: ordinary and rare browser-visible failures are required product behavior, not optional or experimental extras. The installed product must detect, prove, route, and automatically recover the original user-visible failure without a separate extension install, Developer Mode, publisher account, cloud browser, or other manual browser setup. Runtime observation and decision-making remain local. The normal transport path must not launch or wait for a browser; any semantic/browser worker is lazy, bounded, and admitted only by concrete ambiguous-failure evidence. Candidate designs are judged end to end: a separate synthetic page is insufficient unless it safely authorizes the route and completes the original navigation. Performance, memory, package size, update surface, privacy, and exact uninstall ownership are qualification gates, but none may be improved by silently dropping rare-failure coverage. | Active product invariant. PRs #324-#335 completed and qualified the reviewed automatic local browser-signal path with exact end-to-end, performance, cleanup, and protected-artifact evidence. Chrome Web Store publication remains outside the product prerequisite; future milestones must preserve this invariant without repeating the completed gate. |
| 2026-08-11 | Passing the protected Chromium qualification with an unpacked extension is not authority to claim production distribution in branded Chrome. Native-host registration alone does not install or enable an extension in a clean profile. A workstation semantic smoke therefore requires the exact reviewed extension to be installed and enabled through its production distribution path, with stable ID `cecdingohhpfggapnlbghppcegbaciam`, before the browser case may qualify an installed artifact. The repository must produce a deterministic source-only Web Store ZIP and provenance record, validate its frozen manifest/native-host origin binding, exclude dynamic or remote code, and retain reviewed privacy and permission disclosures. Store upload, review, publication, and clean-profile installation are separate external gates. Failure at this boundary cannot relax the routing evidence ladder, revive byte-only authority, or change Discord, YouTube, Googlevideo, Geph, DNS, proxy/PAC/VPN, or PF policy. | Superseded 2026-08-12 only as a mandatory Web Store distribution path; its identity, package, disclosure, and clean-profile evidence requirements remain applicable to any replacement |
| 2026-08-11 | A quiet low-byte TLS relay is not evidence that a browser navigation is pending. Additive semantic signal v3 may report `navigation_pending` only after the browser still owns one top-level HTTPS request for eight seconds and the tab remains `loading` with the same normalized `pendingUrl`. The signal contains only hostname, confidence, observation time, request start time, and fixed contract fields. The daemon must correlate it within five seconds to one live public exact unknown-host relay with valid complete TLS records, less than 8 KiB downstream, and no recent progress. Only that relay may close to let the browser retry one local stage: system destination, app-owned Xbox DNS, then distinct local strategies. The complete system, Xbox, and two-strategy ladder remains mandatory. Once complete, the final relay stays open if independent direct/owned-Geph confirmation cannot be scheduled, and closes only after that confirmation succeeds. The daemon never replays application bytes, adds a hostname rule, mutates external DNS/proxy/PAC/VPN/PF, uses external Geph, or affects static/direct policy, Discord, YouTube, or Googlevideo. | Review hardening for PR #313 on `codex/unknown-host-pre-response-retry`; supersedes byte-only closure authority in the earlier branch implementation and still requires merge plus exact-main qualification before installation |
| 2026-08-10 | A complete exact-host proof can reach the request-only owned-Geph first-payload gate after the original client's TLS deadline. If that original proof-authorized stream receives sufficient server payload but the downstream write fails, or the client ends first without sending post-ClientHello bytes, the daemon may retain one volatile successor for the same exact unknown host. The successor expires after 30 seconds, shares the bounded in-memory state limit, is consumed before the first await, and cannot create another successor. It tries only the ownership-verified bundled Geph path before the ordinary local recovery sequence; no first payload leaves no reusable token. This mechanism never confirms or persists a route and remains unavailable to static/direct policy, Discord, YouTube, Googlevideo, external Geph, and external DNS/proxy/PAC/VPN/PF. | Implemented on `codex/unknown-host-successor-rescue` after controlled transaction `C7208EA1-0999-4BD7-B6AC-3AEFFBDC5133`; full PR and exact-main qualification required before installation |
| 2026-08-10 | Unknown-host learning authority is linearized under `_auto_geph_lock`: eligibility and confirmation-token reservation are one operation, and network-wide noise revokes active semantic/plain and transport-incomplete precursor probes before they may reserve a downstream token. A fresh precursor may clear that host's revocation only after every stale precursor and confirmation-token owner for that host has finished and the network is quiet; cleanup by any one worker cannot revive another. Separately, once a candidate-backed exact request has atomically spent its complete proof, it retains request-only authorization through the bounded owned-Geph recovery wait; loss of the learning candidate may suppress persistence but must not strand that already-authorized request. | Active review refinement for `codex/unknown-host-one-shot-rescue`; no PF, DNS, static-policy, Discord, YouTube, Googlevideo, or external-backend change |
| 2026-08-10 | Network-wide unknown-host noise remains a hard stop for background confirmation and every persistent route write, but it must not discard a complete replay-safe proof for the exact request already being handled. If one unknown host independently closed before payload on the original system destination, app-owned Xbox DNS, and at least two distinct local strategies, the daemon may spend that volatile proof on one current-request attempt through the ownership-verified bundled Geph listener even while five or more unrelated unknown hosts are noisy. The attempt still requires the normal owned-Geph first-payload gate before exposing bytes to the client. Its authorization and any earlier candidate are marked spent before the first await so concurrent requests cannot reuse them, but the exact observations remain until normal expiry so consuming one host cannot lower the network-wide count and unlock another candidate. Every mandatory stage must be observed again after the spent watermark before a later one-shot is possible. Success does not schedule confirmation or learn a route, and timeout, EOF, reset, unavailable ownership, or insufficient payload leaves no reusable authorization. When network-wide noise first becomes visible, every pre-existing candidate and post-drain retry marker is discarded and any active confirmation authority is invalidated; expiry of the noisy observations cannot revive that incident. Persistent learning requires a new complete proof after the network is quiet again. All production noise-evidence writers, one-shot watermark operations, and every learned-route commit share one lock, making revocation and persistence linearly ordered. Browser companion incomplete-response signals must reserve the same bounded confirmation token before their worker starts. The request-only exact observations and spent watermark remain intact. Static policy, direct routes, Discord, YouTube, Googlevideo, external Geph, and external DNS/proxy/PAC/VPN/PF remain excluded. | Implemented on `codex/unknown-host-one-shot-rescue` after controlled transaction `A4FBBC17-F27F-4327-8171-A89E22C27B0C`; review hardening closes pre-noise deferred learning plus mid-request and semantic-persistence races; full PR and exact-main qualification required before installation |
| 2026-08-10 | A successful owned-Geph SOCKS `CONNECT` is not sufficient runtime route readiness. Before a reviewed geo-exit request is committed to Geph, the daemon must retain the complete buffered client first flight and require at least one target-server byte under one short absolute deadline covering SOCKS setup and the first target read. Timeout, EOF, or reset before that byte closes only the exact Geph stream, records and cools only the owned geo backend, and may continue the same request through its frozen original system destination because no server byte has reached the client. The failure must be recorded before backend suspension so it can contribute to the existing bounded, multi-host owned-Geph restart evidence. Once any target byte is delivered, the stream is committed and cannot be replayed. The pre-read gate is forbidden for unowned external Geph, which retains its previous streaming relay lifecycle. This adds no hostname rule and does not change PF, DNS, proxy/PAC/VPN, external Geph, Discord, YouTube, or Googlevideo policy. | Active correction after transaction `8EAF7313-02F9-44EE-90C6-F08F341A6E89`; full PR, exact-main gates, and fresh protected qualification required before installation |
| 2026-08-10 | An owned-Geph successor is not semantically ready merely because its exact LaunchAgent PID owns the SOCKS listener and its control endpoint responds. After a bounded semantic failure and exact owned replacement, recovery must pin that successor PID and wait for one existing portfolio HTTPS canary to meet its payload threshold through the same process before retrying the target semantic probe. The readiness wait is background-only, bounded to twenty seconds by one absolute deadline across SOCKS, TLS, request, and response operations, rotates existing canary origins, and cannot authorize or learn the target route. PID drift, listener loss, ownership conflict, shutdown, or absent payload fails closed; a readiness timeout may consume only the already bounded second replacement. The target still needs its own complete usable response through that same pinned PID, which is rechecked before route persistence, before an exact-host overlay is learned. Static policy, external Geph, Discord, YouTube, Googlevideo, and external DNS/proxy/PAC/VPN/PF remain unchanged. | Active correction after transaction `7D29A3E8-1B4C-4E51-A2D8-8A2E6A5164C7`; full PR, exact-main gates, and fresh protected qualification required before installation |
| 2026-08-10 | A validated partial HTTP/2 DATA frame may prove an interrupted response even though other partial frames remain unknown. The exception requires successful response headers, prior identity-encoded body bytes, a syntactically valid DATA header within the negotiated frame-size limit, the sole active response stream, a valid available prefix including padding constraints, compatibility between the declared DATA length and any `Content-Length`, and a deadline, EOF, or reset before the declared DATA payload completes. The nine-byte header alone is sufficient only for a nonempty unpadded DATA frame; a padded frame also requires its padding-length byte. A partial DATA frame without prior body, or any partial HEADERS, CONTINUATION, control, wrong-stream, oversized, malformed, impossible-padded, or length-exceeding frame remains a protocol error and cannot authorize routing. Separately, an exact unknown `system/plain` partial TLS-record watchdog signal may preserve the exact public-IP candidate because it runs before the longer payload observer, but it cannot schedule route-authorizing confirmation until the normal system, app-owned DNS, and multiple local-strategy evidence ladder is complete. A temporary exact-host overlay still requires strict direct HTTP incompletion plus an independently complete usable response through the currently verified owned-Geph listener. Static policy, Discord, YouTube, Googlevideo, external Geph, and external DNS/proxy/PAC/VPN/PF remain excluded. | Active correction after transaction `82D444BE-2F5C-4E7F-85EE-01220B50474F`; review hardening restores the full unknown-host evidence ladder and supersedes only the blanket partial-frame clause in the 2026-08-09 decision; full PR and exact-main qualification required before installation |
| 2026-08-09 | Independent incomplete-response confirmation must use the application protocol negotiated by ALPN. If an eligible unknown direct connection negotiates HTTP/2, a bounded certificate-validating probe may call the response incomplete only after successful response headers and identity-encoded body bytes arrive without `END_STREAM`; reset, EOF, or deadline alone is not enough, and local truncation or compressed content remains unknown. A body that reaches the local byte cap without `END_STREAM` is truncated and unknown, while an exact-cap body is complete only when the stream proves completion. The server's first frame must be non-ACK SETTINGS. Oversized frame headers, standard frame stream-ID violations, fixed-length violations, response-state frames that target anything other than the probe's sole active stream, an orphaned or mismatched `CONTINUATION`, any non-`CONTINUATION` interleaved with an open header block, and an available padded-frame prefix whose padding cannot fit are rejected before waiting for the remaining payload; server push is disabled and every `PUSH_PROMISE` is rejected. A GOAWAY mandatory prefix is validated as soon as available, and interruption may authorize only at an exact frame boundary; any partial frame remaining in the receive buffer is unknown. An unsolicited `206` is rejected, while a ranged `206` requires one valid `Content-Range` within the requested bound that agrees with declared and observed body length. Malformed, duplicate, trailer, or already-exceeded `Content-Length` evidence is rejected immediately. Protocol parse errors, generic TLS or local socket failures, local acknowledgement-write failures, DATA on no-content statuses `204`/`205`/`304`, and `GOAWAY` frames that reject, exclude the active stream, or use a nonzero frame stream ID remain unknown. A `GOAWAY(NO_ERROR)` whose `last_stream_id` includes the active stream is a graceful drain only when no HEADERS/CONTINUATION block is open, so that stream is read until `END_STREAM` or a real transport interruption; later GOAWAY frames may only retain or lower that boundary. Increasing the accepted stream boundary remains a protocol error, while the already eligible stream may finish. The owned-Geph confirmation independently negotiates HTTP/2 and authorizes a temporary exact-host route only for a complete `2xx`/`3xx` with a body-permitting status, identity encoding, no protocol error, and no denial response. HTTP/1.1 remains the fallback only when HTTP/2 was not negotiated. The Geph proof keeps a two-MiB hard cap and a background-only 20-second deadline because some origins ignore the requested range; it remains exact-host cooled and globally bounded. This changes no current request and cannot affect static routes, Discord, YouTube, Googlevideo, external Geph, or external DNS/proxy/PAC/VPN/PF state. | Implemented on `codex/partial-response-recovery` after controlled transaction `C17E2DFE-CC33-4FBE-8C61-8F76418D98C5`; `1047` Python tests plus `41` subtests and `255` script tests pass after review hardening; fresh PR and exact-main qualification required before installation |
| 2026-08-03 | A complete regional-denial page is not a transport failure, and branded browsers cannot be assumed to have the unpublished companion. After an eligible unknown host establishes its exact public `system/plain` route, the daemon may start a background certificate-validating `GET /` against that same IP. The request carries no cookie, path, query, browser storage, or external asset and asks for identity encoding plus a bounded range. It is limited to `128 KiB`, two concurrent probes, eight new exact hosts per minute, and one probe per exact host per ten minutes. Only a syntactically complete HTTP response below `500` other than `429`, whose decoded identity-representation body contains a strong generic regional-denial marker, may request the existing independent owned-Geph semantic confirmation. HTTP chunk framing is removed before matching, so a marker split across chunks is handled without accepting compressed, incomplete, or capped data. A normal, incomplete, malformed, compressed, capped, rate-limited, unowned-backend, non-public-IP, static-policy, Discord, YouTube, Googlevideo, or network-wide-failure case remains inert. The active client stream is never delayed, replayed, closed, or rerouted; a proven exact-host route can affect only later requests. Browser companion remains the authority for path-specific or rendered-only denial and one bounded reload. | Implemented on `codex/generic-semantic-canary`; focused and daemon/traffic regressions pass; full qualification required before installation |
| 2026-08-03 | A generic unknown HTTP/2 client may detect an incomplete body and close its side while the reusable upstream TLS connection remains open. Two bounded client-first observations may be recorded only for the exact system-selected public IP on the unknown `system/plain` route, after valid TLS framing and at least one complete record, between `8 KiB` and `512 KiB`, within 30 seconds. This ciphertext signal never replays the current request, advances the local ladder, or authorizes Geph. A recognized candidate is mutually exclusive with the clean-EOF reducer. It only schedules the existing certificate-validating HTTP completion probe; a complete or unproven response stops. Temporary exact-host geo exit still requires strict local incomplete framing plus an independently complete usable response through verified owned Geph. Normal completion clears provisional evidence, the network-wide guard and global probe cap remain active, and static policy, Discord, YouTube, Googlevideo, external Geph, and external DNS/proxy/PAC/VPN/PF state remain excluded. Rendered regional-denial text remains a separate browser-companion signal and cannot be inferred from transport. | Implemented on `codex/generic-semantic-recovery` after workstation transaction `8E4BA969-2C1D-4B89-B9FA-71478789FF9E`; focused transport and Chromium tests pass; full qualification required before installation |
| 2026-08-03 | Protected YouTube-media `direct_first` recovery treats an orderly complete-record server-first close from `32 KiB` through `512 KiB` as a separate bounded local signal. Two matching closes for the same exact host, strategy, and close kind demote only that local strategy. Once a non-plain fallback is active, one matching medium close may demote it so the next retry continues through the local ladder. A provisional medium close suppresses local-health success even before it has enough evidence to demote a strategy. Short and medium observations do not combine. Late closes, responses above `512 KiB`, and other service groups remain inert. This path never selects Geph or mutates PF, DNS, proxy/PAC/VPN, or external owners. | Active correction after transaction `B06FF48A-C140-4E53-B052-DBEB9CE780BA`; branch `codex/googlevideo-runtime-eof-recovery` passes `986` Python tests plus `41` subtests and `83` Rust tray tests; exact-main requalification is required before installation |
| 2026-08-03 | Protected-local recovery follows the protected service-group invariant, not only the literal `local_bypass` route class. YouTube media remains `direct_first` and never enters Geph, but its local strategy cannot be marked healthy merely because an initial TLS record arrived. One server reset or EOF inside a TLS record, or two matching short server-first closes for the same exact host and strategy inside five minutes, invalidates only protected local strategy state and schedules the existing exact-host local re-sweep. The failed strategy is negatively scored after group cache invalidation. If the failed YouTube-media strategy is `plain`, the exact host starts with the ranked local desync ladder for one minute before direct is re-evaluated. A single orderly short close remains provisional; a non-suspicious completion clears it. State is process-local, exact-host bounded, and cannot mutate PF, DNS, proxy/PAC/VPN, external owners, or select Geph. | Active correction after controlled transaction `D104F3FA-0B0C-4387-919A-AF6666E097DB`; local verification passes with `981` Python tests plus `41` subtests, `83` Rust tray tests, and `21` Chromium companion tests; exact-main requalification is required before installation |
| 2026-08-03 | A generic unknown TLS stream may deliver one or more complete encrypted records and then remain open without downstream progress, so server-first, client-first, reset, and partial-record detectors are not a complete browser-independent signal set. An eligible local route may arm one non-destructive payload-followed-idle observer. The observer does not cancel, replay, or reroute the active stream and encrypted bytes remain non-authorizing. An observation is valid only after TLS framing remains valid and at least one complete TLS record exists; it records only its exact system, app-owned DNS, or named local-strategy stage. Confirmation remains closed until the host has completed system, app-owned DNS, and multiple distinct local-strategy stages. Every network-wide guard evaluation prunes expired partial, zero-payload, payload-idle, and server-first evidence before counting hosts. Only then may one exact-host, original-system-public-IP, certificate-validating HTTP completion probe run under the existing per-host cooldown and a global concurrency cap of four. A complete, malformed, unsuccessful, capped, connection-delimited, or otherwise unproven direct response stops locally. Only strict incomplete direct framing followed by an independently complete usable response through verified owned Geph may learn a temporary exact-host route for a later client attempt. Static policy, direct routes, local bypass, Discord, YouTube, Googlevideo, external Geph, and external DNS/proxy/PAC/VPN/PF state remain unchanged. | Active correction after the exact `6da4c85c5e19422029eb8cca67fabfb87d26ef4c` transaction; `975` Python tests plus `41` subtests pass locally, with fresh PR review, exact-main gates, and protected qualification still required before installation |
| 2026-08-03 | Bypass-aware hotspot sharing is a platform feasibility item, not an implied property of a mobile VPN. Android must prove on physical supported devices that tethered downstream traffic enters the owned adapter despite one-VPN-per-profile constraints, permission-gated tethering control, and possible hardware offload. iOS must not claim transparent Personal Hotspot coverage without a supported public API and signed physical-device proof. Where transparent forwarding is unavailable, Slipstream may expose an explicit authenticated app-owned HTTP/SOCKS relay for opted-in client devices. It may not require root, mutate another VPN or system hotspot configuration, bind broadly to the LAN by default, or send Discord/YouTube through Geph. Unsupported cases fail closed with no network change. | Deferred M4 feasibility gate |
| 2026-08-03 | For an eligible unknown host, one bounded system/plain server-first close remains inert. A second matching close may immediately schedule one rate-limited content-aware probe against the first exact public system-selected IP; it no longer has to repeat through app-owned Xbox DNS and two local strategies before that probe is allowed. Xbox DNS remains the next local fallback for the client path. The existing network-wide failure guard must pass before this early probe is scheduled. The probe preserves hostname certificate validation and strict HTTP framing. Opaque TLS bytes, repetition, and a live Geph listener never authorize a route. Only a proven incomplete local response followed by the existing independently complete owned-Geph proof may learn a temporary exact-host route. Static policy, Discord, YouTube, Googlevideo, external Geph, and external DNS/proxy/PAC/VPN/PF state remain unchanged. | Active correction after transaction `D4B90B18-B73F-418D-AC83-92DA48C4CFE9`; supersedes the 2026-08-01 full-ladder requirement only for matching repeated system/plain server-first closes; exact-main requalification required before installation |
| 2026-08-03 | A timeout from the mutating `launchctl kickstart -k` command is an indeterminate result, not proof that the owned Geph LaunchAgent remained unchanged. One recovery attempt must retain its existing session drain and backend hold while a bounded observer checks for a different listener PID that independently passes exact ownership, executable/config, LaunchAgent, sole-listener, and payload-readiness checks. A verified successor resolves either a completed or indeterminate command as initiated; no successor, shutdown, or an unknown/external listener fails closed. The same indeterminate command cannot be retried until that successor window resolves. The command timeout itself is not raised, external Geph is untouched, and PF, DNS, proxy/PAC/VPN, static policy, Discord, YouTube, and Googlevideo behavior do not change. | Active correction after controlled transaction `38599211-5C24-42B3-953E-D90DD605CB79`; local regressions pass, PR and exact-main requalification required before workstation installation |
| 2026-08-03 | For an eligible unknown host, a server-first TLS close after more than 32 KiB but no more than the existing 512 KiB probe cap and within 30 seconds is ambiguous transport evidence, not a local-route failure. Two matching observations on the exact system-selected plain route may schedule one rate-limited content-aware probe against the first exact public system IP. Opaque byte count never advances the Xbox DNS or local-strategy ladder and never learns a route. The probe must preserve hostname certificate validation and prove a strictly framed incomplete HTTP response; a complete, malformed, unsuccessful, capped, non-public-IP, non-plain, or policy-protected response stops without testing Geph. Only the existing independently complete owned-Geph proof may then learn a temporary exact-host route. Static policy, Discord, YouTube, Googlevideo, external Geph, and external DNS/proxy/PAC/VPN/PF state remain unchanged. | Active contract after controlled transaction `C3CDCD9F-F3A1-4733-9164-3C0A4A3FF5CB`; local regressions pass, PR and exact-main requalification required before workstation installation |
| 2026-08-02 | A generic unknown host that completed the mandatory local evidence ladder may use verified owned Geph once for the current replay-safe request, but opaque TLS payload cannot create or refresh a learned route. Independent confirmation is scheduled when the first owned-Geph payload arrives so a long-lived relay cannot outlive the candidate window; any session-draining replacement remains blocked until active sessions finish. A failed early worker retains exactly one post-drain retry, consumed when the active-session count reaches zero without permitting another retry loop. A live confirmation owns a unique worker token and cannot be expired by elapsed time; its exact token alone may release the host state, while thread-start failure releases that token and its probe cooldown immediately. A post-drain retry reserves the idle Geph drain before consuming its marker, so no new route can race between the zero-session observation and confirmation. The marker captures authorization while the original candidate is live and remains authoritative past candidate expiry until that single reserved retry is consumed. The early worker takes it before releasing its lifecycle session or attempting recovery, so the idle hook cannot launch a concurrent post-drain worker for the same host, and restores it only when an active session blocks the drain; it remains pending while owned Geph is unavailable, is restored after post-drain worker-start failure, and is retried by the monitor after backend recovery. Retained authorizations are insertion-ordered, capped by the shared routing-state bound, pruned when learned or policy-invalid, and evict the oldest excess incident without imposing a shorter relay TTL. Confirmation must reject unsuccessful or incomplete HTTP including `429 local_rate_limited` and require two consecutive complete, usable responses on distinct owned SOCKS sessions under one lifecycle reservation pinned to one exact owned listener PID. Ownership and PID equality are checked before and after each response and again at route commit; KeepAlive or external PID drift rejects the proof. A recovery worker reuses its held drain through proof and commit. If either response fails, route learning remains closed and only the existing session-drained, ownership-verified, at-most-two Geph replacement sequence may retry the same two-response proof under its global incident cooldown. Backend hold clears only after stable proof. Each semantic probe shares one bounded monotonic deadline across SOCKS, TLS and HTTP reads. Static policy, protected routes, Discord, YouTube, Googlevideo, external Geph, and external DNS/proxy/PAC/VPN/PF state remain unchanged. | Active contract; implementation and regressions in PR #298; exact-main protected requalification required before workstation installation |
| 2026-08-02 | A clean-vantage or remote comparison probe is diagnostic evidence only. Remote success may strengthen the diagnosis of a local-path failure, but remote failure, unavailability, rate limiting, HTTP denial, or disagreement never authorizes Geph, marks a host blocked, or fills a missing local stage. Route learning still requires the complete current exact-host local evidence and an independently complete payload through the verified owned Geph backend. | Active invariant after the Ladon audit; diagnostic classifier is near-term backlog |
| 2026-08-02 | Mutable public proxy, relay, VPN-node, and subscription feeds are not Slipstream routing inputs. Runtime import requires a separately reviewed source with pinned identity, signed provenance, schema validation, bounded refresh and rollback, and no imported user secret. Unverifiable generated lists may be retained only as quarantined offline parser fixtures. | Active supply-chain and privacy boundary after the F0rc3Run and VestraNet audit |
| 2026-08-01 | A protected semantic-browser coordination window may replace the exact user-owned Geph PID without invalidating qualification, but PID drift alone is never acceptable ownership evidence. The outer lifecycle harness may adopt a successor only after the normal exact ownership gate revalidates its private record, UID, executable and config paths, LaunchAgent label and PID, and sole listener ownership on `:9954`. It must also prove that the previous exact owned process no longer has the retained identity. Trayless payload and the following KeepAlive replacement are then measured from the verified successor. Unknown, external, conflicting, unchanged, or concurrently surviving ownership fails closed; no artifact is uploaded and no workstation install is authorized. | Correction after protected run `30727352290`; local regressions added, PR and exact-main requalification required |
| 2026-08-01 | An eligible unknown host may supply browser-independent incomplete-response evidence only after repeated bounded server-first TLS closes independently complete the mandatory system route, app-owned Xbox DNS, and multiple-distinct-local-strategy ladder; partial-record and zero-payload observations are separate evidence classes and cannot fill missing server-first stages. A single reset may still advance the older local recovery state and retain one exact same-stage retry inside the five-minute evidence window, but it cannot enter this Geph-authorizing evidence map until that retry repeats the same failure. Claiming the retry consumes the first provisional close; only a matching server-first outcome on that exact attempt completes the pair. Expiry or any non-matching result leaves no provisional observation able to authorize. The verifier must retain and use the first exact system-selected public IP even if the matching retry resolves another address, together with normal hostname certificate validation, identity encoding, a fixed byte cap, and one shared deadline. Only a syntactically valid 2xx/3xx HTTP/1 response whose strictly decimal `Content-Length`, or HTTP/1.1 response whose sole supported `chunked` transfer coding has an unpadded hexadecimal chunk size, is provably unfinished at explicit EOF/reset or bounded idle timeout may continue; generic TLS/socket read errors remain unknown. A chunked response may qualify only with an empty trailer section; a missing empty-section terminator is incomplete, while any trailer field or bytes after the terminator remain unknown. Malformed status syntax including a missing required separator, malformed header/chunk syntax, HTTP/1.0 transfer coding, bodyless responses including `205`, connection-delimited, compressed, unsupported transfer-coded, conflicting-framing, unsuccessful, capped, non-public-IP, non-plain, and static-policy responses remain unknown. This local proof is not route authority: the existing ownership-verified bounded Geph probe must independently return a complete usable response with enough representation-body bytes before the exact hostname is learned; headers, chunk framing, and complete bodyless responses never count toward that threshold. The failed client stream is never replayed. State and probes are exact-host bounded and rate-limited. PF, DNS, proxy/PAC/VPN, external Geph, static direct/local/geo policy, Discord, YouTube, and Googlevideo remain unchanged. | Active contract; implementation and regressions in PR #295; exact-main protected qualification required before workstation installation |
| 2026-08-01 | A browser-proven regional denial or incomplete top-level response may expose an unusable owned-Geph exit even while its verified process and SOCKS listener remain live. After the first complete exact-host semantic probe fails, the daemon may attempt at most two sequential ownership-verified replacements of `dev.slipstream.geph` inside one session drain. Each replacement must start from the exact owned listener, produce a changed owned PID that becomes payload-ready, and be followed by the identical complete-response probe; success stops the sequence immediately. The ten-minute global cooldown applies between semantic-recovery incidents, not between the two bounded replacements in one incident. The exact unknown host is learned only after a complete usable probe. Busy, cooldown, shutdown, unavailable, unchanged, external, conflicting, or still-unusable-after-two states fail closed without route learning. PF, DNS, proxy/PAC/VPN, external Geph, static policy, Discord, YouTube, and Googlevideo are unchanged. | Active; PR #293 merged as `62aabd64d3f9dd0fd5f08401b198fc2ee35ae37d`, protected run `30711121048` passed, and the ordinary-browser delivery gap is handled by the separate transport-evidence decision above |
| 2026-07-30 | For an eligible unknown TLS host, an owned route attempt that reaches its bounded first-payload deadline after sending the complete buffered TLS first flight but before any server byte reaches the client is replay-safe zero-payload evidence, not an indefinitely committed stream. The daemon must close that exact attempt before continuing the frozen system -> app-owned Xbox DNS -> distinct local-strategy -> verified owned-Geph sequence. Explicit EOF and bounded timeout may satisfy one attempted stage; cancellation, connect failure before the flight, generic probe error, incomplete address-race evidence, or any delivered server byte may not. The network-wide guard and complete multi-stage proof remain mandatory. Static protected local, direct, reviewed geo-exit, no-SNI, Geph infrastructure, external Geph, Discord, YouTube, and Googlevideo remain outside this generic path. | Active contract; implementation and deterministic handler regressions in `codex/unknown-stall-fallback`; exact-main and protected requalification required before workstation installation |
| 2026-07-30 | Physical Windows reboot qualification is a versioned, two-phase operator transaction rather than a simulated SCM restart. `prepare` may begin only from exact service/active-record absence, installs the real production host through `manage install`, verifies automatic-start plus committed owner/intent/active-install identity, preserves an independent sentinel, snapshots DNS/proxy/PAC read-only, and atomically records the pre-reboot boot/process evidence. It never invokes a reboot. After an explicit real restart, `resume` requires a changed `LastBootUpTime`, exact post-boot SCM/path/SHA/generation readiness, a process created during the new boot, unchanged sentinel and network-settings snapshot, then uses `manage uninstall` and proves terminal product absence. Any failure attempts rollback only after protected transaction and current owner identity agree; mismatch refuses mutation. Static CI may parse and freeze the harness but cannot claim a physical reboot result. Architecture-dependent binaries and lifecycle preflight require native AMD64 and ARM64; the physical OS-level transaction may run once on a disposable native host matching the selected artifact unless hardware-, driver-, or ABI-specific behavior requires another architecture. The gate does not compose production networking, mutate routes/DNS/proxy/PAC/VPN, install/remove a driver, or touch external processes/services. | Active; PR #287 and exact-main native run `30554494634` passed on AMD64/ARM64; exact ARM64 artifact `8764371538` passed the physical Parallels Windows 11 reboot and uninstall transaction |
| 2026-07-30 | Windows production-host reboot admission is separate from a physical reboot claim. The exact owned service must be registered as automatic-start, own-process, normal-error-control, and that complete configuration must be re-read before install, start, crash recovery, or boot-entry worker activation can be accepted. Automatic boot requires a matching active-install record and durable `Running` intent. The controller-owned initial install/start may run before that post-readiness commit only when SCM passes the exact `--slipstream-managed-start-v1` argument; unmarked boot entry cannot use this exception. Durable `Stopped` intent exits cleanly without starting the worker; missing, interrupted, unknown, or inconsistent evidence fails closed. Only an explicit management start may change `Stopped` back to `Running`. Configuration drift fails closed for commands that can leave the service running, while exact stop and uninstall remain available so cleanup cannot be blocked by the same drift. Native AMD64 and ARM64 must exercise direct SCM start under stopped intent, inject demand-start drift, preserve an independent sentinel, and prove terminal absence. This gate may not reboot the runner, compose production networking, or mutate routes, DNS, proxy/PAC/VPN, drivers, or external processes/services. | Active; PR #279 merged as `0d4bf269a3261c5f8263da051de805e32b8f030f`; exact-main native AMD64/ARM64 run `30511021761`, CI `30511021763`, and audit `30511021766` passed |
| 2026-07-30 | Production Windows service-host crash recovery is a separate disposable public-CLI qualification, not production networking composition. It must prove exact-handle termination, PID-reuse-safe process replacement, bounded recovery, repeated-recovery idempotence, independent-owner preservation, and exact uninstall without mutating routes, DNS, proxy/PAC/VPN, drivers, or external processes/services. [RESILIENCE.md](RESILIENCE.md#windows-production-host-evidence) defines the evidence and terms. | Active; PR #277 merged as `0ed37e7b828bb642700d6191e10206061c27c525`; exact-main native AMD64/ARM64 run `30505427268`, CI `30505427291`, and audit `30505427304` passed |
| 2026-07-30 | Production Windows service-host generation recovery is a separate disposable CLI qualification, not production networking composition. Two byte-distinct builds of the real `slipstream-windows-service.exe` must each derive their identity from their current executable, install through `manage install`, and uninstall through `manage uninstall`. Generation 2 may start only after generation 1 proves the exact SCM service, content-addressed payload, owner record, and active-install record absent while retaining a matching durable absent intent; the same runtime root is reused and an independent sentinel must survive. Final absence is mandatory on native AMD64 and ARM64. The gate may not mutate routes, DNS, proxy/PAC/VPN, drivers, or external processes/services. | Active; PR #275 merged as `ae4d47efdf8b3d15f5242eb767a809b5c775e75e`; exact-main native AMD64/ARM64 run `30501851242`, CI `30501851261`, and audit `30501851254` passed |
| 2026-07-30 | Windows service-generation recovery is an isolated disposable update/uninstall prerequisite, not an in-place updater or production-host composition. One exact owned service name and runtime root must run generation 1, prove its SCM registration, executable payload, and active-install record absent, then admit a byte-distinct generation 2. The owner record and installed hash must match each generation, an independent sentinel must survive both cycles, and final cleanup must be exact. The gate may not mutate routes, DNS, proxy/PAC/VPN, drivers, external processes/services, or production networking. | Active; PR #273 and exact-main native run `30497886810`, CI `30497886818`, and audit `30497886814` passed on `7f265549d727db93b8c0a7861808cc5f59784527` |
| 2026-07-30 | Windows capture-generation recovery is an isolated disposable gate, not driver reinstallation. One exact test-owned Wintun name must complete generation 1, prove its `/32`, address, session, and adapter are absent, then repeat as generation 2. The system route identity must match before, between, and after both cycles. The gate may not mutate default routes, DNS, proxy/PAC/VPN, external adapters/routes, processes, services, or the production SCM host. | Active; PR #271 merged as `3a26653a2b221d757834cdb8ceb53f95c4589906`; exact-main native AMD64/ARM64 run `30494843668`, CI `30494843656`, and audit `30494843671` passed |
| 2026-07-29 | Windows route-change detection is an isolated read-only boundary. Version 1 may subscribe through `NotifyRouteChange2`, retain at most 64 numeric-prefix events, and feed an observed change into the sealed transition issuer, but it may not mutate routes, sockets, adapters, DNS, proxy, PAC, VPN, processes, services, or the production SCM host. Cancellation may not hold callback state; an invalid handle or rejected cancellation retains callback context rather than risking use-after-free. Native AMD64/ARM64 qualification must prove active-token invalidation, exact test-owned route cleanup, baseline-route recovery, and adjacent independent-owner coexistence before this boundary may advance. | Active; PR #269 merged as `66f0bb697aa60b4387d4e4544d6ea06d2fffbae5`; exact-main native AMD64/ARM64 run `30490498603`, CI `30490498586`, and audit `30490498662` passed |
| 2026-07-29 | IPv4 TCP Wintun-to-selected-stack qualification is an additive development-only boundary. A real Windows socket must provide the SYN, handshake ACK, and request payload through one exact owned route and Wintun session; pinned `smoltcp 0.13.1` must emit the SYN-ACK and response packets returned through that same session. The native proof may not manually construct handshake or response packets and must remove its exact route, address, session, and adapter on AMD64 and ARM64. Frozen IPv4/IPv6 UDP modules, production networking, default routes, system DNS, external proxy/PAC/VPN, external adapters/routes, and every Discord/YouTube Geph edge remain unchanged. Production service-host composition remains closed until the independent disposable resilience gates pass. | Active; PR #267 merged as `0a787ee284c6e12fe9394a707ceaaff9e13deacf`; exact-main native AMD64/ARM64 run `30481891835`, CI `30481892061`, and audit `30481891839` passed; route churn passed separately in PR #269 and exact-main run `30490498603` |
| 2026-07-29 | IPv6 UDP Wintun-to-selected-stack qualification is additive and may not mutate frozen IPv4 `raw_packet_udp_v1`. A separate `raw_packet_udp_ipv6_v1` boundary accepts one fixed-MTU Layer 3 IPv6 request, exposes only its validated UDP payload, and emits one checksum-valid IPv6 response packet for Wintun injection. The real disposable Windows proof must retain the exact captured packet, remove the manual IPv6 response builder, and pass on AMD64 and ARM64 with exact route, address, session, and adapter cleanup. The evaluation crate remains a development-only dependency; production host networking, default routes, system DNS, external proxy/PAC/VPN, external routes, and every Discord/YouTube Geph edge remain closed. | Active; PR #265 merged as `9979889d82316f21701f1ef8304ffe3b8a11bb7d`; exact-main native AMD64/ARM64 run `30476588359`, CI `30476589552`, and audit `30476588735` passed |
| 2026-07-29 | The first real Wintun-to-selected-stack handoff is an additive disposable qualification boundary, not production service-host composition. A real OS IPv4 UDP request must cross an exact owned route into Wintun, enter the pinned `smoltcp 0.13.1` Layer 3 stack as the exact captured packet, and return to the OS only from the stack-emitted response packet. The boundary admits one fixed-MTU request and response, fixed queues, fixed poll steps, and structured fail-closed errors; the native fixture must remove its exact route, address, session, and adapter. `slipstream-userspace-stack-evaluation` remains a development dependency of the Windows adapter, and production source may not reference the boundary. IPv6 UDP, TCP, and production host composition remain separate gates. No default-route, system-DNS, external proxy/PAC/VPN, external adapter/route, or Discord/YouTube geo-exit behavior is authorized. | Active; PR #263 merged as `105551ec27f8139e455783b7ae2bf89d63812166`; exact-main native AMD64/ARM64 run `30472082661`, CI `30472083693`, and audit `30472083055` passed |
| 2026-07-29 | The disposable Windows packet-adapter workflow is also the native-architecture gate for frozen packet-flow ownership and selected-stack/native-connector composition. Every predecessor contract and crate must trigger the workflow on both pull requests and main pushes. Both the AMD64 `windows-latest` and ARM64 `windows-11-arm` jobs must first prove the exact runner architecture, then execute the complete frozen packet-flow target and complete composition crate before the existing real Wintun lifecycle, exact-route, capture/injection, coexistence, and cleanup gates. Passing these adjacent gates proves architecture and native-loopback compatibility; it does not prove a Wintun-to-stack handoff or authorize production-host networking. | Active; PR #261 merged as `c154f2d880d1d4aad34c83c813a03f11006b5d4e`; exact-main native AMD64/ARM64 run `30465700678`, CI `30465701374`, and audit `30465700386` passed |
| 2026-07-29 | Compose selected-stack v1 and native-connector-effect v1 only through a new additive test-only contract; neither predecessor changes. Client-to-backend payload must pass the exact byte-owner effect and selected stack before the already-bounded connector queue owns it. Native backend reads enter a separate bounded exact-flow queue only after flow, backend, transport, policy edge, expiry, capacity, and reducer-issued contiguous sequence preflight. A read error must precede progress and retain no frame; an oversized UDP datagram is discarded rather than truncated and does not advance sequence. Once retained, selected-stack failure must precede mutation and keep the complete frame for one retry. Reverse delivery revalidates exact flow, backend, transport, and sequence. Numeric loopback and the deterministic in-memory Layer 3 pair are the only effects. Discord/YouTube and UDP remain excluded from Geph. Wintun, adapters, routes, DNS, proxy, PAC, VPN, processes, services, external endpoints, and production-host composition remain closed until separate disposable AMD64/ARM64 gates pass. | Active; PR #259 merged as `7abaf556dd98139b0fdcabce0f203f4e9a4a3005`; exact-main CI `30438309120` and audit `30438309270` passed |
| 2026-07-29 | Native Windows connector writes cannot be the byte-owner's atomic effect because a TCP write may expose a prefix before a later failure. The frozen byte owner therefore transfers the complete authorized client frame atomically into a separate bounded connector-owned queue. Native TCP writes later commit exact positive prefix progress and retain only the exact suffix; an error means no progress and retains the complete queued frame. UDP commits one complete datagram or no progress. Every write revalidates the retained flow key, backend, and transport. Local bypass accepts only the local engine; geo exit accepts only Smart DNS or Geph; Discord and YouTube reject Geph, and Geph rejects UDP at this boundary. Version 1 is test-only and uses numeric loopback endpoints, with no Wintun, route, DNS, proxy, PAC, VPN, process, service, external endpoint, or production-host composition. | Active; PR #257 merged as `3b9075d8b63e12e9ce93b2a3ac973005f3d43c13`; exact-main CI `30427162038` and audit `30427162047` passed |
| 2026-07-28 | Once the protected owned-Geph producer publishes its owner-private `ready` file, it shares user-level resources with the semantic-browser consumer and may not begin cleanup until that consumer publishes the validated owner-private `release` file or the bounded coordination deadline expires. A late Geph broker/auth failure is retained as the primary fail-closed result, but cleanup is deferred until release so the producer cannot remove the Chromium native host or verify a daemon-free boundary while the consumer still owns them. This ordering does not relax the upstream rate-limit block, authorize an artifact, or permit workstation installation. | Active; PR #252 and exact-main CI/audit passed, protected account-backed requalification awaits the upstream daily reset |
| 2026-07-28 | Chromium and macOS Safari incomplete-response v2 use read-only `webRequest` observers. `onBeforeRequest` retains only an opaque request ID, tab ID, normalized hostname, and expiry for an HTTPS top-level GET; `type=main_frame` plus `frameId=0` establishes top-level scope, while an omitted optional `parentFrameId` is accepted and any present non-root parent is rejected. `onBeforeRedirect` and `onCompleted` remove that candidate; the terminal `onErrorOccurred` may emit a signal only after exact request, tab, host, and expiry correlation. Tracker operations are serialized so redirect-chain cleanup cannot race the next HTTPS hop, and ephemeral `storage.session` permits only worker-restart continuity. The final event still accepts only exact `net::ERR_CONTENT_LENGTH_MISMATCH` and `net::ERR_INCOMPLETE_CHUNKED_ENCODING`; raw errors, paths, and queries remain browser-local. Protected run `30393151116` showed that Chromium `webNavigation.onErrorOccurred` missed the post-commit truncated-body fixture, run `30411915972` showed that real Chrome final error details omit `method` and `parentFrameId`, and run `30561342773` isolated the remaining pre-signal `onBeforeRequest` correlation assumption after explicit fixture EOF. Chromium documents event fields and error strings as version-sensitive, so the frozen allowlist and protected current-Chrome gate detect drift; macOS Safari remains separately runtime-unqualified. Ambiguous errors remain rejected. No blocking, redirecting, header access, or request mutation is authorized. | Active; correction after protected run `30561342773` remains gated before installation |
| 2026-07-30 | The real Chromium incomplete-response event contract is an ordinary required CI gate, independent of the rate-limited account-backed product qualification. Stable Chrome for Testing runs in a fresh owner-only profile against a deterministic truncated HTTPS fixture and an owner-only native stub that can return only the fixed accepted response. Passing requires the exact privacy-bounded v2 signal, one reload, complete CSS/JavaScript/image resources, and one browser-ready callback. This gate installs no product, starts no Geph, creates no PF state, and mutates no system DNS/proxy/PAC/VPN. It does not replace the protected full-path gate; it prevents browser API drift from consuming that scarce external qualification window. | Active |
| 2026-07-28 | Browser semantic signal v2 is an additive, frozen contract for a top-level incomplete HTTPS navigation; v1 remains byte-for-byte compatible. Chromium accepts only its browser-owned `net::ERR_CONTENT_LENGTH_MISMATCH` and `net::ERR_INCOMPLETE_CHUNKED_ENCODING` events. The URL and raw browser error remain local; native messaging receives only a normalized HTTPS hostname and the fixed `incomplete_response` category. Static direct, `direct_first`, local-bypass, and reviewed geo-exit policy always wins. An eligible unknown host may be learned only after the ownership-verified bundled Geph returns a bounded syntactically complete 2xx/3xx HTTP response within one shared SOCKS/TLS/HTTP deadline. Partial, oversized, timed-out, compressed-denial, and ambiguous responses fail closed. The transparent proxy never replays the failed request; a successful proof permits only one same-host top-level reload. Safari source may share the contract but remains separately runtime-unqualified. The path never mutates external DNS, proxy, PAC, VPN, PF owners, or routes Discord/YouTube through Geph. | Active contract; Chromium event source superseded by the read-only webRequest decision above |
| 2026-07-28 | A workstation installation may use only the exact app bundle that passed the protected account-backed owned-Geph and semantic-browser qualification. The protected workflow therefore packages and uploads that in-job bundle only after its always-run cleanup proof succeeds. A separately built exact-main CI artifact is not interchangeable even when the commit SHA matches. The uploaded artifact name includes the exact commit SHA and contains an SHA-256 manifest for the inner app ZIP; download still verifies both GitHub's artifact digest and the inner digest before any privileged mutation. | Active |
| 2026-07-28 | YouTube remains protected from every Geph edge, while its control and media families use different local-only ladders. Web/control/static families (`youtube.com`, `youtu.be`, `ytimg.com`, `ggpht.com`, `gvt1.com`, `gvt2.com`) remain `local_bypass/fake_only`. Media under `googlevideo.com` is `direct_first/direct_first`: every connection tries plain TLS first, including when a prior local fallback is cached, then may use only the bounded local desync ladder. A dead-host cooldown retains exactly one plain attempt plus one local fallback attempt, so the cooldown cannot collapse this route back to direct-only. A controlled exact-artifact workstation run proved the page and player API but timed out on the current exact Googlevideo CDN edge under direct-only routing; that is concrete evidence that a single direct attempt is not an adequate fail-safe. Googlevideo never enters Geph, Smart DNS, app-owned Xbox DNS, semantic promotion, or generic unknown-host learning. Shared first-match manifest validation, route-circuit contracts, packaged classification, and handler tests freeze these boundaries. No system DNS, proxy, PAC, VPN, PF owner, or global QUIC/UDP policy changes. | Active; supersedes the 2026-07-25 direct-only media decision |
| 2026-07-28 | Complete exact-host route proof and current owned-Geph readiness are separate states. Only an eligible unknown TLS host that already completed the frozen system, app-owned Xbox DNS, distinct local-strategy, and network-wide evidence gates may wait up to five seconds for a transient exact-owned `:9954` recovery. The wait actively performs a bounded owner-exact listener/control probe and therefore does not depend on the periodic network-monitor cadence; ownership conflict and non-owned port state are rechecked on every iteration. Its replay-safe first flight may perform the same bounded real-payload qualification already allowed to the independent confirmation worker even while a previous global backend hold is active. A successful exact-owned payload clears that stale hold so immediately following page resources do not fall back for another 30 seconds; a failed payload leaves the hold intact. A concurrent background confirmation may satisfy the same already-proven request, but ordinary timeout, missing proof, protected/direct/static policy, candidate expiry, an external port, an ownership conflict, or an unknown listener fails immediately and never selects Geph. Discord and YouTube remain excluded. | Active |
| 2026-07-28 | An installed root-owned Slipstream daemon may be attested only inside the same bounded privileged transaction that installed it. The frozen install directory and daemon remain mode `0700`; source-mode CI uses root-only `0700/0600`. Baseline DNS and HTTPS qualification runs as the console user through fixed macOS `/usr/bin/dscacheutil` and `/usr/bin/curl` commands, not by executing or reading the installed daemon. The curl child ignores user config and proxy environment, uses only HTTPS, pins the candidate address, verifies TLS, and must return bounded HTTP evidence. The privileged side verifies the exact daemon path, owner, mode, and expected SHA-256, then emits only bounded owner-readable evidence for the unprivileged coordinator. That evidence lives in root-owned system Application Support so reboot does not erase it. A sibling root-only hard link witnesses the installed inode: its exact device/inode and link count are part of the contract, so deleting or replacing the installed runtime invalidates stale evidence without exposing daemon bytes to the tray. Commit requires that evidence plus one coherent fresh owned launchd, listener, StatusV2, and private-PF snapshot; a bounded retry absorbs only the legitimate `dormant` to `active` publication boundary. The evidence remains a time-of-install snapshot rather than a lease on future PF state, so later lifecycle checks verify the current daemon and PF independently while retaining the attested PID and immutable artifact identity. Any attestation or later smoke failure runs exact rollback and proves the launchd label, plist, private PF state, token, status, socket, evidence, witness, and root runtime absent before reporting success. This transaction must pass commit and daemon-free rollback on a disposable Mac before another primary-workstation attempt. | Active |
| 2026-07-28 | The protected Chromium harness may adapt an extensionless but metadata-valid Chrome for Testing bundle only by copying the complete validated bundle into one real owner-private `.app` inside the fresh temporary profile. LaunchServices, process admission, liveness, diagnostics, and cleanup bind to the copied executable and copied helper family, plus the expected UID, exact profile argument, retained process group, and exact launcher label. Source-bundle symlinks are not ownership evidence: protected run `30316469657` showed that a `.app` whose `Contents` linked back to the extensionless source let the main process launch but caused sandboxed helper Mach rendezvous denial and network-service termination. The copied bundle cannot be global or retained and is removed only after exact browser and launcher absence is proven. | Active; supersedes the 2026-07-27 extensionless-wrapper decision |
| 2026-07-27 | An upstream owned-Geph `AuthError::RateLimited` is an external protected-qualification block, not target-site or routing-regression evidence. The gate preserves the safe reason `cannot get token: rate limited`, stops payload retries immediately, completes exact owner-only cleanup, and must not hot-loop the account before the broker's UTC-day bucket resets. This state never authorizes a workstation install, routing change, external-Geph fallback, or relaxation of the browser gate. | Active |
| 2026-07-27 | An ownership-verified Geph process and SOCKS listener are readiness prerequisites, not payload-health evidence. A protected failure must identify whether the stall occurred in SOCKS CONNECT, TLS handshake, HTTPS request write, or response read and may expose only a bounded secret-redacted tail of owner-private Geph stdout/stderr before cleanup. Exact account secrets and labeled credentials/tokens are always removed from diagnostics. A transient protected-run payload failure does not authorize production routing changes or workstation installation. | Active |
| 2026-07-27 | The protected Chromium harness may adapt an extensionless but metadata-valid Chrome for Testing bundle only with a real owner-private `.app` directory inside its fresh temporary profile whose `Contents` entry links to the source bundle. A whole-bundle symlink is rejected because LaunchServices canonicalizes it back to the extensionless path. Browser admission, liveness, and cleanup remain bound to the real resolved executable, UID, bundle helper family, exact profile argument, retained process group, and exact launcher label. The wrapper cannot be global, retained, or used as ownership evidence, and it is removed only after exact browser and launcher absence is proven. | Superseded 2026-07-28 by full private bundle materialization |
| 2026-07-27 | A Chrome executable must not be started directly by the disposable qualification LaunchAgent. Protected runs `30270341870`, `30279476090`, and `30282319977` produced Mach rendezvous `1100` under manual identity drop, an Aqua LaunchAgent, and `SessionCreate`; run `30284938688` changed the failure to `1102` even with `--no-sandbox`. The sandbox switch is therefore removed rather than accepted as a production approximation. The exact user LaunchAgent must ask LaunchServices to open sandboxed Chrome in the console user's Aqua session and wait for that application. Browser ownership requires the expected UID, Chrome bundle executable family, and unique owner-only profile argument. After admission, the proven browser process group extends ownership only to same-UID helpers from that bundle; each complete observed identity is revalidated before a signal. Cleanup must boot out the exact launcher label, capture launcher and browser diagnostics before profile removal, and prove browser and launcher absence. If bootstrap fails before launcher identity is returned, or launcher identity succeeds but browser admission times out, exact browser absence must remain stable for a bounded post-bootout quiet window because LaunchServices may still be completing the asynchronous request. Secret isolation and the prohibition on workstation or external-network mutation remain unchanged. | Active |
| 2026-07-27 | Chromium semantic runtime qualification belongs in the protected manual main-only account-backed Geph workflow, not ordinary PR CI and not a workstation. The real unpacked extension, stable Chrome origin, packaged Rust native host, owner-only daemon socket, packaged daemon, private PF anchor, and ownership-verified Geph must be composed in one disposable run. A local HTTPS fixture may deterministically provide only the browser's first denial page and second styled page; it is mapped inside one fresh Chrome profile with an untrusted certificate accepted only by that process. The daemon must independently fetch the same generic hostname through real owned Geph and persist a future exact-host route before the gate can pass. Exactly one reload plus CSS, JavaScript, image, and marked nonblank DOM are required. No production route override, test Geph port, system DNS change, certificate installation, external proxy/VPN mutation, or site policy is admitted. The root harness must not inherit the Geph account secret. Cleanup must prove absence of the daemon, private PF state, token, semantic socket, learned-route runtime, fresh Chrome profile, native host manifest, owned Geph process/LaunchAgent, Keychain item, and app runtime. | Active |
| 2026-07-26 | The Chromium semantic companion is a detector, not a route owner. Its top-frame content script evaluates bounded visible text locally and sends only a fixed category plus confidence. The service worker derives the hostname from browser-owned sender metadata, rejects IP and non-HTTPS pages, and sends the frozen semantic-signal v1 object through a native host restricted to one stable extension origin. The Rust host revalidates the exact object and exposes only the daemon's fixed private response. The daemon keeps semantic evidence separate from transport learning and independently confirms a usable exact-host response through ownership-verified bundled Geph before learning. One delayed reload is allowed only after confirmation was scheduled and only while the tab remains on the same hostname; rejection or cooldown cannot loop. Registration occurs only from a real macOS app bundle, is user-scoped and mode `0600`, and uninstall removes only an exact owned manifest. A foreign or symlinked manifest is left untouched and cannot block application removal. No URL, path, query, page text, cookies, storage, forms, DNS, proxy, PAC, VPN, PF, or per-site rule crosses this boundary. Safari remains a separate signed-extension gate. | Preview |
| 2026-07-26 | Browser semantic evidence enters the root daemon only through a fixed four-byte length-framed JSON protocol on the exact `/var/run/slipstream-semantic.sock` path. A lifetime supervisor follows the current non-root console session: it creates or rebinds the listener after login or fast-user switching, verifies ownership and mode `0600` before listening, and closes the old listener while no eligible console user exists. Replay and host cooldown state remain bounded and expiring; responses expose no hostname; active or non-socket replacements are refused; cleanup removes only the exact retained socket inode. The local user boundary is not browser authentication: a later native-messaging host must restrict the exact extension origin. A semantic denial is a distinct geo-restriction evidence class, not a shortcut into the local transport-failure candidate map. It can request only a separate exact-host HTTPS GET through the currently ownership-verified bundled Geph; the returned HTTP response must be usable and must not contain the same bounded regional-denial semantics before an expiring route can be learned. Existing transport-driven learning still requires its complete system, app-owned DNS, local-strategy, and network-wide gates. There is no localhost HTTP endpoint and no StatusV2 hostname expansion. | Active |
| 2026-07-26 | Owned Geph process, control RPC, and listener readiness are not sufficient route health. Only hard canaries that require real payload may contribute restart evidence, and a restart requires repeated failure across multiple geo-exit hosts, current ownership of the exact `:9954` listener, the existing rate limit, and the existing drain-before-kickstart lifecycle. Soft canaries and every external or unverified listener contribute no restart evidence. When the exact owned backend later makes a verified down-to-up transition, Slipstream may retry a bounded set of still-eligible exact-host confirmations whose cooldown was consumed by backend failure; static protected routes remain excluded and no other recovery state is reset. | Active |
| 2026-07-26 | Slipstream does not decrypt arbitrary HTTPS traffic or install a local root certificate to detect semantic regional denial. Transparent transport evidence cannot classify a successfully rendered denial page. A future browser companion must use an authenticated, versioned, privacy-bounded contract carrying only normalized host, fixed semantic category, confidence, and bounded freshness; it must not send path/query, page text, body, cookies, form data, or arbitrary script output. Such a signal is evidence, not authority: protected local/direct policy still wins and temporary geo-exit learning requires an independently healthy, ownership-verified Geph payload. | Active |
| 2026-07-26 | A successful connect, HTTP main document, or first TLS payload is not complete browser-route health. Qualification must use a fresh owner-only browser profile and require the main document, mandatory CSS/JavaScript/images, and a nonblank styled DOM; cached bare HTML or a single `200` cannot pass. For eligible unknown TLS hosts only, an upstream reset or syntactically incomplete TLS record inside the first 32 KiB and 10 seconds is exact host-and-stage route evidence. An orderly short server-first EOF is ambiguous and requires two observations for the same host and stage inside five minutes. Real relay order is derived from direction-completion timestamps because closing downstream after upstream EOF can wake the client reader before task observation; a downstream write failure is client-side cancellation evidence and is excluded. This evidence may advance only the next connection through the existing system, app-owned Xbox DNS, and local-strategy stages; a stream that already exposed server bytes is never replayed. Temporary Geph learning still requires complete multi-stage evidence, two distinct local strategies, the network-wide guard, and a real payload from the currently ownership-verified bundled listener. Static local-bypass, direct, and reviewed geo-exit policy wins; Discord, YouTube, Googlevideo, no-SNI traffic, external Geph, and external DNS/proxy/PAC/VPN never enter or change through this path. | Active |
| 2026-07-26 | Installed macOS cleanup identifies the KeepAlive daemon by the exact launchd service target `system/dev.slipstream.tproxy`, not only by the current plist contents. Service-target `bootout` is attempted first because disposable qualification and migrations may atomically rewrite the plist after the job was loaded; plist-path bootout remains a compatibility fallback. Cleanup polls `launchctl print` for bounded, exact `Could not find service` evidence. A successful command alone is not quiescence proof, and no owned PID may be signalled while the job is still loaded or its absence is indeterminate. PF is restored to a safe boundary before returning an incomplete cleanup. | Active |
| 2026-07-26 | Unknown TLS recovery is one policy-driven, exact-host ladder rather than a site list. Before any server byte reaches the client, the buffered first flight remains replay-safe and one request may continue through the exact pre-PF system destination, app-owned Xbox DNS used only for that connection, and the local strategy ladder. Verified owned Geph is the final candidate only after system and Xbox confirm zero payload, at least two distinct local strategies also confirm zero payload across every started address candidate, the network-wide failure guard is clear, and the currently PID/executable/config/listener-verified owned Geph returns a real payload for that exact host. An explicit bounded first-payload timeout after the complete TLS first flight is replay-safe zero-payload evidence; cancellation, connect failure, generic probe error, and incomplete address-race evidence are not. Once the complete system, Xbox DNS, and two-strategy proof exists, remaining untried local strategies add delay but no authorization and must not postpone the bounded owned-Geph confirmation. The first server byte commits the route and forbids replay; partial streams use the separately gated framed-record path. Static protected local, direct, reviewed geo-exit, no-SNI, Geph infrastructure, and external Geph remain excluded. Discord and YouTube never enter Geph. No system DNS, proxy, PAC, VPN, global QUIC/UDP rule, or per-site policy is changed. The learned exact-host overlay is private, bounded, and expiring. | Active |
| 2026-07-26 | A stale or temporarily missing StatusV2 snapshot is not proof that the root daemon is dead. The tray watchdog must first perform a bounded read-only loopback-listener check. It prefers the PID and mapped executable from `lsof`, but current macOS can hide a root listener from an unprivileged tray; in that case only the PID exposed by `netstat` may be used, followed by an exact installed command and root-owner check. Any mapped executable mismatch remains terminal. The privileged script repeats the stronger root `lsof` ownership proof immediately before restart, so prompt delay cannot kill a recovered process and an unknown listener is never accepted or touched. Automatic recovery may never write a durable `launchctl disable` override: after a bounded restart attempt it may boot out the owned job and clear only Slipstream's owned network state, while preserving the user's explicit enabled intent for a later repair. System inspection commands run by the daemon have fixed deadlines and do not inherit malloc-debug environment variables, so a blocked `pfctl`, `scutil`, or route probe cannot indefinitely stop status publication or flood the root log. This changes no DNS, proxy, PAC, VPN, external PF anchor, or Geph routing policy. | Active |
| 2026-07-26 | A generic unknown hostname may receive a temporary exact-host `geo_exit` overlay only after stronger evidence than a connection failure, stage attempt, successful first payload, or successful Geph probe. The daemon incrementally parses public TLSCiphertext headers without decrypting traffic. The system-selected destination, app-owned Xbox DNS destination, and at least two distinct local strategies must each complete at least one record and then leave a following syntactically valid TLS record incomplete beyond the idle bound. A complete quiet record is not failure evidence. A network-wide failure guard must remain clear, and the explicitly enabled, PID/executable/config/listener-verified owned Geph must deliver a real HTTPS payload for that exact host. Static policy always wins, so protected local, direct, reviewed geo-exit, no-SNI, and Geph infrastructure traffic cannot enter this path. Candidate, evidence, in-flight confirmation, and confirmation-cooldown state are time-bounded and capped. The overlay is private runtime state, mode `0600`, and expires after one hour so the local path is re-evaluated. Its classification remains active during an owned-Geph cooldown so the retry preserves the exact pre-PF system fallback instead of replaying the already-failed local ladder, but the learned route may dial Geph only while the current listener remains ownership-verified on the owned port. Repeated owned-Geph misses forget the overlay early. External Geph, VPN, DNS, proxy, and PAC remain untouched. This is evidence-driven route discovery, not a per-site rule or a general local-failure-to-VPN fallback. | Active |
| 2026-07-25 | YouTube remains protected from every Geph edge, but “protected” no longer means one transport strategy for the entire service. Web/control/static families (`youtube.com`, `youtu.be`, `ytimg.com`, `ggpht.com`, `gvt1.com`, `gvt2.com`) stay `local_bypass/fake_only`. Media delivery under `googlevideo.com` is `direct_passthrough/direct` because the exact workstation A/B test showed direct HTTP `206` payload while the former fake-only transparent path produced repeatable TLS EOF/alert failures. First-match manifest validation freezes both exact forms, route-circuit and recovery paths reject Geph, and packaged CI classifies representative media and web hosts through the built daemon. This changes no DNS, proxy, PAC, VPN, QUIC, or user route. | Superseded 2026-07-28 by plain-first media with bounded local-only fallback |
| 2026-07-23 | Compose frozen Windows packet-capture v4 and IPv6 fragment-input v1 only through a new additive test-only contract. Classification runs before fragment state. Every retained assembly belongs to one exact capture generation, flow, source, destination, transport, and policy result; the first fragment and completed packet must also preserve the classified ports. Same-identification input from another flow is rejected without evicting the owner. RFC 6946 atomic fragments bypass matching, expiry, and capacity. An ordinary assembly expires at the earlier of capture evidence expiry and the 60-second fragment timeout, which is five seconds under capture v4. Direct passthrough, malformed input, and tuple mismatch do not allocate. Native packet effects, Wintun, routes, sockets, services, and production-host composition remain closed. | Active |
| 2026-07-23 | Do not treat the `smoltcp 0.13.1` `proto-ipv6-fragmentation` feature as evidence of IPv6 ingress reassembly. Source inspection and an executable raw-fragment harness show that its IPv6 path sends `Next Header = Fragment` through the unsupported-protocol branch and does not deliver the UDP payload. Preserve frozen stack-selection v1 and add a separate effect-free pre-stack fragment-input v1 contract. It accepts only a Fragment Header immediately after the IPv6 base header, retains at most two 4096-byte assemblies with at most 16 fragments each for 60 seconds, reconstructs exact in-order and out-of-order packets, processes RFC 6946 atomic fragments without allocating or touching reassembly state, and fails closed on overlap, conflicting headers or sizes, reserved bits, malformed alignment, or capacity growth. A completed packet must reach the selected stack with its original UDP source endpoint. Windows capture, native connectors, Wintun, routes, DNS, proxy, PAC, VPN, processes, services, and the production host remain uncomposed. | Active |
| 2026-07-23 | Qualify the first selected-stack execution boundary in a new test-only crate instead of adding Windows adapter dependencies to the frozen stack-selection crate. The adapter accepts only the exact flow identity, tuple, and borrowed payload exposed by byte-owner v1, preflights identity, tuple, size, and socket capacity before mutation, and treats successful enqueue into pinned `smoltcp 0.13.1` as the atomic effect. A deterministic in-memory Layer 3 pair then proves exact IPv4/IPv6 TCP/UDP receipt in both directions. An injected failure occurs before stack mutation, retains the byte-owner payload, and retries exactly once. Neither predecessor contract changes, and no native packet, socket, Wintun, route, DNS, proxy, PAC, VPN, process, service, or production-host effect is admitted. | Active |
| 2026-07-23 | Windows userspace byte-owner v1 retains the last exact full packet-flow registry, not only each owned target flow. Every accepted open, payload, acknowledgement, active/terminal reconciliation, generation retirement, and unrelated transition must continue that full cursor and equal a fresh reducer result. This prevents a delayed target-flow snapshot from silently discarding newer unrelated-flow progress, including equal-time transitions. The cursor is bounded by packet-flow v1 limits and advances only after the corresponding byte-owner operation succeeds. | Active |
| 2026-07-23 | A Windows userspace byte owner may commit `Forwarded` only through `execute_forward`; generic reconciliation rejects the event while the owner exists so exact reducer output cannot bypass the injected payload effect. The exact acknowledgement is still valid when it terminalizes a fully drained flow and bounded packet-flow history immediately prunes that flow: the effect runs once, the final frame commits once, and the empty owner is released. Any absent-flow acknowledgement with bytes remaining fails closed. | Active |
| 2026-07-23 | Add Windows userspace byte-owner v1 as a separate effect-injected contract after immutable tuple binding. The binding retains its exact frozen packet-flow admission capability, and one registry opens only when the successful transition contains that capability plus the complete reducer-issued backend-open and idle-deadline command set and exactly equals a fresh reduction from its supplied full predecessor; a separately valid destination or request with the same flow key cannot substitute for it. Every later payload or active reconciliation transition must also equal a fresh reduction from its supplied full predecessor and configuration while preserving that complete capability. Fixed flow/frame/chunk/byte bounds derive from packet-flow v1 configuration, and actual payload bytes are retained by exact flow key, direction, and sequence only after a successful packet-flow payload transition. Staging requires the exact last packet-flow predecessor, exact directional queue-length delta, and exact transition-issued forwarding command set; an unrelated same-time transition, idle refresh, caller-constructed command, or forged public transition state cannot authorize bytes. Each frame retains that authorization. Delayed client payload remains non-forwardable until an exact one-to-one `BackendReady` command set authorizes the retained queue. An authorized `Forward` command may then borrow the front payload for one atomic injected effect only after the exact `Forwarded` acknowledgement reduces successfully from the current full registry, including its global monotonic watermark. Failure leaves it owned; success removes it, advances the owner's retained packet-flow state, and returns the preflighted event. If the final acknowledgement makes a gracefully closed flow terminal, its empty owner is released in that same successful commit. Completed prefixes cannot replay. Ordinary terminal reconciliation removes only its exact inactive flow; explicit generation retirement is bounded by packet-flow's retired-generation high watermark. Before either cleanup releases bytes, its transition must exactly equal a fresh frozen-v1 reduction from the supplied full registry, including unrelated-flow progress. The selected `smoltcp 0.13.1` identity is cross-checked from its frozen selection contract, but no stack, Wintun, socket, route, DNS, proxy, PAC, VPN, process, service, or production-host effect is composed. | Active |
| 2026-07-23 | Extend frozen Windows capture v3 with capture-only v4 so a policy-classified flow retains the original client source address and port. V4 preserves every v3 passthrough decision first, rejects zero ports, reuses packet-egress's usable-unicast source predicate so link-local and reserved ranges cannot become tuples, rejects mixed IP families, and treats this source as distinct from the outbound egress source already admitted by packet-flow v1. A separate userspace-flow-binding v1 may join capture v4 to an already-admitted frozen packet-flow-v1 capability only when generation, flow ID, transport, destination address/port, active policy, IP family, and expiry agree exactly. The immutable binding retains that exact admission capability for downstream open verification. The binding owns no payload, instantiates no stack, and performs no Wintun, socket, adapter, route, DNS, proxy, PAC, VPN, process, service, or production-host effect. | Active |
| 2026-07-23 | Select the exact `smoltcp 0.13.1` crate only for Windows userspace-stack evaluation v1. The candidate lives in a separate Rust 1.91 crate, is a test-only dependency, and runs behind a deterministic fake Layer 3 device with fixed MTU, frame, UDP, TCP, fragmentation, and reassembly bounds. The gate proves dual-stack TCP, UDP below the IPv6 MTU, IPv4 fragmentation/reassembly, and dual-stack UDP checksum rejection. It does not link into the Windows adapter or production service host and performs no socket, adapter, route, DNS, proxy, PAC, VPN, process, or service effect. Oversized IPv6 output is an explicit fail-closed limitation and IPv6 fragment input remains unqualified. At selection time packet-flow v1 lacked the original source address and port; the later capture-v4 and userspace-flow-binding-v1 decision closes that data gap without changing frozen v1. | Active |
| 2026-07-23 | Windows packet-flow v1 consumes registry ownership so ordinary packet events copy and replace only one bounded flow; explicit inactive-generation retirement is the only full-registry operation. Capture v3 extends frozen capture v2 with the original nonzero destination port, and packet admission must preserve that port through backend opening. Packet admission consumes an opaque binding minted from the still-opening accepted data-plane session, never an independent caller-supplied session ID/request pair; the backend-open event requires a second fresh opaque capability for that same still-current session so delayed admission cannot resurrect cancellation. One capture identity, data-plane session ID, and data-plane request ID each have exactly one retained packet-flow owner until monotonic generation retirement. Undelivered backend-to-client payload makes both sustained backpressure and idle expiry client cancellation, never a fabricated backend failure. A transition is retained until every abstract effect succeeds; partial batches resume from the exact failed-command cursor and never re-reduce the event or replay the completed prefix. These are pure contract corrections only: no userspace stack, socket, packet, route, adapter, DNS, proxy, PAC, VPN, process, service, or production-host effect is admitted. | Active |
| 2026-07-22 | The first external-network-owner coexistence gate is deliberately narrower than a claim about every VPN product. A separately spawned exact integration-test child owns one uniquely named Wintun adapter, `198.18.0.2/32`, and a non-default public `/24`; the parent owns a different capture adapter and the existing production-gated destination `/32`. The child publishes an atomic ready marker only after its adapter, address, and route are live, then remains running until an explicit file-backed release. Before, during, and after exact-route activation, the parent must independently prove the child process is live and its observed adapter identity, address configuration, and broader route configuration are unchanged. Active baseline revalidation must retain the child-owned source and interface, and exact-route removal must restore ordinary selection to that same child-owned `/24`. Slipstream then removes and proves absent only its capture resources while the independent owner remains live. Only afterward may the parent release the child; the child removes its own route, address, session, and adapter, and the parent bounds their final absence. The fixture has no default route, real VPN protocol, external endpoint, backend, production-host composition, DNS, proxy, PAC, driver mutation, or broad process control. Passing it establishes coexistence with an independent VPN-like route owner, not blanket compatibility with physical, full-tunnel, split, or per-app vendor VPNs. PR #204 exact merge commit `8c1addbcfeb93f6cbd64cac07b29b98f7aae4bbb` passed native AMD64 and ARM64 plus required CI, packaged lifecycle, and audit. | Active |
| 2026-07-23 | Before selecting a Windows userspace network stack or composing packet effects into the production SCM host, freeze a versioned pure packet-to-flow forwarding contract across the existing capture, ingress, and connector boundaries. The contract must bound TCP/UDP flow ownership, backpressure, half-close/reset, timeout, route-class dispatch, and cleanup. It performs no socket, route, adapter, DNS, proxy, PAC, VPN, packet, process, or service effect and remains outside production composition until separate native and lifecycle gates pass. | Active |
| 2026-07-22 | Crash-safe active-capture removal is an independent disposable Windows gate. A parent process owns one uniquely named baseline Wintun adapter, exact source address, and non-default public `/24`; a separately spawned exact integration-test child owns the capture adapter, exact source address, and production-gated destination `/32`. The child publishes an atomic ready marker only from inside the active probe after route ownership and evidence are live. The parent independently verifies the adapter identity, address, `/32`, selected source, and selected interface, then terminates only the retained child handle. Success requires bounded absence of that adapter, address, and `/32`, followed by exact recovery to the still-live baseline interface, source, and `/24`; baseline resources are then explicitly removed and proven absent. A bounded child failsafe prevents indefinite retention if the parent disappears. The fixture has no external endpoint, backend, default route, production-host composition, DNS, proxy, PAC, VPN, broad process kill, or driver mutation. Passing it closes only abrupt process-termination cleanup; external-VPN coexistence remains independent. PR #202 and exact merge commit `ebe9f9c70b378f688badf6ba35cd96dd200d0bb4` passed native AMD64 and ARM64 plus required CI, packaged lifecycle, and audit. | Active |
| 2026-07-22 | TCP pre-existing-flow activation is an independent disposable gate rather than an inference from UDP. It uses the same two uniquely named Wintun adapters, exact private source addresses, owned non-default public `/24`, and production-tested destination `/32`, but establishes one real Windows TCP stream through a checksum-valid synthetic SYN/SYN-ACK exchange and an observed final ACK with exact sequence and acknowledgment numbers before activation. The stream must complete a baseline payload exchange before the exact route exists. Under activation, its next payload may either remain on the baseline ring and complete there, or appear on the capture ring only with the retained baseline source. Capture is treated as unsafe: the active probe fails, the owner removes only its exact route and proves baseline recovery, and the unacknowledged segment must retransmit and complete on the baseline ring. After either permitted path, the same stream must complete another bounded baseline exchange after exact-route removal. TCP sequence and acknowledgment numbers, flags, IPv4 header checksum, TCP pseudo-header checksum, endpoints, payload, and per-exchange deadlines are verified. The stream closes before route, address, session, and adapter cleanup; every acquired fixture resource still reaches explicit absence proof. This gate has no external endpoint, backend, default route, production-host composition, DNS, proxy, PAC, VPN, or driver mutation. Passing it closes only IPv4 TCP pre-existing-flow behavior; crash removal and external-VPN coexistence remain independent. | Active |
| 2026-07-22 | The first pre-existing-flow activation gate is a separate five-gate disposable IPv4 UDP qualification, not an extension of closed packet delivery. It creates two uniquely named Wintun adapters with exact private source addresses and one explicitly owned non-default public `/24` baseline route; the production-tested owner alone creates the competing destination `/32`. A connected socket must complete a checksum-valid closed request/response on the baseline ring before activation. While the exact route is active, the same socket may either remain on the baseline ring and complete there, or appear on the capture ring only with its retained baseline source. The latter is not a new capturable flow: the active probe must fail, the owner must remove only its `/32` and prove baseline restoration, and the same socket must then complete a bounded retry through the baseline ring. Any other source, path, timeout, or cleanup result fails qualification. One deadline bounds each exchange; the fixture proves absence of its broader route, both addresses, sessions, and adapters. It has no external endpoint, backend, default route, production-host composition, DNS, proxy, PAC, VPN, or driver effect. Passing it closes only the IPv4 UDP subgate; TCP, crash removal, and external-VPN coexistence remain independent. | Active |
| 2026-07-22 | A disposable exact-route activation may expose its active probe only after a second read-only baseline-egress observation constrained to the retained source address and exact interface LUID/index. The observer calls `GetBestRoute2` with those constraints, then rejects a changed returned source, interface identity, prefix, or loopback state with field-specific evidence. Copying baseline fields into a request is not fresh evidence. The observer deliberately does not apply the pure v1 source-range admission policy: a kernel-selected synthetic VPN source such as `198.18.0.0/15` remains observable, while policy admission remains a later versioned decision. Revalidation failure still invalidates the activation, removes only the owned exact route, and proves restoration before returning. This adds no socket, packet, route, adapter, resolver, backend, DNS, proxy, PAC, VPN, default-route, or production-host effect. Native AMD64 and ARM64 must qualify the constrained query under the competing exact route. Pre-existing-flow behavior remains a later independent gate. | Active |
| 2026-07-22 | Closed IPv6 packet delivery remains a separate four-gate disposable qualification, not a silent extension of the IPv4 result. It uses two uniquely named Wintun adapters with exact `/128` source addresses, one explicitly owned non-default `/64` baseline route, and the production-tested exact-route owner for only the competing destination `/128`. The capture socket binds the exact capture source; one absolute deadline covers its fixed UDP request, capture from only that adapter session, checksum-valid synthetic IPv6 response injection, and exact receive. IPv6 UDP checksum construction includes the 32-byte address pair, 32-bit upper-layer length, zero padding, and UDP next-header value. Success still requires exact-route recovery and explicit absence of the broader route, both addresses, sessions, and adapters. This fixture has no external endpoint, backend, production-host composition, DNS, proxy, PAC, VPN, or default-route effect. Passing it does not authorize forwarding, pre-existing-flow activation, crash removal, external-VPN coexistence, or production capture. | Active |
| 2026-07-21 | The first packet-delivery effect remains inside the disposable Windows fixture and requires the existing route gates plus a separate packet-delivery gate. It creates one unique Wintun adapter, one exact test address, and one exact host route, then sends one fixed IPv4 UDP payload from a socket bound to that owned address. The fixture reads only its session's Wintun receive ring, accepts only the exact source, destination, ports, lengths, and payload, builds one valid synthetic IPv4/UDP response, injects it through the same owned session, and requires the original socket to receive the exact response before a three-second deadline. Every route, address, session, and adapter is explicitly removed and proven absent. The fixture has no external server, backend, default route, production-host composition, DNS, proxy, PAC, or VPN effect. Passing it proves only a closed IPv4 capture/injection round trip; IPv6 delivery, forwarding to a real backend, pre-existing-flow safety, crash removal, and external-VPN coexistence remain separate gates. | Active |
| 2026-07-20 | The first IPv6 socket-selection candidate remains inside the disposable Windows fixture and the same three explicit CI gates as IPv4. It creates two uniquely named Wintun adapters with exact `/128` source addresses so address creation cannot implicitly own the controlled broader route. A separate test-only owner creates one fixed public IPv6 `/64` through `InitializeIpForwardEntry`, `CreateIpForwardEntry2`, `GetIpForwardEntry2`, and `DeleteIpForwardEntry2`; the production exact-route owner alone still owns the competing destination `/128`. Ordinary `GetBestRoute2` selection must move from the baseline adapter and source to the capture adapter and source under that `/128`, then return to the exact baseline identity after removal. The UDP socket sets and reads back `IPV6_UNICAST_IF` in host byte order, binds the retained baseline source, and connects without any send or receive call. The fixture explicitly removes the exact route, baseline route, both addresses, both sessions, and both adapters before accepting evidence. It creates no default route and touches no DNS, proxy, PAC, VPN, backend, production host, or remote payload. Native AMD64 and ARM64 passed on PR #194 head and the exact merge commit. | Active |
| 2026-07-20 | The first native Windows socket-selection effect is confined to the existing `disposable-windows-packet-fixture` plus three explicit CI gates enforced by the active-probe entrypoint itself; the probe-free route wrapper retains its original two-gate admission. The exact-route owner may invoke one fallible callback only after a fresh post-route observation and current opaque activation; it passes read-only destination, exact prefix, capture identity/source, and baseline egress identity/source, retains all route ownership, and runs exact cleanup plus a baseline recovery observation after callback success or failure. If the callback and recovery both fail, the recovery failure is primary while retaining the callback failure. Only the integration test may create the socket. Its IPv4 UDP socket sets `IP_UNICAST_IF` with the baseline interface index in network byte order, requires `getsockopt` to return that exact index in host byte order, binds the exact baseline source, and connects to the retained destination without calling any send or receive API. The competing route must still select the separately owned Wintun source. The fixture then proves route, address, adapter, and session cleanup. This qualifies only no-payload IPv4 socket selection; it does not prove IPv6, packet delivery, backend routing, pre-existing-flow safety, crash cleanup, VPN coexistence, or production composition. | Active |
| 2026-07-20 | The first Windows route mutation is confined to `disposable-windows-packet-fixture` and two explicit disposable-CI gates. One owner obtains the exact Wintun LUID/index, consumes a fresh opaque baseline observation, retains the complete initialized `MIB_IPFORWARD_ROW2` key for one public destination, and may call only `CreateIpForwardEntry2`, `GetIpForwardEntry2`, and `DeleteIpForwardEntry2`. It cannot create an address or default route, enumerate routes, subscribe to route changes, or touch DNS, proxy, PAC, VPN, sockets, packets, drivers, or the production SCM host. Only this owner may invoke crate-private post-route attestation. Because native AMD64 and ARM64 proved that a bare Wintun adapter cannot yield the required post-route source observation, the native fixture separately owns one exact `192.0.2.1/32` unicast row on its unique adapter through `InitializeUnicastIpAddressEntry`, `CreateUnicastIpAddressEntry`, `GetUnicastIpAddressEntry`, and `DeleteUnicastIpAddressEntry`. Mere presence is not readiness: before route qualification it must poll the exact interface/address key until the `/32` remains unchanged, `DadState` is `Preferred`, and `SkipAsSource` is false, then prove the row absent afterward. Those APIs remain forbidden in the route owner and production host. Route success requires a fresh observation selecting the exact `/32` or `/128` through the owned capture interface, a current opaque activation, explicit bounded deletion of the retained route row, activation invalidation, and restoration of the original kernel-selected interface, source, prefix, and loopback state. Any post-create failure still runs exact cleanup. Phase-specific observation failures retain the nested Win32 value as structured data. If activation and cleanup both fail, the returned error retains the structured cleanup code and Win32 value while preserving both rendered failures; route-epoch invalidation failure remains secondary to an already captured activation failure. `Drop` is best-effort compensation, never the success proof. Native AMD64 and ARM64 CI are the only effect environments. Passing this gate qualifies exact-route ownership, not socket loop avoidance, crash cleanup, VPN coexistence, or production composition. | Active |
| 2026-07-20 | Native crash qualification retains the exact `cargo` process handle instead of waiting on a PowerShell object pipeline. Output is file-backed and streamed separately, the retained process has a 120-second monotonic deadline inside a three-minute workflow ceiling, and timeout recovery requests termination only for that retained process and its descendants. Process-name discovery, broad signalling, route or adapter deletion, and any primary-workstation execution remain forbidden. This is a disposable-CI harness boundary, not production process management. | Active |
| 2026-07-20 | Windows route-observation freshness is owned by the native collector, never by its caller. The collector records `GetTickCount64` before `GetBestRoute2` and embeds that boot-relative tick inside the opaque, non-cloneable observation. The Windows-only transition entrypoint reads `GetTickCount64` again and derives the fixed five-second expiry itself; callers cannot supply observation, expiry, current, or activation timestamps. Post-route activation time likewise comes only from the second opaque kernel observation. Because Windows tick time includes sleep and hibernation, an observation cannot remain apparently fresh across suspend. Deterministic unit tests may inject a tick only through the private state-machine helper; native x64/ARM64 qualification must exercise the public collector-to-issuer path. | Active |
| 2026-07-20 | A Windows owned-route transition may become authoritative only through an opaque in-memory issuer, not through the publicly serializable v1 fixture structs. The issuer consumes one non-cloneable kernel route observation, permits only one pending exact-host transition, and binds it to one capture generation, current logical route epoch, owned capture-interface identity, destination, and exact `/32` or `/128`. It may issue a non-cloneable, non-deserializable activation token only after a second opaque kernel observation selects that exact prefix through the same capture interface within the original five-second evidence window. The serializable activation payload alone remains non-authorizing. Issuer allocation identity is checked by `Arc::ptr_eq`; another issuer or a stale token cannot pass. Cancel before any effect preserves the epoch. Any mismatch after a possible effect advances the epoch and invalidates the issuer; any later route change invalidates a pending or active token. This contract contains no Windows route API, route subscription, socket, Wintun, DNS/proxy/PAC/VPN effect, or production-host composition. Actual capture-handle ownership, exact route creation/removal, post-removal recovery, fresh source/LUID revalidation, and socket binding remain closed to a later disposable native gate. | Active |
| 2026-07-20 | Native Windows route/source observation is a read-only fact boundary, not capture or egress authorization. For one already-canonical public numeric destination, it may call only `GetBestRoute2`, canonicalize the selected source address and route prefix, and immediately round-trip the returned interface LUID and index in both directions. Unsupported families, unsafe destinations, invalid prefixes, identity churn, and a prefix that does not contain the destination fail closed with stable machine codes. The observer records the same-family source selected by Windows without equating global reachability with validity as a local or VPN source; admission policy remains in the versioned pure contract. In particular, `windows-packet-egress-v1` remains unchanged and does not yet admit `198.18.0.0/15` sources, so that common synthetic-VPN case requires a reviewed later contract version rather than a silent v1 change. The observer may not create, set, delete, or subscribe to routes; open or bind a socket; load Wintun; resolve a name; inspect or mutate DNS/proxy/PAC/VPN state; mint a route epoch; issue capture-route activation evidence; or enter the production service host. Native AMD64 and ARM64 qualification proves only that the read-only observation works on both architectures. A trusted owned-transition issuer, fresh post-activation observation, actual per-socket binding under a competing capture route, bounded removal, and explicit external-VPN coexistence remain separate gates. | Active |
| 2026-07-20 | Privileged disposable qualification must fail within its own bounded step and expose live phase evidence. A native fixture may never rely on the workflow's broad job timeout as its first escape path. The abrupt Wintun fixture bounds waiting for its exact terminated child, never blocks in `Drop`, streams test output while retaining the exact-test assertion, and gives the cleanup step a four-minute ceiling. A timeout is a visible qualification failure, not permission to broaden process matching, delete adapters or drivers, or mutate addresses, routes, DNS, proxy, PAC, or VPN state. | Active |
| 2026-07-20 | Windows packet egress v1 is a pure admission contract, not a loop-avoidance claim. Every candidate must use route evidence observed before capture and bounded to five seconds plus an exact owned capture-route activation from the baseline route epoch to the current route epoch. The transition must retain the capture generation, canonical public destination, exact `/32` or `/128` host prefix, and capture-interface LUID/index; every later route-epoch change invalidates it. The egress LUID/index and currently selected source address must exactly match the baseline; that source must remain usable and same-family, the baseline route prefix must still contain the destination, and the capture interface is always rejected. IPv4 special-purpose ranges, including the deprecated `192.88.99.0/24` 6to4 relay block, fail closed. IPv6 destinations fail closed against both the frozen 2025-10-10 IANA global-unicast allocation snapshot and the 2025-10-09 special-purpose registry; a positive allocation alone is insufficient, so assigned but non-global ORCHIDv2 `2001:20::/28`, DET `2001:30::/28`, documentation, and discard-only ranges are not public egress. IPv4 records the `IP_UNICAST_IF` interface index in network byte order; IPv6 records the `IPV6_UNICAST_IF` index in host byte order. Any system-selected non-capture interface, including an external VPN, is preserved without interface-type allowlists or mutation. The v1 module performs no route query, socket call, adapter or route effect, backend selection, or production composition. Its serializable activation evidence is not native authorization: a trusted native collector and owned-transition issuer must serialize and attest the exact change. Live LUID and source-address revalidation, actual socket binding with a competing capture route, pre-existing-flow safety, bounded removal, and external-VPN coexistence must pass on disposable AMD64 and ARM64 before this can authorize packet effects. | Active |
| 2026-07-20 | Abrupt Wintun owner cleanup is qualified separately from ordinary RAII cleanup. The disposable fixture may spawn only its exact integration-test executable, and the child must independently admit the pinned DLL before creating one uniquely named `SlipstreamCI-Crash-*` adapter and minimum session. Readiness binds the exact adapter name and child PID. The parent must prove the adapter is live, terminate only its retained child handle, wait for that exact process, and accept cleanup only after the unique name is absent within a fixed bound. Process-name matching, broad termination, adapter or driver deletion, addresses, routes, DNS, proxy, PAC, VPN, and production-host composition remain forbidden. | Active |
| 2026-07-20 | The first native Wintun effect is restricted to a feature-gated disposable Windows fixture on exact native AMD64 and ARM64 runners. It must retain the read-only admission for the exact signed DLL while loading it by absolute path with system-only dependency lookup, require a unique adapter name to be absent, create only that adapter, start and end the minimum-size session, close the creation handle, and prove the name is absent afterward. RAII cleanup runs on every ordinary error or panic. The fixture never configures addresses or routes, calls `WintunDeleteDriver`, touches DNS/proxy/PAC/VPN, or enters the production service host. This proves only adapter/session lifecycle compatibility; it does not authorize capture, routing, crash recovery, coexistence, packaging, or production composition. | Active |
| 2026-07-20 | Every build or qualification that embeds Geph must derive the immutable tag from both `vendor/geph/VERSION` and `vendor/geph/SOURCE.json.release_revision`. An unrevisioned or superseded release is not equivalent evidence even when the crate version matches. Release downloads use one bounded retry helper, stage into a fresh temporary directory, and publish output only after the complete requested asset set arrives; an exhausted download remains a visible infrastructure failure. A packaged lifecycle run qualifies only the exact Geph binary embedded by the release path. | Active |
| 2026-07-20 | Windows exact-route packet adapter v1 remains frozen as non-authorizing research. A complete destination-binding issuer cannot be claimed from read-only system DNS while policies cover unbounded subdomains, applications may use encrypted DNS, and Wintun exposes L3 packets without accepted-stream hostname context. No DLL loading, adapter creation, route mutation, or production composition may proceed under that premise. The separate capture-only v2 contract now reclassifies each observed flow from bounded transport-matched TLS SNI or QUIC Initial evidence. An exact route may widen capture but never authorize a backend; direct, unknown, missing, ECH, malformed, stale, unsafe, and mismatched observations preserve direct passthrough. V2 is pure and not composed into production. Disposable qualification must still prove outbound loop avoidance, activation safety for existing flows, prompt expiry/removal, crash rollback, and coexistence with external VPNs on AMD64 and ARM64 before any native effect is admitted. | Active |
| 2026-07-20 | Startup safety must become observable before any network-dependent qualification begins. After the owned loopback listener starts, the daemon publishes a fresh probe-free `dormant` StatusV2 snapshot before probing Geph, DNS, HTTPS, or PF. Regular status publication consumes only cached DNS diagnostics; the background refresh is bounded independently. Every system-DNS baseline lookup runs as the console user in a separate killable child process with a per-host timeout, and the complete pre-PF qualification has one monotonic budget. A stalled resolver is skipped; it cannot block later baseline targets, status publication, shutdown, or install rollback. Failed or exhausted qualification leaves the private anchor absent and retries later without changing system DNS. | Active |
| 2026-07-20 | The primary workstation is not Slipstream's first privileged integration environment. A candidate must first pass unit and real-process regression tests, the disposable packaged lifecycle gate, and a targeted reproduction of the incident class. Workstation validation uses one exact CI artifact, a prepared bounded rollback, and a short user-scheduled window; it must not require the user to remain available while builds or ordinary tests run. No unattended reinstall, re-arm, password prompt, or repeated workstation trial is permitted after a failed baseline. | Active |
| 2026-07-19 | On current macOS, `lo0 (skip)` is kernel PF interface state and may be present even when `/etc/pf.conf` contains no `set skip on lo0`. A private `route-to` plus `rdr on lo0` topology cannot receive redirected traffic while that flag remains set. Slipstream may clear only `PFI_IFLAG_SKIP` through the exact `DIOCCLRIFFLAG` ioctl, only after its private rules are loaded and a root-owned `0600` lease has been atomically written and fsynced. The redirect excludes `127.0.0.0/8`, and the active monitor revalidates live loopback visibility even while the child anchor remains loaded. Teardown, recovery, failed arm, install, reinstall, and uninstall flush only `com.apple/slipstream`, restore the leased flag with exact readback, remove the lease, and only then release the owned `pfctl -E` token. A loaded `KeepAlive` job is never signalled before `bootout` is proven successful or absent, and cleanup repeats after every verified survivor is quiescent. Reinstall does not replace its runtime until that quiescence is proven. Slipstream never uses `pfctl -d`, a global ruleset reload, `pfctl -F all`, or Control-D to obtain loopback visibility. | Active |
| 2026-07-19 | The macOS private PF anchor may become active only inside a bounded baseline-qualification transaction. Before arming, the original console user must complete verified TLS and receive a syntactically valid HTTP response through the current system route. After arming, Slipstream replays only the exact hostname, path, and numeric destinations proven before PF; it does not re-resolve them or change DNS, proxy, PAC, VPN, or policy. A failed post-arm proof clears only `com.apple/slipstream`, releases only Slipstream's PF token, and blocks automatic re-arm until a real wake or network change. If that cleanup itself fails, the listener and runtime remain alive while the daemon retries its own anchor; uninstall/install rollback must not force-stop the listener or delete its runtime until PF cleanup succeeds. Shutdown clears the private anchor before closing the listener. Uninstall first disables the launchd label and clears the private anchor, then boots out the `KeepAlive` job before signalling any surviving verified PID; an already-exited old PID is success, not a cleanup failure. | Active |
| 2026-07-19 | The local transparent engine is independent of optional geo-exit backends. A clean install arms only `com.apple/slipstream` once its listener, local capacity, parent anchor, and conflict checks are ready; Discord and YouTube remain local-bypass and never select Geph. No route assumes that owned Geph, external VPN, Smart DNS, ordinary DNS, or any particular combination is present: candidates are admitted only from observed capability and policy. A reviewed geo-exit host may use proven Smart DNS or verified owned Geph, but absence or cooldown of those app-owned backends cannot make all local routing dormant. The fallback immediately relays the exact destination chosen before PF redirection, without alternate DNS, desync, or a server-first payload gate. A full-tunnel VPN that owns the default `utun*` route keeps Slipstream dormant rather than being intercepted. Split/per-app VPN equivalence is not assumed without separate qualification. A Geph failure cools only Geph. A zero-byte close after a Geph relay has consumed the stream cannot replay that connection, but the next client retry may use the preserved system destination. External DNS, VPN, proxy, and PAC remain read-only. | Active |
| 2026-07-19 | Global TCP/443 capture must preserve a byte-transparent baseline for direct, unknown, non-TLS, and TLS-without-SNI traffic. The first connection uses only the numeric destination selected before PF redirection and starts bidirectional relay immediately; it does not resolve the hostname again, select a desync strategy, wait for the first server payload, or enter a persistent backend circuit. An orderly client EOF is propagated as a bounded TCP half-close so a delayed server response is not discarded. A failed or stalled unknown stream, including a server-first close with zero downstream bytes, may schedule only an exact-host local recovery for a later client retry. The already-sent first flight is never replayed through a second route, and no such failure can promote a host to Geph. | Superseded 2026-07-26 for unknown TLS only: a first flight may be retried in the same request while zero server bytes have been exposed, under the complete exact-host ladder above |
| 2026-07-18 | An exact Windows `/32` or `/128` route may proceed past the pure shared-destination gate only with opaque evidence from the future owner of a complete resolution boundary. A partial DNS cache or absence of a known conflict is not proof. Evidence is bounded to 256 canonical, strictly sorted, unique policy hostnames and 30 seconds; it binds one exact destination, includes the candidate host, and every binding must reclassify under the active tables to the same route class and strategy set. Direct, local-bypass, and geo-exit conflicts fail closed. The admission expires at the earlier route/evidence deadline and carries a nonzero collector generation. Any future native route must retain that exact generation lease for its entire lifetime and be removed before the lease is released. The pure admission is not native authorization, no native issuer exists yet, and the production host remains no-network. | Superseded by the 2026-07-20 capture-only v2 decision |
| 2026-07-18 | Native Wintun artifact evidence is collected read-only and offline before any packet capability exists. Slipstream opens the staged archive, license, and architecture DLL as bounded non-reparse regular files, hashes the exact handles, parses the PE machine, and passes the still-open DLL handle to `WinVerifyTrust`. Trust verification suppresses UI and network retrieval, requires Windows Authenticode success, extracts the exact certificate organization and leaf SHA-256, and requires a verified timestamp countersigner. Exact reviewed artifact hashes remain the immutable identity; online revocation is not a hidden runtime dependency. A successful native admission is opaque, non-cloneable, and retains the read-only DLL handle so the path cannot be replaced before a separately reviewed loader consumes it. This collector cannot load the DLL, create an adapter, install a route, invoke a process, or inspect or change DNS/proxy/PAC/VPN state, and it is not composed into the production service host. | Active |
| 2026-07-18 | Slipstream will not ship or sign its own Windows kernel driver. Microsoft production driver submission requires organization-backed Hardware Dev Center access and an EV certificate, while test signing changes the user's boot security posture. The Windows candidate is therefore the unmodified official prebuilt and signed Wintun 0.14.1 DLL for AMD64/ARM64, admitted only after exact archive, license, DLL, PE-machine, Authenticode publisher, signer, and timestamp evidence. Wintun is only a local L3 packet interface; using it does not add the WireGuard protocol, a WireGuard tunnel, or a WireGuard endpoint. It is not an accepted-TCP-stream source, so the WFP capture/runtime/session v1 contracts remain frozen research artifacts and are not composed into production. `windows-packet-adapter-v1` produces only non-authorizing, fresh public `/32` or `/128` candidate plans after active-policy reclassification and an opaque, non-deserializable resolver capability that binds the same canonical host to the selected address. IPv6 is conservatively limited to reviewed global-unicast space outside IANA special-purpose ranges. Its shared-destination gate remains a frozen pure fixture; the 2026-07-20 decision forbids building native route authorization from that incomplete DNS premise. DLL loading, adapter and route ownership, userspace packet-stack integration, rollback, and disposable coexistence qualification remain closed. No default route or system DNS/proxy/PAC/VPN mutation is permitted. | Active |
| 2026-07-18 | Windows WFP management session v1 uses seven fixed owned keys and a separate fixed 128-byte provider context binding service, runtime, session, target PID, executable hash, exact IPv4/IPv6 loopback listeners, and TCP/443 scope. The controller admits the atomic session only after non-replaceable same-binding kernel-registration and listener-readiness proofs. One dynamic engine transaction adds the non-persistent provider, sublayer, V4/V6 management callouts, general provider context, and terminating filters in exact order; any partial failure invalidates earlier absence evidence, aborts, and closes rather than deleting objects by key. Session close precedes an observer-session lookup of both exact filter keys, and the absence proof must match the last attempted session generation; retained filters keep listener and kernel proofs live. Windows CI qualifies only an empty dynamic begin/abort/close and filter-absence probe until a disposable kernel callout exists; no terminating filter is committed against an unavailable callout. The production SCM host remains no-network and external DNS/proxy/PAC/VPN state is untouched. Any key or provider-context layout change requires v2. | Frozen research |
| 2026-07-18 | Windows WFP runtime lifecycle v1 is a pure, effect-injected state machine bound to the exact owned service generation, capture instance, and reducer-issued monotonic runtime attempt. Kernel callouts register before exact listener readiness; provider, sublayer, non-persistent management callouts, provider context, and V4/V6 filters enter through one failure-atomic dynamic-session command. A stop or runtime fault emits dynamic-session close as its sole first action. Exact owned-filter absence is required before listener stop, bounded accepted-stream drain, or kernel unregister. If either filter remains, the listener and kernel callouts stay live and the reducer schedules another proof instead of creating an unavailable-callout blackhole. An accepted stream above the configured bound receives an exact retryable reject effect and never enters runtime state. Drain timeout force-closes the exact retained stream set before unregister, and interrupted effect batches resume from a non-replaying cursor. Stale attempts, sessions, completions, and timers are rejected. This contract invokes no WFP, Winsock, driver, socket, DNS, proxy, PAC, or VPN API; direct connector v1 and the production no-network service host remain unchanged. | Frozen research |
| 2026-07-18 | Windows WFP redirect context v1 is a fixed 128-byte append-only wire format, not a native effect. It binds TCP address family and original remote/local endpoints to the exact owned service generation, target PID, nonzero 128-bit capture instance, and nonzero executable SHA-256. Lengths, flags, IPv4 padding, reserved bytes, numeric endpoints including IPv4-mapped IPv6 safety, exact loopback listener, and opaque redirect-record size are validated before a capture can enter the technology-neutral source. The validated capture also carries the monotonic source-issued connection ID. Handoff revalidates a complete direct-ingress request against active policy and requires the same connection identity and endpoint, so concurrent connections to one address cannot exchange admissions. Capture and redirect-record plans are non-cloneable; mismatch returns ownership intact, and the opaque ingress/connect plan is exposed only after redirect records are explicitly marked applied. Direct connector v1 remains frozen. The production service host, WFP engine, filters, driver, sockets, and external DNS/proxy/PAC/VPN state are untouched. Any wire-layout change requires v2. | Frozen research |
| 2026-07-18 | Native Windows TCP capture v1 uses a minimal WFP callout at `FWPS_LAYER_ALE_CONNECT_REDIRECT_V4/V6` plus the exact owned Rust service. The driver first registers the kernel classify callout with `FwpsCalloutRegister`; only then may one explicit dynamic-session transaction add the non-persistent, non-boot provider, sublayer, `FWPM_CALLOUT` management object, provider context, and filters after listener and service/driver identity are ready. Closing that session is the first stop and crash fail-safe so filters and their management callout disappear before accepted streams drain; the kernel callout is unregistered and the driver becomes unloadable only after exact filter absence is proven. This ordering prevents a surviving terminating filter from blocking traffic because its callout is unavailable. The callout redirects only to the owned loopback listener, sets its exact target PID, preserves bounded versioned original-destination context, and uses `FwpsQueryConnectionRedirectState` to avoid self-redirection loops while respecting other WFP redirectors. The service rejects ordinary loopback sockets without valid WFP context, queries the opaque redirect records from every accepted socket, and must attach those records to each outbound socket before bind/connect. Direct connector v1 remains frozen; redirect-record propagation enters a separate v2 or WFP-specific connector boundary. WinDivert, system proxy/PAC, and TUN are not capture-v1 implementations. The production SCM host remains no-network until disposable x64 and ARM64 qualification proves exact ownership, crash/reboot fail-open behavior, bounded stop, coexistence, uninstall, and signed-driver packaging. | Superseded |
| 2026-07-18 | Windows capture source v1 is a technology-neutral ownership contract, not an interception implementation. A native adapter may register one accepted client stream under a one-shot opaque resource token and report only its canonical numeric `original_destination`. The source allocates a monotonic connection ID, retains ownership while an external authority performs route admission, and builds direct-ingress evidence only from the resulting exact request/session identity. It cannot resolve names, classify hosts, choose a route or backend, or inspect or mutate DNS/proxy/PAC/VPN state. Absolute connector and first-payload deadlines are checked against admission time and are never rebased. A duplicate token fails without closing or replacing the already-tracked stream. Invalid, rejected, expired, startup-racing, or shutdown-racing captures close exactly once. Handoff is failure-atomic: on failure the resource remains source-owned and can be retried or explicitly closed. Stop prevents new admission before closing unhanded resources and has a bounded force-stop deadline; late readiness or capture cannot resurrect a terminal source. Effect batches expose exact non-replaying resume cursors and terminal history is bounded. The production SCM host does not import this module and remains no-network until a separately reviewed native source satisfies this contract on disposable Windows. | Active |
| 2026-07-18 | Windows direct ingress v1 binds one non-cloneable adapter-owned client TCP stream to fresh `original_destination` evidence, the exact reducer-issued session and request IDs, and the same canonical numeric endpoint already admitted by direct connector v1. Connector preload is forbidden, so client bytes cannot be invented outside the owned stream. Backend payload reaches the data-plane reducer only after full client-socket delivery, and the first-payload deadline remains active until that delivery. Client EOF, read failure, or downstream backpressure cancels without manufacturing a backend failure; bounded upstream backpressure is an explicit backend reset. Backpressure measures a no-progress interval, not total transfer time. Client reads, connector reads, channels, internal connector buffering, cancellation bookkeeping, retained state, and both backpressure intervals are bounded, and startup failure returns the owned staged stream for non-replaying effect recovery. Exact deadline and progress boundaries are qualified through deterministic relay-state tests; native loopback qualification must not depend on platform TCP buffer sizing or autotuning. The module cannot resolve names, select a route, or inspect or mutate DNS/proxy/PAC/VPN state. The production SCM host remains no-network until a separate reviewed Windows interception source can create this stream and evidence. | Active |
| 2026-07-18 | Windows direct connector v1 is the first native data-plane primitive and is limited to one already-admitted `direct` session plus one canonical numeric IPv4/IPv6 endpoint. Its opaque plan is created only after reclassification through the active policy tables; hostname resolution, route selection, local bypass, Smart DNS, Geph, and reads or mutations of external DNS/proxy/PAC/VPN state are outside the module. Payloads, queues, read chunks, connect time, and first-payload time are bounded. One worker owns its TCP stream until clean close, reset, caller cancellation, deadline, or shutdown and returns events with the reducer-issued session identity. The native effect stages a validated plan before `StartSession`, accepts no other backend, closes before outcome, and bounds retained state. Loopback CI must qualify connect, first payload through the real reducer/effect chain, reset after partial payload, cancellation, deadline, and shutdown. The production SCM host remains no-network until a separate reviewed ingress can supply numeric endpoint evidence and an adapter-owned client stream. | Active |
| 2026-07-18 | Windows worker-host composition v1 is a pure ordering boundary around the frozen SCM host and data-plane reducers. SCM `RUNNING` may follow only a committed worker-ready effect. Stop and system shutdown are host-owned: `STOP_PENDING` is reported before cancellation, bounded worker drain or deadline completes next, and `STOPPED` may follow only `ReportWorkerStopped`. Startup failure reports `STOPPED` with a nonzero exit code, and inconsistent host/worker phase pairs fail closed. Late backend completion cannot resurrect either a session or the service, and an interrupted mixed SCM/worker effect batch resumes from an exact cursor without replaying its committed prefix. The production host uses an injected no-network effect; this decision adds no socket, DNS, proxy, PAC, VPN, process, or packet API. | Active |
| 2026-07-18 | Windows data-plane v1 is frozen as a pure worker/session reducer plus an injected recording effect before any native network API is admitted. Every request carries a complete `slipstream-core` policy result and an explicit backend, but caller-supplied policy metadata is untrusted: the reducer reclassifies the normalized host through the active validated policy tables before admitting a session. Protected Discord and YouTube traffic accepts only `local_bypass` with `local_engine`, including when a caller labels the host `generic`; route class, strategy set, backend, or active-classification mismatches are rejected without stopping the worker. First payload proves backend readiness but is not terminal stream success: a later reset after partial payload remains a normalized `stream` failure. Caller and shutdown cancellation are not backend failures. Adapter-owned resources remain owned until cancellation acknowledgement or a bounded deadline and close exactly once before any outcome. Each effect command is failure-atomic; a multi-command transition commits reducer state only after all effects complete, and an interrupted batch exposes the exact retry cursor so completed effects are never replayed. Monotonic session IDs and bounded deterministic terminal retention prevent both stale-event ABA and unbounded state growth; late completions cannot resurrect terminal sessions. External DNS, proxy, PAC, and VPN state remains untouched. | Active |
| 2026-07-18 | The production Windows service host is the same content-addressed executable that manages its lifecycle. Exact `--service` is its only SCM mode; all controller operations require explicit `manage install|start|stop|recover|uninstall`, and install accepts only a positive generation, hashes `current_exe`, then relies on the existing payload transaction to reopen and independently verify it. SCM status follows the bounded `START_PENDING -> RUNNING -> STOP_PENDING -> STOPPED` sequence and accepts both stop and shutdown controls. The host may compose the pure data-plane state machine but contains no native data-plane effect, socket, DNS, proxy, PAC, VPN, packet, process-discovery, or process-termination surface. Disposable Windows CI must invoke management through separate processes and prove idempotent install/stop/start/uninstall plus PID replacement after restart before a native network API may be considered. | Active |
| 2026-07-18 | The production-facing Windows service controller acquires the shared machine-wide operation lock before collecting durable lifecycle state or live SCM/ownership evidence and holds that same lock through reconstruction, reducer execution, and every native effect. Only a committed active-install record plus exact live owned identity becomes actionable. Fresh or terminal exact absence remains idempotent; reinstalling the identical already-running service is a no-op. Interrupted, inaccessible, inconsistent, foreign, or unknown evidence remains non-mutating. Disposable CI must prove a failed restart persists its bounded attempt and a later controller process resumes recovery before this boundary may feed a production host or any Windows networking effect. | Active |
| 2026-07-17 | The native Windows lifecycle is composed behind one shared operation-lock acquisition per action; filesystem and SCM sub-effects expose lock-free internal entry points only for that compositor. Final cleanup is ordered by evidence, not by request acceptance: unregister closes the exact service and manager handles, then waits boundedly until `dev.slipstream.service` is truly absent before the owned executable may be removed. A post-commit failure preserves the exact identity in the absent tombstone and defers active-install clearing until both exact SCM absence and exact payload-path absence are proven. Unknown, foreign, inaccessible, or conflicting evidence remains non-mutating. Disposable CI must run a real service through install, stop, start, crash recovery, uninstall, and post-commit compensation before any Windows networking effect is admitted. | Active |
| 2026-07-17 | Every privileged Windows service lifecycle, staged-payload, and SCM effect acquires the same machine-wide v1 operation lock before reading authorization evidence and holds it through commit, compensation, or native mutation. The lock is bounded, non-inheritable, and created with a LocalSystem/built-in Administrators DACL. Because Windows ignores supplied security attributes when a named object already exists, every returned kernel-object handle is independently checked for a trusted owner and allow-only trusted writer/waiter principals before use; squatted, wrong-type, inaccessible, or permissive objects fail closed. Abandoned ownership is safe only because each effect revalidates strict durable evidence before acting. An accepted stop request must keep the same exact service handle and wait to a bounded, identity-matching `Stopped` state before unregister may run. Timeout, unexpected state, or changed evidence fails closed. | Active |
| 2026-07-17 | Native Windows SCM mutation is isolated behind a pure action-specific v1 gate. Register requires exact absence, zero-attempt running intent, no active-install record, and exact staged payload. Start, stop, and unregister require compatible durable intent, a matching-or-missing active record, exact staged payload, and same-handle stable ownership proof; an absent install-rollback tombstone may authorize only cleanup. Each native action opens only `dev.slipstream.service` with its single mutation right plus query rights, never enumerates or reconfigures services, and contains no process, DNS, proxy, PAC, VPN, socket, or packet API. Foreign, transitional, unknown, or mismatched evidence performs no mutation. | Active |
| 2026-07-17 | Durable Windows service state is a separate filesystem-only transaction. Strict bounded v1 intent and active-install records live under the protected machine directory and use owner-only, exact non-reparse handles. A pending file is registered before write, flushed, verified from the same handle, and committed with same-volume write-through rename. Any pending, inaccessible, invalid, permissive, orphaned, or identity-mismatched evidence blocks future SCM mutation. Stable state is only a prerequisite for evaluating a separate action-specific ownership gate, never authorization by itself. Active-install commit requires matching zero-attempt running intent plus exact owned staged-payload evidence; clearing it requires and preserves an absent intent tombstone and verifies disappearance. The module contains no SCM, process-control, DNS, proxy, PAC, VPN, socket, or packet API. | Active |
| 2026-07-17 | Packaged Safari lifecycle cleanup treats both zombie state (`Z`) and macOS process-exit state (`E`) as terminal observations. Once `ps` reports a same-UID Safari PID as exiting, the harness waits for natural removal and never tries to re-identify or signal it from an unavailable `(Safari)` command line. All non-terminal process control still requires the exact Safari executable identity. | Active |
| 2026-07-17 | Native Windows payload staging is a separate filesystem-only effect for `StagePayload` and `RemoveOwnedPayload`. The source, pending executable, final executable, pending owner record, and final owner record are opened as non-reparse handles and bounded before use. The source SHA-256 must equal the lifecycle identity. New directories and files use a protected LocalSystem/built-in Administrators DACL; each pending handle is registered for compensation before fallible I/O, the executable is flushed and committed first, and the strict owner record is the final commit marker. Success requires staging-only read evidence to reopen both and reproduce the exact identity while the transaction still holds its write/delete handles; this only widens sharing, grants no write access, and does not loosen the normal ownership collector. Failure and removal mark only already-proven handles for deletion; foreign, permissive, ambiguous, or colliding paths are never replaced. This module has no SCM, process-control, DNS, proxy, PAC, VPN, socket, or packet API. | Active |
| 2026-07-17 | Windows ownership evidence is collected from handles, never trusted path strings. The v1 machine record lives under the system `FOLDERID_ProgramData` known folder with no environment-variable fallback. The collector requires an exact final DOS path, a non-reparse regular file, a LocalSystem or built-in Administrators owner, no write-capable allow ACE for any other principal, bounded strict JSON, and a same-handle executable SHA-256. Missing, inaccessible, malformed, complex, or permissive evidence remains non-owned. The collector has no write, service-control, process, DNS, proxy, VPN, socket, or packet API. | Active |
| 2026-07-17 | Windows service ownership is a separate pure v1 proof contract. `Owned` requires an owner-only machine record whose exact service name, canonical SCM command, absolute executable path, lowercase SHA-256, and positive generation agree with a stable read-only SCM observation and independently verified executable evidence. Missing, inaccessible, malformed, permissively writable, or transitional evidence is `Unknown`; path, command, name, or hash mismatch is `Foreign`. Neither JSON content nor service presence can claim ownership by itself. This contract performs no filesystem, ACL, process, SCM, DNS, proxy, VPN, socket, or packet effect. | Active |
| 2026-07-17 | Native Windows service discovery begins with a query-only SCM observer isolated from lifecycle decisions. It opens only the exact `dev.slipstream.service` name and may read status and configured binary command. Only `ERROR_SERVICE_DOES_NOT_EXIST` proves absence; access errors, malformed data, transitional states, and unknown values never become absent or owned. A present service remains unowned evidence until a separate owner-only record, expected path, executable hash, and generation agree. This observer cannot create, start, stop, delete, execute, or reconfigure a service and cannot touch DNS, proxy, PAC, VPN, sockets, or packets. | Active |
| 2026-07-17 | Windows service lifecycle v1 is a separate effect-injected contract before native service-manager code. Every durable intent is bound to the exact `dev.slipstream.service` identity, executable SHA-256, generation, and crash-attempt count. Install commits only after readiness and compensates to a verified absence. Stop and uninstall persist non-running intent before service actions; `absent` intent cannot be weakened by start or stop, and clearing the active install record must preserve that tombstone. Crash recovery runs only for exact owned state with `running` intent, persists the bounded attempt before restart, and resets it only after readiness. Cleanup may tolerate intermediate errors only when the final state is proven; failed compensation becomes unknown and never auto-recovers. Foreign or unknown services receive no destructive effect. | Active |
| 2026-07-17 | Windows is the first platform adapter, but its v1 boundary is deliberately no-network and effect-injected. It must execute the shared routing, recovery, StatusV2, signed-bundle, and activation contracts with deterministic fake effects before native service, process, filesystem, DNS, proxy, VPN, socket, packet, or installer code is admitted. Rollback durable commit and runtime activation are one explicit atomic effect: failure leaves the current policy active. Native lifecycle work must retain this harness as a regression boundary and qualify install, start, stop, crash recovery, and rollback on disposable Windows before routing effects are introduced. | Active |
| 2026-07-17 | Every Python runtime path that activates or rolls back a signed route policy goes through activation contract v1. The adapter executes reducer actions in order, keeps candidate and rollback file changes transactional, restores the prior runtime policy on effect failure, and records every consumed trial generation in an owner-only activation file before candidate activation or health checks. Successful commits mirror that generation in backward-compatible policy metadata. Persisted signed provenance remains explicit even when its content has the bundled SHA-256; a newly verified candidate whose canonical SHA-256 already equals the active policy remains the frozen v1 `no_change` case and creates no trial. Direct signed apply/save bypasses are removed. The remote channel remains disabled, no production key is added, and this migration changes no PF, DNS, proxy, PAC, VPN, or route classification behavior. | Active |
| 2026-07-17 | Signed route-policy activation contract v1 is a pure compare-and-swap reducer shared by Python and `slipstream-core`. Only an already-verified signed identity may enter one trial at a time. Trial start and rollback require the expected active SHA-256; health results require both the exact candidate SHA-256 and the reducer-issued monotonic trial generation, so an aborted attempt cannot authorize a retry of identical content. A candidate commits only after a completed gate with at least one success and zero degraded or blocked checks. Rejection restores the stable active policy, rollback consumes one previous slot before falling back to bundled policy, and adapter actions are ordered data only. This extraction adds no fetch, persistence, trust key, runtime apply, PF, DNS, proxy, PAC, VPN, or routing behavior. | Active |
| 2026-07-16 | Signed route-policy bundle contract v1 is shared by pure Python and `slipstream-core`. Ed25519 covers the normalized manifest's Python-compatible canonical JSON bytes; an optional lowercase SHA-256 is checked independently. Envelope and nested manifest failures have stable codes and paths. The fixture key is test-only: this extraction adds no production trust key, remote fetch, automatic apply, filesystem, or network behavior. | Active |
| 2026-07-16 | Daemon shutdown is a one-way lifecycle transition. It blocks new status publication before cleanup and serializes the final removal of both `/var/run/slipstream.status` and its temporary file with any in-flight atomic writer. Once teardown begins, a monitor thread cannot recreate public status after the private PF anchor has been cleared. | Active |
| 2026-07-16 | Route-policy manifest contract v1 is shared by pure Python and `slipstream-core` validators with structured error codes and bounded inputs. Validation protects every bundled Discord/YouTube local-only route and Google/Spotify/Googlevideo direct-first suffix by its effective first-match result, including explicitly listed subdomains inside each protected family, not merely by finding a later group entry. `geo_exit` is forbidden in `static_routes`, and geo-exit suffixes cannot overlap protected families. This extraction does not enable remote policy, add trust keys, switch the runtime policy channel, or perform network/OS work. | Active |
| 2026-07-16 | The privacy-bounded StatusV2 model is shared through `slipstream-core`. Its language-neutral fixture freezes the existing tray projection, partial transition payloads remain valid, and unknown additive fields survive round trips. The transition keeps V1 readable and does not change daemon output, tray copy, or runtime routing. Public status still excludes hostnames, IP addresses, secrets, raw failures, and strategy details. | Active |
| 2026-07-16 | Rust routing classification and recovery reduction are frozen by the same language-neutral v1 vectors as Python. The classifier consumes validated tables; the reducer returns ordered data-only actions and gives protected Discord/YouTube groups local recovery even if an adapter misclassifies them. Adding these core APIs does not switch the macOS runtime adapter. | Active |
| 2026-07-16 | Shared routing state machines live in the pure `crates/slipstream-core` crate. The core accepts addresses, times, and outcomes as data and owns no sockets, clocks, filesystem, process, Tauri, or OS calls; adapters own those effects. Frozen language-neutral contract tests move with the core, while the tray may re-export modules only for transition compatibility. | Active |
| 2026-07-16 | After automatic context compaction or task resume, agents must verify the current worktree, merged/open PRs, required CI, and `docs/CURRENT_STATE.md` before choosing work. Conversation summaries and milestone labels are navigation only, never completion evidence. A PR that changes the next verified action or milestone status updates the checkpoint in the same change. | Active |
| 2026-07-27 | The Safari semantic companion uses Apple's containing-app/app-extension native-messaging boundary, not Chromium's external native-host manifest. Safari currently ignores the `sendNativeMessage` application identifier and dispatches to the embedded native extension, but the source argument stays synchronized with the generated containing-app bundle identifier to prevent a misleading Chromium-host carryover. It may reuse the bounded detector and frozen semantic signal, but the Swift app extension must independently enforce exact fields, frame and response bounds, and owner-only daemon IPC. An unsigned compile is not runtime qualification: no Safari artifact ships until signing, sandbox socket access, isolated enablement, and exact uninstall behavior pass on a disposable build. | Active |
| 2026-07-07 | Discord traffic stays on local bypass/desync, including `updates.discord.com` and `gateway.discord.gg`. It must not route through Geph. | Active |
| 2026-07-07 | YouTube/googlevideo video delivery stays on local bypass. Geph is not the fallback for video playback. | Superseded 2026-07-28: YouTube control remains fake-only local bypass; Googlevideo media is direct-first with local-only fallback; neither may use Geph |
| 2026-07-07 | QUIC/UDP must not be blocked globally. Any future QUIC handling must be scoped to verified host/IP evidence and a concrete failure mode. | Active |
| 2026-07-08 | Geph is reserved for geo-exit cases where the service rejects the user's Russian IP address. | Active |
| 2026-07-13 | Unknown hosts must never auto-promote to Geph from local stalls plus a successful tunnel payload: that only proves that Geph works, not that a foreign exit is required. Geo-exit is selected only by explicit, reviewed policy. | Superseded 2026-07-26 by the stricter exact-host zero-payload and framed-record evidence decisions above |
| 2026-07-13 | `google.com` and the Spotify delivery families (`spotify.com`, `spotifycdn.com`, `scdn.co`) use a local-only `direct_first` ladder: plain TLS is always tried first, then bounded local desync if necessary; Geph is never an edge. A cached local fallback cannot displace the next direct attempt. | Active |
| 2026-07-08 | Slipstream must not mutate external DNS, VPN, PAC, or proxy settings. It may detect and warn about them. | Active |
| 2026-07-08 | Repo docs are the primary source of project knowledge. Codex memory stores durable agent/user preferences and pointers, not long investigations. | Active |
| 2026-07-09 | GitHub developer/download endpoints use direct passthrough and plain TLS; they should not route through Geph or the generic desync ladder. | Active |
| 2026-07-09 | Human-facing runtime logs should avoid `failed` for expected transient retry/fallback events; reserve alarming wording for action-required errors. | Active |
| 2026-07-10 | Slipstream owns only the `com.apple/slipstream` PF anchor. It must not load Slipstream rules into the global ruleset, edit `/etc/pf.conf`, or disable PF globally. | Active |
| 2026-07-16 | A root PF listing that resembles a pre-anchor Slipstream redirect is not ownership proof. Detection is read-only: the daemon disables only its own launchd label, clears only its private anchor/token, reports the conflict, and exits. Startup, recovery, upgrade, and uninstall never reload `/etc/pf.conf` automatically. | Active |
| 2026-07-16 | A terminal startup `conflict` remains visible after the normal 15-second live-status TTL. Successful startup replaces it and uninstall removes the status file; stale live states still become `off`. | Active |
| 2026-07-10 | PF enablement is reference-counted with the token returned by `pfctl -E`; cleanup flushes only the private anchor and releases only that token. | Active |
| 2026-07-10 | The bundled Geph listener on `127.0.0.1:9954` is usable only when PID, executable, config path, and listener ownership agree. An unknown listener is a fail-closed conflict. | Active |
| 2026-07-10 | A separately managed Geph listener on `127.0.0.1:9909` is diagnostic-only unless the user explicitly opts into that port. Slipstream never stops it. | Active |
| 2026-07-10 | Geph configuration directories are owner-only (`0700`); secret-bearing config, cache, and ownership files are `0600` and written atomically. | Active |
| 2026-07-16 | A legacy plaintext Geph secret is removed only after the exact Slipstream Keychain write succeeds. A failed migration retains the source value for retry; a failed manual account update does not restart the owned Geph job as if it succeeded. A later successful Keychain read retries removal of any stale plaintext copy. | Active |
| 2026-07-10 | A transparent HTTPS PF redirect loaded before `com.apple/*` owns the real traffic path because PF uses the first matching translation. Slipstream must pause, report the conflicting anchor, and recover automatically when it disappears; it must not flush, stop, or rewrite the other product. | Active |
| 2026-07-10 | Runtime recovery is selected by a pure reducer. Discord/YouTube outcomes can produce only local strategy invalidation, exact-host re-sweep, and recheck; only a verified owned Geph backend can produce a restart action; external state produces a warning only. | Active |
| 2026-07-11 | Transparent PF interception is armed only after the local listener and the enabled geo-exit backend have a verified usable port. A runtime geo-exit failure pauses only `com.apple/slipstream`; retries use the native path until a bounded hold expires and backend readiness is re-established. | Superseded 2026-07-19: local routing no longer depends on a geo-exit backend |
| 2026-07-11 | Geph health hysteresis may preserve a previously verified port, but it must never invent an `up` state on cold start. Endpoint failures do not let the tray restart a live Geph process; LaunchAgent `KeepAlive` handles process death, and any future live-process restart must be daemon-coordinated after routing is idle. | Active |
| 2026-07-18 | `Quit Slipstream` keeps its non-disruptive meaning: the daemon and owned Geph LaunchAgent may continue. A separately confirmed tray uninstall publishes terminal intent before drain, prevents watchdog PF re-arm and owned-Geph restart, stops new transparent accepts, clears only the private PF anchor, and gives accepted streams a bounded drain while the verified owned Geph backend remains alive. It then removes the exact owned Geph LaunchAgent, private runtime, and Keychain entry. Only after that user cleanup succeeds does a one-shot PID-scoped privileged launchd worker stage the validated app bundle out of `Applications`, revalidate the exact tray PID, delete it, and remove its own label on every exit path. `nohup` is not a supported detach mechanism for the administrator AppleScript context. A cancelled prompt or failed Geph cleanup does not commit app removal. Cleanup reports failure when a verified daemon survives its bounded stop. External Geph, DNS, proxy, PAC, VPN, and PF state are never touched. | Quit meaning superseded 2026-10-23 by the full Stop-and-Quit decision above; uninstall ownership and preservation boundaries remain active |
| 2026-07-13 | Root-daemon installation is transactional: enable and bootstrap must be followed by a fresh owned status, exact listener identity, and matching private-PF state. Any failure disables the launchd label, removes the plist and owned runtime, clears only `com.apple/slipstream`, and releases the owned PF token; if token release fails, its record is retained and cleanup fails visibly. An absent or disabled launchd override is durable stop intent: startup and the watchdog never reinstall or re-enable it; only an explicit `Restart Proxy` action may do so. Detached cleanup may signal only a listener PID whose command resolves to the installed Slipstream daemon; an unknown listener is never touched. | Active |
| 2026-07-11 | Diagnostics may distinguish `sidecar_only` when Slipstream's root daemon is absent but its own user Geph LaunchAgent remains loaded. This is a lifecycle fact, not a claim about PF; it contains no PID, paths, hostnames, or secrets. | Active |
| 2026-07-11 | Packaged lifecycle qualification installs the frozen daemon from the built `.app` and preserves an independent PF connection/state through reinstall, restart, and uninstall. Cross-version rollback may begin only from the first release that passes this safety gate; pre-anchor releases are not executable rollback fixtures. | Active |
| 2026-07-11 | World-readable daemon status uses privacy-bounded StatusV2. It exposes aggregate route, backend, environment, and recovery state, never hostname, IP, secret, or raw failure evidence. The tray accepts V1 and V2 during the transition release. | Active |
| 2026-07-18 | Geph exit locations are selectable only from a cached or live city catalog. When neither is available, the tray shows an explicit unavailable state and never invents country-level exits. Saving an account, enabling Geph, and an explicit proxy restart each retrigger bounded catalog discovery. Generated LaunchAgent artifacts must parse before use. The launcher retains stdout/stderr in owner-only files, checks them independently of the tray, rotates each current file after 1 MiB into one owner-only 256 KiB previous tail, and keeps the Geph PID unchanged through `exec`. Diagnostic export reads at most the final 128 KiB of either file before applying its line bound and redaction. | Active |
| 2026-07-11 | A geo-exit connection that closes before delivering any payload is a backend failure even if SOCKS CONNECT succeeded. Slipstream pauses only `com.apple/slipstream` before the next client retry; it does not change DNS, proxies, VPNs, or local-bypass routing. | Superseded 2026-07-19: only the failed geo backend cools down |
| 2026-07-12 | An abnormal client-side transport abort or failed downstream write after a local stream pause demotes only the exact generic strategy. A lone orderly EOF remains non-actionable, but two client-first orderly EOFs after at least 15 seconds without downstream progress for the same unknown host within five minutes may take the same exact-host recovery. The next retry may query Xbox DNS directly through its verified DoH endpoint and try the result locally with plain TLS; it also requires two matching clean-EOF signals before being discarded. Discord, YouTube, and other protected classes stay outside this path; it changes no macOS DNS setting and never learns or routes the host through Geph. | Superseded 2026-07-25: a discarded Xbox route advances to the bounded local ladder instead of returning immediately to the original system destination |
| 2026-07-25 | Generic unknown TLS recovery is an explicit bounded sequence: preserve the exact system-selected destination, try app-owned Xbox DNS locally after exact-host failure evidence, then use the local DoH/adaptive strategy ladder if Xbox DNS fails or later stalls. Xbox exhaustion remains process-local for ten minutes so later local strategy failures continue through the ladder; expiry rechecks the user's system route. Protected local, direct, geo-exit, and no-SNI traffic never enters this sequence. It never changes system DNS, proxy, PAC, VPN, or PF policy and never selects Geph. | Superseded 2026-07-26 only for the separately gated exact-host zero-payload and partial-stream evidence paths above |
| 2026-07-14 | Every transparent backend relay must settle when either direction completes; direct, local bypass, Smart DNS, and Geph cannot retain a half-open peer task indefinitely. If the client ends first, record the client-first outcome before cancellation; if the server ends first, do not treat cancellation of the client pump as a clean EOF. This lifecycle rule changes no route classification or backend selection. | Active |
| 2026-07-14 | The daemon reserves emergency file descriptors and pauses only `com.apple/slipstream` when a bounded high watermark or `EMFILE`/`ENFILE` is observed. It remains dormant until usage falls below a lower watermark, then may pass the normal local-capacity gate. Resource pressure must never leave global TCP/443 captured or trigger global PF, DNS, proxy, PAC, or VPN changes. | Active |
| 2026-07-12 | Local-bypass health canaries must use a modern TLS payload handshake with the same scoped fake/desync strategy as a real client. They must not treat rejection of an intentionally minimal synthetic ClientHello as service degradation. Payload timeouts must accommodate measured endpoint latency; this affects health evidence only and never moves Discord or YouTube to Geph. | Active |
| 2026-07-11 | Manual release builds publish only uniquely tagged GitHub prereleases. They are manual-download artifacts and must not replace the stable `releases/latest` updater feed. Stable releases require an exact `v<version>` tag. | Active |
| 2026-07-15 | Every external GitHub Action used by CI and release workflows is registered and pinned to a reviewed immutable commit with a human-readable version label. JavaScript actions use Node 24 releases, JavaScript build jobs use the supported Node 24 LTS instead of EOL Node 20, and the Rust toolchain action is pinned while retaining `stable` as its explicit input default. macOS release jobs install only missing `protoc`, `cmake`, or `pkg-config` formulas with Homebrew auto-update disabled, propagate installation failures, and verify every command afterward; build prerequisites must never be hidden behind `|| true`. | Active |
| 2026-07-15 | Only stable Slipstream app releases may own GitHub's `latest` pointer and updater feed. Preview app releases use unique build-numbered names and never become latest. Vendored Geph artifacts are internal dependency prereleases, never app releases or latest releases, and publishing workflows run with write permissions only from `main`, scheduled runs, or explicit manual dispatch. Repository Actions may create the dependency update PR, but the workflow never approves or merges it; normal `main` protection and required checks still apply. | Active |
| 2026-07-16 | Until Developer ID signing, hardened runtime, notarization, and stapling are implemented, a stable `v*` tag event fails before checkout and cannot publish. Preview publication remains available from `main`. Legacy `v0.1.1` through `v0.1.4` stay immutable and non-prerelease only to preserve the existing `releases/latest` updater endpoint; their titles and notes mark them archival and they are not used for new installs. | Active |
| 2026-07-15 | Python runtime, test, and PyInstaller build graphs are separate, fully pinned lock files generated on Python 3.13 by pinned `pip-tools`. CI, release, and legacy source-install paths install only hash-verified wheels with `--require-hashes` and `--only-binary=:all:`; CI and release jobs select Python 3.13.14. Dependency changes begin in reviewed `.in` files and regenerate all three locks together. | Active |
| 2026-07-15 | macOS application builds target `aarch64-apple-darwin` explicitly. Every published app release carries a deterministic SPDX 2.3 SBOM and a strict artifact manifest bound to the source commit, source commit timestamp, target, byte sizes, and SHA-256 digests. Preview, stable, and `geph-vendor-*` tag namespaces remain distinct; release notes combine a short channel/artifact preface with GitHub-generated merged changes. Existing tags are retained and never repurposed. | Active |
| 2026-07-16 | App releases are dispatched only from `main` or an exact stable tag. After lifecycle and payload verification, GitHub Actions signs SLSA provenance for every release asset and binds the SPDX 2.3 inventory to each app archive or image using the `build-app.yml` OIDC identity. The workflow verifies the signer, source commit, predicate type, and GitHub-hosted runner before publication. | Active |
| 2026-07-16 | Dependency auditing operates on Cargo metadata resolved for the explicit release target rather than every package present in `Cargo.lock`. Pull requests, `main`, scheduled checks, and release builds use a checksum-pinned OSV Scanner. Informational advisories are recorded; every other finding blocks unless an exact package, version, and advisory exception is reviewed and unexpired. Every public audit report is bound to its SBOM, policy, source commit, target, and scanner. | Active |
| 2026-07-16 | A vendored Geph version is identified by its canonical crates.io archive SHA-256, reviewed features and macOS targets, committed `Cargo.lock`, and immutable release revision. Upstream discovery may only open a source-contract PR; binaries are built after merge with `--locked`. Every `geph-vendor-<version>-r<revision>` release publishes a full transitive SPDX inventory and fail-closed audit, plus provenance and SBOM attestations verified again by the app build. Existing tags are never replaced. Audit exceptions are exact, short-lived reachability decisions; incomplete TLS name-constraint enforcement remains explicitly accepted residual risk until upstream updates, not an unreachable-code claim. | Active |
| 2026-07-11 | Preview releases omit remote policy trust keys and signed policy artifacts. Remote policy remains disabled; a stable release must supply and verify the signed policy channel. | Active |
| 2026-07-11 | A preview is offered for installation only after the release workflow runs the privileged PF lifecycle sentinel against that exact built `.app` on a disposable GitHub macOS runner. | Active |
| 2026-07-12 | The tray watchdog does not kickstart a newly installed daemon until it has seen one fresh status snapshot or a bounded startup grace expires. This prevents a healthy daemon from being restarted while it is publishing its first StatusV2 snapshot. | Active |
| 2026-07-12 | A missing durable PF enable token plus a definitively disabled PF state proves an in-memory-only token is stale after owned recovery. Slipstream may clear only that memory and acquire a new private token; persisted, enabled, or indeterminate token states remain fail-closed. | Active |
| 2026-07-12 | Routing changes must pass deterministic data-plane traffic contracts through the real daemon handler. Each contract asserts the intended backend, prohibited backends, and first-plus-streamed payload delivery; it does not mutate PF, DNS, proxy, PAC, VPN, or the live network. | Active |
| 2026-07-12 | A fresh, user-managed Xbox DNS payload proof may be the first geo-exit backend for OpenAI or Anthropic. A runtime Smart DNS miss falls back to owned Geph only when it is verified ready; otherwise only the private PF anchor pauses for a native retry. It never falls into local desync, and Slipstream does not change the system DNS configuration. | Superseded 2026-07-19: missing app backends preserve the original system destination without pausing local routing |
| 2026-07-12 | Raw Telegram MTProto DC traffic is an unmodified safety passthrough and failure signal, not a direct-connect guarantee. When raw MTProto is blocked, the supported user path is the bundled local `tg-ws-proxy`; Telegram never routes through Geph. | Active |
| 2026-07-13 | `billing.openai.com` remains a geo-exit route, but it is not a health canary. A synthetic probe can be refused by an edge or exit without proving that the primary OpenAI flow or Slipstream is unavailable. | Active |
| 2026-07-13 | Tray recovery copy names the affected access class (`local`, `external`, or both) and states that recovery is in progress. It does not surface generic `Needs attention`; raw failure detail remains only in sanitized diagnostics. | Active |
| 2026-07-13 | A live but stale owned Geph may be restarted by the daemon only after new owned-Geph sessions are blocked and active owned-Geph sessions reach zero. Restart preparation cools only the owned geo backend; the private PF anchor and independent local bypass remain active. The daemon must verify the ownership file's user ID against its filesystem owner, the exact `dev.slipstream.geph` LaunchAgent label, and the listener PID/executable/config identity before calling `launchctl kickstart`; unknown listeners and external Geph are never touched. | Active |
| 2026-07-18 | Raw daemon logs and every retained rotation are root-owned regular files with mode `0600`; creation must not follow symlinks. `Open Status` is the passwordless default and opens a sanitized owner-only snapshot without copying the raw daemon log. `Copy Diagnostics` may make a temporary owner-only raw-log copy only after an explicit administrator prompt and redacts it before export. Every daemon process writes a session-start marker so retained failures are not presented as current. | Active |
| 2026-07-13 | Routing policy and recovery behavior shared across implementations is specified by versioned language-neutral JSON vectors under `contracts/`. Contract v1 is append-only; incompatible behavior changes require a new version so adapters can migrate deliberately. | Active |
| 2026-07-14 | Address racing and route circuit breaking are pure, versioned contracts before they enter any transport adapter. Address attempts use stable family interleaving, a shared deadline, bounded concurrency, and deterministic winner/cancellation rules. Circuit state is scoped to `(service_group, route_class, backend_id)`; opening it suppresses only that candidate and never changes policy, PF, DNS, proxy, PAC, or VPN state. Protected local-bypass groups reject a Geph circuit key. | Active |
| 2026-07-14 | Connection-race orchestration is a pure command/event state machine. It circuit-gates a route before emitting a resolver command, counts an exhausted multi-address race as one logical circuit failure, and ignores late resolver/socket events after a terminal result. A wake delivered exactly at the shared deadline defers timeout by one deterministic turn so a completion timestamped at that deadline can win regardless of queue order; later success is rejected. Scripted adapters execute the shared Python/Rust contract without network I/O; runtime adapters remain a separate change. | Active |
| 2026-07-15 | The Python connection-race I/O adapter owns every resolver task, connector task, timer, and opened stream until one winner is explicitly transferred to its caller. Production `tproxy.py` reaches it only through `connection_probe.py`, after policy and backend selection, and races the existing complete first-payload dialers for local, app-owned Xbox DNS, or freshly proven Smart DNS addresses. It never races route classes or promotes a failure to Geph. Runtime circuit state was deliberately one-shot in this first integration, so one request could not suppress a later request. Cancellation and terminal cleanup close all non-winning streams; PF, launchd, system DNS, proxy, PAC, and VPN behavior are unchanged. | Superseded by the bounded registry below |
| 2026-07-15 | Persistent route-circuit state is applied only to complete backend outcomes, never to an individual IP or desync strategy. One exhausted protected local ladder counts as one `local_engine` failure; freshly proven Smart DNS and verified owned Geph use separate geo-exit keys. An owned-Geph half-open probe recovers as soon as its first downstream payload is delivered, so a healthy long-lived WebSocket cannot retain the sole permit; an early close with zero payload remains failure. Unknown and direct traffic, external Geph, and individual Xbox DNS/local address attempts do not persist suppression. The registry is bounded to 256 non-default entries with a five-minute idle TTL and deterministic LRU; eviction can only retry the same fixed backend, never change route class. Internal registry corruption fails open by clearing suppression, while protected Discord/YouTube keys still reject every Geph edge. | Active |
| 2026-07-13 | Installed lifecycle qualification may suspend and signal only a PID whose command exactly matches the installed daemon. Suspend/resume must exercise the daemon's real wake-gap detection. The diagnostic network-change signal only queues a bounded event; all PF, backend, canary, and status work stays in the normal monitor thread. These stimuli are disposable-CI diagnostics, not user recovery commands, and never mutate DNS, interfaces, proxy, PAC, VPN, or external PF anchors. | Active |
| 2026-07-13 | Packaged tray-crash qualification runs only on disposable CI. It starts the embedded tray as the original non-root user and signals it only when UID and exact executable path match. Fresh HTTPS probes inherit no external proxy environment; the daemon PID, private PF anchor, unrelated PF anchor/state, and persistent connection must survive tray start, crash, restart, and stop. | Active |
| 2026-07-13 | Browser-restart qualification uses the runner's exact Google Chrome executable as the original non-root user with a new owner-only profile for every request. Test-local flags disable Chrome proxy use, background traffic, and QUIC so the request exercises TCP/443 through the qualified PF path; no system DNS, proxy, PAC, VPN, or browser profile is changed. | Active |
| 2026-07-13 | Safari restart qualification uses the system SafariDriver only on disposable CI. The driver runs as the original user on an explicit IPv4 loopback port; the harness uses a direct localhost control connection that cannot inherit proxy settings. Before each request the harness requires no existing Safari process, then verifies the new process by exact UID and executable path. A successful page must report `h2` or `http/1.1`; HTTP/3 cannot prove the qualified TCP/PF path and is rejected without globally blocking QUIC. The isolated WebDriver session is deleted on success or failure; a surviving browser may be signalled only through that verified PID so the next stage proves a fresh process. The harness never enables WebDriver, starts Safari, or changes Safari preferences on a workstation, and it never uses the user's normal browser profile. | Active |
| 2026-07-13 | Account-backed owned-Geph qualification is a protected, main-only manual workflow, never a pull-request secret. It runs as the login user on a disposable macOS runner with the root daemon absent and durably disabled. The harness creates only the exact Slipstream Keychain item and private user runtime, requires a real HTTPS payload through the verified `:9954` listener from a bounded portfolio of independent canaries rather than trusting one site, crashes the tray, then kills only the revalidated owned Geph PID and requires LaunchAgent `KeepAlive` to replace it. SOCKS CONNECT or TLS alone cannot pass. An unrelated `:9909` listener must survive. Cleanup removes only exact user-owned artifacts, including an owner-private native-host manifest bound to the packaged executable and frozen extension origin, and must leave foreign manifests, PF, DNS, proxy, PAC, VPN, and interfaces untouched. | Active |

## Notes

- `docs/ROUTING_RESEARCH.md` records supporting investigations and references.
- `docs/TROUBLESHOOTING.md` records operational checks for repeated symptoms.
- Root README files should stay short and user-facing.

### 2026-09-20: coordinated dependency source bootstrap

The separately reviewed ctutils 0.4.3 -> 0.4.4 repair uses Geph 0.4.3-r3.
Only its lock entry changes. The existing RSA review is rebound to the exact
r3 SOURCE/lock with no expiry extension or new exception; a distinct complete
source/policy hash pair admits this change. The ordinary source bootstrap and
post-merge producer/consumer gates remain unchanged. Evidence and limitations
are in `docs/ROUTING_RESEARCH.md`, ctutils constant-time repair 2026-10-23.

2026-10-23 extension: the exact emSign repair may coordinate the app and Geph
`rustls-webpki 0.103.15 -> 0.103.16` / `webpki-roots 1.0.9 -> 1.0.10` changes
with `certifi 2026.6.17 -> 2026.10.19` in all three Python locks. Rust admission
requires exact versions/checksums and unchanged remaining lock data. Python
admission requires all three reviewed base/head file hashes; partial updates,
changed installer options or unrelated packages use ordinary packaging. Both
audits remain required, and main never uses this bootstrap exception.

Geph revision 2 retains the 0.4.3 crate and all 13 source edits. The fresh RSA
client review permits only the two rsa 0.8.2 exceptions through 2026-10-30;
the source-transition verifier binds the entire previous/current policies and
SOURCE/lock identities as one reviewed pair. Historical bindings remain
separate; mixing them, changing another exception or extending the date again
requires new evidence and review. No exception covers the emSign advisories.

RUSTSEC-2026-0285 affects both the app and vendored Geph rustls locks. Separate
PRs each fail the mandatory audit of the other graph (PR376 app passes/Geph
fails; PR377 reverses that). Source bootstrap may therefore include the app
Cargo.lock alongside required Geph source and lock, exact release/decision/
checkpoint docs, and paired scope-classifier/test maintenance. Application
source, manifests, app audit policy, application workflows and packaging scripts
remain excluded. The Geph publication workflow may accompany its build-contract
tests for source-publication repairs. Both fresh audits and common product checks remain mandatory. Only
packaged jobs wait for the post-merge immutable vendor build, as before; main
never uses bootstrap and must pass exact packaged qualification before release.
This changes source integration ordering, not advisory acceptance or publication
gates. No new vulnerability exception is added.

The publisher's main-push path must build the committed reviewed contract, not
replace its identity with the latest upstream crate. crates.io now reports0.4.0,
which previously made the pending0.3.9-r2 repair unreachable. Scheduled discovery
still proposes new upstream source; explicit build_reviewed dispatch requires
main and verifies the committed source/lock before emitting any build identity.
Locked builds, fresh audit and immutable release verification remain unchanged.

PR377 review correction: admitting the app lock by path alone was too broad.
Only the exact rustls0.23.41->0.23.45 and webpki0.103.13->0.103.15 version/checksum
transitions may use bootstrap. Both lockfiles must be read from exact base/head
Git SHAs; all other parsed packages, edges and metadata must remain identical.
Missing refs/read evidence or any other lock change disables bootstrap. The
application audit policy and all required audits remain unchanged.


### 2026-09-30: reserve session for new Geph tunnel openings

Vendor r4 races a slow tunnel opening against at most one different live session
after350ms (or immediately after an opening error). Both attempts share a ten
second overall opening deadline, including waiting for a session. The selected
stream retains its own session's bandwidth accounting. A missing reserve leaves
the original attempt in place; an unsuccessful reserve does not cancel a still
pending primary. Returning a winner drops only the losing opening future and
stream, never the shared mux. Application bytes are supplied only after selection.
There is no cross-request concurrency cap, retry of transmitted application
payload, or change to routing policy. Discord/YouTube remain local bypass.

The local two-mux regression fails on r3 within the caller's two-second budget
and passes on r4: a stalled primary uses the healthy reserve, then an existing
stream on the primary still transfers bytes. All26 library tests pass. This is
new-opening resilience evidence, not proof that established-stream resets or
all observed browser failures are fixed. Production adoption requires the
immutable vendor publication and app/browser qualification. Remove the app's
redundant opening hedge when adopting r4 to avoid stacked duplicate attempts.

## 2026-09-30: isolate Geph opening-response stream errors

Vendor r5 extends opening isolation to a per-stream EOF/read error or malformed
JSON response. These do not establish that the shared mux died. Return the
opening error and drop that stream; preserve other tunnels. Actual mux death
still ends proxy_loop through wait_until_dead, and mux.open failure retains
its existing fatal handling. Routing and opening deadlines are unchanged.

The offline real-PicoMux regression fails on r4 with a live mux marked early_dead.
With the correction, both EOF and malformed-response cases must return an error,
drain pending accounting, leave early_dead unset, and transfer bytes on a
pre-existing stream. This fixes a causal mechanism, not proof that every observed
application disconnect has this cause.
