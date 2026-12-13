# Routing Contracts

These versioned JSON vectors are the language-neutral behavior contract for
Slipstream routing decisions and bounded recovery primitives.

- `update-bundle-tree-v1.json` fixes the UTF-8 serialization, file modes and
  internal framework symlinks used to identify retained macOS app bundles in
  both Rust and Python. These inert test vectors authorize no installation.
- `update-daemon-status-v1.json` carries the Python root worker's public status
  projection for the Rust reader. It checks wire compatibility; live operation
  ownership, daemon attestation and heartbeat remain separate requirements.
- `routing-policy-v1.json` maps representative hostnames to their normalized
  policy result.
- `recovery-v1.json` maps normalized connection outcomes and reducer context to
  ordered recovery actions.
- `address-attempts-v1.json` defines deterministic IPv4/IPv6 candidate ordering,
  staggered starts, concurrency bounds, deadlines, winner selection, and loser
  cancellation.
- `route-circuit-v1.json` defines a circuit breaker scoped by service group,
  route class, and backend, including bounded half-open probes.
- `route-circuit-registry-v1.json` defines deterministic TTL/LRU storage for
  non-default circuit state without changing route selection.
- `connection-race-v1.json` composes those primitives as a pure command/event
  state machine and executes them through scripted resolver and connector
  adapters without touching the network.
- `status-v2-v1.json` freezes one complete privacy-bounded StatusV2 payload and
  its legacy tray projection, including additive-field preservation.
- `route-preflight-v1.json` freezes the capability-bound exact-host pre-routing
  request and its fixed bounded outcomes (`navigation_pending`, regional or
  edge denial, challenge/auth, usable, and terminal error). It carries only
  allowed candidate routes and a deadline; page text, paths, cookies, browser
  errors, and arbitrary fields are outside the interface.
- `release-readiness-v1.json` freezes the protected exact-candidate release
  proof: source and app-tree identities, candidate/readiness run attempts,
  fixed Safari/Chrome live-site outcomes, the measured 30-minute invisibility
  soak, and protected exact-candidate transport mechanics. The latter proves
  the installed dual-stack listener/PF rules and Darwin IPv4/IPv6 NATLOOK on
  documentation-prefix transactions, plus private-anchor rollback on test
  ports and deterministic encrypted QUIC v1/v2 observation/exact-host
  fallback. It deliberately does not claim that the live origin
  negotiated a particular QUIC version or address family; live usability is
  proved separately by Safari and Chrome.
- `semantic-route-signal-v1.json` freezes the strict browser-companion signal
  parser and pure decision boundary. Only a fresh, high-confidence top-level
  regional-denial category for an unknown host may request independent
  geo-exit confirmation. URL paths, queries, page text, cookies, and arbitrary
  fields are rejected; direct, local-bypass, and existing geo-exit policy
  remains authoritative.
- `semantic-route-signal-v2.json` adds a separate frozen
  `incomplete_response` category for exact top-level browser navigation errors.
  The wire object retains the same eight privacy-bounded fields and explicitly
  rejects the raw browser error, URL, path, query, and body. Static route policy
  remains authoritative; an eligible unknown host can be learned only after
  the currently ownership-verified bundled Geph returns one syntactically
  complete bounded HTTP response.
- `semantic-route-signal-v3.json` adds a frozen `navigation_pending` category
  for a top-level HTTPS navigation that is still loading the same normalized
  `pendingUrl` after eight seconds. The browser sends only the hostname and
  request/observation timestamps. The daemon must correlate that signal to one
  live exact-host relay before advancing a local recovery stage; relay byte
  silence alone is never authority to close a connection.
- `route-policy-manifest-v1.json` freezes manifest normalization, structured
  validation failures, bounded input limits, and effective first-match
  protection for local-bypass and direct-first domains.
- `route-policy-bundle-v1.json` freezes Python-compatible canonical bytes,
  SHA-256 identity, Ed25519 verification, and structured envelope failures.
- `route-policy-activation-v1.json` freezes compare-and-swap trial activation,
  health acceptance, rejection restore, stale-event protection, and one-level
  rollback for already-verified policy identities.
- `platform-adapter-v1.json` freezes the first no-network adapter boundary:
  verified policy activation, fake-effect ordering, compensation, StatusV2
  consumption, and recovery dispatch. Windows is the first implementation;
  later adapters consume the same contract before adding native effects.
- `windows-service-lifecycle-v1.json` freezes the Windows service boundary before
  native service-manager code exists: exact owned identity, transactional
  install compensation, intent-first stop/uninstall, bounded crash recovery,
  same-identity install idempotence, final-state verification, and refusal to
  mutate foreign or unknown services.
- `windows-service-observer-v1.json` freezes conservative SCM state mapping for
  the read-only native Windows observer. It never infers ownership and exposes a
  process ID only for a stable running state.
- `windows-production-host-sleep-wake-v1.json` defines the events and process
  continuity required for an attended [Windows sleep and wake test](../docs/RESILIENCE.md#windows-sleep-and-wake).
- `windows-service-ownership-v1.json` freezes the proof required before a
  Windows service may be treated as owned. An owner-only record, canonical SCM
  command, exact executable path, SHA-256, positive generation, and stable SCM
  state must all agree; incomplete evidence is unknown and mismatched evidence
  is foreign.
- `windows-service-lifecycle-state-v1.json` freezes strict durable intent and
  active-install records plus interruption, identity, and tombstone barriers.
- `windows-service-scm-gate-v1.json` freezes the action-specific authorization
  for exact registration, start, stop, and removal. Stable state and staged
  payload evidence are prerequisites; foreign, transitional, or mismatched
  service evidence always refuses mutation.
- `windows-service-host-v1.json` freezes the production host command surface,
  structured management results, and bounded SCM shutdown sequence. The same
  binary runs only as exact `--service` or explicit `manage` commands, installs
  from its currently opened executable identity, and has no networking or
  process-discovery surface.
- `windows-production-host-crash-recovery-v1.json` freezes the disposable
  native proof for the real production executable after an abrupt stop. The
  gate may terminate only a held process handle whose SCM PID, image path, and
  SHA-256 match the exact owned payload. It records the Windows process creation
  time so PID reuse cannot make a replacement look like the crashed instance,
  then must recover through public `manage recover`, reset the bounded crash
  budget only after readiness, remain idempotent, and finish with exact absence
  on AMD64 and ARM64.
- `windows-data-plane-v1.json` freezes the first Windows worker and session
  boundary as pure commands and events. It reclassifies each normalized host
  through the active validated policy tables instead of trusting caller route
  metadata, validates the backend before effects, keeps session resources
  adapter-owned until bounded cancellation completes, distinguishes first
  payload from terminal stream success, assigns monotonic session identities,
  retains only bounded terminal history, and emits one normalized outcome after
  resource close. Its failure vectors resume multi-command effect batches from
  an exact cursor without replaying already-completed commands.
- `windows-worker-host-v1.json` composes that data-plane reducer with the SCM
  host without adding a native or network effect. Worker readiness is the only
  path to `RUNNING`; host-owned stop or shutdown reports `STOP_PENDING` before
  cancellation and cannot report `STOPPED` until the worker is terminal.
  Startup failure, graceful drain, forced deadline, late completion, repeated
  stop, and interrupted effect batches are language-neutral vectors.
- `windows-direct-connector-v1.json` admits the first Windows native networking
  primitive. It accepts only an already-authorized direct session plus a
  numeric endpoint, freezes bounded buffer and deadline validation, and maps
  connector events back to the data-plane reducer without resolving names or
  selecting another route.
- `windows-direct-ingress-v1.json` binds that connector to one adapter-owned
  client stream and fresh original-destination evidence. It forbids preloaded
  bytes, counts backend payload only after client delivery, bounds both relay
  directions, and maps client close to cancellation rather than a fabricated
  backend failure.
- `windows-capture-source-v1.json` freezes the technology-neutral source above
  direct ingress. It owns each accepted stream under a one-shot resource token,
  offers only fresh numeric original-destination evidence to an external
  admission authority, hands off only a separately admitted direct request,
  and closes every unhanded stream under bounded startup, admission, and
  shutdown paths. It does not choose an interception API.
- `windows-packet-adapter-v1.json` freezes the no-own-driver Windows packet
  boundary. It admits only the pinned official Wintun AMD64/ARM64 binaries
  after exact package, DLL, PE-machine, Authenticode publisher, signer, and
  timestamp evidence. Its candidate route plans require one canonical policy
  host and a selected destination present in the same fresh resolver evidence.
  That evidence is an opaque, non-deserializable capability; IPv6 candidates
  are limited to reviewed
  global-unicast space. Its separate shared-destination gate rejects partial,
  stale, oversized, non-canonical, unsorted, or policy-incompatible binding
  snapshots. Compatible evidence is collector-issued, generation-bound, and
  short-lived. Plans and conflict admissions are not native authorization. The
  complete-DNS premise was rejected after feasibility review, so v1 is frozen
  and no native issuer or route effect may be built from it. Default routes and
  system DNS/proxy/PAC/VPN mutation are impossible. It does not load the DLL,
  install a route, or compose production traffic.
- `windows-packet-capture-v2.json` freezes the capture-only feasibility
  boundary above a future packet source. Every flow carries a nonzero capture
  generation and flow identity plus at most five seconds of in-band TLS SNI or
  QUIC Initial hostname evidence. The active policy may classify only
  `local_bypass` or `geo_exit`; direct, unknown, opaque, ECH, malformed, stale,
  mismatched, or unsafe observations remain direct passthrough. Classification
  is not backend authorization. The contract has no DLL loading, adapter,
  route, socket, DNS, proxy, PAC, VPN, or production-host effect, and keeps all
  native loop, activation, expiry, rollback, coexistence, and architecture
  qualification gates closed.
- `windows-packet-capture-v3.json` extends the frozen v2 classifier without
  changing its policy semantics. It requires the original nonzero destination
  port on every observation and carries that port through a classified flow;
  a zero port remains direct passthrough. V3 is still capture-only,
  authorizes no backend, performs no native effect, and is not composed into
  the production host.
- `windows-packet-capture-v4.json` extends frozen v3 only for a flow that v3
  already policy-classified. It requires the original nonzero client source
  address and port, reuses the packet-egress contract's usable-unicast source
  predicate to reject link-local and reserved ranges, rejects mixed IP
  families, and preserves every earlier v3 passthrough decision before
  considering the new endpoint. This source is distinct from the outbound
  egress source selected below. V4 remains capture-only, authorizes no backend,
  performs no native effect, and is not composed into the production host.
- `windows-packet-egress-v1.json` freezes the pure outbound loop-avoidance
  admission below that capture boundary. A plan requires short-lived route
  evidence observed before capture plus an exact owned capture-route activation
  that moves the baseline epoch to the active epoch. The activation, plan, and
  current state must retain the same capture generation, destination, exact
  host prefix, and capture-interface LUID/index; a later route change
  invalidates the plan. Stable egress LUID-to-index identity, source family,
  and a containing baseline route prefix are also required. The capture
  interface is always rejected. IPv4 special-purpose ranges, including the
  deprecated `192.88.99.0/24` 6to4 relay block, fail closed. IPv6 destinations
  fail closed against the frozen 2025-10-10 IANA
  global-unicast allocation snapshot, including unallocated and special-purpose
  space. The positive allocation list is intersected with the frozen 2025-10-09
  special-purpose registry, so assigned but non-global ORCHIDv2 and DET
  prefixes also fail closed. The currently selected source address must still
  exactly match the baseline before a plan is emitted. IPv4 records the
  `IP_UNICAST_IF` value in network byte order while IPv6
  records the `IPV6_UNICAST_IF` value in host byte order. This does not
  call either socket option, trust JSON as native evidence, query or mutate a
  route, classify an external VPN, or compose the production host; those remain
  separate disposable AMD64/ARM64 gates.
- `windows-route-change-observer-v1.json` freezes the additive read-only
  `NotifyRouteChange2` boundary. It retains at most 64 numeric prefix events
  with monotonic sequence numbers, cancels without holding callback state, and
  keeps the callback context alive if Windows rejects cancellation or reports
  success without a cancellable handle. The disposable native gate creates and
  removes only exact test-owned routes,
  feeds each observed change into the sealed route-transition issuer, proves
  that a later change invalidates the active token, restores the baseline
  route, and repeats on AMD64 and ARM64. The observer cannot mutate routes,
  open sockets or adapters, change DNS/proxy/PAC/VPN state, or compose the
  production service host.
- `windows-capture-generation-recovery-v1.json` freezes the disposable
  same-name Wintun recreation gate. Generation 1 must remove its exact route,
  address, session, and adapter before generation 2 may reuse the owned name;
  both cycles must restore the identical pre-existing system route and leave no
  owned state. The gate runs on AMD64 and ARM64, never installs or removes the
  driver, never mutates default routes, DNS, proxy/PAC/VPN, or external network
  owners, and is not composed into the production service host.
- `windows-packet-flow-v1.json` freezes the pure forwarding seam after capture
  classification and outbound-route admission. Its opaque admission binds one
  capture generation, flow ID, unique data-plane request/session owner minted
  from the still-opening accepted data-plane session rather than a free-standing
  caller-supplied ID/request pair. Backend opening requires a second opaque
  event capability minted from the same session while it is still current and
  opening, so a delayed clone of the earlier admission cannot resurrect a
  cancelled session,
  transport, destination and original port, active policy result, backend, and
  evidence lifetime. The pure
  state retains only ordered frame identities and byte counts; a future effect
  must retain immutable payload bytes under the same flow/direction/sequence
  identity until delivery is acknowledged. An acknowledgement is invalid until
  the corresponding backend is ready and the forwarding command has been
  issued; stale acknowledgements do not refresh an idle deadline. Per-direction
  byte and frame bounds
  plus a validated aggregate budget prevent tiny-frame memory amplification.
  High/low watermarks pause and resume only the producing side, while idle and
  sustained backpressure deadlines close only that owned flow. Pressure toward
  a slow client is cancellation rather than a fabricated backend failure;
  this includes idle expiry while backend-to-client payload remains
  undelivered below the high watermark. TCP
  half-closes propagate
  only after the preceding queue drains, including when the client closes its
  write side before backend readiness. UDP datagram boundaries remain distinct,
  resets clear both queues, and terminal history is bounded and
  ABA-safe. Pruning terminal detail retains a separate captured-flow owner
  tombstone; only monotonic retirement of an inactive capture generation may
  discard it, and that retirement high-watermark rejects delayed reopen.
  Keyed packet events copy and replace only their bounded flow state; active
  and terminal indexes avoid whole-registry scans on the packet path. The
  backend-open command retains the admitted route epoch, source address, egress
  interface, and socket binding, while the admission lifetime is capped by the
  data-plane first-payload deadline. Backend bytes reach data-plane v1 only
  after confirmed client
  delivery; an expired or capacity-rejected open cancels its not-yet-owned
  session. Commands otherwise report connector lifecycle back into data-plane
  v1. A caller retains each transition until its command batch completes and
  resumes a failed batch from the exact cursor without replaying its committed
  prefix. This contract performs no packet reconstruction, socket,
  adapter, route, DNS, proxy, PAC, VPN, process, or service effect and is not
  composed into the production host.
- `windows-userspace-stack-selection-v1.json` selects the exact
  `smoltcp 0.13.1` crate only for a bounded, effect-free evaluation harness.
  Its fake Layer 3 link proves dual-stack TCP, UDP below the IPv6 MTU, IPv4
  fragmentation/reassembly, checksum rejection, and fixed queue/socket bounds.
  It also records the current oversized-IPv6 drop and the source-endpoint gap
  that existed when the selection contract was frozen. The separate binding
  and byte-owner contracts below close the immutable tuple and byte-lifetime
  gaps; selected-stack execution remains separate. The dependency is not
  linked into the Windows adapter or production service host and performs no
  socket, adapter, route, DNS, proxy, PAC, VPN, process, or service effect.
- `windows-userspace-stack-ipv6-fragment-input-v1.json` preserves the frozen
  selection contract and qualifies a separate bounded pre-stack normalizer.
  Source inspection and an executable harness prove that the selected
  `smoltcp 0.13.1` ingress does not natively deliver IPv6 Fragment Header
  input. The normalizer accepts only a Fragment Header immediately after the
  IPv6 base header, reconstructs exact in-order and out-of-order packets inside
  two 4096-byte/16-fragment/60-second assembly bounds, processes RFC 6946
  atomic fragments without allocating or touching reassembly state, and rejects
  overlap, conflicting headers or sizes, malformed alignment, and capacity
  growth. The reconstructed packet is delivered to the selected stack with the
  original UDP source endpoint. It remains outside Windows capture and
  production-host composition and has no native packet, socket, route, DNS,
  proxy, PAC, VPN, process, or service effect.
- `windows-userspace-stack-effect-v1.json` composes frozen byte-owner v1 with
  the selected `smoltcp 0.13.1` candidate in a separate test-only crate. Its
  deterministic in-memory Layer 3 pair proves exact IPv4/IPv6 TCP/UDP payload
  enqueue and receipt in both directions, original tuple and flow-identity use,
  and one retry after an injected pre-mutation effect failure. The failure
  leaves both the byte owner and selected stack unchanged. The crate has no native packet,
  socket, Wintun, route, DNS, proxy, PAC, VPN, process, service, or
  production-host effect.
- `windows-userspace-native-connector-effect-v1.json` additively transfers one
  exact client-to-backend frame from frozen byte-owner v1 into a bounded
  connector-owned queue. Numeric loopback TCP proves failure-before-progress
  retention and exact suffix ownership after partial writes; numeric loopback
  UDP proves one complete datagram. The queued flow key, backend, and transport
  are revalidated before every write. Local bypass accepts only the local engine,
  geo exit accepts only Smart DNS or Geph, Discord and YouTube reject Geph,
  and UDP rejects Geph. The contract has no Wintun, adapter, route, DNS, proxy,
  PAC, VPN, process, service, external endpoint, or production-host effect.
- `windows-capture-fragment-effect-v1.json` additively composes frozen packet
  capture v4 with bounded IPv6 fragment-input v1 in the same test-only crate.
  It binds every retained assembly to the exact capture generation, flow,
  source, destination, transport, and ports; direct passthrough and mismatched
  evidence never enter fragment state. Same-identification cross-flow input
  cannot evict another owner, RFC 6946 atomic fragments bypass state, and exact
  timeout or normalization failure releases only its own assembly. An assembly
  expires at the earlier of the normalizer's 60-second timeout and capture
  v4's five-second evidence expiry, so normalized traffic cannot outlive the
  attribution that selected its policy. It performs no native packet, socket,
  Wintun, route, DNS, proxy, PAC, VPN, process, service, or production-host
  effect.
- `windows-userspace-flow-binding-v1.json` joins a capture-v4 original source
  endpoint to an already-admitted frozen packet-flow-v1 capability. The exact
  generation, flow ID, transport, destination address/port, active policy, IP
  family, and earliest expiry must match before it exposes an immutable
  original five-tuple and retains that exact admission capability for later
  open-transition verification. It neither owns payload bytes nor instantiates
  `smoltcp`; it has no Wintun, socket, adapter, route, DNS, proxy, PAC, VPN,
  process, service, or production-host effect.
- `windows-userspace-byte-owner-v1.json` binds actual payload bytes to an
  opened tuple owner only after a successful frozen packet-flow-v1 payload
  transition. Opening requires the exact admission capability retained by the
  tuple binding and the complete reducer-issued backend-open command set, not
  merely a matching flow key. The complete opening transition must also equal
  a fresh reduction from its supplied full predecessor. Every later payload or
  active reconciliation transition must also equal a fresh reduction from its
  supplied full predecessor and configuration while preserving that complete
  capability. The owner retains the last complete packet-flow registry, and
  exact unrelated transitions advance that cursor too; a stale target-only
  snapshot cannot discard unrelated progress. The predecessor must equal the
  owner's last full packet-flow snapshot and the resulting directional queue
  must grow by the exact declared length, so an unrelated idle refresh cannot
  stage bytes. Exact flow key, direction, sequence, and length are retained in
  fixed directional queues until one injected forwarding effect succeeds. A
  caller-constructed forward command is insufficient: each frame also retains
  authorization from the exact accepting transition, and queued client frames
  gain it only from an exact one-to-one `BackendReady` command set. Before invoking the
  effect, delivery must also reduce its exact `Forwarded` acknowledgement from
  the current full registry, including the global monotonic watermark. A
  retained owner rejects `Forwarded` through generic reconciliation, so the
  injected effect cannot be bypassed. If the exact terminal acknowledgement is
  immediately pruned from bounded packet-flow history, delivery remains valid
  only when both owned directional queues become empty.
  If that acknowledgement drains a gracefully closed flow into a terminal
  state, the empty byte owner is released in the same successful commit.
  Failed effects retain the exact uncommitted suffix; duplicate, out-of-order,
  oversized, and mismatched commands fail closed. Ordinary terminal
  reconciliation removes only the event's flow after monotonic transition
  evidence. Explicit generation retirement is bounded by the packet-flow high
  watermark. Before either cleanup path releases bytes, the transition must
  exactly equal a fresh frozen-v1 reduction from the supplied full registry.
  Stale terminal or retirement state therefore cannot remove newer bytes after
  unrelated registry progress or at the same timestamp.
  The selected
  `smoltcp 0.13.1` identity is cross-checked from the frozen selection contract,
  but the adapter neither instantiates it nor enters the production host.
- `windows-wfp-capture-v1.json` preserves the superseded WFP driver/service
  research wire without invoking WFP or opening a socket. Its fixed 128-byte
  context binds original IPv4/IPv6 endpoints to the exact owned service
  generation, PID, instance, and executable hash. Accepted loopback streams
  require that context plus bounded opaque redirect records and a source-issued
  connection ID. A one-shot type-state handoff consumes an
  active-policy-validated direct-ingress request with the same connection
  identity and exposes its outbound endpoint only after those records are
  marked applied.
- `windows-wfp-runtime-v1.json` freezes the pure lifecycle immediately above
  those future effects. Kernel callouts precede exact listener readiness and
  one atomic dynamic-session transaction. Session close is the first stop
  action; listener stop, bounded stream drain, and kernel unregister remain
  blocked until exact owned-filter absence is observed. Filter presence keeps
  the safety listener and callouts alive and schedules another proof instead of
  tearing down underneath a terminating filter.

Python's pure implementations live in `spike/routing_policy.py` and
`spike/routing_recovery.py`, with address and circuit models beside them. Rust
implements the shared primitives in `crates/slipstream-core`; the macOS tray is
an adapter and may re-export core modules during migration. Python and Rust
execute the same files. Version 1 is append-only: correct an objectively invalid
vector in place, but introduce behavior changes as a new contract version so
platform adapters can migrate deliberately.

The contracts describe pure decisions only. They do not perform DNS queries,
open sockets, mutate PF, or change external DNS, proxy, PAC, or VPN state.
The Windows adapter's routing and lifecycle reducers remain effect-free by
construction. Its target-scoped native observer is read-only. The separate SCM
effect can mutate only `dev.slipstream.service`, requests only action-specific
rights, rechecks the opened service handle, and first consumes protected
lifecycle state plus exact staged-payload evidence. It has no process or
networking surface. Owner-only record, ACL, and executable hash evidence remain
adapter responsibilities; JSON content cannot assert its own trustworthiness.
The production-facing service controller holds the shared machine-wide lock
from evidence collection through reducer and native-effect completion, so
controller restarts cannot split authorization from mutation.
The production service host reports `START_PENDING`, `RUNNING`, `STOP_PENDING`,
and `STOPPED` through SCM and accepts both stop and system-shutdown controls.
Those reports consume the pure worker-host composition: the injected
no-network worker must report readiness before `RUNNING`, and both stop paths
flow through bounded data-plane shutdown before `STOPPED`.
Windows CI invokes its management commands through separate processes and
proves repeated install, stop, start, and uninstall remain idempotent.
The Windows data-plane contract still performs no network operation. Its
recording effect proves that resources close exactly once before an outcome,
caller and shutdown cancellation are not backend failures, partial payload
followed by reset remains a stream failure, and late completions cannot
resurrect terminal sessions. Caller policy metadata is checked against the
active trusted classifier. Every individual native effect must be
failure-atomic; reducer state is committed only after the full command batch,
and a failed batch resumes from its returned cursor. Native networking must
preserve this contract.
The signed-bundle contract contains one deterministic test public key and
signature. It is not a production trust key and does not enable remote policy
fetch or application.
The activation contract emits ordered data-only adapter actions. It does not
fetch, verify, persist, or apply a manifest itself. A trial and rollback are
bound to the expected active SHA-256, while every health result is bound to the
current candidate SHA-256 and reducer-issued monotonic trial generation. A late
result therefore cannot commit either a different policy or a newer retry of
the same policy content.
The manifest contract also rejects `geo_exit` entries in the earlier
`static_routes` table and any geo-exit suffix that overlaps a protected domain.
It validates the route selected by table order, not merely the presence of a
later correct entry, including more-specific static subdomains inside a
protected suffix family.
The connection-race contract gates its request-local circuit before emitting
`resolve`, records one result for the whole logical request rather than one per
IP, and ignores adapter completions after a terminal result. The Python I/O
adapter executes those commands inside an already-selected backend. Persistent
runtime state is a separate bounded registry above that adapter: a full local
strategy ladder, proven Smart DNS attempt, or verified owned Geph attempt is one
backend outcome. Unknown and direct traffic remain one-shot.
