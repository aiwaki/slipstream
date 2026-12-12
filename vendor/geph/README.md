# Vendored geph5-client

Slipstream embeds the headless `geph5-client` for routes that require a foreign
exit. The vendored source identity is reviewable and reproducible:

- `VERSION` records the crates.io version;
- `SOURCE.json` records the canonical `.crate` URL, SHA-256, build features,
  targets, lock digest, and immutable release revision;
- `Cargo.lock` freezes the complete Rust dependency graph;
- `LICENSE` is the redistributed MPL-2.0 text.

`.github/workflows/build-geph.yml` is deliberately two-phase. A newly published
crate first opens a PR containing only the updated source contract and lock. No
binary is built until normal review and required checks merge that PR. A later
run downloads the exact archive, replaces its packaged lock with the reviewed
one, builds both macOS architectures with `--locked`, and publishes the
universal binary as `geph-vendor-<version>-r<revision>`. A new revision is
required if build inputs or policy change; an existing tag is never replaced.

Each internal dependency release contains the binary, source contract, lock,
license, SHA-256 manifest, full transitive SPDX 2.3 inventory, and a fail-closed
OSV audit. GitHub attestations bind the payload and SBOM to the exact
`build-geph.yml` run. The app workflow verifies all of these before embedding
the binary.

Revision 2 of 0.4.3 updates rustls-webpki and webpki-roots for the emSign
certificate distrust advisories. It keeps the upstream crate and all 13
source edits unchanged. The paired application/Python trust-store update
uses a narrowly bound source bootstrap; both dependency audits still run.
The two RSA client-path exceptions have a fresh exact-source review through
2026-10-30. See `docs/ROUTING_RESEARCH.md` for evidence and limits.

Revision 3 pins ctutils 0.4.4 for RUSTSEC-2026-0385. Only that lock entry
changes; the upstream crate and source edits remain identical. Existing RSA
review reasons bind the new source/lock identities with the same October 30
expiry. The new immutable vendor release and its verified consumer are still
required before this source repair reaches an app build.

Revision 4 replaces the RSA client implementation with three reviewed local
packages and retains the session/cache repairs. Its source review does not clear
the remaining registry dependencies or prove installed behavior.

Revision 5 fixes CVE-2026-119375 in the bundled SQLite engine. It retains all
SQLx 0.8.6 Rust source bytes and changes its local manifest to select the official
`libsqlite3-sys` 0.39.1 package, explicitly enable column metadata, and disable
publication of the local copy. The wrapper bundles SQLite 3.54.1. Only these two
lock records change; every other version, checksum and edge is retained.
The exact four-package review extends the historical three-package contract,
while the registry wrapper remains subject to the full vulnerability scan.
No system SQLite, native SQLite lane, or new advisory exception is used. The
existing producer build adds three engine/cache/WAL/error checks to its thirty
session/auth/cache cases before packaging the new immutable dependency release.

Revisions 3 through 5 of `0.3.9` carry explicit `source_edits` in `SOURCE.json`.
Each edit binds the complete input and output file SHA-256 and exactly one
literal replacement; extraction fails on drift. The contract shipped with the
release contains both the correction and its regression test, so no unpublished
patch is needed to reproduce the source. Unedited older contracts remain valid.

The correction isolates a ten-second destination tunnel-open timeout from the
shared multiplexed session. Upstream otherwise signals `early_dead`, dropping
existing tunnels with the failed new request. Revision 5 also isolates per-stream response read and parse errors; actual mux
death and failure to allocate a mux stream retain upstream handling. The offline two-stream regression
fails on unmodified0.3.9 and requires the existing stream to remain usable after
the new tunnel times out. The vendor build runs library tests before packaging.

Revision 4 additionally opens one reserve tunnel on a distinct live session
when the preferred opening stalls for350ms or fails. Both attempts share the
original ten-second deadline; the first success wins. A failed reserve does
not cancel a still-pending primary. Cancellation drains opening accounting and
drops only the losing stream, preserving other streams on the shared session.
The library regressions cover both race directions with real PicoMux peers.
Consumers must remove outer SOCKS opening hedges when adopting this revision.

Revision 5 prevents EOF or a malformed response on one new stream from
retiring an otherwise live shared session. The regression keeps an existing
stream open, injects each response failure, and requires continued data transfer
and drained opening accounting. Transport death remains supervised by mux liveness.

Revision 6 of Geph 0.4.3 updates url, etherparse and curve25519-dalek.
The client, broker protocol, RPC types and transport use Dalek 3. The signed
wire fields keep their original serde encoding through the format-only
ed25519 2.2.3 crate. An unchanged peer can verify a message signed by the
updated client and the updated client can verify a response from that peer.
The [compatibility tests](../../security/geph-source-owned-review/dalek-20261202/wire)
cover both directions with JSON and stdcode. The test fixture includes the old
implementation for comparison. The shipped Cargo.lock selects curve25519-dalek
5.1.0.

Revision 7 changes only serde_json in the Geph dependency graph, from
1.0.151 to 1.0.157. The client archive, source edits and embedded packages
are unchanged. The [renewed review](../../security/geph-source-owned-review/review.json)
binds the updated source contract to the retained evidence.

The daemon supervises only Slipstream's owned copy. Geph remains limited to
geo-exit routes. Local bypass groups such as Discord and YouTube never use it.

## tg-ws-proxy

`Flowseal/tg-ws-proxy` is Python and is vendored directly into the daemon under
`vendor/tg-ws-proxy`. It has a separate update and license path.
