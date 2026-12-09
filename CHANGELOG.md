# Changelog

## 0.1.6 (2026-12-05): a post-quantum key exchange on the control port

- Built on VLink 0.4.3 and Veydan Common 0.1.3: the TLS of the control
  port (the control channel and TURN over TLS) and the node's HTTPS client
  to the registry agree on the hybrid post-quantum key exchange
  `X25519MLKEM768` with a client that offers it first (the apps of the
  next release, the registry's dial-back); an app of an older version gets
  X25519 as before, in one round trip. The DTLS of the rooms (the SFU) is
  unchanged.

## 0.1.5 (2026-11-28): the licence is the AGPL

- VCall is free and open-source software under the GNU Affero General
  Public License, version 3 (`AGPL-3.0-only`), like every part of Veydan:
  `LICENSE` is the text, `NOTICE.md` holds the copyright, the additional
  terms (the name and the logos stay with Veydan Project) and the commercial
  licence, `LICENSE-SUMMARY.md` says it in short. The versions before this
  one stay under the PolyForm Perimeter License 1.0.1.
- Built on VLink 0.4.2 and Veydan Common 0.1.2, the same code under the
  same licence. Nothing the node does changed; the image is the same
  program.

## 0.1.4 (2026-11-04): VLink 0.4.0 underneath, Veydan Common

- Built on VLink 0.4.0 and, through it, on the crates of Veydan Common
  (`services/common`): the node identity (`NodeId`, the pinned TLS, the
  h2 streams) and the signed lists moved there. Nothing the node does
  changed; the image is the same program. The registration and the list of
  nodes (`vcall-proto::register`, `::list`) are `registry-proto::call`, the
  one copy the node, the registry and the client share.

## 0.1.3 (2026-11-04): the monitoring agent is on by default

- The agent of the project's monitoring in the image now runs unless you
  turn it off with `VEYDAN_AGENT=off` (also `0`, `false`, `no`); before,
  it ran only with `VEYDAN_AGENT=on`. What it sends and does is the same:
  a report every five minutes signed with the node's key (kind, version,
  uptime, the container's CPU and memory, its last errors) and two checks
  towards the project's own servers; nothing about who calls whom.
  README.md, "Project monitoring (on by default)". VLink 0.3.5 underneath;
  the node itself did not change.

## 0.1.2 (2026-10-23): the limits of the audit round, tokio 1.54.1

- `tokio` 1.54.1 (RUSTSEC-2026-0386: the constructors of `AsyncFd` that took
  any raw descriptor violate I/O safety; VCall never builds an `AsyncFd`),
  and VLink 0.3.4 underneath.
- Wrong room tokens (join, leave, token) are counted per address: 20 a
  minute, then 429 `rate_limited` before the room is asked. The requests
  of the control may take a quarter of a room's queue at the most, the
  rest is the media's.
- The quotas of the cascade (seats of a node, uplinks) are taken in one step
  with their check; asked at once, no more than the quota gets through.
- Text frames of a participant on `ctl` have the pace of the bytes (50 a
  second).
- A repeated Allocate (the same transaction) is answered only when it is
  signed with the key that made the allocation.

## 0.1.1 (2026-10-13): the registry has a name of its own

- The registry of the Veydan network is `https://hub.veydan.net/vlink`:
  the README and `deploy/docker-compose.yml` name it instead of the name
  it was reached at before. The old name still answers; a node that
  reports there needs no change.
- Built with VLink's client library 0.3.0, which carries the key of the
  VLink root alone.
- Nothing of the node or of its protocol changed.

## 0.1.0

The first release: STUN and TURN, the SFU of group calls, the cascade
between nodes, the registry of volunteers' nodes.
