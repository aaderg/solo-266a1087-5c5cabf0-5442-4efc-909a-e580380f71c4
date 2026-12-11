# CBOR Block Repository (GSB)

A persistent, content-addressed block store over a **deterministic CBOR**
wire format, exposed as a stdlib-only Python HTTP service and startable
with Docker Compose.

The scenario: backup nodes sync snapshot trees.  A stream is a
`d9 d9 f7` prefix followed by concatenated deterministic CBOR blocks;
blocks reference child blocks via **CBOR Tag 42** wrapping exactly 32 bytes
of SHA-256.  The store validates every byte, deduplicates blocks by
SHA-256, binds the last block of each accepted upload to a named root,
issues monotonic commit numbers with idempotent request receipts, and
supports child-first frozen exports plus pin-aware garbage collection so a
slow export can survive a concurrent root deletion without losing shared
blocks or breaking the stream.  The `GET/POST /slice` pair adds
**subtree recovery by root digest + JSON path**: a `d9 d9 f8` package
carries the root→target-parent ancestor chain followed by the target
subtree's self-contained child-first closure, so a recovery peer can import
just the subtree without the side branches the ancestor blocks reference.

## Run with Docker Compose

```bash
docker compose up --build -d
# health:
curl -s http://localhost:8000/healthz
```

The compose file publishes `8000` (canonical), plus compatibility aliases
`8080` and `5000`, all forwarded to the container's `8000`.  State lives in
the named volume `gsb-cbor-blockstore-data` mounted at `/data` (SQLite
metadata `store.db` + `blocks/<xx>/<sha256>` content files + `tmp/`).

Run directly (no third-party packages, Python 3.11+):

```bash
BLOCKSTORE_DATA_DIR=./data BLOCKSTORE_PORT=8000 python3 blockstore/server.py
```

Configuration environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `BLOCKSTORE_DATA_DIR` | `/data` | Persistent directory (volume mount) |
| `BLOCKSTORE_HOST` | `0.0.0.0` | Bind address |
| `BLOCKSTORE_PORT` / `PORT` | `8000` | Listen port |
| `BLOCKSTORE_DEFAULT_MAX_BLOCK_BYTES` | `67108864` | Per-block limit when the request omits it |
| `BLOCKSTORE_DEFAULT_MAX_DEPTH` | `256` | CBOR nesting limit when omitted |

## Wire format

```
stream := MAGIC block+
MAGIC  := d9 d9 f7            # CBOR tag 55799 self-describe prefix (literal)
block  := <one RFC 8949 deterministic CBOR item>
ref    := d8 2a <bstr len 32> <sha256 of a child block's exact bytes>
```

Rules enforced while streaming (errors carry a 0-based byte `offset` into
the whole request body, plus `byte_offset`, `cbor_offset = offset-3` and
other aliases):

- magic must be exactly `d9d9f7` (`BAD_MAGIC`, offset 0; empty body also);
- at least one block (`NO_BLOCKS`);
- preferred/shortest serialization for integers, lengths and tag numbers
  (`NON_CANONICAL`);
- definite lengths only (`INDEFINITE_LENGTH`);
- no floats `f9/fa/fb` and no reserved additional-information values
  (`FLOAT_FORBIDDEN`, `RESERVED_ADDITIONAL_INFO`);
- allowed simple values are only `false/true/null` in shortest form
  (`FORBIDDEN_SIMPLE`);
- only Tag 42 is allowed, and it must wrap a 32-byte bstr
  (`FORBIDDEN_TAG`, `TAG42_BAD_CONTENT`);
- text strings must be strict UTF-8 (`BAD_UTF8`, exact invalid byte offset);
- map keys must be unique (`DUPLICATE_KEY`) and in deterministic order.
  The RFC 8949 §4.2.1 core bytewise order of encoded keys is enforced; the
  §4.2.3 length-first profile used by `cbor2(canonical=True)` is also
  accepted (string-keyed maps order identically under both);
- every Tag-42 child digest must name a block already in the volume or a
  block earlier in the same upload (`DANGLING_CHILD`, offset at the tag);
- per-block byte cap and nesting cap from the request
  (`BLOCK_TOO_LARGE`, `NESTING_TOO_DEEP`);
- truncation / unexpected EOF (`TRUNCATED`).

Rejections are atomic: no block file, root, commit or receipt is written;
the commit sequence does not advance; the server stays up.  The request
body is drained before the error response so keep-alive clients read the
error cleanly.

## HTTP API

Parameters (`request_id`, `root`, `max_block_bytes`, `max_depth`) are
accepted via query string, `X-*` headers, or a JSON envelope
(`application/json` with a base64/hex `payload`/`data`/... field);
`multipart/form-data` file uploads are supported too.  Many naming aliases
are accepted (`requestId/request_no/req_id`, `rootName/name`,
`maxBlockBytes/max_block_size`, `maxDepth/nesting_limit`, ...).  All routes
also work under `/api`, `/api/v1` and `/v1` prefixes and common path
aliases.

### Upload (commit blocks to a root)

```
POST /upload?request_id=req-1&root=snap-1&max_block_bytes=1048576&max_depth=32
Content-Type: application/octet-stream
<body: d9d9f7 + concatenated CBOR blocks>
```

Response `200` (rich receipt with aliases):

```json
{
  "ok": true, "status": "committed",
  "request_id": "req-1", "root": "snap-1",
  "commit": 1, "commit_number": 1, "seq": 1, "revision": 1,
  "block_count": 4, "new_blocks": 4, "dedup_blocks": 0,
  "root_hash": "<sha256 of the last block bytes>",
  "hashes": ["...", "...", "...", "..."],
  "created_at": "2026-12-10T19:00:00.000Z",
  "idempotent_replay": false
}
```

- Each block is SHA-256-addressed and deduplicated.  The **last** block is
  bound as the current tip of `root`; each accepted upload allocates the
  next globally monotonic commit number (persisted, continues across
  restarts and root deletions).
- Same `request_id` + identical normalized request/body returns the
  original receipt with `X-Idempotent-Replay: 1` and the original commit
  number (also across process restarts).
- Same `request_id` with any changed parameter or body returns `409
  REQUEST_CONFLICT`.
- Validation failures return `400` with `{code, error, reason, message,
  offset, byte_offset, cbor_offset, ...}`.

### Roots and accounting

```
GET    /roots                      # list roots with per-root net bytes
GET    /roots/{name}               # one root: commit, tip hash, block_count,
                                   # reachable_bytes / net_bytes
GET    /roots/{name}/commits       # commit history for the root
DELETE /roots/{name}               # delete root + pin-aware GC; 404 if absent
GET    /stats                      # physical_bytes, reachable_bytes,
                                   # unreachable_bytes, block/root counts, pins
POST   /gc  (also /reclaim, /maintenance/gc)
GET    /healthz
GET    /                            # API index
```

`physical_bytes` is the sum of stored (deduplicated) block bytes;
`reachable_bytes` is the union of block closures over all current root tips
(shared blocks counted once).

### Export (frozen, child-first, deduped)

```
GET /roots/{name}/export           # application/cbor: MAGIC + ordered blocks
GET /export?root={name}            # per-root via query
GET /export                        # whole repository union
```

The plan is computed and a pin registered atomically at request start; the
order is the persistent first-seen (upload) order, which is a valid
child-first topological order because uploads require children first.
Each reachable block is emitted exactly once as its original validated
bytes, streamed in 64 KiB chunks with constant memory.  The snapshot is
frozen: a concurrent root delete or re-upload cannot change the stream, and
GC skips pinned hashes.  When the response finishes (or the client
disconnects), the pin is released and GC runs again, reclaiming blocks that
only that export referenced.

Empty repository export is exactly the three magic bytes `d9 d9 f7`,
stable across repeated calls; exporting an exported stream into a fresh
store and re-exporting yields byte-identical output.

### Slice export / import (`/slice`, subtree recovery)

The whole-tree export is not enough when a recovery peer only needs one
subtree named by a root digest: sending the ancestor blocks and the subtree
separately through `/upload` is rejected because ancestor blocks reference
side branches that were not sent.  `/slice` packages exactly the path chain
plus the requested subtree in a distinct `d9 d9 f8` stream.

```
SLICE_MAGIC := d9 d9 f8            # CBOR tag 55800 prefix (distinguishes slices)
slice       := SLICE_MAGIC chain subtree
chain       := B0 B1 ... Bk        # root-tip block .. block holding the final hop,
                                   # in the order the path crosses Tag 42 edges
subtree     := T-closure blocks   # child-first, deduplicated, self-contained
```

`GET /slice` takes:

- `root` — a root **name** (same as `GET /export?root=`) or a 64-hex SHA-256
  matching a current root tip (recovery by root digest).  Missing or unknown
  root returns `404 ROOT_NOT_FOUND`;
- `path` — a **non-empty JSON array**, e.g.
  `?path=["tree",7,1,true,"final"]`.  Each hop is a string or boolean map key,
  an integer map key (unsigned or negative) when the current item is a map,
  or a non-negative integer array index when it is an array.  The walk follows
  Tag 42 across block boundaries; the final hop must select a Tag-42
  reference to an existing child block (the subtree root `T`).  Malformed
  parameters or an unresolved/mismatched path return `400 SLICE_BAD_PATH` /
  `SLICE_PATH_MISMATCH` with a reason (and `path_index` / block context).

The response is the frozen `d9d9f8` stream described above: the ancestor
chain is emitted root→target-parent in crossing order, then the target
closure in persistent first-seen child-first deduped order.  A pin is
registered atomically with the plan, so a concurrent root delete/GC cannot
alter or reclaim the stream; bytes are streamed in 64 KiB chunks through
file cursors with constant memory.  Response headers include
`X-Root-Hash` (the chain's first block digest), `X-Target-Hash`,
`X-Chain-Blocks` and `X-Subtree-Blocks`.  Route aliases:
`/api/v1/slice`, `/roots/{name}/slice`, `/slice/{root}`; parameter aliases
include `root_name`, `root_hash`, `path_json`, `slice_path`.

```
GET /slice?root=snap-1&path=%5B%22tree%22%2C%22branch%22%2C0%5D
Content-Type: application/cbor
<body: d9d9f8 + R + ... + target-parent + <subtree child-first>>
```

`POST /slice` accepts that package (raw body, the same query/`X-*`/JSON
envelope/multipart parameter transports as `/upload`) with
`request_id`, `root` (the **destination** root name), `root_hash`
(the SHA-256 of the first chain block, i.e. the origin root digest),
`path` (the identical JSON array) and the original `max_block_bytes` /
`max_depth` limits.  It enforces the same strict deterministic-CBOR encoding
rules while scanning every block, then verifies:

- the magic is exactly `d9d9f8` (`BAD_MAGIC`, offset 0);
- the first block's digest equals `root_hash` (`SLICE_ROOT_HASH_MISMATCH`,
  offset at the first block);
- the path is continuous with the chain prefix: every intermediate Tag-42
  cross must name the immediately following chain block, and the final hop
  must name the last subtree block (`SLICE_PATH_MISMATCH` with the tag's
  body offset);
- the subtree section is **closed** (every Tag-42 ref inside it points into
  the section; otherwise `DANGLING_CHILD` at the tag offset), contains **no
  duplicate blocks** (`DUPLICATE_BLOCK` at the second occurrence), **no
  leftover blocks** unreachable from the target (`SLICE_EXTRA_BLOCK` at the
  block offset), and is child-first (`SLICE_SUBTREE_ORDER` at the offending
  tag);
- encoding violations, truncation and limit breaches carry the same codes
  and 0-based body offsets as `/upload`.

Rejections are atomic: nothing is stored, the commit sequence does not
advance and the server stays up.  On success the **ancestor chain is not
cataloged** (its side-branch refs are intentionally allowed to dangle); only
the deduplicated subtree blocks are adopted and the destination `root` is
bound to the subtree target tip `T`.  The receipt is the same rich shape as
`/upload` plus `kind:"slice"`, `root_hash` echoing the origin digest,
`target_hash`/`tip_sha256` = `T`, `path`, `chain_block_count` and
`subtree_block_count`, and allocates the next globally monotonic commit
number.  The same `request_id` with an identical normalized request and body
returns the original receipt with `X-Idempotent-Replay: 1` (also across
restarts); any changed parameter or body returns `409 REQUEST_CONFLICT`.

Round-trip property: exporting a slice from a source store and POSTing the
bytes into an empty store yields a root whose normal `GET /roots/{root}/export`
is byte-identical to `d9d9f7` followed by the slice's subtree section.

The shipped sample pack under `samples/slice/` contains a five-hop
multi-block bundle (`multihop_deep.slice` + its child-first source stream,
exercising string/integer/boolean keys, an array index, three Tag-42 crosses
and excluded side branches), a minimal one-hop bundle and twelve malformed
slice packages with `samples/slice_manifest.json` (expected code and absolute
offset); `selftest/verify_slice.py` exercises the full contract including
slow-stream-vs-delete pinning, abort reclaim, SIGKILL receipt continuity and
RSS bounds.

## Concurrency, reclamation and durability

- A global write lock serializes commit/delete/GC metadata transactions;
  CBOR parsing and export byte streaming happen outside it.
- GC deletes only blocks unreachable from every root and not pinned by a
  live export; shared subtrees survive as long as any root or export uses
  them.  After drain + reclaim, occupied bytes equal the reachable net
  bytes (the `1.2x + 1 MiB` tolerance in the acceptance criterion is ample;
  SQLite/WAL overhead is tiny and WAL is truncated on GC).
- Memory is bounded: request bodies and block payloads are parsed and
  spooled in chunks; no whole-stream or declared-limit-sized buffer is
  allocated; export streams block files in chunks.  RSS stays ~30 MB in
  the scale test with ~30 MB cumulative streams and 10^15/10^9 declared
  limits.
- Durability: block parts are fsynced, renamed into
  `blocks/xx/<sha>` and the shard directory fsynced before the SQLite
  transaction (`synchronous=FULL`, WAL) atomically records blocks, refs,
  root binding, commit and receipt.  SIGKILL/`docker kill`/restart leaves
  only receipted state; startup removes `tmp/` leftovers and catalog-less
  orphan files; the commit counter is `MAX(seq)+1` in the committed
  `commits` table, so numbers never repeat or go backwards.

## Samples and self-tests

- `samples/` contains a generated diamond shared subtree, a chain, an empty
  magic-only stream and 20 malformed cases with `manifest.json`
  (`python3 samples/make_samples.py` regenerates them).  `samples/slice/`
  adds the `/slice` pack: a five-hop multi-block `d9d9f8` bundle
  (`multihop_deep.slice`) with its child-first source stream, a minimal
  one-hop bundle and 12 malformed slice packages described by
  `samples/slice_manifest.json` (codes and absolute offsets).
- `selftest/` contains stdlib-only verification harnesses that launch the
  real server:
  - `python3 selftest/smoke.py` — quick end-to-end smoke;
  - `python3 selftest/verify_functional.py` — 82 functional/alias/interop
    checks (uses the optional `cbor2` wheel under `/tmp/refcbor/wheel` if
    present for RFC cross-validation);
  - `python3 selftest/verify_resilience.py` — 65 checks: slow export vs
    delete/GC/disk bound, abort pin release, SIGKILL x3 restarts, receipt
    replay, commit continuation, mid-upload kill reuse, RSS scale;
  - `python3 selftest/verify_slice.py` — 80+ `/slice` checks: multi-hop
    paths with string/int/negative-int/bool keys and array indices,
    d9d9f8 layout/byte-exactness, aliases and 404/400 cases, POST
    validation offsets, empty-store re-import consistency, replay/409,
    SIGKILL receipt continuity and seq continuation, slow slice vs
    delete/GC pinning, abort reclaim and RSS;
  - `python3 selftest/check_samples.py` — validates every manifest sample
    (upload pack **and** slice pack) against a live server.

## Layout

```
Dockerfile  docker-compose.yml  .dockerignore  README.md
blockstore/
  cborio.py     streaming strict CBOR scanner + canonical encoder
  slice.py      d9d9f8 path grammar, file-cursor CBOR navigation,
                slice route resolution + POST bundle validation
  storage.py    SQLite catalog, content files, reachability, pins, GC,
                slice snapshots and slice-only commits
  server.py     ThreadingHTTPServer routing, upload/slice pipelines, exports
samples/        shared-subtree + malformed fixtures, slice pack and manifests
selftest/        verification harnesses (not part of the image)
```
