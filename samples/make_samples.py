#!/usr/bin/env python3
"""Generate the shared-subtree and malformed CBOR sample fixtures.

Run:  python3 samples/make_samples.py
Outputs (next to this script):
  shared_subtree.stream     d9d9f7 + [C, M1, M2, R] diamond, C shared
  chain.stream              d9d9f7 + [leaf, mid, root] simple chain
  empty.stream              d9d9f7 only (zero blocks)
  malformed/*.bin           one violating stream each
  manifest.json             expected rejection code / absolute byte offset

Offsets are 0-based positions inside the whole uploaded file (the d9d9f7
magic occupies bytes 0..2).  The server also returns cbor_offset = offset-3.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "blockstore"))

import cborio as cb  # noqa: E402

MAGIC = cb.MAGIC


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def w(name: str, data: bytes, subdir: str = "") -> str:
    d = os.path.join(HERE, subdir) if subdir else HERE
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, name)
    with open(p, "wb") as f:
        f.write(data)
    return os.path.relpath(p, HERE)


def build_shared():
    c = cb.encode_block({"kind": "chunk", "name": "shared-C",
                          "data": b"the-shared-subtree-block" * 4})
    ch = bytes.fromhex(sha(c))
    m1 = cb.encode_block({"kind": "mid", "name": "M1", "child": cb.child_ref(ch),
                          "branch": "left"})
    m2 = cb.encode_block({"kind": "mid", "name": "M2", "child": cb.child_ref(ch),
                          "branch": "right"})
    r = cb.encode_block({"kind": "root", "name": "root-R",
                          "m1": cb.child_ref(bytes.fromhex(sha(m1))),
                          "m2": cb.child_ref(bytes.fromhex(sha(m2))),
                          "c": cb.child_ref(ch)})
    stream = cb.build_stream([c, m1, m2, r])
    w("shared_subtree.stream", stream)
    # Independent simple chain L -> M -> R.
    cl = cb.encode_block({"kind": "leaf", "name": "chain-L", "v": 1})
    cm = cb.encode_block({"kind": "mid", "name": "chain-M",
                           "child": cb.child_ref(bytes.fromhex(sha(cl)))})
    cr = cb.encode_block({"kind": "root", "name": "chain-R",
                           "child": cb.child_ref(bytes.fromhex(sha(cm)))})
    w("chain.stream", cb.build_stream([cl, cm, cr]))
    w("empty.stream", MAGIC)
    return stream


def malformed_samples():
    samples = []

    def add(fname, payload, code, offset, desc, params=None):
        rel = w(fname, payload, "malformed")
        samples.append({"file": rel, "bytes": len(payload), "expected_code": code,
                        "expected_offset": offset, "description": desc,
                        "upload_params": params or {
                            "request_id": f"sample-{fname}", "root": "sample-root",
                            "max_block_bytes": "1048576", "max_depth": "32"}})

    add("bad_magic.bin", b"\xde\xad\xbe\xef", "BAD_MAGIC", 0,
        "stream does not start with d9d9f7")
    add("empty_body.bin", b"", "BAD_MAGIC", 0,
        "completely empty request body")
    add("magic_only.bin", MAGIC, "NO_BLOCKS", 3,
        "valid magic but no CBOR blocks follow")
    add("indefinite_array.bin", MAGIC + b"\x9f\x01\xff", "INDEFINITE_LENGTH", 3,
        "indefinite-length array (0x9f ... 0xff)")
    add("indefinite_map.bin", MAGIC + b"\xbf\x61\x61\x01\xff",
        "INDEFINITE_LENGTH", 3, "indefinite-length map")
    add("float_half.bin", MAGIC + bytes.fromhex("f93e00"),
        "FLOAT_FORBIDDEN", 3, "half-precision float 1.5")
    add("float_single.bin", MAGIC + bytes.fromhex("fa3f800000"),
        "FLOAT_FORBIDDEN", 3, "single-precision float 1.0")
    add("float_double.bin", MAGIC + bytes.fromhex("fb3ff0000000000000"),
        "FLOAT_FORBIDDEN", 3, "double-precision float 1.0")
    add("other_tag.bin", MAGIC + b"\xc6\x01", "FORBIDDEN_TAG", 3,
        "CBOR tag 6 is not allowed (only tag 42)")
    add("tag42_wrong_length.bin", MAGIC + b"\xd8\x2a\x41\x00",
        "TAG42_BAD_CONTENT", 5, "tag 42 wraps a 1-byte string, not 32 bytes")
    add("bad_utf8.bin", MAGIC + bytes.fromhex("62 61 ff"), "BAD_UTF8", 5,
        "text string contains invalid UTF-8 byte 0xff")
    add("duplicate_key.bin",
        MAGIC + bytes.fromhex("a2 61 61 01 61 61 02"),
        "DUPLICATE_KEY", 7, "map has the same key 'a' twice")
    add("key_out_of_order.bin",
        MAGIC + bytes.fromhex("a2 61 62 02 61 61 01"),
        "KEY_ORDER", 7, "map keys 'b' then 'a' violate deterministic order")
    add("non_minimal_uint.bin", MAGIC + bytes.fromhex("18 01"),
        "NON_CANONICAL", 3, "uint 1 encoded as 18 01 instead of inline 01")
    add("truncated_uint32.bin", MAGIC + bytes.fromhex("1a 00 01"),
        "TRUNCATED", 6, "uint32 head declares 4 argument bytes, only 2 present")
    add("undefined_simple.bin", MAGIC + b"\xf7", "FORBIDDEN_SIMPLE", 3,
        "CBOR undefined simple value")
    add("reserved_ai.bin", MAGIC + bytes.fromhex("f8 18"),
        "FORBIDDEN_SIMPLE", 3, "unassigned simple value 24")

    # Dangling child: a well-formed tag 42 referencing an unknown digest.
    # Offset 8 = start of the d8 2a tag head (body offsets 0..2 are magic;
    # the block's map/key prefix occupies body offsets 3..7).
    dang = cb.encode_block({"ref": cb.child_ref(b"\x22" * 32)})
    add("dangling_child.bin", cb.build_stream([dang]), "DANGLING_CHILD", 8,
        "tag 42 references a SHA-256 absent from the volume and earlier stream",
        {"request_id": "sample-dangling", "root": "sample-dangling-root",
         "max_block_bytes": "1048576", "max_depth": "32"})

    # Deep nesting: six arrays; upload with max_depth=3 -> the 4th array
    # head sits at body offset 6 (magic 0..2 + three 0x81 heads at 3..5).
    deep = cb.encode_block([[[[[[1]]]]]])
    add("deep_nesting.bin", cb.build_stream([deep]), "NESTING_TOO_DEEP", 6,
        "six nested arrays exceed max_depth=3 (rejected at depth 4)",
        {"request_id": "sample-deep", "root": "sample-deep-root",
         "max_block_bytes": "1048576", "max_depth": "3"})

    # Oversized block: ~1KB block; upload with max_block_bytes=64.
    big = cb.encode_block({"pad": b"x" * 1000})
    add("oversized_block.bin", cb.build_stream([big]), "BLOCK_TOO_LARGE", 67,
        "single block (~1006 bytes) exceeds max_block_bytes=64",
        {"request_id": "sample-oversize", "root": "sample-oversize-root",
         "max_block_bytes": "64", "max_depth": "32"})

    manifest = {
        "magic": MAGIC.hex(),
        "format": "d9d9f7 prefix + concatenated deterministic RFC 8949 CBOR "
                  "blocks; no floats, no indefinite lengths; only tag 42 with "
                  "a 32-byte SHA-256 child digest",
        "upload": "POST /upload with query params request_id, root, "
                  "max_block_bytes, max_depth and raw body = file bytes",
        "valid_samples": [
            {"file": "shared_subtree.stream",
             "description": "diamond shared subtree: C shared by M1/M2 and root R"},
            {"file": "chain.stream", "description": "simple C->M->R chain"},
            {"file": "empty.stream", "description": "magic only (rejected as NO_BLOCKS on upload, "
                                                    "returned by empty-store export)"},
        ],
        "malformed": samples,
    }
    with open(os.path.join(HERE, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    return manifest


# ---------------------------------------------------------------------------
# /slice sample pack: one multi-hop d9d9f8 bundle (mixed string / integer /
# boolean map keys, non-negative array index, three Tag-42 block crosses,
# excluded side branches) plus malformed slice packages covering every
# rejection condition named by the /slice contract.
# ---------------------------------------------------------------------------

SLICE_MAGIC = bytes.fromhex("d9d9f8")


def _slice_params(request_id, root, root_hash, path, **limits):
    p = {"request_id": request_id, "root": root, "root_hash": root_hash,
         "path": json.dumps(path, separators=(",", ":"))}
    p.update({"max_block_bytes": str(limits.get("max_block_bytes", 1 << 20)),
              "max_depth": str(limits.get("max_depth", 64))})
    return p


def build_slice_samples():
    slice_dir = "slice"
    mal_dir = os.path.join("slice", "malformed")
    cases = []
    valid = []

    def sw(fname, data, subdir=slice_dir):
        return w(fname, data, subdir)

    def add_case(fname, data, code, offset, desc, params, subdir=mal_dir):
        rel = sw(fname, data, subdir)
        cases.append({"file": rel, "bytes": len(data),
                      "expected_status": 400, "expected_code": code,
                      "expected_offset": offset, "description": desc,
                      "post_params": params})

    # ---- Flagship multi-hop tree ---------------------------------------
    # Subtree closure rooted at T (child-first upload order L1, L2, T).
    l1 = cb.encode_block({"name": "sub-L1", "data": b"L1" * 20})
    l2 = cb.encode_block({"name": "sub-L2",
                          "child": cb.child_ref(bytes.fromhex(sha(l1)))})
    t = cb.encode_block({"kind": "subtree-root",
                         "leaves": [cb.child_ref(bytes.fromhex(sha(l1))),
                                    cb.child_ref(bytes.fromhex(sha(l2)))],
                         "meta": {"ok": True}})
    # Side branches referenced by the ancestor chain but deliberately absent
    # from the slice package (the original motivation for /slice).
    side = cb.encode_block({"kind": "side", "name": "side-A"})
    side2 = cb.encode_block({"kind": "side", "name": "side-B"})
    # Chain: R -> P1 -> P2 -> T.  Path = ["link", 7, 1, true, "final"]:
    #   R["link"]            Tag42(P1)        (cross #1)
    #   P1[7]                array
    #   array[1]             Tag42(P2)        (cross #2; index 0 is side2)
    #   P2[True]             inner map (bool key)
    #   inner["final"]       Tag42(T)          (final hop -> subtree root)
    p2 = cb.encode_block({True: {"final": cb.child_ref(bytes.fromhex(sha(t)))},
                          "label": "p2"})
    p1 = cb.encode_block({7: [cb.child_ref(bytes.fromhex(sha(side2))),
                               cb.child_ref(bytes.fromhex(sha(p2)))],
                          "name": "p1"})
    r = cb.encode_block({"link": cb.child_ref(bytes.fromhex(sha(p1))),
                         "side": cb.child_ref(bytes.fromhex(sha(side)))})
    deep_path = ["link", 7, 1, True, "final"]
    deep_bundle = SLICE_MAGIC + r + p1 + p2 + l1 + l2 + t
    deep_source = cb.build_stream([l1, l2, t, side, side2, p2, p1, r])
    sw("multihop_deep.slice", deep_bundle)
    sw("multihop_source.stream", deep_source)
    deep_rh = sha(r)
    valid.append({
        "file": "slice/multihop_deep.slice",
        "source_stream": "slice/multihop_source.stream",
        "root": "slice-demo-deep",
        "source_request_id": "sample-slice-deep-source",
        "root_hash": deep_rh,
        "path": deep_path,
        "chain_count": 3,
        "subtree_count": 3,
        "get_params": {"root": "slice-demo-deep",
                        "path": json.dumps(deep_path, separators=(",", ":"))},
        "post_params": _slice_params("sample-slice-deep-import",
                                      "sample-recovered-deep", deep_rh, deep_path),
        "description": "five-hop path with string/int/bool keys and an array "
                        "index, three Tag-42 block crosses, excluded side branches",
    })

    # ---- Minimal one-hop valid bundle (also base for several malformed) --
    tmin = cb.encode_block({"ok": True})
    rmin = cb.encode_block({"t": cb.child_ref(bytes.fromhex(sha(tmin)))})
    min_path = ["t"]
    min_bundle = SLICE_MAGIC + rmin + tmin
    sw("minimal.slice", min_bundle)
    min_rh = sha(rmin)
    valid.append({
        "file": "slice/minimal.slice",
        "source_stream": None,
        "root": "slice-minimal",
        "source_request_id": None,
        "root_hash": min_rh,
        "path": min_path,
        "chain_count": 1,
        "subtree_count": 1,
        "get_params": {"root": "slice-minimal",
                        "path": json.dumps(min_path, separators=(",", ":"))},
        "post_params": _slice_params("sample-slice-mini-import",
                                     "sample-recovered-mini", min_rh, min_path),
        "description": "minimal one-hop slice: root map key 't' -> Tag42 leaf",
    })

    # 1) Bad magic (garbage, not d9d9f8).
    add_case("bad_magic.bin", b"\xde\xad\xbe\xef", "BAD_MAGIC", 0,
             "slice body does not start with d9d9f8",
             _slice_params("sample-slice-bad-magic", "sample-bad-root",
                            deep_rh, deep_path))

    # 2) Encoding violation inside a slice block: non-minimal uint 1.
    add_case("noncanonical_uint.bin",
             SLICE_MAGIC + bytes.fromhex("18 01"), "NON_CANONICAL", 3,
             "block uses 18 01 instead of inline 01 (original encoding rules)",
             _slice_params("sample-slice-noncanon", "sample-bad-root",
                             "0" * 64, ["x"]))

    # 3) Truncation: uint32 head declares 4 argument bytes, only 2 present.
    add_case("truncated_uint32.bin",
             SLICE_MAGIC + bytes.fromhex("1a 00 01"), "TRUNCATED", 6,
             "truncated CBOR uint32 argument",
             _slice_params("sample-slice-trunc", "sample-bad-root",
                             "0" * 64, ["x"]))

    # 4) Per-block cap enforced with the request's original limits.
    big = cb.encode_block({"pad": b"x" * 1000})
    add_case("oversized_block.bin", SLICE_MAGIC + big, "BLOCK_TOO_LARGE", 67,
             "single block (~1006 bytes) exceeds max_block_bytes=64",
             _slice_params("sample-slice-oversize", "sample-bad-root",
                             "0" * 64, ["x"], max_block_bytes=64))

    # 5) Indefinite-length array (encoding-rule coverage for the slice magic).
    add_case("indefinite_array.bin",
             SLICE_MAGIC + b"\x9f\x01\xff", "INDEFINITE_LENGTH", 3,
             "indefinite-length array is forbidden",
             _slice_params("sample-slice-indef", "sample-bad-root",
                             "0" * 64, ["x"]))

    # 6) root_hash does not match the first block.  The file is the valid
    #    minimal bundle; only the declared root_hash parameter is wrong.
    cases.append({
        "file": "slice/minimal.slice", "bytes": len(min_bundle),
        "expected_status": 400, "expected_code": "SLICE_ROOT_HASH_MISMATCH",
        "expected_offset": 3,
        "description": "declared root_hash (11..11) != first chain block digest",
        "post_params": _slice_params("sample-slice-rh-mismatch", "sample-bad-root",
                                      "11" * 32, min_path),
    })

    # 7) Path key absent in the root chain block.
    rmiss = cb.encode_block({"present": 1})
    miss_path = ["missing"]
    add_case("path_key_missing.bin", SLICE_MAGIC + rmiss,
             "SLICE_PATH_MISMATCH", 3,
             "path hop 'missing' is not a key of the root map",
             _slice_params("sample-slice-path-miss", "sample-bad-root",
                            sha(rmiss), miss_path))

    # 8) Final hop selects a plain scalar, not a Tag 42 child block.
    rplain = cb.encode_block({"a": 1})
    # map a1 @0, key 61 61 @1..2, value 01 @3 (block-local) -> body offset 6.
    add_case("final_not_tag.bin", SLICE_MAGIC + rplain,
             "SLICE_PATH_MISMATCH", 3 + 3,
             "final path hop 'a' selects uint 1 rather than a Tag 42 ref",
             _slice_params("sample-slice-final-plain", "sample-bad-root",
                            sha(rplain), ["a"]))

    # 9) Subtree references a digest absent from the self-contained section.
    unknown = b"\x22" * 32
    tx = cb.encode_block({"ref": cb.child_ref(unknown)})
    rdan = cb.encode_block({"t": cb.child_ref(bytes.fromhex(sha(tx)))})
    dang_off = 3 + len(rdan) + 5  # map head 1 + key "ref" encoding 4 => tag @5
    add_case("dangling_subtree.bin", SLICE_MAGIC + rdan + tx,
             "DANGLING_CHILD", dang_off,
             "subtree block's Tag 42 names a child missing from the slice",
             _slice_params("sample-slice-dangling", "sample-bad-root",
                            sha(rdan), ["t"]))

    # 10) Duplicate block inside the package (second Tmin occurrence).
    tmin_off = 3 + len(rmin)
    add_case("duplicate_block.bin",
             SLICE_MAGIC + rmin + tmin + tmin,
             "DUPLICATE_BLOCK", tmin_off + len(tmin),
             "the target block Tmin appears twice in the package",
             _slice_params("sample-slice-dup", "sample-bad-root",
                            min_rh, min_path))

    # 11) Extra / leftover block not reachable from the target.
    extra = cb.encode_block({"extra": True})
    add_case("extra_block.bin", SLICE_MAGIC + rmin + tmin + extra,
             "SLICE_EXTRA_BLOCK", tmin_off + len(tmin),
             "an unrelated block follows the child-first subtree section",
             _slice_params("sample-slice-extra", "sample-bad-root",
                            min_rh, min_path))

    # 12) Chain discontinuity: the intermediate cross does not match the next
    #     block laid down by the chain prefix.
    p1x = cb.encode_block({"x": 1})
    wrong = cb.encode_block({"wrong": 1})
    rbreak = cb.encode_block({"link": cb.child_ref(bytes.fromhex(sha(p1x)))})
    break_off = 3 + 6  # map head 1 + key "link" (64 + 4 chars = 5) => tag local 6
    add_case("chain_discontinuity.bin",
             SLICE_MAGIC + rbreak + wrong + p1x,
             "SLICE_PATH_MISMATCH", break_off,
             "path crosses to P1 but the next chain block is a different block",
             _slice_params("sample-slice-chain-break", "sample-bad-root",
                            sha(rbreak), ["link", "x"]))

    manifest = {
        "magic": SLICE_MAGIC.hex(),
        "format": "d9d9f8 prefix + ancestor chain (root..target-parent in path "
                  "cross order) + child-first deduped self-contained subtree; "
                  "blocks obey the same strict deterministic RFC 8949 rules as "
                  "d9d9f7 uploads",
        "get": "GET /slice?root=<root name or 64-hex tip>&path=<non-empty JSON "
               "array of string/integer/boolean keys and non-negative int indices>",
        "post": "POST /slice with query/headers/JSON-envelope params "
                "request_id, root (destination name), root_hash (SHA-256 of the "
                "first chain block), path (same JSON array), max_block_bytes, "
                "max_depth; raw body = slice file bytes",
        "valid_bundles": valid,
        "malformed": cases,
    }
    out = os.path.join(HERE, "slice_manifest.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    return manifest


if __name__ == "__main__":
    build_shared()
    m = malformed_samples()
    s = build_slice_samples()
    print(f"wrote samples under {HERE}: {len(m['malformed'])} malformed cases + 3 streams")
    print(f"wrote slice pack: {len(s['valid_bundles'])} valid bundles + "
          f"{len(s['malformed'])} malformed slice cases (samples/slice_manifest.json)")
