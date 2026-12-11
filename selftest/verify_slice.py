"""End-to-end verification for the /slice feature (stdlib only).

Covers, against real server subprocesses:

  1. GET /slice: d9d9f8 layout, multi-hop paths with string / integer
     (including negative map keys) / boolean keys and non-negative array
     indices, Tag-42 cross-block walks, root-by-name and root-by-digest,
     route/parameter aliases and 404/400 parameter + mismatch handling.
  2. POST /slice: strict validation reuse, root_hash binding, path continuity,
     closed child-first deduped subtree, no duplicate/extra blocks, only the
     subtree stored and bound to ``root`` with monotonic commits, idempotent
     replay (incl. across SIGKILL restart) and 409 on any change.
  3. Sample pack (samples/slice_manifest.json) byte-level contract.
  4. Concurrency: a slow ~20 MB slice stream survives concurrent root delete
     + GC via its pin; an aborted client releases the pin and space reclaims.
  5. Memory bounded under huge declared limits.

Run: python3 selftest/verify_slice.py
"""
import base64
import hashlib
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time

sys.path.insert(0, "/workspace/blockstore")
sys.path.insert(0, "/workspace/selftest")

import cborio as cb  # noqa: E402
from bsclient import Server, Client, http_request  # noqa: E402

SAMPLES = "/workspace/samples"
PORT_A = int(os.environ.get("SLICE_PORT_A", "8149"))
PORT_B = int(os.environ.get("SLICE_PORT_B", "8152"))
PORT_D = int(os.environ.get("SLICE_PORT_D", "8154"))

PASS = 0
FAIL = 0
FAILURES = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        FAILURES.append((name, detail))
        print(f"  FAIL  {name} :: {detail}")


def section(t):
    print(f"\n=== {t} ===")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def split_blocks(data, magic=cb.MAGIC):
    assert data[:3] == magic, data[:6].hex()

    class Src:
        def __init__(s, d):
            s.d = d
            s.p = 0

        def read(s, n=-1):
            if n is None or n < 0:
                out = s.d[s.p:]
                s.p = len(s.d)
                return out
            out = s.d[s.p:s.p + n]
            s.p += len(out)
            return out

        def at_end(s):
            return s.p >= len(s.d)

    tr = cb.TeeReader(Src(data))
    tr.read_exact(3)
    out = []
    while not tr.at_end():
        start = tr.count
        sc = cb.BlockScanner(tr, None, None).scan()
        out.append({"raw": data[start:tr.count], "sha": sha(data[start:tr.count]),
                    "refs": [r[0].hex() for r in sc.refs]})
    return out


def slow_get(port, path, chunk=8192, delay=0.003, progress=None,
             abort_after=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=300)
    try:
        conn.request("GET", path, headers={"Accept": "application/cbor"})
        resp = conn.getresponse()
        headers = {k: v for k, v in resp.getheaders()}
        chunks, got = [], 0
        while True:
            piece = resp.read(chunk)
            if not piece:
                break
            chunks.append(piece)
            got += len(piece)
            if progress:
                progress(got)
            if abort_after is not None and got >= abort_after:
                try:
                    conn.sock and conn.sock.close()
                except OSError:
                    pass
                return "aborted", got, headers, None
            time.sleep(delay)
        return "ok", got, headers, b"".join(chunks)
    finally:
        try:
            conn.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def build_negative_key_tree():
    """Path ['go','items',0,-1,'end']: string key, array index, negative
    integer map key, string key, two intermediate Tag-42 crosses."""
    z1 = cb.encode_block({"leaf": True, "pad": b"z" * 4096})
    z2 = cb.encode_block([1, 2, {"ref": cb.child_ref(bytes.fromhex(sha(z1)))}])
    zt = cb.encode_block({"kind": "zt",
                           "kids": [cb.child_ref(bytes.fromhex(sha(z1))),
                                    cb.child_ref(bytes.fromhex(sha(z2)))]})
    c2 = cb.encode_block({-1: {"end": cb.child_ref(bytes.fromhex(sha(zt)))},
                           "ok": False})
    c1 = cb.encode_block({"items": [cb.child_ref(bytes.fromhex(sha(c2)))], "n": 3})
    r = cb.encode_block({"go": cb.child_ref(bytes.fromhex(sha(c1))),
                          "strkey": "value", 9: "int-map-key"})
    source = cb.build_stream([z1, z2, zt, c2, c1, r])
    bundle = bytes.fromhex("d9d9f8") + r + c1 + c2 + z1 + z2 + zt
    path = ["go", "items", 0, -1, "end"]
    pj = json.dumps(path, separators=(",", ":"))
    return {"z1": z1, "z2": z2, "zt": zt, "c2": c2, "c1": c1, "r": r,
            "source": source, "bundle": bundle, "path": path, "path_json": pj,
            "root_hash": sha(r), "target": sha(zt)}


def build_big_slice_tree(n_leaves=500, pad=16384):
    leaves = []
    for i in range(n_leaves):
        leaves.append(cb.encode_block({"i": i,
                                        "pad": bytes((i * 7 + j) & 0xFF
                                                     for j in range(pad))}))
    tbig = cb.encode_block({"leaves": [cb.child_ref(bytes.fromhex(sha(l)))
                                       for l in leaves], "n": n_leaves})
    rbig = cb.encode_block({"slice": cb.child_ref(bytes.fromhex(sha(tbig))),
                             "note": "slow-slice-root"})
    source = cb.build_stream(leaves + [tbig, rbig])
    bundle = bytes.fromhex("d9d9f8") + rbig + b"".join(leaves) + tbig
    # Chain is just [rbig]; subtree child-first section is leaves... + tbig.
    return {"leaves": leaves, "tbig": tbig, "rbig": rbig, "source": source,
            "bundle": bundle, "path": ["slice"], "root_hash": sha(rbig),
            "target": sha(tbig)}


# ---------------------------------------------------------------------------
# Section 1: contract on server A + empty recovery server B
# ---------------------------------------------------------------------------

def test_contract():
    section("1. GET /slice contract, aliases and parameter errors")
    dir_a = tempfile.mkdtemp(prefix="bs-slice-a-")
    dir_b = tempfile.mkdtemp(prefix="bs-slice-b-")
    srv = Server(port=PORT_A, data_dir=dir_a)
    srv.start()
    srv_b = Server(port=PORT_B, data_dir=dir_b)
    srv_b.start()
    cli = Client(srv)
    rcli = Client(srv_b)
    try:
        fx = build_negative_key_tree()
        st, _h, b = cli.upload(fx["source"], "slice-neg-src", "negRoot",
                                max_block_bytes=1 << 30, max_depth=128, timeout=120)
        check("negative-key source upload 200", st == 200, f"{st} {b[:200]}")

        pj = fx["path_json"]
        st, h, sl = cli.req("GET", "/slice",
                             params={"root": "negRoot", "path": pj}, timeout=120)
        check("GET slice 200 and d9d9f8 magic",
              st == 200 and sl[:3] == bytes.fromhex("d9d9f8"), f"st={st} {sl[:20].hex()}")
        check("GET slice byte-exact deterministic assembly", sl == fx["bundle"],
              f"{len(sl)} vs {len(fx['bundle'])}")
        check("response headers describe plan",
              h.get("X-Root-Hash") == fx["root_hash"]
              and h.get("X-Target-Hash") == fx["target"]
              and h.get("X-Chain-Blocks") == "3"
              and h.get("X-Subtree-Blocks") == "3"
              and h.get("Content-Type", "").startswith("application/cbor"),
              str({k: h.get(k) for k in ("X-Root-Hash", "X-Target-Hash",
                                          "X-Chain-Blocks", "X-Subtree-Blocks")}))
        check("Content-Length matches body",
              int(h.get("Content-Length", -1)) == len(sl), h.get("Content-Length"))

        # Structural invariants of the emitted stream.
        blocks = split_blocks(sl, bytes.fromhex("d9d9f8"))
        check("slice block count 6 (3 chain + 3 subtree)", len(blocks) == 6,
              str(len(blocks)))
        check("chain prefix hashes R,C1,C2 in order",
              [blocks[i]["sha"] for i in range(3)] ==
              [sha(fx[k]) for k in ("r", "c1", "c2")],
              str([x["sha"][:8] for x in blocks[:3]]))
        check("subtree section child-first",
              [blocks[i]["sha"] for i in range(3, 6)] ==
              [sha(fx["z1"]), sha(fx["z2"]), sha(fx["zt"])],
              str([x["sha"][:8] for x in blocks[3:]]))
        earlier = set()
        order_ok = True
        for blk in blocks[3:]:
            for ref in blk["refs"]:
                if ref not in earlier:
                    order_ok = False
            earlier.add(blk["sha"])
        check("subtree refs all earlier (child-first)", order_ok)

        # Root by 64-hex digest instead of name.
        st, _h, sl2 = cli.req("GET", "/slice",
                                params={"root": fx["root_hash"], "path": pj})
        check("GET /slice?root=<tip-sha> works", st == 200 and sl2 == sl, f"st={st}")

        # API prefix + RESTful alias + path alias + root alias.
        st, _h, sl3 = cli.req("GET", f"/api/v1/slice?root=negRoot&path={pj}")
        check("/api/v1/slice prefix works", st == 200 and sl3 == sl, f"st={st}")
        st, _h, sl4 = cli.req("GET", f"/roots/negRoot/slice?path={pj}")
        check("/roots/{name}/slice alias works", st == 200 and sl4 == sl, f"st={st}")
        st, _h, sl5 = cli.req("GET", "/slice",
                               params={"root_name": "negRoot", "path_json": pj})
        check("root_name + path_json aliases work", st == 200 and sl5 == sl, f"st={st}")

        # Shipped multi-hop sample pack byte contract.
        man = json.load(open(os.path.join(SAMPLES, "slice_manifest.json")))
        deep = next(v for v in man["valid_bundles"] if "multihop" in v["file"])
        src_path = os.path.join(SAMPLES, deep["source_stream"])
        src_bytes = open(src_path, "rb").read()
        bundle_bytes = open(os.path.join(SAMPLES, deep["file"]), "rb").read()
        st, _h, b = cli.upload(src_bytes, deep["source_request_id"], deep["root"],
                                max_block_bytes=1 << 20, max_depth=64)
        check("shipped multihop source uploads", st == 200, f"{st} {b[:160]}")
        st, _h, got = cli.req("GET", "/slice", params=deep["get_params"])
        check("shipped multihop GET equals shipped .slice",
              st == 200 and got == bundle_bytes, f"st={st} {len(got)} vs {len(bundle_bytes)}")

        # ---- Parameter / mismatch errors (GET) ----
        bad_gets = [
            ("missing root", "/slice", {"path": pj}, 404, "ROOT_NOT_FOUND"),
            ("unknown root", "/slice", {"root": "ghost", "path": pj}, 404, "ROOT_NOT_FOUND"),
            ("missing path", "/slice", {"root": "negRoot"}, 400, "SLICE_BAD_PATH"),
            ("empty path array", "/slice", {"root": "negRoot", "path": "[]"}, 400, "SLICE_BAD_PATH"),
            ("path not json", "/slice", {"root": "negRoot", "path": "nope"}, 400, "SLICE_BAD_PATH"),
            ("float hop", "/slice", {"root": "negRoot", "path": '[1.5]'}, 400, "SLICE_BAD_PATH"),
            ("null hop", "/slice", {"root": "negRoot", "path": '[null]'}, 400, "SLICE_BAD_PATH"),
            ("object hop", "/slice", {"root": "negRoot", "path": '[{"a":1}]'}, 400, "SLICE_BAD_PATH"),
            ("array index oob", "/slice", {"root": "negRoot", "path": '["items",9]'}, 400, "SLICE_PATH_MISMATCH"),
            ("negative index on array", "/slice", {"root": "negRoot", "path": '["items",-1]'}, 400, "SLICE_PATH_MISMATCH"),
            ("missing map key", "/slice", {"root": "negRoot", "path": '["nope"]'}, 400, "SLICE_PATH_MISMATCH"),
            ("final hop plain scalar", "/slice", {"root": "negRoot", "path": '["strkey"]'}, 400, "SLICE_PATH_MISMATCH"),
            ("bool key absent", "/slice", {"root": "negRoot", "path": '[false]'}, 400, "SLICE_PATH_MISMATCH"),
        ]
        for name, path, params, want_status, want_code in bad_gets:
            st, _h, b = cli.req("GET", path, params=params)
            try:
                j = json.loads(b)
            except Exception:
                j = {}
            check(f"GET bad case: {name}", st == want_status and j.get("code") == want_code,
                  f"st={st} code={j.get('code')} want {want_status}/{want_code} body={b[:160]}")
        st, _h, b = cli.req("GET", "/healthz")
        check("server alive after GET errors", st == 200, str(st))

        # ---- POST /slice into the EMPTY recovery server B ----
        st, h, b = rcli.req("POST", "/slice", body=fx["bundle"],
                             params={"request_id": "neg-slice-1", "root": "recoveredNeg",
                                     "root_hash": fx["root_hash"], "path": pj,
                                     "max_block_bytes": "1073741824", "max_depth": "256"},
                             raw_body=True, timeout=120)
        rcpt = json.loads(b)
        check("POST slice to empty store 200", st == 200, f"{st} {b[:240]}")
        check("slice commit is seq 1", rcpt.get("commit_number") == 1, str(rcpt.get("commit_number")))
        check("only 3 subtree blocks new", rcpt.get("new_blocks") == 3
              and rcpt.get("dedup_blocks") == 0 and rcpt.get("block_count") == 3,
              str({k: rcpt.get(k) for k in ("new_blocks", "dedup_blocks", "block_count")}))
        check("receipt echoes origin root_hash and bound target",
              rcpt.get("root_hash") == fx["root_hash"]
              and rcpt.get("target_hash") == fx["target"]
              and rcpt.get("tip_sha256") == fx["target"],
              f"rh={rcpt.get('root_hash','')[:12]} tgt={rcpt.get('target_hash','')[:12]}")
        check("receipt carries path + chain counts",
              rcpt.get("path") == fx["path"] and rcpt.get("chain_block_count") == 3
              and rcpt.get("subtree_block_count") == 3, str(rcpt.get("path")))
        check("commit response headers",
              h.get("X-Commit-Number") == "1" and h.get("X-Slice-Target") == fx["target"]
              and h.get("X-Slice-Chain-Blocks") == "3", str(h))

        # Replay returns the exact original receipt with replay header.
        st, h, b2 = rcli.req("POST", "/slice", body=fx["bundle"],
                              params={"request_id": "neg-slice-1", "root": "recoveredNeg",
                                      "root_hash": fx["root_hash"], "path": pj,
                                      "max_block_bytes": "1073741824", "max_depth": "256"},
                              raw_body=True)
        check("slice replay 200 + header + same receipt bytes",
              st == 200 and h.get("X-Idempotent-Replay") == "1" and b2 == b,
              f"st={st} replay={h.get('X-Idempotent-Replay')} same={b2 == b}")

        # Same request id, changed path -> 409.
        st, _h, b = rcli.req("POST", "/slice", body=fx["bundle"],
                              params={"request_id": "neg-slice-1", "root": "recoveredNeg",
                                      "root_hash": fx["root_hash"], "path": '["go"]'},
                              raw_body=True)
        check("changed path same request id -> 409", st == 409
              and json.loads(b).get("code") == "REQUEST_CONFLICT", f"{st} {b[:160]}")

        # Same request id, changed body -> 409.
        st, _h, b = rcli.req("POST", "/slice", body=fx["bundle"] + b"\x00",
                              params={"request_id": "neg-slice-1", "root": "recoveredNeg",
                                      "root_hash": fx["root_hash"], "path": pj},
                              raw_body=True)
        check("changed body same request id -> 409", st == 409, f"{st} {b[:160]}")

        # Same request id, changed destination root -> 409.
        st, _h, b = rcli.req("POST", "/slice", body=fx["bundle"],
                              params={"request_id": "neg-slice-1", "root": "otherRoot",
                                      "root_hash": fx["root_hash"], "path": pj},
                              raw_body=True)
        check("changed root same request id -> 409", st == 409, f"{st}")

        # New request id with same package -> next seq, all dedup, rebind.
        st, _h, b = rcli.req("POST", "/slice", body=fx["bundle"],
                              params={"request_id": "neg-slice-2", "root": "recoveredNeg2",
                                      "root_hash": fx["root_hash"], "path": pj},
                              raw_body=True)
        rcpt2 = json.loads(b)
        check("second slice commit seq 2, all dedup",
              st == 200 and rcpt2.get("commit_number") == 2
              and rcpt2.get("new_blocks") == 0 and rcpt2.get("dedup_blocks") == 3,
              f"{st} {b[:200]}")

        # Recovered root exports exactly f7 + subtree section.
        st, _h, ex = rcli.export("recoveredNeg")
        sub_raw = b"".join(x["raw"] for x in split_blocks(fx["bundle"],
                                                          bytes.fromhex("d9d9f8"))[3:])
        check("recovered root export == d9d9f7 + subtree section",
              st == 200 and ex == cb.MAGIC + sub_raw, f"st={st} len={len(ex)}")
        st, _h, b = rcli.root("recoveredNeg")
        rd = json.loads(b)
        check("recovered root tip is subtree target", rd.get("root_hash") == fx["target"],
              str(rd.get("root_hash")))
        st, _h, b = rcli.stats()
        stats = json.loads(b)
        check("recovery store holds exactly 3 subtree blocks",
              stats["block_count"] == 3 and stats["physical_bytes"] ==
              sum(len(x) for x in (fx["z1"], fx["z2"], fx["zt"])),
              str({k: stats[k] for k in ("block_count", "physical_bytes")}))
        st, _h, b = rcli.req("GET", "/blocks")
        shas = {x["sha"] for x in json.loads(b)["blocks"]}
        check("ancestor chain blocks never stored",
              not ({sha(fx["r"]), sha(fx["c1"]), sha(fx["c2"])} & shas)
              and {sha(fx["z1"]), sha(fx["z2"]), sha(fx["zt"])} <= shas,
              f"stored={len(shas)}")

        # ---- JSON envelope + header parameter transport ----
        envelope = {"request_id": "neg-slice-json", "root": "jsonRecovered",
                    "root_hash": fx["root_hash"], "path": fx["path"],
                    "max_block_bytes": 1 << 30, "max_depth": 128,
                    "payload": base64.b64encode(fx["bundle"]).decode()}
        st, _h, b = rcli.json_upload(envelope, path="/slice")
        check("POST /slice JSON envelope (array path + b64 payload) 200",
              st == 200 and json.loads(b).get("commit_number") == 3, f"{st} {b[:200]}")
        st, _h, b = rcli.req("POST", "/slice", body=fx["bundle"],
                              headers={"X-Request-Id": "neg-slice-headers",
                                        "X-Root-Name": "headerRecovered",
                                        "X-Root-Hash": fx["root_hash"],
                                        "X-Max-Block-Bytes": "1073741824",
                                        "X-Max-Depth": "128"},
                              params={"path": pj}, raw_body=True)
        check("POST /slice X-* headers + query path 200", st == 200
              and json.loads(b).get("commit_number") == 4, f"{st} {b[:200]}")

        # ---- POST parameter validation ----
        st, _h, b = rcli.req("POST", "/slice", body=fx["bundle"],
                              params={"request_id": "p1", "root": "r",
                                      "path": pj}, raw_body=True)
        check("POST missing root_hash -> 400", st == 400
              and json.loads(b).get("code") == "BAD_ROOT_HASH", f"{st} {b[:160]}")
        st, _h, b = rcli.req("POST", "/slice", body=fx["bundle"],
                              params={"request_id": "p2", "root": "r",
                                      "root_hash": "zz" * 32, "path": pj}, raw_body=True)
        check("POST malformed root_hash -> 400", st == 400
              and json.loads(b).get("code") == "BAD_ROOT_HASH", f"{st} {b[:160]}")
        st, _h, b = rcli.req("POST", "/slice", body=fx["bundle"],
                              params={"request_id": "p3", "root": "",
                                      "root_hash": fx["root_hash"], "path": pj}, raw_body=True)
        check("POST empty root -> 400", st == 400, f"{st} {b[:120]}")

        # ---- Malformed slice packages from the shipped manifest ----
        for case in man["malformed"]:
            data = open(os.path.join(SAMPLES, case["file"]), "rb").read()
            st, _h, b = rcli.req("POST", "/slice", body=data, raw_body=True,
                                  params=case["post_params"], timeout=60)
            j = json.loads(b)
            check(f"manifest malformed {os.path.basename(case['file'])} "
                  f"{j.get('code')}@{j.get('offset')}",
                  st == 400 and j.get("code") == case["expected_code"]
                  and j.get("offset") == case["expected_offset"],
                  f"st={st} got={j.get('code')}@{j.get('offset')} "
                  f"want={case['expected_code']}@{case['expected_offset']}")

        # Rejected requests preserve state and their request ids are reusable.
        st, _h, _ = rcli.req("GET", "/healthz")
        check("recovery server alive after malformed POSTs", st == 200, str(st))
        st, _h, b = rcli.req("GET", "/roots/sample-bad-root")
        check("no root bound by rejected slice packages", st == 404, str(st))
        st, _h, b = rcli.req("POST", "/slice", body=open(
            os.path.join(SAMPLES, "slice/minimal.slice"), "rb").read(),
            params=man["valid_bundles"][1]["post_params"], raw_body=True)
        # The manifest mini import used request id sample-slice-mini-import on
        # THIS fresh server B? No -- check_samples used its own server. Here B
        # is fresh, so this is commit 5 (after 4 prior slice commits).
        check("manifest minimal package imports on harness server",
              st == 200 and json.loads(b).get("commit_number") == 5, f"{st} {b[:200]}")
        return dir_b, srv_b
    finally:
        srv.stop()
        shutil.rmtree(dir_a, ignore_errors=True)


# ---------------------------------------------------------------------------
# Section 2: SIGKILL restart keeps slice receipts and sequence advancing
# ---------------------------------------------------------------------------

def test_restart_receipts(dir_b, rec):
    section("2. SIGKILL restart: slice receipt state + monotonic sequence")
    try:
        cli = Client(rec)
        # The last committed slice on B was the manifest minimal (seq 5).
        st, _h, b = cli.req("GET", "/roots")
        roots = {r["name"]: r["commit_number"] for r in json.loads(b)["roots"]}
        check("recovery roots survived so far", "recoveredNeg" in roots, str(roots))
        # Capture the original replay bytes for neg-slice-1.
        fx = build_negative_key_tree()
        pj = json.dumps(fx["path"], separators=(",", ":"))
        params1 = {"request_id": "neg-slice-1", "root": "recoveredNeg",
                    "root_hash": fx["root_hash"], "path": pj,
                    "max_block_bytes": "1073741824", "max_depth": "256"}
        st, h, orig = cli.req("POST", "/slice", body=fx["bundle"], params=params1,
                               raw_body=True)
        check("pre-kill replay returns original commit 1",
              st == 200 and h.get("X-Idempotent-Replay") == "1"
              and json.loads(orig)["commit_number"] == 1, f"{st}")
        rec.kill9()
        time.sleep(0.3)
        rec.start()
        cli = Client(rec)
        st, _h, b = cli.req("GET", "/roots")
        names = {r["name"] for r in json.loads(b)["roots"]}
        check("slice-bound roots survived SIGKILL",
              {"recoveredNeg", "recoveredNeg2", "jsonRecovered",
               "headerRecovered", "sample-recovered-mini"} <= names, str(sorted(names)))
        # Replay across restart returns the exact stored receipt.
        st, h, after = cli.req("POST", "/slice", body=fx["bundle"], params=params1,
                                raw_body=True)
        check("cross-restart slice replay identical receipt + commit 1",
              st == 200 and h.get("X-Idempotent-Replay") == "1" and after == orig
              and json.loads(after)["commit_number"] == 1,
              f"st={st} same={after == orig}")
        # Sequence continues: a fresh plain upload gets seq 6.
        small = cb.build_stream([cb.encode_block({"after": "slice-restart"})])
        st, _h, b = cli.upload(small, "after-slice-restart", "plainAfter",
                                max_block_bytes=1 << 20, max_depth=16)
        check("commit sequence continues at 6 after restart",
              st == 200 and json.loads(b).get("commit_number") == 6, f"{st} {b[:160]}")
        # And a new slice commit follows at 7.
        t = cb.encode_block({"ok": True})
        r = cb.encode_block({"t": cb.child_ref(bytes.fromhex(sha(t)))})
        bundle = bytes.fromhex("d9d9f8") + r + t
        st, _h, b = cli.req("POST", "/slice", body=bundle,
                             params={"request_id": "slice-after-restart",
                                      "root": "sliceAfter", "root_hash": sha(r),
                                      "path": '["t"]'}, raw_body=True)
        check("new slice commit reaches seq 7",
              st == 200 and json.loads(b).get("commit_number") == 7, f"{st} {b[:160]}")
    finally:
        rec.stop()
        shutil.rmtree(rec.data_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Section 3: slow slice vs delete/GC pin + abort + memory bound
# ---------------------------------------------------------------------------

def test_concurrency_and_memory():
    section("3. Slow /slice vs concurrent delete+GC, abort reclaim, RSS")
    data_dir = tempfile.mkdtemp(prefix="bs-slice-d-")
    srv = Server(port=PORT_D, data_dir=data_dir)
    srv.start()
    cli = Client(srv)
    try:
        fx = build_big_slice_tree()
        total = len(fx["bundle"])
        print(f"  big slice bundle={total/1e6:.1f} MB blocks={len(fx['leaves']) + 2}")
        st, _h, b = cli.upload(fx["source"], "slice-big-src", "bigSliceRoot",
                                max_block_bytes=10 ** 15, max_depth=10 ** 9,
                                timeout=300)
        check("big slice source upload 200", st == 200, f"{st} {b[:200]}")
        rss0 = srv.rss_kb()

        prog = {"got": 0}
        lock = threading.Lock()
        result = {}

        def on_progress(n):
            with lock:
                prog["got"] = n

        def worker():
            result["r"] = slow_get(PORT_D,
                                    "/slice?root=bigSliceRoot&path="
                                    + __import__("urllib.parse", fromlist=["quote"]).quote('["slice"]'),
                                    chunk=8192, delay=0.003, progress=on_progress)

        th = threading.Thread(target=worker, daemon=True)
        th.start()
        deadline = time.time() + 60
        while time.time() < deadline:
            with lock:
                got = prog["got"]
            if got >= 512 * 1024:
                break
            time.sleep(0.05)
        with lock:
            got_mid = prog["got"]
        check("slow slice streaming progressed past 512KB", got_mid >= 512 * 1024,
              f"got={got_mid}")

        st, _h, bd = cli.delete("bigSliceRoot")
        check("delete root during slow slice 200", st == 200, f"{st} {bd[:160]}")
        st, _h, bgc = cli.gc()
        gcm = json.loads(bgc)
        check("GC during pinned slice keeps all slice blocks",
              gcm.get("pinned_blocks", 0) >= len(fx["leaves"]) + 2,
              f"pinned={gcm.get('pinned_blocks')}")
        th.join(timeout=240)
        check("slow slice worker finished", not th.is_alive(), "timeout")
        r = result.get("r")
        check("slow slice completed ok", r is not None and r[0] == "ok",
              str(r[:2] if r else None))
        if r and r[0] == "ok":
            _kind, got_len, headers, body = r
            check("slow slice Content-Length == bundle size",
                  int(headers.get("Content-Length", -1)) == total,
                  headers.get("Content-Length"))
            check("slow slice full body byte-identical", body == fx["bundle"],
                  f"{len(body)} vs {total}")
            blks = split_blocks(body, bytes.fromhex("d9d9f8"))
            check("slow slice block count", len(blks) == len(fx["leaves"]) + 2,
                  str(len(blks)))
            check("every streamed block sha verifies",
                  all(x["sha"] == sha(x["raw"]) for x in blks))

        # Pin released after finish -> GC reclaims everything (root deleted).
        ok_reclaim = False
        last = None
        for _ in range(60):
            st, _h, b = cli.gc()
            last = json.loads(b)
            if last["physical_bytes"] == 0 and last["block_count"] == 0:
                ok_reclaim = True
                break
            time.sleep(0.2)
        check("post-slice drain reclaims all (disk follows reachable)", ok_reclaim,
              f"last={last}")
        disk = 0
        for root, _d, files in os.walk(data_dir):
            for f in files:
                try:
                    disk += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
        check("disk footprint near zero after reclaim (<2 MiB)", disk < 2 * 1024 * 1024,
              f"disk={disk}")
        st, _h, _ = cli.req("GET", "/healthz")
        check("server alive after slow-slice concurrency", st == 200, str(st))
        rss_after = srv.rss_kb()
        print(f"  RSS before={rss0} KB after slow slice={rss_after} KB")
        check("RSS bounded after ~20MB slice (<300 MiB)",
              rss_after is None or rss_after < 300 * 1024, f"rss={rss_after}")

        # Aborted slow slice releases its pin and reclaims.
        fx2 = build_big_slice_tree(n_leaves=120, pad=16384)
        st, _h, b = cli.upload(fx2["source"], "slice-abort-src", "abortSliceRoot",
                                max_block_bytes=1 << 30, max_depth=64, timeout=180)
        check("abort-tree upload 200", st == 200, f"{st} {b[:160]}")
        ab = {}

        def abort_worker():
            from urllib.parse import quote
            ab["r"] = slow_get(PORT_D,
                                 "/slice?root=abortSliceRoot&path="
                                 + quote('["slice"]'),
                                 chunk=65536, delay=0.0, abort_after=400 * 1024)

        ta = threading.Thread(target=abort_worker, daemon=True)
        ta.start()
        ta.join(timeout=60)
        check("slow slice client aborted", ab.get("r", (None,))[0] == "aborted",
              str(ab.get("r"))[:160])
        st, _h, b = cli.delete("abortSliceRoot")
        check("delete abort root 200", st == 200, f"{st} {b[:160]}")
        ok2 = False
        last2 = None
        for _ in range(60):
            st, _h, b = cli.gc()
            last2 = json.loads(b)
            if last2["physical_bytes"] == 0 and last2["block_count"] == 0:
                ok2 = True
                break
            time.sleep(0.2)
        check("aborted slice pin released and space reclaimed", ok2, f"last={last2}")
        st, _h, b = cli.upload(cb.build_stream([cb.encode_block({"ok": True})]),
                                "after-slice-storm", "afterSlice",
                                max_block_bytes=1 << 20, max_depth=16)
        check("uploads still work after slice storm", st == 200, f"{st} {b[:160]}")
    finally:
        srv.stop()
        shutil.rmtree(data_dir, ignore_errors=True)


def main():
    dir_b = None
    rec = None
    try:
        dir_b, rec = test_contract()
    except Exception:
        import traceback
        global FAIL
        FAIL += 1
        FAILURES.append(("section1 exception", traceback.format_exc()))
        traceback.print_exc()
    try:
        if rec is not None:
            test_restart_receipts(dir_b, rec)
    except Exception:
        import traceback
        FAIL += 1
        FAILURES.append(("section2 exception", traceback.format_exc()))
        traceback.print_exc()
    try:
        test_concurrency_and_memory()
    except Exception:
        import traceback
        FAIL += 1
        FAILURES.append(("section3 exception", traceback.format_exc()))
        traceback.print_exc()
    print(f"\n==== SLICE VERIFY SUMMARY: {PASS} passed, {FAIL} failed ====")
    for name, detail in FAILURES:
        print("FAILED:", name, "::", str(detail)[:600])
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
