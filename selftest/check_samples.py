"""Validate the shipped sample pack (samples/manifest.json and
samples/slice_manifest.json) against a live server started from
blockstore/server.py."""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, "/workspace/selftest")
sys.path.insert(0, "/workspace/blockstore")

import cborio as cb  # noqa: E402
from bsclient import Server, Client  # noqa: E402

SAMPLES = "/workspace/samples"


def split_slice_blocks(data, magic):
    """Split a d9d9f7/d9d9f8 stream into raw block byte strings."""
    assert data[:3] == magic, data[:6].hex()
    tr = cb.TeeReader(_MemSource(data))
    tr.read_exact(3)
    out = []
    while not tr.at_end():
        start = tr.count
        cb.BlockScanner(tr, None, None).scan()
        out.append(data[start:tr.count])
    return out


class _MemSource:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def read(self, n=-1):
        if n is None or n < 0:
            out = self.data[self.pos:]
            self.pos = len(self.data)
            return out
        out = self.data[self.pos:self.pos + n]
        self.pos += len(out)
        return out

    def at_end(self):
        return self.pos >= len(self.data)


def check_slice_pack(cli):
    fails = 0
    mp = os.path.join(SAMPLES, "slice_manifest.json")
    if not os.path.exists(mp):
        print("SKIP slice pack (samples/slice_manifest.json missing)")
        return 0
    manifest = json.load(open(mp, encoding="utf-8"))
    print("\n-- /slice sample pack --")
    # Malformed slice packages: exact code + absolute offset.
    for case in manifest["malformed"]:
        path = os.path.join(SAMPLES, case["file"])
        data = open(path, "rb").read()
        st, _h, b = cli.req("POST", "/slice", body=data, raw_body=True,
                            params=case["post_params"],
                            headers={"Content-Type": "application/octet-stream"},
                            timeout=60)
        try:
            j = json.loads(b)
        except Exception:
            j = {}
        ok = (st == case["expected_status"] and j.get("code") == case["expected_code"]
              and j.get("offset") == case["expected_offset"])
        print(f"{'PASS' if ok else 'FAIL'} slice-malformed {case['file']:38s} "
              f"status={st} code={j.get('code')} off={j.get('offset')} "
              f"expect={case['expected_code']}@{case['expected_offset']}")
        if not ok:
            fails += 1
            print("   body:", b[:300])
    # Valid bundles: source upload -> GET /slice byte-identical to the shipped
    # package -> POST /slice re-import -> recovered export equals subtree tail.
    for vb in manifest["valid_bundles"]:
        bundle = open(os.path.join(SAMPLES, vb["file"]), "rb").read()
        if vb.get("source_stream"):
            src = open(os.path.join(SAMPLES, vb["source_stream"]), "rb").read()
            st, _h, b = cli.upload(src, vb["source_request_id"], vb["root"],
                                    max_block_bytes=1 << 20, max_depth=64)
            ok_up = st == 200
            print(f"{'PASS' if ok_up else 'FAIL'} slice source upload {vb['source_stream']} "
                  f"st={st}")
            if not ok_up:
                fails += 1
                print("   ", b[:300])
            st, h, sl = cli.req("GET", "/slice", params=vb["get_params"], timeout=60)
            ok_get = st == 200 and sl == bundle and sl[:3] == bytes.fromhex("d9d9f8")
            print(f"{'PASS' if ok_get else 'FAIL'} GET /slice matches shipped {vb['file']} "
                  f"st={st} bytes={len(sl)} expected={len(bundle)}")
            if not ok_get:
                fails += 1
                print("   ", sl[:120])
        # Re-import the slice package via POST /slice.
        pp = dict(vb["post_params"])
        st, _h, b = cli.req("POST", "/slice", body=bundle, raw_body=True,
                            params=pp,
                            headers={"Content-Type": "application/octet-stream"},
                            timeout=60)
        try:
            rec = json.loads(b)
        except Exception:
            rec = {}
        ok_post = st == 200 and rec.get("root_hash") == vb["root_hash"] and \
            rec.get("target_hash") and rec.get("commit_number", 0) >= 1
        print(f"{'PASS' if ok_post else 'FAIL'} POST /slice {vb['file']} -> "
              f"root={pp['root']} st={st} commit={rec.get('commit_number')} "
              f"target={str(rec.get('target_hash'))[:12]}")
        if not ok_post:
            fails += 1
            print("   ", b[:300])
        # The recovered root exports exactly the subtree section (f7 magic +
        # the bundle's blocks after the chain prefix).
        st, _h, ex = cli.export(pp["root"])
        blocks = split_slice_blocks(bundle, bytes.fromhex("d9d9f8"))
        chain_n = vb["chain_count"]
        subtree_raw = b"".join(blocks[chain_n:])
        expected_ex = cb.MAGIC + subtree_raw
        ok_ex = st == 200 and ex == expected_ex
        print(f"{'PASS' if ok_ex else 'FAIL'} recovered export {pp['root']} "
              f"faithful to subtree section st={st} "
              f"({len(ex)} vs {len(expected_ex)} bytes)")
        if not ok_ex:
            fails += 1
            print("   export head:", ex[:80].hex())
    # Rejected slice requests must leave no sample-bad-root state.
    st, _h, b = cli.req("GET", "/roots/sample-bad-root")
    if st != 404:
        fails += 1
        print(f"FAIL sample-bad-root should not exist after rejections: {st} {b[:200]}")
    else:
        print("PASS rejected slice packages left no sample-bad-root")
    return fails


def main():
    subprocess.run([sys.executable, os.path.join(SAMPLES, "make_samples.py")],
                   check=True)
    manifest = json.load(open(os.path.join(SAMPLES, "manifest.json"), encoding="utf-8"))
    srv = Server(port=8148, data_dir=tempfile.mkdtemp(prefix="bs-samples-"))
    srv.start()
    cli = Client(srv)
    fails = 0
    try:
        for case in manifest["malformed"]:
            path = os.path.join(SAMPLES, case["file"])
            data = open(path, "rb").read()
            p = case["upload_params"]
            st, _h, b = cli.req("POST", "/upload", body=data, raw_body=True,
                                 params=p,
                                 headers={"Content-Type": "application/octet-stream"},
                                 timeout=60)
            try:
                j = json.loads(b)
            except Exception:
                j = {}
            ok = (st == 400 and j.get("code") == case["expected_code"]
                  and j.get("offset") == case["expected_offset"])
            print(f"{'PASS' if ok else 'FAIL'} {case['file']:28s} "
                  f"status={st} code={j.get('code')} off={j.get('offset')} "
                  f"expect={case['expected_code']}@{case['expected_offset']}")
            if not ok:
                fails += 1
                print("   body:", b[:300])
        # Valid samples upload + export round-trip.
        for vs in manifest["valid_samples"]:
            if vs["file"] == "empty.stream":
                continue
            data = open(os.path.join(SAMPLES, vs["file"]), "rb").read()
            rid = "valid-" + vs["file"].replace(".", "-").replace("/", "-")
            st, _h, b = cli.upload(data, rid, "sampleRoot-" + rid[:20],
                                    max_block_bytes=1 << 20, max_depth=64)
            ok_up = st == 200
            root = json.loads(b).get("root") if ok_up else None
            st2, _h, ex = cli.export(root) if root else (0, {}, b"")
            ok_ex = st2 == 200 and ex == data
            print(f"{'PASS' if ok_up and ok_ex else 'FAIL'} valid {vs['file']} "
                  f"upload={st} export={st2} faithful={ok_ex}")
            if not (ok_up and ok_ex):
                fails += 1
                print("   upload body:", b[:300])
        fails += check_slice_pack(cli)
    finally:
        srv.stop()
    print(f"\nSAMPLE CHECK: {len(manifest['malformed'])} malformed + valid streams "
          f"+ slice pack, fails={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
