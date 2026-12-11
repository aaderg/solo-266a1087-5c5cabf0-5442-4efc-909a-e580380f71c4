"""Slice export/import support for the CBOR block repository.

A *slice* is a recovery package for one subtree reached from a root tip by a
path through the CBOR graph, crossing block boundaries along Tag 42 refs.

Wire format (GET /slice output, accepted by POST /slice)::

    SLICE_MAGIC := d9 d9 f8            # CBOR tag 55800 prefix (d9d9f8)
    chain        := B0 B1 ... Bk       # root-tip block .. target-parent block,
                                       # in path-cross order (root first)
    subtree      := T-closure blocks   # child-first, deduplicated, self-contained

The path is a non-empty JSON array of hops.  A hop is one of:

* a ``str``  -> match a text map key;
* a ``bool`` -> match a boolean map key (``true``/``false`` CBOR simple);
* an ``int`` -> match an integer map key (unsigned or negative) when the
  current item is a map, or a non-negative array index when it is an array.

Whenever the selected value is a Tag 42 reference the walk crosses into the
referenced block.  The final hop *must* select a Tag 42 reference whose digest
is the root block of the exported subtree.

The navigator reads block files through bounded cursors (never builds a DOM
and never buffers a whole block), so memory stays constant regardless of
block size or forged length declarations.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Callable, Optional

from cborio import CborError, HASH_LEN, TAG_CHILD

SLICE_MAGIC = bytes.fromhex("d9d9f8")          # CBOR tag 55800 self-describe prefix
SLICE_FORMAT = "d9d9f8+cbor-slice-chain+subtree-child-first-dedup"
SLICE_TAG = 55800

MAX_PATH_HOPS = 4096

# Error codes specific to the slice protocol (encoding violations keep the
# codes emitted by cborio.BlockScanner).
CODE_BAD_PATH = "SLICE_BAD_PATH"
CODE_PATH_MISMATCH = "SLICE_PATH_MISMATCH"
CODE_ROOT_HASH_MISMATCH = "SLICE_ROOT_HASH_MISMATCH"
CODE_DUPLICATE_BLOCK = "DUPLICATE_BLOCK"
CODE_EXTRA_BLOCK = "SLICE_EXTRA_BLOCK"
CODE_ORDER = "SLICE_SUBTREE_ORDER"
CODE_DANGLING = "DANGLING_CHILD"


class SliceParamError(Exception):
    """A malformed ``path`` parameter (HTTP 400)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Path parameter parsing / validation
# ---------------------------------------------------------------------------

def parse_path_value(raw) -> list:
    """Normalize a ``path`` parameter (JSON array, or an already-parsed list
    from a JSON envelope) into a validated list of hops."""
    if isinstance(raw, list):
        arr = raw
    elif isinstance(raw, (bytes, bytearray)):
        try:
            arr = json.loads(bytes(raw).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SliceParamError(
                CODE_BAD_PATH, f"path must be a JSON array: {exc}") from exc
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            raise SliceParamError(CODE_BAD_PATH, "path must be a non-empty JSON array")
        try:
            arr = json.loads(s)
        except json.JSONDecodeError as exc:
            raise SliceParamError(
                CODE_BAD_PATH,
                f"path must be a JSON array (got {s[:60]!r}): {exc}") from exc
    else:
        raise SliceParamError(
            CODE_BAD_PATH,
            f"path must be a JSON array, got {type(raw).__name__}")
    return validate_path(arr)


def validate_path(arr) -> list:
    if not isinstance(arr, list):
        raise SliceParamError(CODE_BAD_PATH, "path must be a JSON array")
    if len(arr) == 0:
        raise SliceParamError(CODE_BAD_PATH, "path must be a non-empty JSON array")
    if len(arr) > MAX_PATH_HOPS:
        raise SliceParamError(
            CODE_BAD_PATH,
            f"path has {len(arr)} hops; maximum is {MAX_PATH_HOPS}")
    for i, hop in enumerate(arr):
        # bool is a subclass of int: check it first so true/false are accepted
        # only as boolean map keys, never as array indices.
        if isinstance(hop, bool):
            continue
        if isinstance(hop, str):
            continue
        if isinstance(hop, int):
            continue
        if hop is None:
            raise SliceParamError(
                CODE_BAD_PATH, f"path hop {i} is null; allowed hops are "
                                f"strings, integers and booleans")
        if isinstance(hop, float):
            raise SliceParamError(
                CODE_BAD_PATH,
                f"path hop {i} is a float ({hop!r}); only integer indices/keys "
                f"are allowed (floats are forbidden in the CBOR subset)")
        raise SliceParamError(
            CODE_BAD_PATH,
            f"path hop {i} has unsupported type {type(hop).__name__}; allowed "
            f"hops are strings, integers and booleans")
    return arr


def validate_root_hash(value) -> str:
    if not isinstance(value, str):
        raise SliceParamError(
            "BAD_ROOT_HASH",
            "root_hash must be a 64-character hexadecimal SHA-256 digest")
    s = value.strip().lower()
    if len(s) != 64 or any(c not in "0123456789abcdef" for c in s):
        raise SliceParamError(
            "BAD_ROOT_HASH",
            f"root_hash must be 64 hexadecimal SHA-256 characters, got "
            f"{value!r}")
    return s


# ---------------------------------------------------------------------------
# Bounded file cursor + minimal CBOR navigation (blocks are already validated
# as strict deterministic CBOR; these readers only locate values).
# ---------------------------------------------------------------------------

class FileCursor:
    __slots__ = ("path", "fh", "pos")

    def __init__(self, path: str):
        self.path = path
        self.fh = open(path, "rb")
        self.pos = 0

    def close(self) -> None:
        try:
            self.fh.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def read_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.fh.read(n - len(buf))
            if not chunk:
                raise CborError("TRUNCATED",
                                f"unexpected end of {self.path} while expecting "
                                f"{n - len(buf)} more byte(s)", self.pos)
            buf += chunk
            self.pos += len(chunk)
        return buf

    def u8(self) -> int:
        b = self.fh.read(1)
        if not b:
            raise CborError("TRUNCATED", f"unexpected end of {self.path}", self.pos)
        self.pos += 1
        return b[0]

    def seek(self, off: int) -> None:
        self.fh.seek(off)
        self.pos = off

    def skip(self, n: int) -> None:
        """Advance over ``n`` bytes without buffering them (bounded memory
        even for multi-megabyte string/byte values)."""
        if n > 0:
            self.fh.seek(n, os.SEEK_CUR)
            self.pos += n

    def tell(self) -> int:
        return self.pos


@dataclass
class ValueInfo:
    start: int                 # offset of the item's first head byte in its file
    end: int                   # offset just after the complete item
    major: int
    is_tag42: bool = False
    digest: Optional[bytes] = None
    tag_start: Optional[int] = None   # offset of the d8 2a tag head
    bstr_start: Optional[int] = None  # offset of the 0x40 bstr head


def _read_head(cur: FileCursor) -> tuple[int, int, int]:
    off = cur.tell()
    hb = cur.u8()
    major, ai = hb >> 5, hb & 0x1F
    if ai <= 23:
        return major, ai, ai
    if ai == 24:
        return major, ai, cur.u8()
    if ai == 25:
        return major, ai, int.from_bytes(cur.read_exact(2), "big")
    if ai == 26:
        return major, ai, int.from_bytes(cur.read_exact(4), "big")
    if ai == 27:
        return major, ai, int.from_bytes(cur.read_exact(8), "big")
    if ai == 31:
        raise CborError("INDEFINITE_LENGTH",
                        "indefinite-length encoding is forbidden", off)
    raise CborError("RESERVED_ADDITIONAL_INFO",
                    f"additional information value {ai} is reserved/forbidden", off)


def _skip_scalar_body(cur: FileCursor, major: int, ai: int, arg: int) -> None:
    if major in (0, 1):
        return
    if major in (2, 3):
        cur.skip(arg)
        return
    if major == 7:
        if ai == 24:
            cur.read_exact(1)
        elif ai == 25:
            cur.read_exact(2)
        elif ai == 26:
            cur.read_exact(4)
        elif ai == 27:
            cur.read_exact(8)
        elif ai == 31:
            raise CborError("UNEXPECTED_BREAK", "break code outside indefinite",
                            cur.tell())
        # ai 0..23 are inline simple values.
        return
    if major == 6:
        _skip_item(cur)
        return
    raise CborError("FORBIDDEN_MAJOR", f"unsupported CBOR major type {major}",
                    cur.tell())


def _skip_item(cur: FileCursor, depth: int = 0) -> None:
    if depth > 100000:
        raise CborError("NESTING_TOO_DEEP", "CBOR nesting too deep to navigate",
                        cur.tell())
    major, ai, arg = _read_head(cur)
    if major in (0, 1, 2, 3, 7):
        _skip_scalar_body(cur, major, ai, arg)
        return
    if major == 6:
        _skip_item(cur, depth + 1)
        return
    if major == 4:
        for _ in range(arg):
            _skip_item(cur, depth + 1)
        return
    if major == 5:
        for _ in range(arg):
            _parse_key(cur, depth + 1)
            _skip_item(cur, depth + 1)
        return
    raise CborError("FORBIDDEN_MAJOR", f"unsupported CBOR major type {major}",
                    cur.tell())


def _parse_key(cur: FileCursor, depth: int = 0):
    """Decode one map key into a comparable descriptor.

    Returns ``("int", value)`` / ``("str", text)`` / ``("bool", bool)`` /
    ``("null", None)`` / ``("other", None)`` for keys the path grammar cannot
    name (bytes, containers, tags, ...).
    """
    start = cur.tell()
    try:
        major, ai, arg = _read_head(cur)
        if major == 0:
            return ("int", arg)
        if major == 1:
            return ("int", -1 - arg)
        if major == 3:
            raw = cur.read_exact(arg)
            return ("str", raw.decode("utf-8"))
        if major == 7 and ai == 20:
            return ("bool", False)
        if major == 7 and ai == 21:
            return ("bool", True)
        if major == 7 and ai == 22:
            return ("null", None)
        # Complex / unsupported key: consume the whole item.
        if major in (2,):
            cur.skip(arg)
        elif major == 7:
            _skip_scalar_body(cur, major, ai, arg)
        elif major == 6:
            _skip_item(cur, depth + 1)
        elif major == 4:
            for _ in range(arg):
                _skip_item(cur, depth + 1)
        elif major == 5:
            for _ in range(arg):
                _parse_key(cur, depth + 1)
                _skip_item(cur, depth + 1)
        return ("other", None)
    except RecursionError:
        raise CborError("NESTING_TOO_DEEP", "CBOR nesting too deep to navigate",
                        start)


def inspect_item(cur: FileCursor, depth: int = 0) -> ValueInfo:
    """Parse exactly one complete item at ``cur`` and describe it.

    Container children are consumed (and discarded); the returned offsets let
    the caller re-seek to a selected child when another hop must follow.
    """
    if depth > 100000:
        raise CborError("NESTING_TOO_DEEP", "CBOR nesting too deep to navigate",
                        cur.tell())
    start = cur.tell()
    major, ai, arg = _read_head(cur)
    if major == 6 and arg == TAG_CHILD:
        tag_start = start
        wstart = cur.tell()
        wmajor, wai, warg = _read_head(cur)
        if wmajor != 2 or warg != HASH_LEN:
            raise CborError(
                "TAG42_BAD_CONTENT",
                f"tag 42 must wrap a {HASH_LEN}-byte digest, got major={wmajor} "
                f"length={warg if wmajor == 2 else '-'}", wstart)
        digest = cur.read_exact(HASH_LEN)
        return ValueInfo(start, cur.tell(), 6, is_tag42=True, digest=digest,
                        tag_start=tag_start, bstr_start=wstart)
    if major == 6:
        _skip_item(cur, depth + 1)
        return ValueInfo(start, cur.tell(), 6)
    if major == 4:
        for _ in range(arg):
            inspect_item(cur, depth + 1)
        return ValueInfo(start, cur.tell(), 4)
    if major == 5:
        for _ in range(arg):
            _parse_key(cur, depth + 1)
            inspect_item(cur, depth + 1)
        return ValueInfo(start, cur.tell(), 5)
    _skip_scalar_body(cur, major, ai, arg)
    return ValueInfo(start, cur.tell(), major)


def _hop_matches_key(key_descriptor, hop) -> bool:
    kind, value = key_descriptor
    if isinstance(hop, bool):
        return kind == "bool" and value == hop
    if isinstance(hop, str):
        return kind == "str" and value == hop
    if isinstance(hop, int):  # bool already handled above
        return kind == "int" and value == hop
    return False


def find_child(cur: FileCursor, hop) -> ValueInfo:
    """Locate one path hop inside the item at ``cur`` (cursor at item start).

    Returns the selected child's :class:`ValueInfo`.  Raises CborError with
    code SLICE_PATH_MISMATCH when the hop cannot be resolved.
    """
    start = cur.tell()
    major, _ai, arg = _read_head(cur)
    if major == 4:
        # Array: an integer (non-bool) non-negative index.
        if isinstance(hop, bool) or not isinstance(hop, int) or hop < 0:
            raise CborError(
                CODE_PATH_MISMATCH,
                f"array hop must be a non-negative integer index, got {hop!r}",
                start, extra={"hop": hop, "container": "array"})
        if hop >= arg:
            raise CborError(
                CODE_PATH_MISMATCH,
                f"array index {hop} out of range (array has {arg} element(s))",
                start, extra={"index": hop, "array_length": arg})
        for i in range(arg):
            info = inspect_item(cur)
            if i == hop:
                return info
        raise CborError(CODE_PATH_MISMATCH, "array index not found", start)
    if major == 5:
        for _ in range(arg):
            key = _parse_key(cur)
            value = inspect_item(cur)
            if _hop_matches_key(key, hop):
                return value
        raise CborError(
            CODE_PATH_MISMATCH,
            f"map key {hop!r} not found in deterministic map with {arg} "
            f"entries", start, extra={"key": hop, "map_length": arg})
    raise CborError(
        CODE_PATH_MISMATCH,
        f"path hop {hop!r} cannot be applied: current item is CBOR major type "
        f"{major} (not an array or map)", start, extra={"container_major": major})


# ---------------------------------------------------------------------------
# Route resolution over a block source (used by GET /slice against the store)
# ---------------------------------------------------------------------------

@dataclass
class Route:
    chain_shas: list[str]
    target_sha: str
    final_tag_local_offset: int
    final_bstr_local_offset: int
    hops: int

    def to_dict(self) -> dict:
        return {"chain": self.chain_shas, "target": self.target_sha,
                "final_tag_offset": self.final_tag_local_offset,
                "hops": self.hops}


def resolve_route(start_sha: str, path: list,
                  open_block: Callable[[str], Optional[str]]) -> Route:
    """Walk ``path`` starting at block ``start_sha``.

    ``open_block(sha)`` returns a readable file path for a stored block or
    ``None`` when the digest is unknown.  Chain blocks are recorded in cross
    order; the final hop must select a Tag 42 ref to an existing block.
    """
    chain = [start_sha]
    cur_sha = start_sha
    path_file = open_block(start_sha)
    if not path_file:
        raise CborError(CODE_PATH_MISMATCH,
                        f"root block {start_sha} is not present in the volume", 0,
                        extra={"block_sha": start_sha})
    cur = FileCursor(path_file)
    item_start = 0
    final_tag_off = 0
    final_bstr_off = 0
    try:
        last = len(path) - 1
        for j, hop in enumerate(path):
            cur.seek(item_start)
            info = find_child(cur, hop)
            if info.is_tag42:
                assert info.digest is not None
                child_hex = info.digest.hex()
                if j == last:
                    target_file = open_block(child_hex)
                    if not target_file:
                        raise CborError(
                            CODE_DANGLING,
                            f"final path hop targets child block {child_hex} "
                            f"which is not present in the volume",
                            (info.tag_start or info.start),
                            extra={"child_sha256": child_hex, "path_index": j,
                                   "block_sha": cur_sha,
                                   "tag_offset_local": info.tag_start})
                    final_tag_off = info.tag_start if info.tag_start is not None \
                        else info.start
                    final_bstr_off = info.bstr_start if info.bstr_start is not None \
                        else info.start
                    return Route(chain, child_hex, final_tag_off,
                                final_bstr_off, len(path))
                nxt = open_block(child_hex)
                if not nxt:
                    raise CborError(
                        CODE_DANGLING,
                        f"path hop {j} crosses Tag 42 to child block {child_hex} "
                        f"which is not present in the volume",
                        (info.tag_start or info.start),
                        extra={"child_sha256": child_hex, "path_index": j,
                               "block_sha": cur_sha,
                               "tag_offset_local": info.tag_start})
                cur.close()
                cur = FileCursor(nxt)
                cur_sha = child_hex
                chain.append(cur_sha)
                item_start = 0
            else:
                if j == last:
                    raise CborError(
                        CODE_PATH_MISMATCH,
                        "the final path hop must select a Tag 42 child block "
                        "reference (the selected value is a plain CBOR item)",
                        info.start,
                        extra={"path_index": j, "block_sha": cur_sha,
                               "container_major": info.major})
                item_start = info.start
        # Unreachable: validate_path guarantees a non-empty path.
        raise CborError(CODE_BAD_PATH, "empty path", 0)
    finally:
        cur.close()


# ---------------------------------------------------------------------------
# POST bundle validation (self-contained d9d9f8 stream)
# ---------------------------------------------------------------------------

@dataclass
class SliceBlock:
    sha: str
    path: str
    size: int
    start_offset: int
    refs: list  # [(digest bytes, absolute tag offset, absolute bstr offset), ...]


@dataclass
class BundlePlan:
    chain_indices: list[int]
    chain_shas: list[str]
    target_sha: str
    sub_indices: list[int]
    sub_shas: list[str]
    final_tag_abs_offset: int


def _slice_error(code: str, message: str, abs_offset: int, *,
                 extra: Optional[dict] = None) -> CborError:
    return CborError(code, message, max(0, int(abs_offset)), extra=extra or {})


def validate_slice_bundle(blocks: list[SliceBlock], root_hash: str,
                         path: list) -> BundlePlan:
    """Validate a scanned d9d9f8 slice body against ``root_hash`` and ``path``.

    The body layout must be exactly::

        B0 ... B(L-1)   ancestor chain in path-cross order, B0.sha == root_hash
        BL ... BN-1     target subtree closure, child-first, deduped, no extras

    All offsets raised are 0-based absolute offsets into the request body.
    """
    # Accept both the module's SliceBlock and storage.ParsedBlock (which names
    # the staging file ``part_path``).
    normalized: list[SliceBlock] = []
    for b in blocks:
        file_path = getattr(b, "path", None) or getattr(b, "part_path", None)
        normalized.append(SliceBlock(
            sha=b.sha, path=file_path, size=int(b.size),
            start_offset=int(getattr(b, "start_offset", 0) or 0),
            refs=list(b.refs)))
    blocks = normalized

    if not blocks:
        raise _slice_error("NO_BLOCKS",
                           "slice stream has the d9d9f8 magic but no CBOR blocks",
                           len(SLICE_MAGIC))

    # 1) No duplicate block bytes anywhere in the package.
    first_seen: dict[str, int] = {}
    for i, b in enumerate(blocks):
        if b.sha in first_seen:
            raise _slice_error(
                CODE_DUPLICATE_BLOCK,
                f"block {b.sha} appears more than once in the slice package "
                f"(first at block #{first_seen[b.sha]}, again at block #{i})",
                b.start_offset,
                extra={"sha256": b.sha, "block_index": i,
                       "first_block_index": first_seen[b.sha]})
        first_seen[b.sha] = i

    # 2) The first chain block is the declared origin root digest.
    if blocks[0].sha != root_hash:
        raise _slice_error(
            CODE_ROOT_HASH_MISMATCH,
            f"first block sha256 {blocks[0].sha} does not match root_hash "
            f"{root_hash}",
            blocks[0].start_offset,
            extra={"root_hash": root_hash, "first_block_sha256": blocks[0].sha,
                   "block_index": 0})

    by_sha = {b.sha: b for b in blocks}

    # 3) Walk the path over the chain prefix, enforcing strict stream adjacency
    #    for every intermediate Tag-42 cross.
    current_index = 0
    chain_indices = [0]
    cur = FileCursor(blocks[0].path)
    item_start = 0
    target_sha: Optional[str] = None
    final_tag_abs = blocks[0].start_offset
    try:
        last = len(path) - 1
        for j, hop in enumerate(path):
            b = blocks[current_index]
            cur.seek(item_start)
            try:
                info = find_child(cur, hop)
            except CborError as exc:
                # Navigator offsets are local to the staged block file; re-base
                # them onto the 0-based absolute offset inside the request body.
                abs_off = b.start_offset + exc.offset
                raise _slice_error(exc.code, exc.message, abs_off,
                                   extra={**exc.extra, "path_index": j,
                                          "block_sha": b.sha}) from exc
            if info.is_tag42:
                assert info.digest is not None
                child_hex = info.digest.hex()
                tag_abs = b.start_offset + (info.tag_start if info.tag_start is not None
                                            else info.start)
                if j == last:
                    if child_hex not in by_sha:
                        raise _slice_error(
                            CODE_DANGLING,
                            f"final path hop references target block {child_hex} "
                            f"which is absent from the slice package",
                            tag_abs,
                            extra={"child_sha256": child_hex, "path_index": j,
                                   "block_sha": b.sha})
                    target_sha = child_hex
                    final_tag_abs = tag_abs
                    break
                # Intermediate cross: the crossed block must be the very next
                # block in the chain prefix of the stream.
                nxt_index = current_index + 1
                if nxt_index >= len(blocks):
                    raise _slice_error(
                        CODE_PATH_MISMATCH,
                        f"path hop {j} crosses Tag 42 to {child_hex} but the "
                        f"slice stream has no following chain block",
                        tag_abs, extra={"path_index": j,
                                        "expected_next_sha": child_hex})
                nxt = blocks[nxt_index]
                if nxt.sha != child_hex:
                    raise _slice_error(
                        CODE_PATH_MISMATCH,
                        f"path hop {j} crosses to block {child_hex} but the next "
                        f"chain block in the package is {nxt.sha}; the ancestor "
                        f"chain is not continuous with the path",
                        tag_abs,
                        extra={"path_index": j, "expected_sha": child_hex,
                               "actual_sha": nxt.sha,
                               "next_block_index": nxt_index})
                current_index = nxt_index
                chain_indices.append(current_index)
                cur.close()
                cur = FileCursor(nxt.path)
                item_start = 0
            else:
                if j == last:
                    raise _slice_error(
                        CODE_PATH_MISMATCH,
                        "the final path hop must select a Tag 42 child block "
                        "reference; the selected value is a plain CBOR item",
                        b.start_offset + info.start,
                        extra={"path_index": j, "block_sha": b.sha})
                item_start = info.start
    finally:
        cur.close()

    assert target_sha is not None
    chain_len = len(chain_indices)
    sub_indices = list(range(chain_len, len(blocks)))
    if not sub_indices:
        raise _slice_error(
            CODE_PATH_MISMATCH,
            "slice package contains only the ancestor chain; the target "
            "subtree blocks are missing", final_tag_abs,
            extra={"target_sha": target_sha})

    sub = [blocks[i] for i in sub_indices]
    sub_shas = [b.sha for b in sub]
    sub_set = set(sub_shas)

    # 4) Subtree closure: every Tag-42 ref inside a subtree block must name a
    #    block in the subtree section (chain blocks may reference excluded side
    #    branches and are deliberately not checked / not stored).
    adjacency: dict[str, set[str]] = {s: set() for s in sub_shas}
    for b in sub:
        for digest, tag_abs, bstr_abs in b.refs:
            child_hex = digest.hex()
            if child_hex not in sub_set:
                raise _slice_error(
                    CODE_DANGLING,
                    f"subtree block {b.sha} references child {child_hex} which "
                    f"is not contained in the self-contained subtree section",
                    tag_abs,
                    extra={"block_sha": b.sha, "child_sha256": child_hex,
                           "tag_offset": tag_abs, "bstr_offset": bstr_abs})
            adjacency[b.sha].add(child_hex)

    # 5) No extra blocks: every subtree block must be reachable from the target.
    closure: set[str] = set()
    stack = [target_sha]
    while stack:
        s = stack.pop()
        if s in closure:
            continue
        closure.add(s)
        stack.extend(adjacency.get(s, ()))
    for sub_pos, b in enumerate(sub):
        if b.sha not in closure:
            raise _slice_error(
                CODE_EXTRA_BLOCK,
                f"subtree block {b.sha} is not reachable from the target block "
                f"{target_sha}; the package contains a leftover/extra block",
                b.start_offset,
                extra={"block_sha": b.sha, "target_sha": target_sha,
                       "block_index": sub_indices[sub_pos]})

    # 6) Child-first ordering: every referenced child must occur earlier in the
    #    subtree section than its parent.
    earlier: set[str] = set()
    for b in sub:
        for digest, tag_abs, _bstr_abs in b.refs:
            child_hex = digest.hex()
            if child_hex in sub_set and child_hex not in earlier:
                raise _slice_error(
                    CODE_ORDER,
                    f"subtree block {b.sha} references child {child_hex} that "
                    f"appears later in the package; subtree must be emitted "
                    f"child-first",
                    tag_abs,
                    extra={"block_sha": b.sha, "child_sha256": child_hex,
                           "tag_offset": tag_abs})
        earlier.add(b.sha)

    if sub[-1].sha != target_sha:
        raise _slice_error(
            CODE_ORDER,
            f"the last subtree block must be the target root {target_sha} "
            f"(child-first order); found {sub[-1].sha}",
            sub[-1].start_offset,
            extra={"target_sha": target_sha, "last_sha": sub[-1].sha})

    return BundlePlan(chain_indices=chain_indices,
                      chain_shas=[blocks[i].sha for i in chain_indices],
                      target_sha=target_sha,
                      sub_indices=sub_indices,
                      sub_shas=sub_shas,
                      final_tag_abs_offset=final_tag_abs)
