#!/usr/bin/env python3
"""Recover shell history from an atuin ``records.db`` using only the atuin ``key``.

The record store (``records.db``, table ``store``) holds every history entry as an
encrypted record. This tool decrypts them offline and writes a file in the
``~/.bash_history`` format (``HISTTIMEFORMAT`` style ``#<epoch>`` lines), which
``atuin import bash`` can read back.

Format notes (verified against atuin 18.26.0 source):

* key file: standard base64 of either the raw 32 bytes, a msgpack ``bin8`` of 32
  bytes, or a msgpack array of 32 ints.
* each record: PASETO ``v4.local`` token, encrypted with a random content
  encryption key (CEK). The CEK is wrapped with the master key using PASERK
  ``k4.local-wrap.pie`` and stored next to the token with a ``k4.lid`` key id.
  Older rows store both as TEXT (token string / JSON), newer rows as BLOB
  (raw token bytes / 96 byte wpk + 33 byte kid).
* implicit assertion: compact JSON ``{"id","idx","version","tag","host"}``.
* token payload: JSON ``{"data": <base64url-nopad>}``.
* history payload (msgpack): ``u8 type`` (0 = create, 1 = delete), then for
  create a ``bin`` holding ``u16 version`` + array of fields.

Only Python + pip packages (``pycryptodome``, ``msgpack``) are required.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sqlite3
import struct
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

try:
    import msgpack
    from Crypto.Cipher import ChaCha20
except ImportError as exc:  # pragma: no cover - environment guard
    sys.exit(
        f"missing dependency ({exc.name}); install with: pip install -r requirements.txt"
    )

__version__ = "1.1.0"

# Everything is read from / written to the directory holding this script, unless an
# absolute path is given. Relative paths are resolved against it too, so the result
# does not depend on the current working directory.
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_DB = "records.db"
DEFAULT_KEY = "key"
DEFAULT_OUTPUT = {"bash": ".bash_history", "jsonl": "history.jsonl"}


def in_script_dir(path: str | Path) -> Path:
    path = Path(path).expanduser()
    return path if path.is_absolute() else SCRIPT_DIR / path

TOKEN_PREFIX = "v4.local."
WPK_PREFIX = "k4.local-wrap.pie."
KID_PREFIX = "k4.lid."
WPK_LEN = 96
KID_LEN = 33


class RecoverError(Exception):
    pass


# --------------------------------------------------------------------------- helpers


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def blake2b(data: bytes, key: bytes = b"", size: int = 32) -> bytes:
    return hashlib.blake2b(data, key=key, digest_size=size).digest()


def xchacha20(data: bytes, key: bytes, nonce24: bytes) -> bytes:
    return ChaCha20.new(key=key, nonce=nonce24).decrypt(data)


def pae(*pieces: bytes) -> bytes:
    """PASETO pre-authentication encoding."""
    out = struct.pack("<Q", len(pieces))
    for p in pieces:
        out += struct.pack("<Q", len(p) & 0x7FFFFFFFFFFFFFFF) + p
    return out


# --------------------------------------------------------------------------- key


def load_key(path: Path) -> bytes:
    text = path.read_text().strip()
    if not text:
        raise RecoverError(f"key file {path} is empty")
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception as exc:
        raise RecoverError(f"key file {path} is not base64: {exc}") from exc
    if len(raw) == 32:
        return raw
    try:
        obj = msgpack.unpackb(raw)
    except Exception as exc:
        raise RecoverError(f"key file {path}: unknown encoding ({exc})") from exc
    if isinstance(obj, (bytes, bytearray)) and len(obj) == 32:
        return bytes(obj)
    if isinstance(obj, list) and len(obj) == 32 and all(isinstance(i, int) for i in obj):
        return bytes(obj)
    raise RecoverError(f"key file {path}: decoded key is not 32 bytes")


def key_id(key: bytes) -> str:
    """PASERK k4.lid for a local key."""
    paserk = ("k4.local." + b64url_encode(key)).encode()
    return KID_PREFIX + b64url_encode(blake2b(KID_PREFIX.encode() + paserk, size=33))


# --------------------------------------------------------------------------- crypto


def unwrap_pie(wpk: bytes, wrapping_key: bytes) -> bytes:
    """PASERK k4.local-wrap.pie unwrap (returns the 32 byte CEK)."""
    if len(wpk) != WPK_LEN:
        raise RecoverError("wrapped key has wrong length")
    t, n, c = wpk[:32], wpk[32:64], wpk[64:]
    ak = blake2b(b"\x81" + n, key=wrapping_key, size=32)
    t2 = blake2b(WPK_PREFIX.encode() + n + c, key=ak, size=32)
    if not hmac.compare_digest(t, t2):
        raise RecoverError("CEK authentication failed (wrong key?)")
    x = blake2b(b"\x80" + n, key=wrapping_key, size=56)
    return xchacha20(c, x[:32], x[32:])


def paseto_v4_local_decrypt(token: bytes, key: bytes, implicit: bytes) -> bytes:
    """Decrypt raw v4.local token bytes (nonce || ciphertext || tag), no footer."""
    if len(token) < 64:
        raise RecoverError("token too short")
    n, c, t = token[:32], token[32:-32], token[-32:]
    tmp = blake2b(b"paseto-encryption-key" + n, key=key, size=56)
    ek, n2 = tmp[:32], tmp[32:]
    ak = blake2b(b"paseto-auth-key-for-aead" + n, key=key, size=32)
    t2 = blake2b(pae(TOKEN_PREFIX.encode(), n, c, b"", implicit), key=ak, size=32)
    if not hmac.compare_digest(t, t2):
        raise RecoverError("token authentication failed")
    return xchacha20(c, ek, n2)


@dataclass
class RawRecord:
    id: str
    idx: int
    host: str
    tag: str
    timestamp: int
    version: str
    data: bytes | str
    cek: bytes | str


def split_encrypted(rec: RawRecord) -> tuple[bytes, bytes, str]:
    """Return (token_bytes, wrapped_cek, kid) for TEXT and BLOB storage forms."""
    if isinstance(rec.data, str):
        token = rec.data
        if not token.startswith(TOKEN_PREFIX):
            raise RecoverError("unexpected token prefix")
        body = token[len(TOKEN_PREFIX):]
        if "." in body:  # footer present (atuin never writes one, but be lenient)
            raise RecoverError("token has an unexpected footer")
        cek = json.loads(rec.cek if isinstance(rec.cek, str) else rec.cek.decode())
        if not cek["wpk"].startswith(WPK_PREFIX):
            raise RecoverError("unexpected wrapped key prefix")
        return b64url_decode(body), b64url_decode(cek["wpk"][len(WPK_PREFIX):]), cek["kid"]
    cek_b = bytes(rec.cek)
    if len(cek_b) != WPK_LEN + KID_LEN:
        raise RecoverError("blob cek has wrong length")
    return bytes(rec.data), cek_b[:WPK_LEN], KID_PREFIX + b64url_encode(cek_b[WPK_LEN:])


def decrypt_record(rec: RawRecord, key: bytes, kid: str) -> bytes:
    token, wpk, rec_kid = split_encrypted(rec)
    if rec_kid != kid:
        raise RecoverError(f"record encrypted with a different key ({rec_kid})")
    cek = unwrap_pie(wpk, key)
    implicit = json.dumps(
        {"id": rec.id, "idx": rec.idx, "version": rec.version, "tag": rec.tag, "host": rec.host},
        separators=(",", ":"),
    ).encode()
    payload = json.loads(paseto_v4_local_decrypt(token, cek, implicit))
    return b64url_decode(payload["data"])


# --------------------------------------------------------------------------- history


HISTORY_VERSIONS = {"v0": 0, "v1": 1, "v2": 2}


@dataclass
class History:
    id: str
    timestamp_ns: int
    duration: int
    exit: int
    command: str
    cwd: str
    session: str
    hostname: str
    deleted_at_ns: int | None = None
    author: str | None = None
    intent: str | None = None
    shell: str | None = None
    author_kind: int | None = None
    record_host: str = ""
    deleted: bool = field(default=False)


def norm_id(s: str) -> str:
    return s.replace("-", "").lower()


def decode_history(plain: bytes, version: str) -> tuple[str, History | str]:
    """Return ("create", History) or ("delete", history_id)."""
    up = msgpack.Unpacker(raw=False, strict_map_key=False)
    up.feed(plain)
    kind = up.unpack()
    if kind == 1:
        return "delete", norm_id(up.unpack())
    if kind != 0:
        raise RecoverError(f"unknown history record type {kind}")
    inner = up.unpack()  # bin
    iu = msgpack.Unpacker(raw=False, strict_map_key=False)
    iu.feed(inner)
    real_version = iu.unpack()
    expected = HISTORY_VERSIONS.get(version)
    if expected is None:
        raise RecoverError(f"unknown history version {version!r}")
    if real_version != expected:
        raise RecoverError(f"history version mismatch {real_version} != {expected}")
    f = iu.unpack()
    if not isinstance(f, list) or len(f) < 9:
        raise RecoverError("history field array too short")
    h = History(
        id=norm_id(f[0]),
        timestamp_ns=f[1],
        duration=f[2],
        exit=f[3],
        command=f[4],
        cwd=f[5],
        session=f[6],
        hostname=f[7],
        deleted_at_ns=f[8],
    )
    rest = f[9:]
    if expected >= 1 and rest:
        h.author = rest.pop(0)
    if expected == 1 and rest:
        h.intent = rest.pop(0)
    if expected == 2:
        for name in ("intent", "shell", "author_kind"):
            if rest:
                setattr(h, name, rest.pop(0))
    return "create", h


def iter_store(db: Path, tag: str = "history"):
    uri = f"file:{db}?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True)
    try:
        cur = con.execute(
            "select id, idx, host, tag, timestamp, version, data, cek from store "
            "where tag = ? order by host, idx",
            (tag,),
        )
        for row in cur:
            yield RawRecord(*row)
    finally:
        con.close()


@dataclass
class Stats:
    records: int = 0
    creates: int = 0
    deletes: int = 0
    failed: int = 0
    deleted_entries: int = 0
    written: int = 0
    multiline: int = 0
    skipped_empty: int = 0
    errors: dict = field(default_factory=dict)


def recover(db: Path, key: bytes, stats: Stats, strict: bool = False) -> list[History]:
    kid = key_id(key)
    entries: dict[str, History] = {}
    deleted_ids: set[str] = set()
    for rec in iter_store(db):
        stats.records += 1
        try:
            kind, obj = decode_history(decrypt_record(rec, key, kid), rec.version)
        except Exception as exc:  # keep going: recover as much as possible
            if strict:
                raise RecoverError(f"record {rec.id} (host {rec.host} idx {rec.idx}): {exc}") from exc
            stats.failed += 1
            msg = str(exc) or type(exc).__name__
            stats.errors[msg] = stats.errors.get(msg, 0) + 1
            continue
        if kind == "delete":
            stats.deletes += 1
            deleted_ids.add(obj)
        else:
            stats.creates += 1
            obj.record_host = rec.host
            entries[obj.id] = obj
    for h in entries.values():
        if h.id in deleted_ids or h.deleted_at_ns is not None:
            h.deleted = True
            stats.deleted_entries += 1
    return sorted(entries.values(), key=lambda h: (h.timestamp_ns, h.id))


# --------------------------------------------------------------------------- output


def write_bash(histories, out, stats: Stats, multiline: str, every_timestamp: bool = False) -> None:
    """Write ``#<epoch>`` + command lines.

    By default a timestamp line is only written when the second changes. atuin's bash
    importer gives each command without its own timestamp line +1ms, so commands within
    one second keep their order and atuin does not warn about "time reversal".
    """
    last_sec = None
    for h in histories:
        cmd = h.command
        if not cmd.strip():
            stats.skipped_empty += 1
            continue
        if "\n" in cmd:
            stats.multiline += 1
            if multiline == "skip":
                continue
            if multiline == "join":
                cmd = " ".join(line.strip() for line in cmd.splitlines() if line.strip())
            # "keep": write raw lines, exactly like bash with cmdhist+lithist
        sec = h.timestamp_ns // 1_000_000_000
        if every_timestamp or sec != last_sec:
            out.write(f"#{sec}\n")
            last_sec = sec
        out.write(f"{cmd}\n")
        stats.written += 1


def write_jsonl(histories, out, stats: Stats) -> None:
    for h in histories:
        out.write(json.dumps(asdict(h), ensure_ascii=False) + "\n")
        stats.written += 1


# --------------------------------------------------------------------------- cli


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="atuin_recover",
        description="Decrypt an atuin records.db with its key and export history "
        "as a bash_history file (importable via `atuin import bash`). "
        f"All relative paths are resolved against the script directory ({SCRIPT_DIR}).",
    )
    p.add_argument("-d", "--db", default=DEFAULT_DB,
                   help=f"records.db (default: {DEFAULT_DB} next to this script)")
    p.add_argument("-k", "--key", default=DEFAULT_KEY,
                   help=f"atuin key file (default: {DEFAULT_KEY} next to this script)")
    p.add_argument("-o", "--output", default=None,
                   help=f"output file (default: {DEFAULT_OUTPUT['bash']} or "
                   f"{DEFAULT_OUTPUT['jsonl']} next to this script; '-' for stdout)")
    p.add_argument(
        "-f", "--format", choices=("bash", "jsonl"), default="bash",
        help="bash = #epoch + command lines (default); jsonl = every decoded field",
    )
    p.add_argument("--include-deleted", action="store_true",
                   help="also export entries that were deleted in atuin")
    p.add_argument("--dedup", action="store_true",
                   help="drop consecutive duplicate commands (bash format only)")
    p.add_argument("--hostname", action="append", default=[],
                   help="only entries whose atuin hostname (host:user) contains this; repeatable")
    p.add_argument(
        "--multiline", choices=("keep", "join", "skip"), default="keep",
        help="multi-line commands: keep raw lines like bash does (default; atuin "
        "imports each line separately), join them with spaces, or skip them",
    )
    p.add_argument("--every-timestamp", action="store_true",
                   help="write a #epoch line before every command, exactly like bash "
                   "(atuin import then warns about time reversal for same-second commands)")
    p.add_argument("--force", action="store_true",
                   help="overwrite the output file if it already exists")
    p.add_argument("--strict", action="store_true", help="abort on the first undecryptable record")
    p.add_argument("-q", "--quiet", action="store_true", help="no summary on stderr")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    args.db = in_script_dir(args.db)
    args.key = in_script_dir(args.key)
    if args.output is None:
        args.output = DEFAULT_OUTPUT[args.format]
    if args.output != "-":
        args.output = str(in_script_dir(args.output))
    for path in (args.db, args.key):
        if not path.is_file():
            print(f"error: {path} does not exist", file=sys.stderr)
            return 2
    stats = Stats()
    try:
        key = load_key(args.key)
        histories = recover(args.db.resolve(), key, stats, strict=args.strict)
    except (RecoverError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if not args.include_deleted:
        histories = [h for h in histories if not h.deleted]
    if args.hostname:
        histories = [h for h in histories if any(s in h.hostname for s in args.hostname)]
    if args.dedup:
        deduped, prev = [], None
        for h in histories:
            if h.command != prev:
                deduped.append(h)
            prev = h.command
        histories = deduped

    if args.output != "-" and Path(args.output).exists() and not args.force:
        print(f"error: {args.output} already exists; use --force to overwrite", file=sys.stderr)
        return 2
    if args.output != "-":
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    out = sys.stdout if args.output == "-" else open(args.output, "w", encoding="utf-8", newline="\n")
    try:
        if args.format == "jsonl":
            write_jsonl(histories, out, stats)
        else:
            write_bash(histories, out, stats, args.multiline, args.every_timestamp)
    finally:
        if out is not sys.stdout:
            out.close()

    if not args.quiet:
        print(
            f"records: {stats.records}  creates: {stats.creates}  deletes: {stats.deletes}  "
            f"undecryptable: {stats.failed}\n"
            f"deleted entries: {stats.deleted_entries} "
            f"({'included' if args.include_deleted else 'excluded'})  "
            f"multi-line: {stats.multiline} ({args.multiline})  "
            f"empty skipped: {stats.skipped_empty}\n"
            f"written: {stats.written} -> {args.output}",
            file=sys.stderr,
        )
        for msg, count in stats.errors.items():
            print(f"  failure x{count}: {msg}", file=sys.stderr)
    if stats.records and stats.failed == stats.records:
        print("error: no record could be decrypted - is this the right key?", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
