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

No third-party packages are required: the standard library is enough (Python 3.7+).
If ``pycryptodome`` happens to be installed it is used to speed up decryption.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import struct
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path

try:  # optional accelerator; everything works without it
    from Crypto.Cipher import ChaCha20 as _FastChaCha20
except Exception:  # ImportError, or a broken/foreign "Crypto" package
    _FastChaCha20 = None

__version__ = "2.0.0"

# Output goes to <folder of this script>/backup/ by default (created when missing).
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT_DIR = SCRIPT_DIR / "backup"
OUTPUT_EXT = {"bash": ".txt", "jsonl": ".jsonl"}


# --------------------------------------------------------------------------- atuin paths
#
# Mirrors atuin 18.26 (crates/atuin-common/src/dirs.rs + atuin-client settings). The
# logic is identical on Windows, Linux and macOS; only "home" differs (%USERPROFILE% on
# Windows, $HOME elsewhere), which Path.home() already handles.


def _env_path(name: str) -> Path | None:
    value = os.environ.get(name, "").strip()
    return Path(os.path.expandvars(value)).expanduser() if value else None


def _expand(value: str, base: Path) -> Path:
    p = Path(os.path.expandvars(value)).expanduser()
    return p if p.is_absolute() else base / p


def _xdg(name: str, default: Path) -> Path:
    value = _env_path(name)
    return value if value is not None and value.is_absolute() else default


def atuin_home() -> tuple[Path, bool]:
    """($ATUIN_HOME or ~/.atuin, whether ATUIN_HOME was set)."""
    env = _env_path("ATUIN_HOME")
    if env is not None and env.is_absolute():
        return env, True
    return Path.home() / ".atuin", False


def legacy_data_dirs() -> list[Path]:
    home = Path.home()
    dirs = [_xdg("XDG_DATA_HOME", home / ".local" / "share") / "atuin",
            home / ".local" / "share" / "atuin"]
    return list(dict.fromkeys(dirs))


def atuin_config_file() -> Path | None:
    cfg = _env_path("ATUIN_CONFIG_DIR")
    if cfg is not None:
        return (cfg if cfg.is_absolute() else Path.cwd() / cfg) / "config.toml"
    home, is_set = atuin_home()
    candidates = [home / "config.toml"]
    if not is_set:
        legacy = _xdg("XDG_CONFIG_HOME", Path.home() / ".config") / "atuin" / "config.toml"
        candidates += [legacy, Path.home() / ".config" / "atuin" / "config.toml"]
    for c in candidates:
        if c.is_file():
            return c
    return None


def _read_top_level_toml(path: Path) -> dict:
    """Top-level string settings of config.toml (tomllib on 3.11+, tiny parser before)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        import tomllib  # Python 3.11+
        data = tomllib.loads(text)
        return {k: v for k, v in data.items() if isinstance(v, str)}
    except ImportError:
        pass
    except Exception:
        return {}  # unparsable config: atuin would fail too; fall back to defaults
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            break
        m = re.match(r'^([A-Za-z_]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|\'([^\']*)\')\s*(#.*)?$', line)
        if m:
            out[m.group(1)] = m.group(3) if m.group(3) is not None else \
                m.group(2).encode().decode("unicode_escape")
    return out


def default_atuin_paths() -> dict:
    """Locate the live atuin records.db and key, returning paths plus how they were found."""
    config_file = atuin_config_file()
    config = _read_top_level_toml(config_file) if config_file else {}
    base = config_file.parent if config_file else Path.cwd()

    def setting(name: str) -> tuple[Path, str] | None:
        env = os.environ.get("ATUIN_" + name.upper(), "").strip()
        if env:
            return _expand(env, Path.cwd()), f"$ATUIN_{name.upper()}"
        if config.get(name):
            return _expand(config[name], base), f"{name} in {config_file}"
        return None

    data = setting("data_dir")
    if data is None:
        home, is_set = atuin_home()
        data_dir = home / "data"
        how = "$ATUIN_HOME/data" if is_set else "~/.atuin/data"
        if not is_set and not data_dir.exists():
            for legacy in legacy_data_dirs():
                if legacy.exists():
                    data_dir, how = legacy, "legacy data dir"
                    break
        data = (data_dir, how)

    records = setting("record_store_path") or (data[0] / "records.db", data[1])
    key = setting("key_path") or (data[0] / "key", data[1])
    return {"records": records, "key": key, "config": config_file}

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


# ---- pure-Python XChaCha20 (libsodium crypto_stream_xchacha20_xor, counter starts at 0)

_SIGMA = struct.unpack("<4I", b"expand 32-byte k")
_M32 = 0xFFFFFFFF


def _chacha_rounds(x: list) -> None:
    """20 ChaCha rounds in place on a list of 16 uint32."""
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            x[a] = (x[a] + x[b]) & _M32; t = x[d] ^ x[a]; x[d] = ((t << 16) | (t >> 16)) & _M32
            x[c] = (x[c] + x[d]) & _M32; t = x[b] ^ x[c]; x[b] = ((t << 12) | (t >> 20)) & _M32
            x[a] = (x[a] + x[b]) & _M32; t = x[d] ^ x[a]; x[d] = ((t << 8) | (t >> 24)) & _M32
            x[c] = (x[c] + x[d]) & _M32; t = x[b] ^ x[c]; x[b] = ((t << 7) | (t >> 25)) & _M32


def _hchacha20(key: bytes, nonce16: bytes) -> bytes:
    x = list(_SIGMA) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    _chacha_rounds(x)
    return struct.pack("<8I", *(x[0:4] + x[12:16]))


def _chacha20_xor(data: bytes, key: bytes, nonce12: bytes, counter: int = 0) -> bytes:
    base = list(_SIGMA) + list(struct.unpack("<8I", key)) + [0] + list(struct.unpack("<3I", nonce12))
    out = bytearray()
    for off in range(0, len(data), 64):
        state = base[:]
        state[12] = (counter + off // 64) & _M32
        x = state[:]
        _chacha_rounds(x)
        ks = struct.pack("<16I", *((x[i] + state[i]) & _M32 for i in range(16)))
        chunk = data[off:off + 64]
        out += bytes(c ^ k for c, k in zip(chunk, ks))
    return bytes(out)


def xchacha20(data: bytes, key: bytes, nonce24: bytes) -> bytes:
    if _FastChaCha20 is not None:
        return _FastChaCha20.new(key=key, nonce=nonce24).decrypt(data)
    return _chacha20_xor(data, _hchacha20(key, nonce24[:16]), b"\0\0\0\0" + nonce24[16:])


# ---- minimal msgpack decoder (only what atuin writes, plus maps/floats for safety)


class _MsgpackReader:
    def __init__(self, data: bytes):
        self.data = bytes(data)
        self.pos = 0

    def _take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise RecoverError("truncated msgpack data")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def _num(self, fmt: str):
        return struct.unpack(fmt, self._take(struct.calcsize(fmt)))[0]

    def unpack(self):
        m = self._take(1)[0]
        if m <= 0x7F:
            return m
        if m >= 0xE0:
            return m - 0x100
        if 0xA0 <= m <= 0xBF:
            return self._str(m & 0x1F)
        if 0x90 <= m <= 0x9F:
            return [self.unpack() for _ in range(m & 0x0F)]
        if 0x80 <= m <= 0x8F:
            return self._map(m & 0x0F)
        simple = {0xC0: None, 0xC2: False, 0xC3: True}
        if m in simple:
            return simple[m]
        fixed = {0xCC: ">B", 0xCD: ">H", 0xCE: ">I", 0xCF: ">Q",
                 0xD0: ">b", 0xD1: ">h", 0xD2: ">i", 0xD3: ">q", 0xCA: ">f", 0xCB: ">d"}
        if m in fixed:
            return self._num(fixed[m])
        lens = {0xD9: ">B", 0xDA: ">H", 0xDB: ">I"}
        if m in lens:
            return self._str(self._num(lens[m]))
        lens = {0xC4: ">B", 0xC5: ">H", 0xC6: ">I"}
        if m in lens:
            return self._take(self._num(lens[m]))
        if m in (0xDC, 0xDD):
            return [self.unpack() for _ in range(self._num(">H" if m == 0xDC else ">I"))]
        if m in (0xDE, 0xDF):
            return self._map(self._num(">H" if m == 0xDE else ">I"))
        raise RecoverError(f"unsupported msgpack marker 0x{m:02x}")

    def _str(self, n: int) -> str:
        return self._take(n).decode("utf-8", errors="surrogateescape")

    def _map(self, n: int) -> dict:
        out = {}
        for _ in range(n):  # explicit order: key before value (dict-comp order differs on 3.7)
            k = self.unpack()
            out[k] = self.unpack()
        return out


def msgpack_unpackb(data: bytes):
    return _MsgpackReader(data).unpack()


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
        obj = msgpack_unpackb(raw)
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
    up = _MsgpackReader(plain)
    kind = up.unpack()
    if kind == 1:
        return "delete", norm_id(up.unpack())
    if kind != 0:
        raise RecoverError(f"unknown history record type {kind}")
    inner = up.unpack()  # bin
    if not isinstance(inner, bytes):
        raise RecoverError("history create record without bin payload")
    iu = _MsgpackReader(inner)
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


def open_readonly(db: Path) -> sqlite3.Connection:
    """Open records.db strictly read-only; never writes to the file or its WAL.

    mode=ro still reads a live database's WAL, so the newest history is included even
    while atuin is running. If that is impossible (e.g. no permission to create the
    -shm file), fall back to immutable=1, which reads only the main file.
    """
    uri = db.resolve().as_uri()  # file:///C:/... on Windows, percent-encoded spaces
    try:
        con = sqlite3.connect(uri + "?mode=ro", uri=True)
        con.execute("select count(*) from store").fetchone()
        return con
    except sqlite3.Error:
        con = sqlite3.connect(uri + "?mode=ro&immutable=1", uri=True)
        con.execute("select count(*) from store").fetchone()
        return con


def iter_store(db: Path, tag: str = "history"):
    con = open_readonly(db)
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
        description="Decrypt atuin's records.db with its key and export the history as a "
        "bash_history file that `atuin import bash` reads back. By default it reads the "
        "records.db and key of the atuin installed for this user (read-only) and writes "
        "backup/bashrc-history-<datetime>.txt next to this script.",
    )
    p.add_argument("-r", "--records", type=Path, default=None,
                   help="records.db to read (default: the live atuin records.db)")
    p.add_argument("-k", "--key", type=Path, default=None,
                   help="atuin key file (default: the live atuin key)")
    p.add_argument("-o", "--output-dir", type=Path, default=None,
                   help=f"directory for the backup file, created if missing "
                   f"(default: {DEFAULT_OUTPUT_DIR})")
    p.add_argument("--output-file", type=Path, default=None,
                   help="exact output file path instead of <output-dir>/bashrc-history-<datetime>")
    p.add_argument("--show-paths", action="store_true",
                   help="print where the atuin records.db and key were found, then exit")
    p.add_argument(
        "-f", "--format", choices=("bash", "jsonl"), default="bash",
        help="bash = #epoch + command lines, .txt (default); jsonl = every decoded field",
    )
    p.add_argument("--include-deleted", action="store_true",
                   help="also export entries that were deleted in atuin")
    p.add_argument("--dedup", action="store_true",
                   help="drop consecutive duplicate commands")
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
    for stream in (sys.stdout, sys.stderr):  # Windows consoles/pipes may not be UTF-8
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    found = default_atuin_paths() if (args.records is None or args.key is None
                                      or args.show_paths) else None
    if args.show_paths:
        print(f"config.toml: {found['config'] or '(none)'}")
        for name in ("records", "key"):
            path, how = found[name]
            print(f"{name:8}: {path}  [{how}{'' if path.is_file() else ', MISSING'}]")
        print(f"output  : {args.output_dir or DEFAULT_OUTPUT_DIR}")
        return 0

    records = args.records.expanduser() if args.records else found["records"][0]
    key_path = args.key.expanduser() if args.key else found["key"][0]
    for label, path, flag in (("records.db", records, "--records/-r"), ("key", key_path, "--key/-k")):
        if not path.is_file():
            print(f"error: {label} not found: {path}\n       pass its location with {flag}",
                  file=sys.stderr)
            return 2

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")  # no ':' so it is valid on Windows
    if args.output_file:
        output = args.output_file.expanduser()
    else:
        out_dir = (args.output_dir.expanduser() if args.output_dir else DEFAULT_OUTPUT_DIR)
        output = out_dir / f"bashrc-history-{stamp}{OUTPUT_EXT[args.format]}"
    if output.exists() and not args.force:
        print(f"error: {output} already exists; use --force to overwrite", file=sys.stderr)
        return 2

    stats = Stats()
    try:
        key = load_key(key_path)
        histories = recover(records, key, stats, strict=args.strict)
    except (RecoverError, sqlite3.Error, OSError) as exc:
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

    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        tmp = output.with_name(output.name + ".partial")
        with open(tmp, "w", encoding="utf-8", newline="\n") as out:
            if args.format == "jsonl":
                write_jsonl(histories, out, stats)
            else:
                write_bash(histories, out, stats, args.multiline, args.every_timestamp)
        os.replace(tmp, output)  # only a complete file ever appears under the final name
    except OSError as exc:
        print(f"error: cannot write {output}: {exc}", file=sys.stderr)
        return 1

    if not args.quiet:
        print(
            f"records.db: {records}\nkey:        {key_path}\n"
            f"records: {stats.records}  creates: {stats.creates}  deletes: {stats.deletes}  "
            f"undecryptable: {stats.failed}\n"
            f"deleted entries: {stats.deleted_entries} "
            f"({'included' if args.include_deleted else 'excluded'})  "
            f"multi-line: {stats.multiline} ({args.multiline})  "
            f"empty skipped: {stats.skipped_empty}\n"
            f"written: {stats.written} -> {output}",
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
