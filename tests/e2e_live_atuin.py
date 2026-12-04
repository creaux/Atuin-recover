#!/usr/bin/env python3
"""End-to-end test against a REAL atuin binary, on Windows, Linux or macOS.

It creates history with atuin in its default location, then checks that
atuin_recover.py, run with no arguments, finds atuin's records.db and key by itself,
writes backup/bashrc-history-<datetime>.txt next to the script, and that atuin imports
that file back.

SAFETY: this writes into the atuin data directory of the current user, so it only runs
in a throw-away environment (Docker container, CI runner). It requires
ATUIN_RECOVER_E2E=1 and refuses to run if any atuin data directory already exists.
"""

from __future__ import annotations

import glob
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "atuin_recover.py"
HOME = Path.home()
CONFIG = (
    'auto_sync = false\nupdate_check = false\n'
    '[sync]\nrecords = true\n[daemon]\nenabled = false\n'
)
COMMANDS = [
    (0, "echo hello"),
    (1, "dir C:\\nonexistent && ls /nonexistent"),
    (0, "git commit -m 'quotes \"and\" ünïcödé 🚀'"),
    (0, "for i in 1 2 3; do\n  echo $i\ndone"),
    (0, "secret-to-delete --token xyz"),
    (0, "echo last"),
]


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", flush=True)
    sys.exit(1)


def ok(msg: str) -> None:
    print(f"PASS: {msg}", flush=True)


def run(cmd, env=None, check=True, cwd=None) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if check and p.returncode != 0:
        fail(f"{cmd!r} exited {p.returncode}\nstdout: {p.stdout}\nstderr: {p.stderr}")
    return p


def atuin_cmds(env) -> list[str]:
    out = run(["atuin", "history", "list", "--cmd-only", "--print0"], env=env).stdout
    return [c for c in out.split("\0") if c.strip()]


def main() -> None:
    if os.environ.get("ATUIN_RECOVER_E2E") != "1":
        sys.exit("refusing to run: set ATUIN_RECOVER_E2E=1 (only in a disposable container/CI)")
    for d in (HOME / ".atuin" / "data", HOME / ".local" / "share" / "atuin"):
        if d.exists():
            sys.exit(f"refusing to run: {d} exists (this looks like a real atuin install)")
    if shutil.which("atuin") is None:
        sys.exit("atuin binary not on PATH")
    print(run(["atuin", "--version"]).stdout.strip(), "|", sys.platform, "| python", sys.version.split()[0])

    env = {k: v for k, v in os.environ.items() if not k.startswith(("ATUIN_HOME", "ATUIN_CONFIG_DIR", "XDG_"))}
    (HOME / ".atuin").mkdir(exist_ok=True)
    (HOME / ".atuin" / "config.toml").write_text(CONFIG, encoding="utf-8")
    env["ATUIN_SESSION"] = run(["atuin", "uuid"], env=env).stdout.strip()

    # ------------------------------------------------------------ create history
    for exit_code, cmd in COMMANDS:
        hid = run(["atuin", "history", "start", "--", cmd], env=env).stdout.strip()
        run(["atuin", "history", "end", "--exit", str(exit_code), "--duration", "1000000", hid], env=env)
    time.sleep(1)
    run(["atuin", "search", "--delete", "secret-to-delete"], env=env, check=False)
    expected = atuin_cmds(env)  # ground truth: what atuin itself shows
    if not any("ünïcödé" in c for c in expected):
        fail(f"atuin did not record the test history: {expected!r}")
    info = run(["atuin", "info"], env=env).stdout
    key_path = next(l.split(":", 1)[1].strip() for l in info.splitlines() if l.startswith("key path:"))
    data_dir = Path(key_path).parent
    print(f"atuin data dir: {data_dir}")

    # ------------------------------------------------------------ defaults
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        proj, elsewhere = tmp / "tool", tmp / "cwd"
        proj.mkdir(); elsewhere.mkdir()
        shutil.copy(SCRIPT, proj / "atuin_recover.py")
        tool = [sys.executable, str(proj / "atuin_recover.py")]

        shown = run(tool + ["--show-paths"], env=env, cwd=elsewhere).stdout
        print(shown.rstrip())
        if str(data_dir / "records.db") not in shown or str(data_dir / "key") not in shown:
            fail("--show-paths does not match the paths atuin itself uses")
        ok("detected atuin's own records.db and key location")

        before = (data_dir / "records.db").stat().st_mtime_ns, (data_dir / "key").read_bytes()
        run(tool, env=env, cwd=elsewhere)
        run(tool + ["-f", "jsonl", "--include-deleted"], env=env, cwd=elsewhere)
        after = (data_dir / "records.db").stat().st_mtime_ns, (data_dir / "key").read_bytes()
        if before != after:
            fail("live records.db or key changed")
        ok("live records.db and key untouched")

        if any(elsewhere.iterdir()):
            fail(f"files written into the cwd: {list(elsewhere.iterdir())}")
        txts = glob.glob(str(proj / "backup" / "bashrc-history-*.txt"))
        jsonls = glob.glob(str(proj / "backup" / "bashrc-history-*.jsonl"))
        if len(txts) != 1 or len(jsonls) != 1:
            fail(f"expected backup/bashrc-history-<datetime>.txt next to the script, got {txts} {jsonls}")
        ok(f"default output created: backup/{Path(txts[0]).name}")

        rows = [json.loads(l) for l in open(jsonls[0], encoding="utf-8")]
        deleted = [r["command"] for r in rows if r["deleted"]]
        live = [r["command"] for r in rows if not r["deleted"]]
        if Counter(live) != Counter(expected):
            fail(f"recovered {live!r}\n   atuin has {expected!r}")
        ok(f"recovered exactly what atuin shows ({len(live)} entries, {len(deleted)} deleted)")
        text = Path(txts[0]).read_text(encoding="utf-8")
        if "secret-to-delete" in text and "secret-to-delete" not in expected:
            fail("deleted entry exported")

        # ------------------------------------------------------------ overrides
        snap = tmp / "copy"
        snap.mkdir()
        src = sqlite3.connect((data_dir / "records.db").resolve().as_uri() + "?mode=ro", uri=True)
        dst = sqlite3.connect(snap / "records.db")
        src.backup(dst); src.close(); dst.close()
        shutil.copy(data_dir / "key", snap / "key")
        run(tool + ["-r", str(snap / "records.db"), "--key", str(snap / "key"),
                    "-o", "out", "--multiline", "join", "-q"], env=env, cwd=elsewhere)
        joined = glob.glob(str(elsewhere / "out" / "bashrc-history-*.txt"))
        if len(joined) != 1:
            fail("-r/--key/-o did not write into the given output dir")
        ok("--records/-r, --key/-k, --output-dir/-o overrides work")
        if run(tool + ["--output-file", joined[0]], env=env, check=False).returncode == 0:
            fail("existing output overwritten without --force")
        ok("no silent overwrite")

        # ------------------------------------------------------------ import back (fresh ATUIN_HOME)
        fresh = tmp / "fresh-atuin-home"
        fresh.mkdir()
        (fresh / "config.toml").write_text(CONFIG, encoding="utf-8")
        env2 = dict(env, ATUIN_HOME=str(fresh), HISTFILE=joined[0])
        imp = run(["atuin", "import", "bash"], env=env2)
        if "time reversal" in imp.stdout + imp.stderr:
            fail("atuin warned about time reversal")
        got = atuin_cmds(env2)
        want = [" ".join(l.strip() for l in c.splitlines() if l.strip()) for c in expected]
        if Counter(got) != Counter(want):
            fail(f"imported {got!r}\n   expected {want!r}")
        ok(f"atuin import bash restored all {len(got)} entries")

        shown = run(tool + ["--show-paths"], env=dict(env, ATUIN_HOME=str(fresh)), cwd=elsewhere).stdout
        if str(fresh / "data" / "records.db") not in shown:
            fail(f"ATUIN_HOME not honoured:\n{shown}")
        ok("ATUIN_HOME honoured")

    print("ALL E2E TESTS PASSED")


if __name__ == "__main__":
    main()
