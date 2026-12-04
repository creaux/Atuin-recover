# atuin-recover

Recover your shell history from atuin's **`records.db`** and **`key`** alone.

The script decrypts atuin's encrypted record store offline and writes a bash-history file
(`#<epoch>` timestamp lines + commands) that `atuin import bash` reads back.

Works on **Windows, Linux and macOS** with plain `python` (3.7+) and **no pip packages**.
Verified against **atuin 18.26.0**: history record versions `v0`, `v1` and `v2`, TEXT and BLOB
storage forms, and delete records.

## Usage

```bash
python atuin_recover.py
```

With no arguments it:

1. **finds the live atuin `records.db` and `key` of the current user**, the same way atuin
   itself does on every OS (see below), and opens them **read-only**;
2. writes **`backup/bashrc-history-<YYYYMMDD-HHMMSS>.txt`** in the folder that holds
   `atuin_recover.py`, and creates `backup/` if it is missing.

```
atuin-recover/
├── atuin_recover.py
└── backup/
    └── bashrc-history-20261204-201235.txt
```

Use other files or another output directory:

```bash
python atuin_recover.py --records D:\rescue\records.db --key D:\rescue\key --output-dir D:\rescue\out
```

```bash
python atuin_recover.py -r ./records.db -k ./key -o ./out
```

Check what it would use, without writing anything:

```bash
python atuin_recover.py --show-paths
```

Import the result into atuin:

```bash
HISTFILE=backup/bashrc-history-20261204-201235.txt atuin import bash
```

```powershell
$env:HISTFILE = "backup\bashrc-history-20261204-201235.txt"; atuin import bash
```

### How the default records.db and key are found

The script follows atuin 18.26's own rules, and the same code runs on every OS. Home is
`%USERPROFILE%` on Windows and `$HOME` elsewhere.

1. `ATUIN_RECORD_STORE_PATH` / `ATUIN_KEY_PATH` / `ATUIN_DATA_DIR` environment variables
2. `record_store_path` / `key_path` / `data_dir` in atuin's `config.toml`, located through
   `ATUIN_CONFIG_DIR`, `ATUIN_HOME`, `~/.atuin/config.toml`, or `~/.config/atuin/config.toml`
3. `$ATUIN_HOME/data`, if `ATUIN_HOME` is set
4. `~/.atuin/data`, or the legacy `~/.local/share/atuin` (`$XDG_DATA_HOME/atuin`) when only that exists

Typical results:

| OS | records.db / key |
|---|---|
| Windows | `C:\Users\<you>\.atuin\data\` |
| Linux / macOS (new install) | `~/.atuin/data/` |
| Linux / macOS (older install) | `~/.local/share/atuin/` |

The live database is opened with SQLite `mode=ro`, so entries still in `records.db-wal` are
included and nothing is ever written to atuin's files.

### Options

| option | meaning |
|---|---|
| `-r`, `--records PATH` | records.db to read (default: the live atuin one) |
| `-k`, `--key PATH` | atuin key file (default: the live atuin one) |
| `-o`, `--output-dir DIR` | where to write `bashrc-history-<datetime>.txt`, created if missing (default: `backup/` next to the script) |
| `--output-file PATH` | exact output file instead of the generated name |
| `--show-paths` | print the detected records.db, key, config and output dir, then exit |
| `-f bash` / `-f jsonl` | bash history `.txt` (default) or `.jsonl` with every decoded field (cwd, exit, duration, session, host, author…) |
| `--multiline keep\|join\|skip` | multi-line commands. `keep` (default) writes raw lines like bash does, and atuin's bash importer turns **each line** into its own entry. `join` joins the lines with spaces, which gives one entry per command. `skip` drops them. |
| `--include-deleted` | also export entries deleted in atuin |
| `--hostname STR` | only entries whose atuin `host:user` contains STR (repeatable) |
| `--dedup` | drop consecutive duplicates |
| `--every-timestamp` | write `#epoch` before every command. By default it is written only when the second changes, which avoids atuin's "time reversal" warnings and keeps order. |
| `--force` | overwrite an existing output file (by default the script refuses) |
| `--strict` | stop at the first record that fails to decrypt (default: skip it and count it) |
| `-q`, `--quiet` | no summary on stderr |

Relative paths given on the command line are relative to the current directory.

`requirements.txt` is optional: `python -m pip install -r requirements.txt` installs
`pycryptodome`, which makes decryption faster (about 15 s → 2 s for 25k records). The output is
identical either way.

## How it works

| layer | format |
|---|---|
| key file | base64 of raw 32 bytes, msgpack `bin8`, or msgpack array of 32 ints |
| record | PASETO `v4.local` token (XChaCha20 + BLAKE2b), no footer |
| CEK | per-record key wrapped with PASERK `k4.local-wrap.pie`, checked against `k4.lid` |
| implicit assertion | `{"id","idx","version","tag","host"}` compact JSON |
| payload | JSON `{"data": base64url}` → msgpack: `0` + bin(`u16 version` + field array) for create, `1` + id for delete |

## Testing

Tests never touch the developer machine's atuin. They run only inside Docker or on disposable
CI runners.

- **GitHub Actions** (`.github/workflows/e2e.yml`): on **Windows, Ubuntu and macOS** with Python
  3.11.9 and no pip packages, it installs atuin 18.26.0 and runs `tests/e2e_live_atuin.py`. That
  test records real history with atuin (unicode, quotes, multi-line, a deleted entry), then checks
  that `python atuin_recover.py` with **no arguments** finds atuin's own files, writes
  `backup/bashrc-history-*.txt`, leaves atuin's files unchanged, and that `atuin import bash`
  restores everything. It also checks the overrides and `ATUIN_HOME`. The test refuses to run
  unless `ATUIN_RECOVER_E2E=1` is set and no atuin data dir exists.
- **Docker** (`./tests/run_docker_tests.sh`): the same e2e test on Linux plus a synthetic
  round-trip. If `records.db` and `key` sit in the project folder (git-ignored, mounted
  read-only), it also does a full import of that real backup and checks that the command text
  is identical. It also runs the script on bare `python:3.11.9` with nothing installed.

## Limitations

- bash history stores seconds only, so duration, exit code, cwd and session are lost in the `.txt` output. Use `-f jsonl` to keep them.
- Entries that only exist in `history.db` and were never written to the record store cannot be recovered from `records.db`.
