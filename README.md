# atuin-recover

Recover your shell history when all you have left is atuin's **`records.db`** and **`key`**.

The script decrypts the encrypted record store offline and writes a `~/.bash_history`-style
file (`#<epoch>` timestamp lines + commands) that `atuin import bash` reads back.

Verified against **atuin 18.26.0** (history record versions `v0`, `v1`, `v2`; TEXT and BLOB
storage forms; delete records).

## Requirements

- Python 3.7+ and nothing else. No pip packages are needed: decryption (XChaCha20/BLAKE2b) and
  msgpack decoding are built in. Tested on bare `python:3.11.9`.
- Optional: `python -m pip install -r requirements.txt` installs `pycryptodome`, which makes
  decryption faster (about 15 s → 2 s for 25k records). The output is identical either way.

## Usage

Everything happens in the directory that holds `atuin_recover.py`. Put `records.db` and
`key` next to the script and run it with no arguments. It writes `.bash_history`
into that same directory, from whatever directory you start it in:

```
atuin-recover/
├── atuin_recover.py
├── records.db                 <- your copy
├── key                        <- your copy
└── .bash_history               <- written here
```

```bash
python atuin_recover.py
```

Relative paths given with `-d`, `-k` or `-o` are also resolved against the script directory,
not the current working directory. Absolute paths are used as given, and `-o -` prints to stdout.

Import it into atuin:

```bash
HISTFILE=.bash_history atuin import bash
```

The database is opened read-only (`mode=ro&immutable=1`). If the database came from a live
atuin it may still have changes in `records.db-wal`; copy it with
`sqlite3 records.db ".backup copy.db"` first (or keep the `-wal` file next to it).

### Options

| option | meaning |
|---|---|
| `-d` / `-k` / `-o` | records.db, key, output (defaults: `records.db`, `key`, `.bash_history` / `history.jsonl` next to the script) |
| `--force` | overwrite the output if it exists (by default the script refuses, so an existing `.bash_history` is never replaced silently) |
| `-f bash` / `-f jsonl` | bash history (default) or JSON lines with every decoded field (cwd, exit, duration, session, host, author…) |
| `--multiline keep\|join\|skip` | multi-line commands. `keep` (default) writes raw lines like bash does, and atuin's bash importer turns **each line** into its own entry. `join` joins the lines with spaces, which gives one entry per command (1:1 with atuin). `skip` drops them. |
| `--include-deleted` | also export entries deleted in atuin |
| `--hostname STR` | only entries whose atuin `host:user` contains STR (repeatable) |
| `--dedup` | drop consecutive duplicates |
| `--every-timestamp` | write `#epoch` before every command. By default it is written only when the second changes, which avoids atuin's "time reversal" warnings and keeps order. |
| `--strict` | stop at the first record that fails to decrypt (default: skip it and count it) |

The summary on stderr shows records, creates, deletes, failures and the number of entries written.

## How it works

| layer | format |
|---|---|
| key file | base64 of raw 32 bytes, msgpack `bin8`, or msgpack array of 32 ints |
| record | PASETO `v4.local` token (XChaCha20 + BLAKE2b), no footer |
| CEK | per-record key wrapped with PASERK `k4.local-wrap.pie`, checked against `k4.lid` |
| implicit assertion | `{"id","idx","version","tag","host"}` compact JSON |
| payload | JSON `{"data": base64url}` → msgpack: `0` + bin(`u16 version` + field array) for create, `1` + id for delete |

## Testing (isolated Docker, never touches the host's atuin)

```bash
./tests/run_docker_tests.sh
```

This builds `docker/Dockerfile` (atuin 18.26.0 + Python) and runs `tests/roundtrip_in_container.sh`:

1. **Synthetic**: creates history in a fresh atuin inside the container, including unicode,
   quotes, a multi-line command and a deleted entry. It recovers the history, imports it into
   a fresh atuin, and checks the count, the content, the deletion and the timestamps.
2. **Real backup** (only if `records.db` and `key` sit next to the script): the project
   directory is mounted read-only. The test recovers, imports into a fresh atuin, and checks
   that the counts and the command text are identical.
3. **Bare Python** (`python:3.11.9-slim`, no packages): copies only the script, `records.db`
   and `key` into an empty folder and runs it there.
4. **Defaults**: a run with no arguments from another directory reads `records.db` + `key`
   and writes `.bash_history`, all in the script's directory. It refuses to overwrite without `--force`.

`records.db`, `key` and `.bash_history` are git-ignored. To make your copies (read-only on the source):

```bash
sqlite3 "file:$HOME/.local/share/atuin/records.db?mode=ro" ".backup records.db"
cp ~/.local/share/atuin/key key
```

## Limitations

- bash history stores seconds only, so duration, exit code, cwd and session are lost in the bash format. Use `-f jsonl` to keep them.
- Entries that only exist in `history.db` and were never written to the record store cannot be recovered from `records.db`.
