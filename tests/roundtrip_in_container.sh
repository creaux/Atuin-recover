#!/usr/bin/env bash
# Runs INSIDE the sandbox container (see tests/run_docker_tests.sh).
# /work is the project (read-only), /backup optionally holds records.db + key (read-only).
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

# atuin history list: one command per entry, NUL separated so multi-line commands survive
list_cmds() { atuin history list --cmd-only --print0 | tr '\0' '\036'; }

# atuin's data dir (18.26 on Linux defaults to ~/.atuin/data); ask atuin rather than guess
DATA=$(dirname "$(atuin info | sed -n 's/^key path: //p')")
echo "atuin data dir in sandbox: $DATA"

fresh_home() {
  rm -rf "$DATA"
  mkdir -p "$DATA"
}

############################################################ 1. synthetic round-trip
echo "== synthetic round-trip"
fresh_home
export ATUIN_SESSION=$(atuin uuid)
add() {  # add <exit> <command>
  local id; id=$(atuin history start -- "$2")
  atuin history end --exit "$1" --duration 1000000 "$id" >/dev/null
}
add 0 "echo hello"
add 1 "ls /nonexistent"
add 0 "git commit -m 'quotes \"and\" ünïcödé 🚀'"
add 0 $'for i in 1 2 3; do\n  echo $i\ndone'
add 0 "secret-to-delete --token xyz"
add 0 "echo last"
sleep 1
# delete one entry through atuin itself so a Delete record lands in the store
atuin search --delete "secret-to-delete" >/dev/null 2>&1 || true

sqlite3 "$DATA/records.db" ".backup /tmp/syn_records.db"   # WAL-safe copy
cp $DATA/key /tmp/syn_key
list_cmds > /tmp/syn_expected   # what atuin itself reports

python3 /work/atuin_recover.py -d /tmp/syn_records.db -k /tmp/syn_key -f jsonl -o /tmp/syn.jsonl -q
grep -q 'secret-to-delete' /tmp/syn.jsonl && fail "deleted entry was exported"
pass "deleted entry excluded"

python3 /work/atuin_recover.py -d /tmp/syn_records.db -k /tmp/syn_key --multiline join -o /tmp/syn_bash_history
fresh_home
HISTFILE=/tmp/syn_bash_history atuin import bash >/tmp/import.log 2>&1 || { tail /tmp/import.log; fail 'import failed'; }
  ! grep -q 'time reversal' /tmp/import.log || fail 'time reversal warnings'
got=$(atuin history list --cmd-only | wc -l)
[ "$got" -eq 5 ] || fail "expected 5 imported entries, got $got"
atuin history list --cmd-only | grep -qx "git commit -m 'quotes \"and\" ünïcödé 🚀'" || fail "unicode/quotes lost"
atuin history list --cmd-only | grep -qx 'for i in 1 2 3; do echo $i done' || fail "joined multi-line missing"
pass "synthetic: 5 entries imported back, content intact"

# timestamps: imported seconds must equal the original seconds
DATA=$DATA python3 - <<'EOF' || fail "timestamps differ"
import json, sqlite3, os
orig = sorted(json.loads(l)["timestamp_ns"] // 10**9 for l in open("/tmp/syn.jsonl"))
con = sqlite3.connect(os.path.join(os.environ["DATA"], "history.db"))
imp = sorted(r[0] // 10**9 for r in con.execute("select timestamp from history"))
assert orig == imp, (orig, imp)
EOF
pass "synthetic: timestamps preserved (second precision)"

############################################################ 2. real backup
if [ -f /work/records.db ] && [ -f /work/key ]; then
  echo "== real backup (records.db + key next to the script, read-only mount)"
  cp /work/records.db /tmp/real_records.db
  python3 /work/atuin_recover.py -d /tmp/real_records.db -k /work/key -o /tmp/real_bash_history
  # independent count: every live, non-empty command decoded from the store
  expected=$(python3 /work/atuin_recover.py -d /tmp/real_records.db -k /work/key -f jsonl -o - -q \
    | python3 -c 'import sys,json; print(sum(1 for l in sys.stdin if json.loads(l)["command"].strip()))')
  # with --multiline keep, atuin splits multi-line commands into one entry per non-empty line
  expected_lines=$(grep -v '^#[0-9]\+$' /tmp/real_bash_history | grep -c -v '^$')
  fresh_home
  HISTFILE=/tmp/real_bash_history atuin import bash >/tmp/import.log 2>&1 || { tail /tmp/import.log; fail 'import failed'; }
  ! grep -q 'time reversal' /tmp/import.log || fail 'time reversal warnings'
  got=$(sqlite3 $DATA/history.db 'select count(*) from history')
  [ "$got" -eq "$expected_lines" ] || fail "keep mode: expected $expected_lines imported rows, got $got"
  pass "real: $expected entries exported, $got rows imported by atuin (multi-line split per line)"

  python3 /work/atuin_recover.py -d /tmp/real_records.db -k /work/key --multiline join -o /tmp/real_join -q
  fresh_home
  HISTFILE=/tmp/real_join atuin import bash >/tmp/import.log 2>&1 || { tail /tmp/import.log; fail 'import failed'; }
  ! grep -q 'time reversal' /tmp/import.log || fail 'time reversal warnings'
  got=$(sqlite3 $DATA/history.db 'select count(*) from history')
  [ "$got" -eq "$expected" ] || fail "join mode: expected $expected, got $got"
  pass "real: join mode imports exactly $got entries (1:1)"
  grep -v '^#[0-9]\+$' /tmp/real_join | sort > /tmp/want
  sqlite3 "$DATA/history.db" 'select command from history' | sort > /tmp/have
  cmp -s /tmp/want /tmp/have || { diff /tmp/want /tmp/have | head; fail "imported commands differ"; }
  pass "real: imported command text identical to exported file"
fi
############################################################ 3. defaults = script directory
echo "== defaults: no arguments, run from another cwd"
mkdir -p /tmp/proj /tmp/elsewhere
cp /work/atuin_recover.py /tmp/proj/
cp /tmp/syn_records.db /tmp/proj/records.db
cp /tmp/syn_key /tmp/proj/key
(cd /tmp/elsewhere && python3 /tmp/proj/atuin_recover.py -q)
[ -f /tmp/proj/.bash_history ] || fail "default .bash_history not next to the script"
(cd /tmp/elsewhere && python3 /tmp/proj/atuin_recover.py -q) 2>/dev/null && fail "existing .bash_history overwritten without --force"
(cd /tmp/elsewhere && python3 /tmp/proj/atuin_recover.py -q --force) || fail "--force did not overwrite"
[ -z "$(ls -A /tmp/elsewhere)" ] || fail "files written into the cwd"
(cd /tmp/elsewhere && python3 /tmp/proj/atuin_recover.py -q -d records.db -k key -o out.txt)
[ -f /tmp/proj/out.txt ] && [ -z "$(ls -A /tmp/elsewhere)" ] || fail "relative paths not resolved against script dir"
cmp -s /tmp/proj/out.txt /tmp/proj/.bash_history || fail "default and explicit runs differ"
pass "defaults: records.db, key and .bash_history all in the script's directory; no silent overwrite"

echo "ALL TESTS PASSED"
