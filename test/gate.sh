#!/bin/sh
# The kit gate. `make check` runs it from the kit directory after the build.
set -eu
# The focused invocation runs exactly the static row of the kit gate.
host_boundary() {
  if build/hostcheck; then
    echo "barterd no crypto: 8 paths, the Makefile lists and the includes checked"
  else
    echo "FAIL barterd no crypto"
    return 1
  fi
}
if [ "${1-}" = --host-boundary ]; then
  host_boundary
  exit 0
fi
fail=0
member_fill() {
  if build/fillparity "$1"; then
    echo "member fill guest: parity ok"
  else
    echo "FAIL member fill guest"
    return 1
  fi
}
if [ "${1-}" = --member-fill ]; then
  [ "$#" -eq 2 ] || exit 2
  member_fill "$2"
  exit 0
fi
# The C runner owns each launch, the private G05 handoff and both streams.
member_rows() {
  member_status=0
  build/membergate "$@" || member_status=$?
  if [ "$member_status" -gt 15 ]; then
    echo "FAIL incomplete member block" >&2
    exit "$member_status"
  fi
  fail=$((fail + member_status))
}
if [ "${1-}" = --member-rows ]; then
  # Bounded pass over a checked module directory with an external meter.
  [ "$#" -eq 5 ] || exit 2
  shift
  member_rows "$@"
  echo "gate: $fail failures"
  [ "$fail" -eq 0 ]
  exit 0
fi
count=0
# kit LIST FILE prints --kit when FILE is a line of LIST. A row whose text uses a
# kit name or a Nat or word literal is a kit row (orbit-lang S3); the others run
# in guest mode.
kit() {
  if [ -f "$1" ] && rg -q -x -F "$2" "$1"; then echo --kit; fi
}
for prog in examples/*.lang; do
  out=$(build/langc $(kit examples/kit.txt "${prog#examples/}") check "$prog" 2>&1) || true
  count=$((count + 1))
  if [ "$out" != "ok" ]; then
    echo "FAIL $prog: $out"
    fail=$((fail + 1))
  fi
done
echo "examples: $count checked, $fail failed"

tmp=${TMPDIR:-/tmp}/langc-gate.$$
mkdir -m 700 "$tmp"
awk 'BEGIN { printf "def deep : Nat := " } { } END {
  for (i = 0; i < 1100; i++) printf "("; printf "1"; for (i = 0; i < 1100; i++) printf ")"; print "" }' </dev/null >"$tmp/deep.lang"

# refusals DIR LABEL: each line of DIR/expect.txt is `FILE CODE`. `langc check`
# must exit 1 and print `langc: CODE: ...` on stderr.
refusals() {
  checked=0
  while read -r file code; do
    path="$1/$file"
    [ "$file" = "deep.lang" ] && path="$tmp/deep.lang"
    status=0
    build/langc $(kit "$1/kit.txt" "$file") check "$path" 2>"$tmp/err" >/dev/null || status=$?
    first=$(head -n 1 "$tmp/err")
    checked=$((checked + 1))
    case "$status:$first" in
      "1:langc: $code: "*) ;;
      *) echo "FAIL $file: want exit 1 and $code, got exit $status: $first"; fail=$((fail + 1)) ;;
    esac
  done <"$1/expect.txt"
  echo "$2 refusals: $checked checked"
}
refusals test/parse parse
refusals test/check check

# A REFUSE_KIT row refuses a kit item in guest mode only: `langc --kit check`
# must print ok.
kit_only=0
while read -r file code; do
  [ "$code" = "REFUSE_KIT" ] || continue
  status=0
  out=$(build/langc --kit check "test/check/$file" 2>&1) || status=$?
  kit_only=$((kit_only + 1))
  if [ "$status:$out" != "0:ok" ]; then
    echo "FAIL $file: want ok under --kit, got exit $status: $out"
    fail=$((fail + 1))
  fi
done <test/check/expect.txt
echo "kit-only refusals: $kit_only checked"

# A refl refusal shows both normal forms.
build/langc $(kit test/check/kit.txt bad-refl.lang) check test/check/bad-refl.lang 2>"$tmp/err" >/dev/null || true
if ! rg -q -F 'the path at i1 is some 1201, but the type needs some 1200' "$tmp/err"; then
  echo "FAIL bad-refl.lang: the message does not show both normal forms"
  fail=$((fail + 1))
fi

# A REFUSE_CLOCK refusal (kernel REFUSE_TIME) names the op-count form (S3, O3).
time_hint=0
build/langc $(kit test/check/kit.txt time-block.lang) check test/check/time-block.lang 2>"$tmp/err" >/dev/null || true
time_hint=$((time_hint + 1))
if ! rg -q -F 'count operations: a position is `len r` (an OpPos) and a deadline is a count of later operations' "$tmp/err"; then
  echo "FAIL time-block.lang: the message does not name the op-count form"
  fail=$((fail + 1))
fi
echo "time hint: $time_hint checked"

# S8 (Q-S8-2 (a)): a mapped code ends the text line with the kernel code.
kernel_suffix=0
build/langc $(kit test/check/kit.txt read-amount.lang) check test/check/read-amount.lang 2>"$tmp/err" >/dev/null || true
kernel_suffix=$((kernel_suffix + 1))
if ! rg -q '^langc: REFUSE_DIV: .* \(kernel REFUSE_READ\)$' "$tmp/err"; then
  echo "FAIL read-amount.lang: the text line does not end with (kernel REFUSE_READ)"
  fail=$((fail + 1))
fi
echo "kernel suffix: $kernel_suffix checked"

# S8 (Q-S8-3 (a)): `langc check --json`. Each refusal row exits 1 with its
# code and a hint on stdout and nothing on stderr. Each line of
# test/json/expect.txt is `PATH STATUS FILE`: the stdout is test/json/FILE.
json_rows=0
json_refused() {
  while read -r file code; do
    path="$1/$file"
    [ "$file" = "deep.lang" ] && path="$tmp/deep.lang"
    status=0
    build/langc $(kit "$1/kit.txt" "$file") check --json "$path" >"$tmp/json" 2>"$tmp/err" || status=$?
    json_rows=$((json_rows + 1))
    if [ "$status" -ne 1 ] || [ -s "$tmp/err" ] || ! rg -q -F "\"code\":\"$code\"," "$tmp/json" || ! rg -q -F '"hint":"' "$tmp/json"; then
      echo "FAIL json $file: want exit 1, $code, a hint and no stderr, got exit $status: $(head -c 200 "$tmp/json")"
      fail=$((fail + 1))
    fi
  done <"$1/expect.txt"
}
json_refused test/parse
json_refused test/check
echo "json refusals: $json_rows checked"
json_lines=0
while read -r path want_status want; do
  status=0
  build/langc check --json "$path" >"$tmp/json" 2>"$tmp/err" || status=$?
  json_lines=$((json_lines + 1))
  if [ "$status" -ne "$want_status" ] || [ -s "$tmp/err" ] || ! cmp -s "$tmp/json" "test/json/$want"; then
    echo "FAIL json $path: want exit $want_status and test/json/$want, got exit $status: $(head -c 200 "$tmp/json")"
    fail=$((fail + 1))
  fi
done <test/json/expect.txt
for args in "check --json" "check --json $tmp/missing.lang"; do
  status=0
  build/langc $args >"$tmp/json" 2>/dev/null || status=$?
  json_lines=$((json_lines + 1))
  if [ "$status" -ne 2 ] || [ -s "$tmp/json" ]; then
    echo "FAIL json $args: want exit 2 and no JSON, got exit $status"
    fail=$((fail + 1))
  fi
done
echo "json lines: $json_lines checked"

# fmt (S8, Q-S8-4 (a)). For the domain and each example F, the fmt text A of
# F is canonical: fmt A is A, and fmt A --check exits 0 with no output. S8
# does not rewrite F. fmt --check refuses test/fmt/check.lang at line 3, and
# an unknown fmt argument is a usage error (exit 2).
fmt_rows=0
for f in domain/domain.lang examples/*.lang; do
  status=0
  build/langc fmt "$f" >"$tmp/fmt-a.lang" 2>"$tmp/fmt.err" || status=$?
  build/langc fmt "$tmp/fmt-a.lang" >"$tmp/fmt-b.lang" 2>>"$tmp/fmt.err" || status=$((status + 10))
  build/langc fmt "$tmp/fmt-a.lang" --check >"$tmp/fmt.out" 2>>"$tmp/fmt.err" || status=$((status + 100))
  if [ "$status" -eq 0 ] && cmp -s "$tmp/fmt-a.lang" "$tmp/fmt-b.lang" && [ ! -s "$tmp/fmt.out" ] && [ ! -s "$tmp/fmt.err" ]; then
    fmt_rows=$((fmt_rows + 1))
  else
    echo "FAIL fmt $f: exit $status: $(head -n 1 "$tmp/fmt.err")"
    fail=$((fail + 1))
  fi
done
echo "fmt idempotent: $fmt_rows checked"
status=0
build/langc fmt --check test/fmt/check.lang >"$tmp/fmt.out" 2>"$tmp/fmt.err" || status=$?
if [ "$status" -eq 1 ] && [ ! -s "$tmp/fmt.out" ] && [ "$(cat "$tmp/fmt.err")" = "test/fmt/check.lang:3: not canonical" ]; then
  echo "fmt not canonical: 1 checked"
else
  echo "FAIL fmt --check test/fmt/check.lang: exit $status: $(head -n 1 "$tmp/fmt.err")"
  fail=$((fail + 1))
fi
status=0
build/langc fmt test/fmt/check.lang --bad >/dev/null 2>&1 || status=$?
if [ "$status" -eq 2 ]; then
  echo "fmt usage: 1 checked"
else
  echo "FAIL fmt usage: exit $status, want 2"
  fail=$((fail + 1))
fi

# Each line of test/eval/expect.txt is `FILE NAME [ARGS] => OUTPUT`. `langc eval`
# must exit 0 and print OUTPUT.
evals=0
while IFS= read -r line; do
  want=${line#* => }
  set -- ${line%% => *}
  file=$1
  name=$2
  shift 2
  status=0
  got=$(build/langc $(kit examples/kit.txt "$file.lang") eval "examples/$file.lang" "$name" "$@" 2>"$tmp/err") || status=$?
  first=$(head -n 1 "$tmp/err")
  evals=$((evals + 1))
  case "$status|$got|$first" in
    "0|$want|"*) ;;
    *) echo "FAIL eval $file $name: want $want, got exit $status: $got $first"; fail=$((fail + 1)) ;;
  esac
done <test/eval/expect.txt
echo "evals: $evals checked"

# Each line of `build/cryptotool` is `FILE NAME ARGS => RESULT` (S8b,
# Q-S8b-7 (a)): FILE is the path of a kit file without `.lang`. `langc --kit
# eval` must exit 0 and print RESULT.
crypto=0
cryptobad=0
status=0
build/cryptotool >"$tmp/crypto.txt" 2>"$tmp/err" || status=$?
if [ "$status" -ne 0 ]; then
  echo "FAIL cryptotool: exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
while IFS= read -r line; do
  want=${line#* => }
  set -- ${line%% => *}
  file=$1
  name=$2
  shift 2
  status=0
  got=$(build/langc --kit eval "$file.lang" "$name" "$@" 2>"$tmp/err") || status=$?
  first=$(head -n 1 "$tmp/err")
  crypto=$((crypto + 1))
  case "$status|$got|$first" in
    "0|$want|"*) ;;
    *) echo "FAIL crypto $file $name $*: want $want, got exit $status: $got $first"; cryptobad=$((cryptobad + 1)); fail=$((fail + 1)) ;;
  esac
done <"$tmp/crypto.txt"
echo "crypto oracle: $crypto rows, $cryptobad mismatches"
# The crypto row count (S8c2 u10, S8d + 34 ChaCha20 + 9 MPC + 7 S13b bind rows, S14b1 + 111 WRK base rows, S14b2 U2 + 93 ML-KEM/SHA3 rows, S14b2 U3 + 12 ML-KEM-768 ACVP KAT rows, S14b2 U4 + 21 base-OT rows, review + 8 high-index PRG/OT rows, S14b3 U2 + 32 OOS17/COT/tag rows, S14b3 U3 + 60 F_Commit/F_Rand/Pi_Open/bits/triples rows, S14b3 U4 + 17 bucketing rows, S14b4 U2 + 57 garbling rows, S14b4 U3 + 47 online/digest rows, S14b4 U4 + 49 attestation/T4 rows): a lost row or a new row is a FAIL.
[ "$crypto" = "1508" ] || { echo "FAIL crypto rows: want 1508, got $crypto"; fail=$((fail + 1)); }

# The fuel row of the pairing rows (S8c u4): prPccFuel has 57 pairs. In the
# 160000000 steps of `langc eval` (S8c2 u6), the check of pairing.lang uses
# 2169939 and one call of pairingCheckC can then do 55 pairs at most. On the args of the
# first prPcc0 row of build/cryptotool, `langc --kit eval` must exit 1 and
# print `langc: EVAL_FUEL: prPccFuel: ...` on stderr.
args=$(awk '$2 == "prPcc0" { print $3; exit }' "$tmp/crypto.txt")
status=0
build/langc --kit eval test/crypto/pairing.lang prPccFuel $args 2>"$tmp/err" >/dev/null || status=$?
case "$status:$(head -n 1 "$tmp/err")" in
  "1:langc: EVAL_FUEL: prPccFuel: "*) echo "pairing fuel: prPccFuel exit 1, EVAL_FUEL" ;;
  *) echo "FAIL eval pairing prPccFuel $args: want exit 1 and EVAL_FUEL, got exit $status: $(head -n 1 "$tmp/err")"; fail=$((fail + 1)) ;;
esac

# The strict argument rows of the pairing rows (S8c2 u7), on the same args.
# prF3And is `sAnd (inl unit) X`, X = the 57 pair call of prPccFuel: an
# `sAnd` argument is a value at the call, thus `langc --kit eval` must exit 1
# and print `langc: EVAL_FUEL: prF3And: ...` on stderr. prF3All is
# `feAll (inl unit) (fun (u : Unit) => X)`: the `feAll` tail is a function,
# thus `langc --kit eval` must exit 0 and print 0.
status=0
build/langc --kit eval test/crypto/pairing.lang prF3And $args 2>"$tmp/err" >/dev/null || status=$?
case "$status:$(head -n 1 "$tmp/err")" in
  "1:langc: EVAL_FUEL: prF3And: "*) echo "pairing fuel: prF3And exit 1, EVAL_FUEL" ;;
  *) echo "FAIL eval pairing prF3And $args: want exit 1 and EVAL_FUEL, got exit $status: $(head -n 1 "$tmp/err")"; fail=$((fail + 1)) ;;
esac
status=0
got=$(build/langc --kit eval test/crypto/pairing.lang prF3All $args 2>"$tmp/err") || status=$?
case "$status|$got" in
  "0|0") echo "pairing fuel: prF3All exit 0, value 0" ;;
  *) echo "FAIL eval pairing prF3All $args: want 0, got exit $status: $got $(head -n 1 "$tmp/err")"; fail=$((fail + 1)) ;;
esac

# The Poseidon constants (S8b2, Q-S8b-5 (a), Q-S8b2-17 (a)): the print of
# build/poseidongen must be the lines of domain/domain.lang from `def psM00`
# to the last line of psAll.
status=0
build/poseidongen >"$tmp/ps-gen.txt" 2>"$tmp/err" || status=$?
awk '/^def psM00 :/{on=1} on{print} on && /^  prEnd/{exit}' domain/domain.lang >"$tmp/ps-dom.txt"
if [ "$status" -eq 0 ] && [ -s "$tmp/ps-gen.txt" ] && cmp -s "$tmp/ps-gen.txt" "$tmp/ps-dom.txt"; then
  echo "poseidon constants: $(wc -l <"$tmp/ps-gen.txt" | tr -d ' ') lines, same as domain/domain.lang"
else
  echo "FAIL poseidon constants: build/poseidongen exit $status, the print is not the domain text"
  fail=$((fail + 1))
fi

# The poseidon2C table (S8b2, Q-S8b2-30 (a)): the print of
# `build/poseidongen c` must be src/front/poseidon_c.h.
status=0
build/poseidongen c >"$tmp/ps-c.txt" 2>"$tmp/err" || status=$?
if [ "$status" -eq 0 ] && [ -s "$tmp/ps-c.txt" ] && cmp -s "$tmp/ps-c.txt" src/front/poseidon_c.h; then
  echo "poseidon2C table: $(wc -l <"$tmp/ps-c.txt" | tr -d ' ') lines, same as src/front/poseidon_c.h"
else
  echo "FAIL poseidon2C table: build/poseidongen c exit $status, the print is not src/front/poseidon_c.h"
  fail=$((fail + 1))
fi

# The constants of the FA circuit (S8c2): the print of `build/poseidongen nr`
# must be the lines of test/crypto/honk/fa/src/main.nr from `// @PSCONST@
# begin` to `// @PSCONST@ end`.
status=0
build/poseidongen nr >"$tmp/ps-nr.txt" 2>"$tmp/err" || status=$?
awk '/^\/\/ @PSCONST@ begin/,/^\/\/ @PSCONST@ end/' test/crypto/honk/fa/src/main.nr >"$tmp/ps-nr-src.txt"
if [ "$status" -eq 0 ] && [ -s "$tmp/ps-nr.txt" ] && cmp -s "$tmp/ps-nr.txt" "$tmp/ps-nr-src.txt"; then
  echo "FA circuit constants: $(wc -l <"$tmp/ps-nr.txt" | tr -d ' ') lines, same as test/crypto/honk/fa/src/main.nr"
else
  echo "FAIL FA circuit constants: build/poseidongen nr exit $status, the print is not the circuit text"
  fail=$((fail + 1))
fi

# The pairing constants (S8c, Q-S8c-2 (a)): the print of build/pairinggen
# must be the lines of domain/domain.lang from `def frobG1` to
# `def bnXBits`.
status=0
build/pairinggen >"$tmp/pr-gen.txt" 2>"$tmp/err" || status=$?
awk '/^def frobG1 :/{on=1} on{print} on && /^def bnXBits :/{exit}' domain/domain.lang >"$tmp/pr-dom.txt"
if [ "$status" -eq 0 ] && [ -s "$tmp/pr-gen.txt" ] && cmp -s "$tmp/pr-gen.txt" "$tmp/pr-dom.txt"; then
  echo "pairing constants: $(wc -l <"$tmp/pr-gen.txt" | tr -d ' ') lines, same as domain/domain.lang"
else
  echo "FAIL pairing constants: build/pairinggen exit $status, the print is not the domain text"
  fail=$((fail + 1))
fi

# The pairing table of pairingCheckC (S8c, Q-S8c-2 (a)): the print of
# `build/pairinggen c` must be src/front/pairing_c.h.
status=0
build/pairinggen c >"$tmp/pr-c.txt" 2>"$tmp/err" || status=$?
if [ "$status" -eq 0 ] && [ -s "$tmp/pr-c.txt" ] && cmp -s "$tmp/pr-c.txt" src/front/pairing_c.h; then
  echo "pairingCheckC table: $(wc -l <"$tmp/pr-c.txt" | tr -d ' ') lines, same as src/front/pairing_c.h"
else
  echo "FAIL pairingCheckC table: build/pairinggen c exit $status, the print is not src/front/pairing_c.h"
  fail=$((fail + 1))
fi

# The Schnorr fixtures (S8b2, Q-S8b2-4 (a)): the print of `build/cryptotool
# fixtures` must be the lines of domain/domain.lang from `-- @FIX@ begin` to
# `-- @FIX@ end`.
status=0
build/cryptotool fixtures >"$tmp/fx-gen.txt" 2>"$tmp/err" || status=$?
awk '/^-- @FIX@ begin/,/^-- @FIX@ end/' domain/domain.lang >"$tmp/fx-dom.txt"
if [ "$status" -eq 0 ] && [ -s "$tmp/fx-gen.txt" ] && cmp -s "$tmp/fx-gen.txt" "$tmp/fx-dom.txt"; then
  echo "fixtures: $(wc -l <"$tmp/fx-gen.txt" | tr -d ' ') lines, same as domain/domain.lang"
else
  echo "FAIL fixtures: build/cryptotool fixtures exit $status, the print is not the domain text"
  fail=$((fail + 1))
fi

# The pairing fixtures (S8c): the print of `build/cryptotool
# pairing-fixtures` must be the lines of test/crypto/pairing.lang from
# `-- @PFIX@ begin` to `-- @PFIX@ end`.
status=0
build/cryptotool pairing-fixtures >"$tmp/pf-gen.txt" 2>"$tmp/err" || status=$?
awk '/^-- @PFIX@ begin/,/^-- @PFIX@ end/' test/crypto/pairing.lang >"$tmp/pf-src.txt"
if [ "$status" -eq 0 ] && [ -s "$tmp/pf-gen.txt" ] && cmp -s "$tmp/pf-gen.txt" "$tmp/pf-src.txt"; then
  echo "pairing fixtures: $(wc -l <"$tmp/pf-gen.txt" | tr -d ' ') lines, same as test/crypto/pairing.lang"
else
  echo "FAIL pairing fixtures: build/cryptotool pairing-fixtures exit $status, the print is not the test text"
  fail=$((fail + 1))
fi

# eval_refused STATUS CODE NAME [ARGS]: `langc --kit eval examples/entries.lang
# NAME ARGS` must exit STATUS and print `langc: CODE: NAME: ...` on stderr.
eval_refused() {
  want_status=$1
  code=$2
  shift 2
  status=0
  build/langc --kit eval examples/entries.lang "$@" 2>"$tmp/err" >/dev/null || status=$?
  case "$status:$(head -n 1 "$tmp/err")" in
    "$want_status:langc: $code: $1: "*) ;;
    *) echo "FAIL eval $*: want exit $want_status and $code, got exit $status"; fail=$((fail + 1)) ;;
  esac
}
eval_refused 2 EVAL_ARGS addPrice 1
eval_refused 2 EVAL_ARGS addPrice x 1
eval_refused 2 EVAL_ARGS addPrice 18446744073709551616 1
eval_refused 2 EVAL_ARGS pick 2 4 9
eval_refused 1 EVAL_ENTRY nope

# The target (S3). The Wasm writer is in the build: `langc build
# examples/functions.lang` must exit 0 and write a module that wasm-validate
# accepts.
builds=0
status=0
build/langc $(kit examples/kit.txt functions.lang) build examples/functions.lang -o "$tmp/functions.wasm" 2>"$tmp/err" || status=$?
builds=$((builds + 1))
if [ "$status" -ne 0 ] || ! wasm-validate "$tmp/functions.wasm" 2>>"$tmp/err"; then
  echo "FAIL build functions: want exit 0 and a valid module, got exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
echo "builds: $builds checked"

# The IR: each example lowers, with one func line for each line of
# `langc abi`. functions.lang must retain at least one entry.
irs=0
for f in examples/*.lang; do
  status=0
  build/langc $(kit examples/kit.txt "${f#examples/}") ir "$f" >"$tmp/ir.txt" 2>"$tmp/ir.err" || status=$?
  irs=$((irs + 1))
  funcs=$(rg -c '^func ' "$tmp/ir.txt" || echo 0)
  entries=$(build/langc $(kit examples/kit.txt "${f#examples/}") abi "$f" | rg -c '.' || echo 0)
  [ "$status" -eq 0 ] && [ "$funcs" -eq "$entries" ] || { echo "FAIL ir $f: exit $status, $funcs funcs for $entries entries: $(head -n 1 "$tmp/ir.err")"; fail=$((fail + 1)); }
  if [ "$f" = examples/functions.lang ] && [ "$funcs" -eq 0 ]; then
    echo "FAIL ir functions: no entries"
    fail=$((fail + 1))
  fi
done
echo "ir: $irs lowered"

# The IR refusals (S3): `langc --kit check` must accept each file, and
# `langc --kit ir` must exit 1 and print `langc: ` and the given text first.
# closure.lang gives a function value at run time (REFUSE_RUNTIME_CLOSURE).
# kmap.lang uses a KMap operation at run time (a refuse() arm of lower.c).
# tree.lang folds a tree that exists only at run time (REFUSE_RUNTIME_TREE).
# spine.lang walks lists that exist only at run time, so its heap use has no
# static bound (S3).
# S9b (Q-S9b-2 (a)): the Wasm host lowers ptMulC, poseidon2C,
# schnorrCheckC and pairingCheckC to kernel calls, so ptmulc.lang,
# p2c.lang, scc.lang and pcc.lang are IR lowerings, not refusals.
# S9a refusals: memclash.lang defines an entry named memory next to a host-form
# entry; amsucc.lang applies amSucc to a run-time Amount; amelim.lang eliminates
# a run-time Amount; entryparams.lang has 513 parameters (above 512, Q-S9a-3).
irrefusals=0
ir_refused() {
  status=0
  build/langc --kit check "test/ir/$1" > /dev/null 2>&1 || status=$?
  [ "$status" -eq 0 ] || { echo "FAIL $1: check exit $status"; fail=$((fail + 1)); }
  status=0
  first=$(build/langc --kit ir "test/ir/$1" 2>&1 > /dev/null) || status=$?
  case "$status:$first" in
    "1:langc: $2"*) ;;
    *) echo "FAIL $1: want exit 1 and $2, got exit $status: $first"; fail=$((fail + 1)) ;;
  esac
  irrefusals=$((irrefusals + 1))
}
ir_refused closure.lang "REFUSE_RUNTIME_CLOSURE: bad: "
ir_refused kmap.lang "REFUSE_LOWER: got: the Wasm host does not lower an elim, KMap"
ir_refused tree.lang "REFUSE_RUNTIME_TREE: tips: "
ir_refused spine.lang "REFUSE_LOWER: trapHead: heap use has no static bound"
ir_refused lazy.lang "REFUSE_LOWER: lazy: heap use has no static bound"
ir_refused hop.lang "REFUSE_LOWER: hopDepth: a recursive fold over a block of families"
ir_refused memclash.lang "REFUSE_LOWER: memory: the name memory clashes with the memory export of the host form"
ir_refused amsucc.lang "REFUSE_LOWER: badSucc: the Wasm host does not lower amSucc on a run-time Amount"
ir_refused amelim.lang "REFUSE_LOWER: badElim: the Wasm host does not lower an elim over a run-time Amount or Height"
ir_refused entryparams.lang "ENTRY_PARAMS: tooMany: an entry takes at most 512 parameters"
echo "ir refusals: $irrefusals checked"

# The IR lowerings (S3, S9a): `langc --kit check` must accept each file and
# `langc --kit ir` must exit 0. The IR text of natops.lang and of block.lang
# (S3) must be test/ir/natops.ir and test/ir/block.ir (golden files: a change
# of the lowering changes the text).
irlowered=0
ir_lowered() {
  path=$1
  case "$path" in
    */*) ;;
    *) path="test/ir/$path" ;;
  esac
  base=$(basename "$path")
  status=0
  build/langc --kit check "$path" > /dev/null 2>&1 || status=$?
  [ "$status" -eq 0 ] || { echo "FAIL $path: check exit $status"; fail=$((fail + 1)); }
  status=0
  build/langc --kit ir "$path" >"$tmp/$base.ir" 2>"$tmp/ir.err" || status=$?
  [ "$status" -eq 0 ] || { echo "FAIL $path: want ir exit 0, got exit $status: $(head -n 1 "$tmp/ir.err")"; fail=$((fail + 1)); }
  irlowered=$((irlowered + 1))
}
ir_lowered natops.lang
cmp -s "$tmp/natops.lang.ir" test/ir/natops.ir || { echo "FAIL natops.lang: the IR text is not test/ir/natops.ir"; fail=$((fail + 1)); }
ir_lowered block.lang
cmp -s "$tmp/block.lang.ir" test/ir/block.ir || { echo "FAIL block.lang: the IR text is not test/ir/block.ir"; fail=$((fail + 1)); }
ir_lowered memnohost.lang
ir_lowered slot.lang
ir_lowered domain/t1.lang
ir_lowered domain/wrk.lang
ir_lowered domain/wrkon.lang
# S9b (Q-S9b-2 (a)): the 4 kernel files of S8b2 and the 2 kernel row
# modules lower with IR_STMT_KERNEL.
ir_lowered ptmulc.lang
ir_lowered p2c.lang
ir_lowered scc.lang
ir_lowered pcc.lang
ir_lowered kernel.lang
ir_lowered pairing.lang
# S9c1 (Q-S9c-3r (a)): Honk shape T, shape N and shape V loop pieces lower
# with IR_STMT_PUT, HELPER_SLOT step helpers and LOOP_BOUNDS.
ir_lowered honk.lang
ir_lowered empty-fold.lang
echo "ir lowerings: $irlowered lowered"

# The writer (S3): `langc --kit build
# test/ir/natops.lang` must exit 0 and write a module that wasm-validate
# accepts. In `wasm-objdump -x`, memory 0 must have 1 page (minimum =
# maximum = the pages of the largest heap bound, at least 1). The module of
# examples/functions.lang (the builds rows) has 0 heap words: its memory 0
# must also have 1 page. The Wasm runs and the differential lines run node:
# they are in the Wasm block below.

status=0
build/langc --kit build test/ir/natops.lang -o "$tmp/natops.wasm" 2>"$tmp/err" || status=$?
if [ "$status" -ne 0 ] || ! wasm-validate "$tmp/natops.wasm" 2>>"$tmp/err"; then
  echo "FAIL build natops: want exit 0 and a valid module, got exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
# S9a: a scalar-only module (natops.lang, memnohost.lang) must not export
# "memory".
nomem=0
status=0
build/langc --kit build test/ir/memnohost.lang -o "$tmp/memnohost.wasm" 2>"$tmp/err" || status=$?
if [ "$status" -ne 0 ] || ! wasm-validate "$tmp/memnohost.wasm" 2>>"$tmp/err"; then
  echo "FAIL build memnohost: want exit 0 and a valid module, got exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
for mod in natops memnohost; do
  nomem=$((nomem + 1))
  if wasm-objdump -x -j Export "$tmp/$mod.wasm" 2>/dev/null | rg -q -F -- 'memory[0] -> "memory"'; then
    echo "FAIL $mod.wasm: has a memory export, but no entry has the host form"
    fail=$((fail + 1))
  fi
done
echo "no-memory-export: $nomem checked"
# S9a: a refusal of the Wasm writer exits 1, prints 1 stderr line, and leaves
# no output file. check and ir accept each file.
refbuilds=0
build_refused() {
  name=$1
  pre=$2
  suf=$3
  refbuilds=$((refbuilds + 1))
  status=0
  build/langc --kit check "test/ir/$name.lang" >/dev/null 2>&1 || status=$?
  [ "$status" -eq 0 ] || { echo "FAIL $name.lang: check exit $status"; fail=$((fail + 1)); }
  status=0
  build/langc --kit ir "test/ir/$name.lang" >/dev/null 2>&1 || status=$?
  [ "$status" -eq 0 ] || { echo "FAIL $name.lang: ir exit $status"; fail=$((fail + 1)); }
  status=0
  rm -f "$tmp/$name.wasm"
  build/langc --kit build "test/ir/$name.lang" -o "$tmp/$name.wasm" 2>"$tmp/err" || status=$?
  errs=$(wc -l <"$tmp/err" | tr -d ' ')
  first=$(head -n 1 "$tmp/err")
  case "$status:$errs:$first" in
    1:1:"$pre"*"$suf")
      [ ! -e "$tmp/$name.wasm" ] || { echo "FAIL build $name: refused build left $tmp/$name.wasm"; fail=$((fail + 1)); } ;;
    *)
      echo "FAIL build $name: want exit 1, 1 line matching $pre*$suf, got exit $status, $errs lines: $first"
      fail=$((fail + 1)) ;;
  esac
}
build_refused deepnest "langc: WASM_DEPTH: -: the IR nests deeper than 2000 levels" ""
build_refused manylocals "langc: WASM_LOCALS: -: entry main needs " " locals, above the limit of 50000"
build_refused bigbody "langc: WASM_BODY: -: the body of entry main is " " bytes, above the limit of 7654321"
echo "refused builds: $refbuilds checked"
# The module of test/ir/block.lang (S3): the same build
# check. The notrap row below uses it.
status=0
build/langc --kit build test/ir/block.lang -o "$tmp/block.wasm" 2>"$tmp/err" || status=$?
if [ "$status" -ne 0 ] || ! wasm-validate "$tmp/block.wasm" 2>>"$tmp/err"; then
  echo "FAIL build block: want exit 0 and a valid module, got exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
# The module of examples/state-no-history.lang: build lowers a
# state family as a plain family. The same build check; the notrap row
# below uses it. Its differential row is in the Wasm block below.
status=0
build/langc $(kit examples/kit.txt state-no-history.lang) build examples/state-no-history.lang -o "$tmp/state-no-history.wasm" 2>"$tmp/err" || status=$?
if [ "$status" -ne 0 ] || ! wasm-validate "$tmp/state-no-history.wasm" 2>>"$tmp/err"; then
  echo "FAIL build state-no-history: want exit 0 and a valid module, got exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
for mod in natops functions; do
  wasm-objdump -x "$tmp/$mod.wasm" 2>/dev/null | rg -q -x -F ' - memory[0] pages: initial=1 max=1' ||
    { echo "FAIL $mod.wasm: memory 0 is not initial=1 max=1"; fail=$((fail + 1)); }
done
# build/notraptool (test/notraptool.c, S3) must accept the
# modules of natops.lang, block.lang, functions.lang and
# state-no-history.lang: exit 0 and no output. It fails a module with unreachable, memory.grow, an opcode that
# is not in src/wasmop.h, an i64.div_u or i64.rem_u with no divisor guard,
# or a memory with no maximum or a maximum that is not the minimum.
notrapmods=0
for mod in natops block functions state-no-history; do
  notrapmods=$((notrapmods + 1))
  status=0
  got=$(build/notraptool "$tmp/$mod.wasm" 2>&1) || status=$?
  [ "$status" -eq 0 ] && [ -z "$got" ] ||
    { echo "FAIL notrap $mod.wasm: want exit 0 and no output, got exit $status: $got"; fail=$((fail + 1)); }
done
echo "notrap modules: $notrapmods checked"
# The bad rows (S3): each line of test/notrap/bad/expect.txt is
# `NAME MESSAGE`. wat2wasm makes $tmp/NAME.wasm from test/notrap/bad/NAME.wat.
# build/notraptool must exit 1 and print the one line
# `notraptool: $tmp/NAME.wasm: MESSAGE`.
notrapbad=0
while read -r name msg; do
  notrapbad=$((notrapbad + 1))
  status=0
  got=$(wat2wasm "test/notrap/bad/$name.wat" -o "$tmp/$name.wasm" 2>&1 && build/notraptool "$tmp/$name.wasm" 2>&1) || status=$?
  [ "$status" -eq 1 ] && [ "$got" = "notraptool: $tmp/$name.wasm: $msg" ] ||
    { echo "FAIL notrap bad $name: want exit 1 and $msg, got exit $status: $got"; fail=$((fail + 1)); }
done <test/notrap/bad/expect.txt
echo "notrap bad rows: $notrapbad checked"
# The kit evals of test/ir/spine.lang at 4. Each line is `NAME VALUE`.
spineevals=0
while read -r name want; do
  got=$(build/langc --kit eval test/ir/spine.lang "$name" 4 2>&1) || got="exit $?: $got"
  spineevals=$((spineevals + 1))
  [ "$got" = "$want" ] || { echo "FAIL spine $name 4: want $want, got $got"; fail=$((fail + 1)); }
done <<'EOF'
foldOnes 8
mapUp 20
bindUp 50
filterUp 3
trapHead 1
trapSum 3
filterTrap 7
bindTrap 1
sizeSum 20
sizeTrap 4
EOF
echo "spine evals: $spineevals checked"

# The Wasm target: each module builds and is valid. Then the differential:
# on the grid of test/grid.awk, node and `langc eval PROG -` (S9a, Q-S9a-2)
# give the same result for each scalar entry. R0 (docs/PLAN.md section 2,
# Q-S0-33 (a)): no target traps, so a `trap` line on either side is a FAIL.
# S9a (Q-S9a-3 (a)): node runs with --liftoff-only --wasm-lazy-compilation.
wasms=0
cases=0
mismatches=0
bchecks=0
bcases=0
bmismatches=0
difkit() {
  case "$1" in
    test/ir/* | domain/t1.lang | domain/wrk.lang | domain/wrkon.lang) echo --kit ;;
    *) kit examples/kit.txt "$(basename "$1")" ;;
  esac
}
for f in examples/*.lang test/ir/natops.lang test/ir/block.lang test/ir/proof-trap.lang test/ir/memnohost.lang test/ir/slot.lang domain/t1.lang domain/wrk.lang domain/wrkon.lang test/ir/ptmulc.lang test/ir/p2c.lang test/ir/scc.lang test/ir/pcc.lang test/ir/kernel.lang test/ir/pairing.lang test/ir/honk.lang; do
  w="$tmp/$(basename "$f" .lang).wasm"
  wasms=$((wasms + 1))
  if ! build/langc $(difkit "$f") build "$f" -o "$w" 2>"$tmp/w.err" || ! wasm-validate "$w" 2>>"$tmp/w.err" ||
    ! build/notraptool "$w" 2>>"$tmp/w.err" ||
    ! wasm-objdump -x "$w" >/dev/null 2>>"$tmp/w.err"; then
    echo "FAIL wasm $f: $(head -n 1 "$tmp/w.err")"
    fail=$((fail + 1))
    continue
  fi
  # S10: `barterd check` must accept each valid gate module: exit 0 and a
  # line that starts with `ok`.
  bstatus=0
  bout=$(build/barterd check "$w" 2>"$tmp/b.err") || bstatus=$?
  bchecks=$((bchecks + 1))
  case "$bstatus:$bout" in
    "0:ok" | "0:ok "*) ;;
    *) echo "FAIL barterd check $f: exit $bstatus: $bout $(head -n 1 "$tmp/b.err")"; fail=$((fail + 1)) ;;
  esac
  # S9a: memnohost, slot and domain/t1.lang skip grid.awk; slot and
  # domain/t1.lang run hostrows below. S9b: the 6 kernel modules skip
  # grid.awk; kernel.lang and pairing.lang run hostrows below.
  # S14b1/S14b4: domain/wrk.lang and domain/wrkon.lang skip grid.awk and run hostrows below.
  case "$f" in
    test/ir/memnohost.lang | test/ir/slot.lang | domain/t1.lang | domain/wrk.lang | domain/wrkon.lang) continue ;;
    test/ir/ptmulc.lang | test/ir/p2c.lang | test/ir/scc.lang) continue ;;
    test/ir/pcc.lang | test/ir/kernel.lang | test/ir/pairing.lang) continue ;;
    test/ir/honk.lang) continue ;;
  esac
  # Filter host-form (`slot bytes,`) entries from grid.awk (examples/base.lang
  # sameTok lowers as a 1-slot entry in S9a).
  build/langc $(difkit "$f") ir "$f" >"$tmp/dif.ir"
  awk '$1 == "func" && / slot bytes,/ { print $2 }' "$tmp/dif.ir" >"$tmp/slotnames.txt"
  awk -f test/grid.awk <"$tmp/dif.ir" |
    awk -v names="$(tr '\n' ' ' <"$tmp/slotnames.txt")" 'BEGIN { n = split(names, a, " "); for (i = 1; i <= n; i++) s[a[i]] = 1 } !($1 in s)' >"$tmp/cases.txt"
  if [ -s "$tmp/cases.txt" ]; then
    if ! build/langc $(difkit "$f") eval "$f" - <"$tmp/cases.txt" >"$tmp/want-raw.txt" 2>"$tmp/w.err"; then
      echo "FAIL eval $f: $(head -n 1 "$tmp/w.err")"
      fail=$((fail + 1))
      continue
    fi
    : >"$tmp/want.txt"
    while IFS= read -r want; do
      # A Word result (S8b) prints as 0x0000000fw in eval; node prints 15.
      case "$want" in 0x*w) want=$((${want%w})) ;; esac
      echo "$want" >>"$tmp/want.txt"
    done <"$tmp/want-raw.txt"
  else
    : >"$tmp/want.txt"
  fi
  if ! node --liftoff-only --wasm-lazy-compilation test/run-wasm.mjs "$w" - <"$tmp/cases.txt" >"$tmp/got.txt" 2>"$tmp/w.err"; then
    echo "FAIL node $f: $(head -n 1 "$tmp/w.err")"
    fail=$((fail + 1))
    continue
  fi
  nc=$(rg -c '.' "$tmp/cases.txt" || echo 0)
  cases=$((cases + ${nc:-0}))
  paste -d '|' "$tmp/cases.txt" "$tmp/want.txt" "$tmp/got.txt" | awk -F '|' '$2 != $3' >"$tmp/bad.txt"
  bad=$(rg -c '.' "$tmp/bad.txt" || echo 0)
  bad=${bad:-0}
  mismatches=$((mismatches + bad))
  [ "$bad" -eq 0 ] || { echo "FAIL differential $f: $bad mismatches, first $(head -n 1 "$tmp/bad.txt")"; fail=$((fail + 1)); }
  traps=$(cat "$tmp/want.txt" "$tmp/got.txt" | rg -c -x -F trap || echo 0)
  traps=${traps:-0}
  [ "$traps" -eq 0 ] || { echo "FAIL trap $f: $traps trap lines (R0)"; fail=$((fail + 1)); }
  # S10 (Q-S10-7 (a)): the same cases run under `barterd call`. Each barterd
  # line must be the eval line and the Node line.
  if [ -s "$tmp/cases.txt" ]; then
    bstatus=0
    build/barterd call "$w" - <"$tmp/cases.txt" >"$tmp/bgot.txt" 2>"$tmp/b.err" || bstatus=$?
    paste -d '|' "$tmp/cases.txt" "$tmp/want.txt" "$tmp/got.txt" "$tmp/bgot.txt" | awk -F '|' '$4 == "" || $2 != $4 || $3 != $4' >"$tmp/bbad.txt"
    bbad=$(rg -c '.' "$tmp/bbad.txt" || echo 0)
    bbad=${bbad:-0}
    [ "$(wc -l <"$tmp/bgot.txt" | tr -d ' ')" -eq "${nc:-0}" ] || bbad=$((bbad + 1))
    bcases=$((bcases + ${nc:-0}))
    bmismatches=$((bmismatches + bbad))
    [ "$bstatus" -eq 0 ] && [ "$bbad" -eq 0 ] ||
      { echo "FAIL barterd differential $f: exit $bstatus, $bbad mismatches, first $(head -n 1 "$tmp/bbad.txt") $(head -n 1 "$tmp/b.err")"; fail=$((fail + 1)); }
  fi
done
echo "wasm: $wasms modules valid"
echo "differential: $cases cases, $mismatches mismatches"
echo "barterd check: $bchecks modules checked"
echo "barterd differential: $bcases cases, $bmismatches mismatches"
[ "$bcases" -eq "$cases" ] || { echo "FAIL barterd differential: $bcases cases, want $cases"; fail=$((fail + 1)); }

# S9a hostrows LABEL PROG ROWS: deterministic build, memory export check, and
# D/G/E/I/L rows. D rows batch-evaluate with `langc --kit eval PROG -`
# (Q-S9a-2 (a)) and compare against Liftoff-only Node (Q-S9a-3 (a)). When a D
# row has a non-empty want (S9d, Q-S9d-U5-1 (a)), eval (and thus Node) must
# match it too.
hostrows() {
  label=$1
  prog=$2
  rows=$3
  w="$tmp/$(basename "$prog" .lang).wasm"
  wb="$tmp/$label.b.wasm"
  hd=0; hg=0; he=0; hi=0; hl=0; hbad=0
  if [ ! -f "$w" ] || ! build/langc --kit build "$prog" -o "$wb" 2>"$tmp/w.err"; then
    echo "FAIL $label build: $(head -n 1 "$tmp/w.err")"
    fail=$((fail + 1))
    return
  fi
  if ! cmp -s "$w" "$wb"; then
    echo "FAIL $label determinism: two builds of $prog differ"
    fail=$((fail + 1))
  fi
  if ! wasm-objdump -x -j Export "$w" 2>/dev/null | rg -q -F -- 'memory[0] -> "memory"'; then
    echo "FAIL $label memory export: host module $prog has no memory export"
    fail=$((fail + 1))
  fi
  build/langc --kit ir "$prog" >"$tmp/$label.ir" 2>/dev/null || echo "ir-fail" >"$tmp/$label.ir"
  build/langc --kit abi "$prog" >"$tmp/$label.abi" 2>/dev/null || echo "abi-fail" >"$tmp/$label.abi"
  wasm-objdump -d "$w" >"$tmp/$label.dis" 2>/dev/null || echo "objdump-fail" >"$tmp/$label.dis"
  : >"$tmp/$label-dcalls.txt"
  : >"$tmp/$label-dpin.txt"
  : >"$tmp/$label-eval.in"
  : >"$tmp/$label-gcalls.txt"
  : >"$tmp/$label-gwant.txt"
  : >"$tmp/$label-bad.txt"
  while IFS='|' read -r kind call want; do
    [ -z "$kind" ] && continue
    case "$kind" in
      D)
        hd=$((hd + 1))
        echo "$call" >>"$tmp/$label-dcalls.txt"
        printf '%s\n' "$want" >>"$tmp/$label-dpin.txt"
        echo "$call" | awk '{
          out = ""
          for (i = 1; i <= NF; i++) {
            if ($i ~ /^(out|err):[0-9]+$/ || $i ~ /^(mem|wide):[0-9]+:[0-9]+$/) continue
            tok = $i
            sub(/^at:[0-9]+:/, "", tok)
            gsub(/,/, " ", tok)
            out = (out == "" ? tok : out " " tok)
          }
          print out
        }' >>"$tmp/$label-eval.in"
        ;;
      G)
        hg=$((hg + 1))
        echo "$call" >>"$tmp/$label-gcalls.txt"
        echo "$want" >>"$tmp/$label-gwant.txt"
        ;;
      E)
        he=$((he + 1))
        case "$want:$call" in
          "0:"*" "*) got=$(rg -c -x -F -- "$call" "$tmp/$label.abi" || echo 0) ;;
          "0:"*) got=$(awk -v e="$call" '$1 == e { c++ } END { print c + 0 }' "$tmp/$label.abi") ;;
          *) got=$(rg -c -x -F -- "$call" "$tmp/$label.abi" || echo 0) ;;
        esac
        got=${got:-0}
        [ "$got" = "$want" ] || echo "E|$call|want $want got $got" >>"$tmp/$label-bad.txt"
        ;;
      I)
        hi=$((hi + 1))
        awk -v e="$call" '$1 == "func" { on = ($2 == e) } on' "$tmp/$label.ir" | rg -q -- "$want" ||
          echo "I|$call|no line matches $want" >>"$tmp/$label-bad.txt"
        ;;
      L)
        hl=$((hl + 1))
        got=$(awk -v e="$call" '
          $2 ~ /^func\[/ { on = ($3 == "<" e ">:") }
          on && match($0, /local\[[0-9]+(\.\.[0-9]+)?\]/) {
            s = substr($0, RSTART + 6, RLENGTH - 7)
            n = split(s, p, /\.\./)
            t += (n == 2 ? p[2] - p[1] + 1 : 1)
          }
          END { print t + 0 }' "$tmp/$label.dis")
        [ "$got" = "$want" ] || echo "L|$call|want $want got $got" >>"$tmp/$label-bad.txt"
        ;;
      *) echo "bad kind $kind" >>"$tmp/$label-bad.txt" ;;
    esac
  done <"$rows"
  : >"$tmp/$label-dwant.txt"
  deval_ok=1
  if [ "$hd" -gt 0 ]; then
    if ! build/langc --kit eval "$prog" - <"$tmp/$label-eval.in" >"$tmp/$label-dwant.txt" 2>"$tmp/w.err"; then
      echo "FAIL $label eval: $(head -n 1 "$tmp/w.err")"
      fail=$((fail + 1))
      deval_ok=0
    else
      got_d=$(wc -l <"$tmp/$label-dwant.txt" | tr -d ' ')
      if [ "$got_d" -ne "$hd" ]; then
        echo "D|linecount|want $hd got $got_d" >>"$tmp/$label-bad.txt"
        deval_ok=0
      else
        paste -d '|' "$tmp/$label-dcalls.txt" "$tmp/$label-dpin.txt" "$tmp/$label-dwant.txt" |
          awk -F '|' '$2 != "" && $2 != $3 { print "D-want|" substr($1, 1, 60) "|want " $2 " eval " $3 }' >>"$tmp/$label-bad.txt"
      fi
    fi
  fi
  if [ "$deval_ok" -eq 1 ]; then
    cat "$tmp/$label-dcalls.txt" "$tmp/$label-gcalls.txt" >"$tmp/$label-calls.txt"
    cat "$tmp/$label-dwant.txt" "$tmp/$label-gwant.txt" >"$tmp/$label-want.txt"
  else
    cp "$tmp/$label-gcalls.txt" "$tmp/$label-calls.txt"
    cp "$tmp/$label-gwant.txt" "$tmp/$label-want.txt"
  fi
  if [ -s "$tmp/$label-calls.txt" ]; then
    if ! node --liftoff-only --wasm-lazy-compilation test/run-wasm.mjs "$w" - <"$tmp/$label-calls.txt" >"$tmp/$label-got.txt" 2>"$tmp/w.err"; then
      echo "FAIL $label node: $(head -n 1 "$tmp/w.err")"
      fail=$((fail + 1))
    else
      paste -d '|' "$tmp/$label-calls.txt" "$tmp/$label-want.txt" "$tmp/$label-got.txt" |
        awk -F '|' '$2 != $3 { print "row|" substr($1, 1, 60) "|want " $2 " got " $3 }' >>"$tmp/$label-bad.txt"
      traps=$(cat "$tmp/$label-want.txt" "$tmp/$label-got.txt" | rg -c -x -F trap || echo 0)
      traps=${traps:-0}
      [ "$traps" -eq 0 ] || { echo "FAIL $label trap: $traps trap lines (R0)"; fail=$((fail + 1)); }
    fi
  fi
  # S10 (Q-S10-7 (a)): each D row and each G row also runs under `barterd
  # call`. Each barterd line must be the Node line and the want.
  hb_rows=0
  hb_bad=0
  if [ -s "$tmp/$label-calls.txt" ]; then
    hb_rows=$(wc -l <"$tmp/$label-calls.txt" | tr -d ' ')
    hb_d=$hd
    [ "$deval_ok" -eq 1 ] || hb_d=0
    hb_status=0
    build/barterd call "$w" - <"$tmp/$label-calls.txt" >"$tmp/$label-bgot.txt" 2>"$tmp/b.err" || hb_status=$?
    [ -f "$tmp/$label-got.txt" ] || : >"$tmp/$label-got.txt"
    paste -d '|' "$tmp/$label-calls.txt" "$tmp/$label-want.txt" "$tmp/$label-got.txt" "$tmp/$label-bgot.txt" |
      awk -F '|' -v d="$hb_d" '$4 == "" || $2 != $4 || $3 != $4 {
        print (NR <= d ? "D row " NR : "G row " (NR - d)) "|" substr($1, 1, 60) "|want " substr($2, 1, 40) " node " substr($3, 1, 40) " barterd " substr($4, 1, 40) }' >"$tmp/$label-bbad.txt"
    hb_bad=$(rg -c '.' "$tmp/$label-bbad.txt" || echo 0)
    hb_bad=${hb_bad:-0}
    [ "$(wc -l <"$tmp/$label-bgot.txt" | tr -d ' ')" -eq "$hb_rows" ] || hb_bad=$((hb_bad + 1))
    [ "$hb_status" -eq 0 ] && [ "$hb_bad" -eq 0 ] ||
      { echo "FAIL $label barterd rows: exit $hb_status, $hb_bad mismatches, first $(head -n 1 "$tmp/$label-bbad.txt") $(head -n 1 "$tmp/b.err")"; fail=$((fail + 1)); }
  fi
  echo "$label barterd rows: $hb_rows run, $hb_bad mismatches"
  hbad=$(rg -c '.' "$tmp/$label-bad.txt" || echo 0)
  hbad=${hbad:-0}
  [ "$hbad" -eq 0 ] || { echo "FAIL $label rows: $hbad mismatches, first $(head -n 1 "$tmp/$label-bad.txt" | cut -c 1-160)"; fail=$((fail + 1)); }
  echo "$label rows: $hd diff, $hg golden, $he abi, $hi ir, $hl locals, $hbad mismatches"
}
hostrows t1 domain/t1.lang test/ir/t1-rows.txt
hostrows wrk domain/wrk.lang test/ir/wrk-rows.txt
# S14b3 U4 + S14b4 U4 (Q-S14b3-7 (a), Q-S14b4-10 (a), Q-S14b4-U4-D1 (a)):
# wrktool preprocessing and online e2e gate rows.
wt_status=0
build/wrktool prep 3 1/1 --wasm "$tmp/wrk.wasm" >"$tmp/wt.out" 2>"$tmp/wt.err" || wt_status=$?
wt_line=$(tail -n 1 "$tmp/wt.out")
case "$wt_status|$wt_line" in
  "0|wrktool prep n=3 "*" triples 15, bits 21, clear ok, tri_bad 0, mac_bad 0"*) echo "$wt_line" ;;
  *) echo "FAIL wrktool prep 3 1/1: exit $wt_status: $wt_line $(head -n 1 "$tmp/wt.err")"; fail=$((fail + 1)) ;;
esac
wt_status=0
build/wrktool abort 3 --wasm "$tmp/wrk.wasm" >"$tmp/wt.out" 2>"$tmp/wt.err" || wt_status=$?
wt_line=$(tail -n 1 "$tmp/wt.out")
case "$wt_status|$wt_line" in
  "0|wrktool abort n=3: 6/6 rejected (COT CM OB BITS CC SAC)") echo "$wt_line" ;;
  *) echo "FAIL wrktool abort 3: exit $wt_status: $wt_line $(head -n 1 "$tmp/wt.err")"; fail=$((fail + 1)) ;;
esac
for wt_case in "2|1/1|and=15 in=6: out 1, clear ok, key_bad 0, lam_bad 0, sig ok, settle na," "4|1/1|and=15 in=6: out 1, clear ok, key_bad 0, lam_bad 0, sig ok, settle na," "3|4/3|and=159 in=21: out 1, clear ok, key_bad 0, lam_bad 0, sig ok, settle 1,"; do
  wt_n=${wt_case%%|*}
  wt_rest=${wt_case#*|}
  wt_circ=${wt_rest%%|*}
  wt_want=${wt_rest#*|}
  wt_status=0
  build/wrktool e2e "$wt_n" "$wt_circ" --wasm "$tmp/wrk.wasm" --wasm-on "$tmp/wrkon.wasm" >"$tmp/wt.out" 2>"$tmp/wt.err" || wt_status=$?
  wt_line=$(tail -n 1 "$tmp/wt.out")
  case "$wt_status|$wt_line" in
    "0|wrktool e2e n=$wt_n $wt_want"*) echo "$wt_line" ;;
    *) echo "FAIL wrktool e2e $wt_n $wt_circ: exit $wt_status: $wt_line $(head -n 1 "$tmp/wt.err")"; fail=$((fail + 1)) ;;
  esac
done
wt_status=0
build/wrktool abortonline 3 --wasm "$tmp/wrk.wasm" --wasm-on "$tmp/wrkon.wasm" >"$tmp/wt.out" 2>"$tmp/wt.err" || wt_status=$?
wt_line=$(tail -n 1 "$tmp/wt.out")
case "$wt_status|$wt_line" in
  "0|wrktool abortonline n=3: 7/7 rejected (MULD LAM GC KEY SIG CD OUT)") echo "$wt_line" ;;
  *) echo "FAIL wrktool abortonline 3: exit $wt_status: $wt_line $(head -n 1 "$tmp/wt.err")"; fail=$((fail + 1)) ;;
esac
# member-pins checks the separate fill build. Use this gate's own
# module paths for all live rows, including the v1 isolation check.
cp build/wrkfill.wasm "$tmp/wrkfill.wasm"
cmp build/wrkfill.wasm "$tmp/wrkfill.wasm"
member_fill "$tmp" || fail=$((fail + 1))
member_rows "$tmp"
hostrows wrkon domain/wrkon.lang test/ir/wrkon-rows.txt
hostrows slot test/ir/slot.lang test/ir/slot-rows.txt
hostrows kernel test/ir/kernel.lang test/ir/kernel-rows.txt
hostrows pairing test/ir/pairing.lang test/ir/pairing-rows.txt
hostrows honk test/ir/honk.lang test/ir/honk-rows.txt
# S9b (Q-S9b-4 (a)): kernel.wasm has 4 KiB of scratch (1 page), and
# pairing.wasm has 64 KiB of pairing scratch (2 or more pages).
pg=$(wasm-objdump -x "$tmp/kernel.wasm" 2>/dev/null | awk '/pages: initial=/ { sub(/.*initial=/, ""); sub(/ .*/, ""); print; exit }')
[ "$pg" = "1" ] || { echo "FAIL kernel pages: want 1, got $pg"; fail=$((fail + 1)); }
pg=$(wasm-objdump -x "$tmp/pairing.wasm" 2>/dev/null | awk '/pages: initial=/ { sub(/.*initial=/, ""); sub(/ .*/, ""); print; exit }')
[ "${pg:-0}" -ge 2 ] 2>/dev/null || { echo "FAIL pairing pages: want 2 or more, got $pg"; fail=$((fail + 1)); }
# A Flag argument larger than 1 (langc eval refuses it with EVAL_ARGS). The
# ported no-trap writer (S2, Q-S2-2): the entry sets a Flag argument of 2
# or more to 1 (flag_norm in src/wasm.c), so the module gives 4 and does
# not trap.
got=$(node --liftoff-only --wasm-lazy-compilation test/run-wasm.mjs "$tmp/entries.wasm" pick 2 4 9 2>&1) || true
[ "$got" = "4" ] || { echo "FAIL wasm pick 2 4 9: want 4, got $got"; fail=$((fail + 1)); }
# A Word argument of 2^32 or more (S8b). The entry keeps the low 32 bits of a
# Word argument (flag_norm in src/wasm.c), so weq 4294967297 1 gives 1.
# Without the mask, the module compares 2^32 + 1 with 1 and gives 0.
build/langc $(kit examples/kit.txt crypto.lang) build examples/crypto.lang -o "$tmp/crypto.wasm" 2>/dev/null || true
got=$(node --liftoff-only --wasm-lazy-compilation test/run-wasm.mjs "$tmp/crypto.wasm" weq 4294967297 1 2>&1) || true
[ "$got" = "1" ] || { echo "FAIL wasm weq 4294967297 1: want 1, got $got"; fail=$((fail + 1)); }

# The replay host (S10): build/barterd runs the module of domain/t1.lang
# with no JavaScript. The rows below use $tmp/t1.wasm of the Wasm block.
# barterd abi (Q-S10-6 (a)): LAYOUT_ABI_LINE of src/barterd/layout.h must be
# the govStepT1 line of `langc --kit abi domain/t1.lang`.
bd_want=$(build/langc --kit abi domain/t1.lang 2>/dev/null | awk '$1 == "govStepT1"')
bd_got=$(awk -F '"' '$1 == "#define LAYOUT_ABI_LINE " { print $2 }' src/barterd/layout.h)
if [ -n "$bd_want" ] && [ "$bd_got" = "$bd_want" ]; then
  echo "barterd abi: 1 checked"
else
  echo "FAIL barterd abi: layout.h has '$bd_got', langc abi has '$bd_want'"
  fail=$((fail + 1))
fi
# bd_tool NAME WANT [ARGS]: build/NAME ARGS must exit 0 and print the last
# line `NAME: WANT pass, 0 fail`. A lost row or a new row is a FAIL.
bd_tool() {
  bdt_name=$1
  bdt_want=$2
  shift 2
  bdt_status=0
  "build/$bdt_name" "$@" >"$tmp/bd-tool.txt" 2>"$tmp/b.err" || bdt_status=$?
  bdt_last=$(tail -n 1 "$tmp/bd-tool.txt")
  if [ "$bdt_status" -eq 0 ] && [ "$bdt_last" = "$bdt_name: $bdt_want pass, 0 fail" ]; then
    echo "$bdt_last"
  else
    echo "FAIL $bdt_name: want $bdt_want pass, got exit $bdt_status: $bdt_last: $(rg -v '^ *ok ' "$tmp/bd-tool.txt" | head -n 6 | tr '\n' ';' | cut -c 1-400)"
    fail=$((fail + 1))
  fi
}
# barterd bad module, barterd rules, barterd log and json report (C, test/barterdtool.c).
bd_tool barterdtool 71
# barterd replay: test/barterd/expect.txt gives the exit status and the
# stdout lines of `barterd replay` for each fixture log (the grammar is in
# the file). Each log of test/barterd must have a row. A row with a `dump`
# line runs with `--dump`: the nonzero words of the dump line must be the
# `cell` lines of the row, and the dump must have the full word count.
bd_rows=0
bd_dumps=0
bd_log=""
bd_rc=0
bd_dump=""
while IFS= read -r bd_line; do
  case "$bd_line" in
    "row "*)
      set -- $bd_line
      bd_log=$2
      bd_rc=$3
      bd_dump=""
      : >"$tmp/bd-want.txt"
      : >"$tmp/bd-cells.txt"
      ;;
    "line "*) printf '%s\n' "${bd_line#line }" >>"$tmp/bd-want.txt" ;;
    "dump "*) bd_dump=${bd_line#dump } ;;
    "cell "*) printf '%s\n' "${bd_line#cell }" >>"$tmp/bd-cells.txt" ;;
    end)
      bd_rows=$((bd_rows + 1))
      bd_status=0
      build/barterd replay ${bd_dump:+--dump "$bd_dump"} "$tmp/t1.wasm" "test/barterd/$bd_log" >"$tmp/bd-out.txt" 2>"$tmp/b.err" || bd_status=$?
      awk '$1 != "dump"' "$tmp/bd-out.txt" >"$tmp/bd-$bd_log.txt"
      if [ "$bd_status" -ne "$bd_rc" ] || ! cmp -s "$tmp/bd-want.txt" "$tmp/bd-$bd_log.txt"; then
        echo "FAIL barterd replay $bd_log: want exit $bd_rc, got exit $bd_status, first bad line: $(paste -d '|' "$tmp/bd-want.txt" "$tmp/bd-$bd_log.txt" | awk -F '|' '$1 != $2 { print "want " $1 ", got " $2; exit }') $(head -n 1 "$tmp/b.err")"
        fail=$((fail + 1))
      fi
      if [ -n "$bd_dump" ]; then
        bd_dumps=$((bd_dumps + 1))
        awk -v d="$bd_dump" '$1 == "dump" && $2 == d {
          split(d, a, ":")
          if (NF != a[2] + 2) print "words", NF - 2
          for (i = 3; i <= NF; i++) if ($i != "0") print a[1] + i - 3, $i
        }' "$tmp/bd-out.txt" >"$tmp/bd-got-cells.txt"
        if [ ! -s "$tmp/bd-cells.txt" ] || ! cmp -s "$tmp/bd-cells.txt" "$tmp/bd-got-cells.txt"; then
          echo "FAIL barterd replay $bd_log dump $bd_dump: first bad cell: $(paste -d '|' "$tmp/bd-cells.txt" "$tmp/bd-got-cells.txt" | awk -F '|' '$1 != $2 { print "want " $1 ", got " $2; exit }')"
          fail=$((fail + 1))
        fi
      fi
      ;;
    *) ;;
  esac
done <test/barterd/expect.txt
[ "$bd_dumps" -eq 3 ] || { echo "FAIL barterd replay: $bd_dumps dump rows, want 3"; fail=$((fail + 1)); }
bd_logs=$(ls test/barterd/*.log | wc -l | tr -d ' ')
[ "$bd_rows" -eq "$bd_logs" ] || { echo "FAIL barterd replay: $bd_rows rows for $bd_logs logs"; fail=$((fail + 1)); }
echo "barterd replay: $bd_rows logs checked, $bd_dumps dumps"
# The lockstep verdicts: each line is `LOG FILE NAME`. The pinned guest
# verdict of test/eval/expect.txt (the evals rows above run it) and the last
# stdout line of the host must agree: `accept`, or `reject` and the reason.
bd_lock=0
while read -r bd_log bd_file bd_name; do
  bd_lock=$((bd_lock + 1))
  bd_guest=$(awk -v f="$bd_file" -v n="$bd_name" '$1 == f && $2 == n && $3 == "=>" { print $4 ($4 == "reject" ? " " $6 : ""); exit }' test/eval/expect.txt)
  bd_host=$(awk '{ a = $1; b = $(NF - 1); c = $NF } END { print (a == "head" ? "accept" : (b == "reject" ? "reject " c : "other")) }' "$tmp/bd-$bd_log.txt")
  [ -n "$bd_guest" ] && [ "$bd_guest" = "$bd_host" ] ||
    { echo "FAIL barterd lockstep $bd_log: the guest $bd_name gives '$bd_guest', the host gives '$bd_host'"; fail=$((fail + 1)); }
done <<'EOF'
replayRow.log params lsReplayRow
replayLate.log params lsReplayLate
replaySame.log params lsReplaySame
replayPoor.log params lsReplayPoor
stepReused.log spend lsFillReused
EOF
echo "barterd lockstep verdicts: $bd_lock checked"
# barterd price (C, test/pricetool.c). Mode A: 31 rows with a stub step.
# Mode B: 28 rows, the price lines of `barterd price` and of a loopback
# `barterd serve` with $tmp/t1.wasm and the logs of test/barterd/price.
bd_tool pricetool 31
bd_tool pricetool 28 build/barterd "$tmp/t1.wasm" test/barterd/price
# barterd replay --json (C, test/reporttool.c). Mode R: 23 rows. For each
# log of test/barterd/expect.txt a golden row (test/barterd/json), a
# grammar row (strict JSON, key sequence, value types) and a parity row
# (the text mode lines made again from the record); the limit record and
# 3 rows covering usage, input and output errors. Mode S: 11 rows from
# test/json/report-expect.txt, with a golden row and a grammar row for
# `langc [--kit] report PROG`, plus `static_missing_file`.
bd_tool reporttool 23 build/barterd "$tmp/t1.wasm" test/barterd
bd_tool reporttool 11 build/langc test/json
# barterd limit: 1000 steps do not complete the genesis step. The replay
# must exit 3 and print `halt genesis limit steps`.
bd_status=0
bd_got=$(build/barterd replay --limit 1000 "$tmp/t1.wasm" test/barterd/replayRow.log 2>/dev/null) || bd_status=$?
if [ "$bd_status:$bd_got" = "3:halt genesis limit steps" ]; then
  echo "barterd limit: exit 3, limit steps"
else
  echo "FAIL barterd limit: want exit 3 and halt genesis limit steps, got exit $bd_status: $bd_got"
  fail=$((fail + 1))
fi
# Q-S0-17 (b), S14c D-10. Report this row independently.
if ! host_boundary; then
  fail=$((fail + 1))
fi

# T2 Noir export: poseidon_nr table matches `build/poseidongen nrh`,
# test/noir/NAME.nr matches `langc noir test/noir/NAME.lang` (guest mode),
# test/noir/refuse/*.lang exits 1 with 0 stdout bytes and REFUSE_NOIR,
# noir/barter/src/lib.nr matches `langc noir test/noir/gov.lang`, the
# @PSCONST@ block matches `build/poseidongen nr`, closed stdout exits 2
# with IO, `build/cryptotool noirkat` writes the same 8 Noir KAT files, and
# `build/cryptotool noirguest` matches `langc --kit eval test/noir/kat.lang`
# on katMsg, katCrossYes, katCrossNo and katShareIt.
status=0
build/poseidongen nrh >"$tmp/ps-nrh.txt" 2>"$tmp/err" || status=$?
if [ "$status" -eq 0 ] && [ -s "$tmp/ps-nrh.txt" ] && cmp -s "$tmp/ps-nrh.txt" src/front/poseidon_nr.h; then
  echo "poseidon_nr table: $(wc -l <"$tmp/ps-nrh.txt" | tr -d ' ') lines, same as src/front/poseidon_nr.h"
else
  echo "FAIL poseidon_nr table: build/poseidongen nrh exit $status, the print is not src/front/poseidon_nr.h"
  fail=$((fail + 1))
fi
nrows=0
for want in $(printf '%s\n' test/noir/*.nr | LC_ALL=C sort); do
  nrows=$((nrows + 1))
  name=$(basename "$want" .nr)
  status=0
  build/langc noir "test/noir/$name.lang" >"$tmp/nr.out" 2>"$tmp/nr.err" || status=$?
  if [ "$status" -ne 0 ] || [ -s "$tmp/nr.err" ]; then
    echo "FAIL noir row $name: exit $status $(head -n 1 "$tmp/nr.err" | cut -c1-120)"
    fail=$((fail + 1))
  elif ! cmp -s "$want" "$tmp/nr.out"; then
    echo "FAIL noir row $name: the text is not $want: $(cmp "$want" "$tmp/nr.out" 2>&1 | cut -c1-120)"
    fail=$((fail + 1))
  fi
done
[ "$nrows" -eq 2 ] || { echo "FAIL noir rows: $nrows rows, want 2"; fail=$((fail + 1)); }
echo "noir rows: $nrows checked"
nrefs=0
for src in $(printf '%s\n' test/noir/refuse/*.lang | LC_ALL=C sort); do
  nrefs=$((nrefs + 1))
  name=$(basename "$src" .lang)
  status=0
  build/langc noir "$src" >"$tmp/nrf.out" 2>"$tmp/nrf.err" || status=$?
  first=$(head -n 1 "$tmp/nrf.err")
  case "$status:$(test -s "$tmp/nrf.out" && echo nonempty || echo empty):$first" in
    '1:empty:langc: REFUSE_NOIR: '*) ;;
    *) echo "FAIL noir refusal $name: exit $status $(wc -c <"$tmp/nrf.out") bytes: $first"; fail=$((fail + 1)) ;;
  esac
done
[ "$nrefs" -eq 1 ] || { echo "FAIL noir refusals: $nrefs rows, want 1"; fail=$((fail + 1)); }
echo "noir refusals: $nrefs checked"
status=0
build/langc noir test/noir/gov.lang >"$tmp/np.out" 2>"$tmp/np.err" || status=$?
if [ "$status" -ne 0 ] || [ -s "$tmp/np.err" ]; then
  echo "FAIL noir package: exit $status $(head -n 1 "$tmp/np.err" | cut -c1-120)"
  fail=$((fail + 1))
elif ! cmp -s noir/barter/src/lib.nr "$tmp/np.out"; then
  echo "FAIL noir package: noir/barter/src/lib.nr is not the emitted text: $(cmp noir/barter/src/lib.nr "$tmp/np.out" 2>&1 | cut -c1-120)"
  fail=$((fail + 1))
fi
echo "noir package: 1 checked"
status=0
build/poseidongen nr >"$tmp/ps-noir-want.txt" 2>"$tmp/err" || status=$?
build/langc noir test/noir/gov.lang >"$tmp/noir-const-full.nr" 2>>"$tmp/err" || status=$((status + 10))
awk '/^\/\/ @PSCONST@ begin/,/^\/\/ @PSCONST@ end/' "$tmp/noir-const-full.nr" >"$tmp/ps-noir-got.txt"
if [ "$status" -eq 0 ] && [ -s "$tmp/ps-noir-want.txt" ] && cmp -s "$tmp/ps-noir-want.txt" "$tmp/ps-noir-got.txt"; then
  echo "noir constants: 1 checked"
else
  echo "FAIL noir constants: exit $status, emitted @PSCONST@ block is not build/poseidongen nr"
  fail=$((fail + 1))
fi
status=0
build/langc noir test/noir/gov.lang >&- 2>"$tmp/nio.err" || status=$?
first=$(head -n 1 "$tmp/nio.err")
case "$status:$first" in
  '2:langc: IO: '*) ;;
  *) echo "FAIL noir io: exit $status: $first"; fail=$((fail + 1)) ;;
esac
echo "noir io: 1 checked"
mkdir -p "$tmp/nk/intent/src" "$tmp/nk/cross/src" "$tmp/nk/elig/src" "$tmp/nk/share/src"
status=0
build/cryptotool noirkat "$tmp/nk" >"$tmp/nk.out" 2>"$tmp/nk.err" || status=$?
if [ "$status" -ne 0 ] || [ -s "$tmp/nk.out" ] || [ -s "$tmp/nk.err" ]; then
  echo "FAIL noir kat: cryptotool exit $status $(head -n 1 "$tmp/nk.err" | cut -c1-120)"
  fail=$((fail + 1))
fi
nkats=0
for rel in intent/Prover.toml intent/src/kat.nr cross/Prover.toml cross/src/kat.nr elig/Prover.toml elig/src/kat.nr share/Prover.toml share/src/kat.nr; do
  nkats=$((nkats + 1))
  if ! cmp -s "noir/$rel" "$tmp/nk/$rel"; then
    echo "FAIL noir kat $rel: $(cmp "noir/$rel" "$tmp/nk/$rel" 2>&1 | cut -c1-120)"
    fail=$((fail + 1))
  fi
done
[ "$nkats" -eq 8 ] || { echo "FAIL noir kat: $nkats files, want 8"; fail=$((fail + 1)); }
echo "noir kat: $nkats checked"
status=0
build/cryptotool noirguest >"$tmp/ng-want.txt" 2>"$tmp/ng.err" || status=$?
nglines=$(wc -l <"$tmp/ng-want.txt" | tr -d ' ')
if [ "$status" -ne 0 ] || [ -s "$tmp/ng.err" ] || [ "$nglines" -ne 4 ]; then
  echo "FAIL noir guest parity: cryptotool exit $status ($nglines lines) $(head -n 1 "$tmp/ng.err" | cut -c1-120)"
  fail=$((fail + 1))
fi
: >"$tmp/ng-got.txt"
ng=0
for name in katMsg katCrossYes katCrossNo katShareIt; do
  ng=$((ng + 1))
  want=$(awk -v n="$ng" 'NR == n { print; exit }' "$tmp/ng-want.txt")
  status=0
  build/langc --kit eval test/noir/kat.lang "$name" >"$tmp/ng-one.out" 2>"$tmp/ng-eval.err" || status=$?
  cat "$tmp/ng-one.out" >>"$tmp/ng-got.txt"
  got=$(cat "$tmp/ng-one.out")
  n1=$(wc -l <"$tmp/ng-one.out" | tr -d ' ')
  if [ "$status" -ne 0 ] || [ -s "$tmp/ng-eval.err" ] || [ "$n1" -ne 1 ] || [ -z "$want" ] || [ "$got" != "$want" ]; then
    echo "FAIL noir guest parity $name: exit $status ($n1 lines) want [$want] got [$got] $(head -n 1 "$tmp/ng-eval.err" | cut -c1-120)"
    fail=$((fail + 1))
  fi
done
if ! cmp -s "$tmp/ng-want.txt" "$tmp/ng-got.txt"; then
  echo "FAIL noir guest parity: the output is not build/cryptotool noirguest"
  fail=$((fail + 1))
fi
[ "$ng" -eq 4 ] || { echo "FAIL noir guest parity: $ng rows, want 4"; fail=$((fail + 1)); }
echo "noir guest parity: $ng checked"

# T3 TFHE export and simulator:
# `tfhe rows`: test/tfhe/NAME.jsonl matches `langc tfhe test/tfhe/NAME.lang`
# (small uses --amt 4 --ht 3).
# `tfhe refusals`: test/tfhe/refuse/*.lang exits 1 with 0 stdout bytes and
# REFUSE_DEPTH.
# `tfhe io`: closed stdout exits 2 with IO.
# `tfhe sim`: `build/tfhetool sim` checks each test/tfhe/*.jsonl file and
# prints the exact gate, depth, bound, and vector line.
# `tfhe guest parity`: `build/langc --kit eval test/tfhe/parity.lang` matches
# `build/tfhetool guest` on small.jsonl and gov.jsonl across all 10 vectors.
trows=0
for want in $(printf '%s\n' test/tfhe/*.jsonl | LC_ALL=C sort); do
  trows=$((trows + 1))
  name=$(basename "$want" .jsonl)
  status=0
  if [ "$name" = small ]; then
    build/langc tfhe "test/tfhe/$name.lang" --amt 4 --ht 3 >"$tmp/tf.out" 2>"$tmp/tf.err" || status=$?
  else
    build/langc tfhe "test/tfhe/$name.lang" >"$tmp/tf.out" 2>"$tmp/tf.err" || status=$?
  fi
  if [ "$status" -ne 0 ] || [ -s "$tmp/tf.err" ]; then
    echo "FAIL tfhe row $name: exit $status $(head -n 1 "$tmp/tf.err" | cut -c1-120)"
    fail=$((fail + 1))
  elif ! cmp -s "$want" "$tmp/tf.out"; then
    echo "FAIL tfhe row $name: the text is not $want: $(cmp "$want" "$tmp/tf.out" 2>&1 | cut -c1-120)"
    fail=$((fail + 1))
  fi
done
[ "$trows" -eq 3 ] || { echo "FAIL tfhe rows: $trows rows, want 3"; fail=$((fail + 1)); }
echo "tfhe rows: $trows checked"
trefs=0
for src in $(printf '%s\n' test/tfhe/refuse/*.lang | LC_ALL=C sort); do
  trefs=$((trefs + 1))
  name=$(basename "$src" .lang)
  status=0
  build/langc tfhe "$src" >"$tmp/trf.out" 2>"$tmp/trf.err" || status=$?
  first=$(head -n 1 "$tmp/trf.err")
  case "$status:$(test -s "$tmp/trf.out" && echo nonempty || echo empty):$first" in
    '1:empty:langc: REFUSE_DEPTH: '*) ;;
    *) echo "FAIL tfhe refusal $name: exit $status $(wc -c <"$tmp/trf.out") bytes: $first"; fail=$((fail + 1)) ;;
  esac
done
[ "$trefs" -eq 1 ] || { echo "FAIL tfhe refusals: $trefs rows, want 1"; fail=$((fail + 1)); }
echo "tfhe refusals: $trefs checked"
status=0
build/langc tfhe test/tfhe/small.lang --amt 4 --ht 3 >&- 2>"$tmp/tio.err" || status=$?
first=$(head -n 1 "$tmp/tio.err")
case "$status:$first" in
  '2:langc: IO: '*) ;;
  *) echo "FAIL tfhe io: exit $status: $first"; fail=$((fail + 1)) ;;
esac
echo "tfhe io: 1 checked"
tsims=0
for want in $(printf '%s\n' test/tfhe/*.jsonl | LC_ALL=C sort); do
  tsims=$((tsims + 1))
  name=$(basename "$want" .jsonl)
  if [ "$name" = small ]; then
    expect='sim cross: amt 4 ht 3 gates 434 depth 22 bound 23 vectors 2097152 all'
  else
    expect='sim cross: amt 64 ht 32 gates 74041 depth 206 bound 207 vectors 1099 fixed'
  fi
  status=0
  build/tfhetool sim "$want" >"$tmp/tsim.out" 2>"$tmp/tsim.err" || status=$?
  got=$(cat "$tmp/tsim.out")
  n1=$(wc -l <"$tmp/tsim.out" | tr -d ' ')
  if [ "$status" -ne 0 ] || [ -s "$tmp/tsim.err" ] || [ "$n1" -ne 1 ] || [ "$got" != "$expect" ]; then
    echo "FAIL tfhe sim $name: exit $status ($n1 lines) want [$expect] got [$got] $(head -n 1 "$tmp/tsim.err" | cut -c1-120)"
    fail=$((fail + 1))
  fi
done
[ "$tsims" -eq 3 ] || { echo "FAIL tfhe sim: $tsims rows, want 3"; fail=$((fail + 1)); }
echo "tfhe sim: $tsims checked"
: >"$tmp/tg-got.txt"
tg=0
for name in parLt parGt parTie parGtOne parLtOne parSwapYes parSwapNo parHcNo parSNo parSYes; do
  tg=$((tg + 1))
  status=0
  build/langc --kit eval test/tfhe/parity.lang "$name" >"$tmp/tg-one.out" 2>"$tmp/tg-eval.err" || status=$?
  cat "$tmp/tg-one.out" >>"$tmp/tg-got.txt"
  n1=$(wc -l <"$tmp/tg-one.out" | tr -d ' ')
  if [ "$status" -ne 0 ] || [ -s "$tmp/tg-eval.err" ] || [ "$n1" -ne 1 ]; then
    echo "FAIL tfhe guest parity $name: exit $status ($n1 lines) $(head -n 1 "$tmp/tg-eval.err" | cut -c1-120)"
    fail=$((fail + 1))
  fi
done
for name in small gov; do
  status=0
  build/tfhetool guest "test/tfhe/$name.jsonl" >"$tmp/tg-want.txt" 2>"$tmp/tg-tool.err" || status=$?
  tglines=$(wc -l <"$tmp/tg-want.txt" | tr -d ' ')
  if [ "$status" -ne 0 ] || [ -s "$tmp/tg-tool.err" ] || [ "$tglines" -ne 10 ]; then
    echo "FAIL tfhe guest parity $name: tfhetool exit $status ($tglines lines) $(head -n 1 "$tmp/tg-tool.err" | cut -c1-120)"
    fail=$((fail + 1))
  elif ! cmp -s "$tmp/tg-want.txt" "$tmp/tg-got.txt"; then
    echo "FAIL tfhe guest parity $name: the output is not build/tfhetool guest test/tfhe/$name.jsonl"
    fail=$((fail + 1))
  fi
done
[ "$tg" -eq 10 ] || { echo "FAIL tfhe guest parity: $tg rows, want 10"; fail=$((fail + 1)); }
echo "tfhe guest parity: $tg checked"

# T4 Bristol Fashion circuit export and checker:
# `bristol rows`: `langc bristol test/tfhe/small.lang` matches
# test/bristol/tiny.txt with --amt 1 --ht 1 and test/bristol/small.txt with
# --amt 4 --ht 3. `langc bristol` on test/tfhe/gov.lang and on
# test/tfhe/none.lang matches test/bristol/full.txt, because the circuit does
# not change with the program.
# `bristol refusals`: test/bristol/refuse/*.lang exits 1 with 0 stdout bytes
# and REFUSE_DIV.
# `bristol io`: closed stdout exits 2 with IO.
# `bristol sim`: `build/bristoltool sim` checks each test/bristol/*.txt file
# and prints the exact wire, gate, and vector line.
# `bristol tool rejects`: `build/bristoltool sim` exits 1 with 0 stdout bytes
# and the exact reason line on each test/bristol/bad/*.txt file.
# `bristol guest parity`: `build/langc --kit eval test/tfhe/parity.lang` matches
# `build/bristoltool guest` on small.txt and full.txt across all 10 vectors.
brows=0
for name in tiny small gov none; do
  brows=$((brows + 1))
  status=0
  case "$name" in
    tiny)
      want=test/bristol/tiny.txt
      build/langc bristol test/tfhe/small.lang --amt 1 --ht 1 >"$tmp/br.out" 2>"$tmp/br.err" || status=$?
      ;;
    small)
      want=test/bristol/small.txt
      build/langc bristol test/tfhe/small.lang --amt 4 --ht 3 >"$tmp/br.out" 2>"$tmp/br.err" || status=$?
      ;;
    *)
      want=test/bristol/full.txt
      build/langc bristol "test/tfhe/$name.lang" >"$tmp/br.out" 2>"$tmp/br.err" || status=$?
      ;;
  esac
  if [ "$status" -ne 0 ] || [ -s "$tmp/br.err" ]; then
    echo "FAIL bristol row $name: exit $status $(head -n 1 "$tmp/br.err" | cut -c1-120)"
    fail=$((fail + 1))
  elif ! cmp -s "$want" "$tmp/br.out"; then
    echo "FAIL bristol row $name: the text is not $want: $(cmp "$want" "$tmp/br.out" 2>&1 | cut -c1-120)"
    fail=$((fail + 1))
  fi
done
[ "$brows" -eq 4 ] || { echo "FAIL bristol rows: $brows rows, want 4"; fail=$((fail + 1)); }
echo "bristol rows: $brows checked"
brefs=0
for src in $(printf '%s\n' test/bristol/refuse/*.lang | LC_ALL=C sort); do
  brefs=$((brefs + 1))
  name=$(basename "$src" .lang)
  status=0
  build/langc bristol "$src" >"$tmp/brf.out" 2>"$tmp/brf.err" || status=$?
  first=$(head -n 1 "$tmp/brf.err")
  case "$status:$(test -s "$tmp/brf.out" && echo nonempty || echo empty):$first" in
    '1:empty:langc: REFUSE_DIV: '*) ;;
    *) echo "FAIL bristol refusal $name: exit $status $(wc -c <"$tmp/brf.out") bytes: $first"; fail=$((fail + 1)) ;;
  esac
done
[ "$brefs" -eq 1 ] || { echo "FAIL bristol refusals: $brefs rows, want 1"; fail=$((fail + 1)); }
echo "bristol refusals: $brefs checked"
status=0
build/langc bristol test/tfhe/small.lang --amt 4 --ht 3 >&- 2>"$tmp/bio.err" || status=$?
first=$(head -n 1 "$tmp/bio.err")
case "$status:$first" in
  '2:langc: IO: '*) ;;
  *) echo "FAIL bristol io: exit $status: $first"; fail=$((fail + 1)) ;;
esac
echo "bristol io: 1 checked"
bsims=0
for want in $(printf '%s\n' test/bristol/*.txt | LC_ALL=C sort); do
  bsims=$((bsims + 1))
  name=$(basename "$want" .txt)
  case "$name" in
    tiny) expect='sim cross: amt 1 ht 1 wires 35 gates 29 and 15 xor 12 inv 2 vectors 64 all' ;;
    small) expect='sim cross: amt 4 ht 3 wires 446 gates 425 and 159 xor 264 inv 2 vectors 2097152 all' ;;
    *) expect='sim cross: amt 64 ht 32 wires 73823 gates 73535 and 24676 xor 48857 inv 2 vectors 1099 fixed' ;;
  esac
  status=0
  build/bristoltool sim "$want" >"$tmp/bsim.out" 2>"$tmp/bsim.err" || status=$?
  got=$(cat "$tmp/bsim.out")
  n1=$(wc -l <"$tmp/bsim.out" | tr -d ' ')
  if [ "$status" -ne 0 ] || [ -s "$tmp/bsim.err" ] || [ "$n1" -ne 1 ] || [ "$got" != "$expect" ]; then
    echo "FAIL bristol sim $name: exit $status ($n1 lines) want [$expect] got [$got] $(head -n 1 "$tmp/bsim.err" | cut -c1-120)"
    fail=$((fail + 1))
  fi
done
[ "$bsims" -eq 3 ] || { echo "FAIL bristol sim: $bsims rows, want 3"; fail=$((fail + 1)); }
echo "bristol sim: $bsims checked"
bbad=0
for src in $(printf '%s\n' test/bristol/bad/*.txt | LC_ALL=C sort); do
  bbad=$((bbad + 1))
  name=$(basename "$src" .txt)
  case "$name" in
    eqw-op) expect='line 34: the operation is not XOR or AND with 2 inputs, or INV with 1 input' ;;
    forward-wire) expect='line 13: an input of a gate is not below its output wire' ;;
    gate-count) expect='line 2: the wire count of line 1 is not the input count plus the gate count' ;;
    output-not-last) expect='wire 31 is not read' ;;
    trailing-space) expect='line 2: the line does not end after its last field' ;;
    *) expect='the gate has no reason line for this file' ;;
  esac
  status=0
  build/bristoltool sim "$src" >"$tmp/bbad.out" 2>"$tmp/bbad.err" || status=$?
  first=$(head -n 1 "$tmp/bbad.err")
  case "$status:$(test -s "$tmp/bbad.out" && echo nonempty || echo empty):$first" in
    "1:empty:bristoltool: $src: $expect") ;;
    *) echo "FAIL bristol tool reject $name: exit $status $(wc -c <"$tmp/bbad.out") bytes: want [$expect] got [$first]"; fail=$((fail + 1)) ;;
  esac
done
[ "$bbad" -eq 5 ] || { echo "FAIL bristol tool rejects: $bbad rows, want 5"; fail=$((fail + 1)); }
echo "bristol tool rejects: $bbad checked"
: >"$tmp/bg-got.txt"
bg=0
for name in parLt parGt parTie parGtOne parLtOne parSwapYes parSwapNo parHcNo parSNo parSYes; do
  bg=$((bg + 1))
  status=0
  build/langc --kit eval test/tfhe/parity.lang "$name" >"$tmp/bg-one.out" 2>"$tmp/bg-eval.err" || status=$?
  cat "$tmp/bg-one.out" >>"$tmp/bg-got.txt"
  n1=$(wc -l <"$tmp/bg-one.out" | tr -d ' ')
  if [ "$status" -ne 0 ] || [ -s "$tmp/bg-eval.err" ] || [ "$n1" -ne 1 ]; then
    echo "FAIL bristol guest parity $name: exit $status ($n1 lines) $(head -n 1 "$tmp/bg-eval.err" | cut -c1-120)"
    fail=$((fail + 1))
  fi
done
for name in small full; do
  status=0
  build/bristoltool guest "test/bristol/$name.txt" >"$tmp/bg-want.txt" 2>"$tmp/bg-tool.err" || status=$?
  bglines=$(wc -l <"$tmp/bg-want.txt" | tr -d ' ')
  if [ "$status" -ne 0 ] || [ -s "$tmp/bg-tool.err" ] || [ "$bglines" -ne 10 ]; then
    echo "FAIL bristol guest parity $name: bristoltool exit $status ($bglines lines) $(head -n 1 "$tmp/bg-tool.err" | cut -c1-120)"
    fail=$((fail + 1))
  elif ! cmp -s "$tmp/bg-want.txt" "$tmp/bg-got.txt"; then
    echo "FAIL bristol guest parity $name: the output is not build/bristoltool guest test/bristol/$name.txt"
    fail=$((fail + 1))
  fi
done
[ "$bg" -eq 10 ] || { echo "FAIL bristol guest parity: $bg rows, want 10"; fail=$((fail + 1)); }
echo "bristol guest parity: $bg checked"

status=0
build/langc 2>/dev/null || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc --kit 2>/dev/null || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage --kit: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc noir 2>/dev/null || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage noir: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc tfhe >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage tfhe: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc tfhe test/tfhe/small.lang --amt 0 >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage tfhe --amt 0: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc tfhe test/tfhe/small.lang --amt 65 >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage tfhe --amt 65: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc tfhe test/tfhe/small.lang --ht 0 >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage tfhe --ht 0: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc tfhe test/tfhe/small.lang --ht 33 >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage tfhe --ht 33: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc tfhe test/tfhe/small.lang --unknown >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage tfhe unknown: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc bristol >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage bristol: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc bristol test/tfhe/small.lang --amt 0 >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage bristol --amt 0: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc bristol test/tfhe/small.lang --amt 65 >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage bristol --amt 65: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc bristol test/tfhe/small.lang --ht 0 >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage bristol --ht 0: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc bristol test/tfhe/small.lang --ht 33 >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage bristol --ht 33: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc bristol test/tfhe/small.lang --unknown >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage bristol unknown: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc check "$tmp/missing.lang" 2>/dev/null || status=$?
[ "$status" -eq 2 ] || { echo "FAIL missing file: want exit 2, got $status"; fail=$((fail + 1)); }
rm -rf "$tmp"

if rg -n '\x{2013}|\x{2014}' . >/dev/null; then
  echo "FAIL: an em-dash or en-dash is in the kit"
  fail=$((fail + 1))
fi
echo "gate: $fail failures"
[ "$fail" -eq 0 ]
