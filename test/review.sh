#!/bin/sh
# Regression checks for the staged compiler review.
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/lang-review.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# S10 (Q-S0-17 (b), D-4): the replay host and wrktool have no crypto code.
# These checks read source text only, thus they run before each check that
# uses the build.
if rg -n -i 'crypto/|keccak|poseidon|bn254|schnorr|honk|pairing|u256' src/barterd test/barterdtool.c test/wrktool.c test/wrkparamtool.c test/pricetool.c test/reporttool.c test/barterd >"$tmp/found"; then
  echo "review: the replay host has a crypto reference: $(head -n 1 "$tmp/found" | cut -c 1-160)"
  exit 1
fi
if rg -n '^(BARTERD|WRK|PRICE|REPORT)_[A-Z_]* *=.*src/(crypto|front)' Makefile >"$tmp/found"; then
  echo "review: a replay host list of the Makefile names src/crypto or src/front: $(head -n 1 "$tmp/found" | cut -c 1-160)"
  exit 1
fi
if rg -n '#include "(front|crypto)/' src/barterd test/wrktool.c test/wrkparamtool.c test/reporttool.c >"$tmp/found"; then
  echo "review: the replay host has an include of front/ or crypto/: $(head -n 1 "$tmp/found" | cut -c 1-160)"
  exit 1
fi
# The replay host, wrktool, their tools and fixtures are ASCII text.
if rg -n '[^\x00-\x7F]' src/barterd test/barterdtool.c test/wrktool.c test/wrkparamtool.c test/pricetool.c test/reporttool.c test/barterd >"$tmp/found"; then
  echo "review: the replay host has a byte that is not ASCII: $(head -n 1 "$tmp/found" | cut -c 1-160)"
  exit 1
fi

cat >"$tmp/capture.lang" <<'EOF'
def keep : Nat -> Nat -> Nat := fun x y => x
def value : Unit -> Nat -> Nat -> Nat := fun u y => keep y
EOF
normal=$(build/langc --kit eval "$tmp/capture.lang" value)
printf 'def value : Unit -> Nat -> Nat -> Nat := %s\ndef answer : Nat := value unit 4 9\n' "$normal" >"$tmp/roundtrip.lang"
test "$(build/langc --kit eval "$tmp/roundtrip.lang" answer)" = 4

# Reducing a closure can expose a constructor with the binder's old name.
cat >"$tmp/constructor.lang" <<'EOF'
def constant : Unit -> Flag := fun u => flagYes
def value : Unit -> Flag := fun flagYes => constant flagYes
EOF
normal=$(build/langc --kit eval "$tmp/constructor.lang" value)
printf 'def value : Unit -> Flag := %s\ndef answer : Nat := flagIf (value unit) 1 2\n' "$normal" >"$tmp/roundtrip.lang"
test "$(build/langc --kit eval "$tmp/roundtrip.lang" answer)" = 1

# A generated eta binder must also print as a source identifier.
printf 'def value : Unit -> Nat -> Nat -> Option Nat := fun u => natAdd\n' >"$tmp/eta.lang"
normal=$(build/langc --kit eval "$tmp/eta.lang" value)
printf 'def value : Unit -> Nat -> Nat -> Option Nat := %s\ndef answer : Option Nat := value unit 4 9\n' "$normal" >"$tmp/roundtrip.lang"
test "$(build/langc --kit eval "$tmp/roundtrip.lang" answer)" = 13

# More than 64 live binders used to read past the printer's name table.
awk 'BEGIN {
  printf "def value : "; for (i = 0; i < 70; i++) printf "Unit -> ";
  printf "Unit := fun "; for (i = 0; i < 70; i++) printf "u%d ", i;
  print "=> u69"
}' >"$tmp/binders.lang"
awk 'BEGIN {
  for (i = 0; i < 70; i++) printf "fun u%d => ", i;
  print "u69"
}' >"$tmp/want"
build/langc --kit eval "$tmp/binders.lang" value >"$tmp/got"
cmp "$tmp/want" "$tmp/got"

# bind preserves a Sum error and can change the success type.
cat >"$tmp/sum.lang" <<'EOF'
def input : Sum Nat Nat := inl 7
def output : Sum Nat Flag := bind input (fun x => inr flagYes)
def right : Sum Nat Nat := inr 7
def mapped : Sum Nat Flag := bind right (fun x => inr flagYes)
EOF
test "$(build/langc --kit eval "$tmp/sum.lang" output)" = 'inl 7'
test "$(build/langc --kit eval "$tmp/sum.lang" mapped)" = 'inr flagYes'
# A truncated normal form must not be reported as successful evaluation.
printf 'def value : List Nat := fold (fun xs => cons 0 xs) nil 10000\n' >"$tmp/large.lang"
status=0
build/langc --kit eval "$tmp/large.lang" value >"$tmp/got" 2>"$tmp/err" || status=$?
test "$status" = 1
test ! -s "$tmp/got"
case "$(cat "$tmp/err")" in
  'langc: EVAL_PRINT:'*) ;;
  *) exit 1 ;;
esac
# The sample domain is gone (S2, R21): its names are free for a program.
printf 'def red : Nat := 1\ndef Color : Nat := 2\ndef lineTotal : Option Nat := natAdd red Color\n' >"$tmp/free.lang"
test "$(build/langc --kit eval "$tmp/free.lang" lineTotal)" = 3
echo 'review regressions: passed'
