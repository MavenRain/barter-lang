#!/bin/sh
# make.sh: runs the Noir tools on the 4 circuits of this directory (intent,
# cross, elig, share). test/gate.sh does not run this script.
#
#   sh noir/make.sh test
#     Runs the tests of each circuit. A compiler warning is an error.
#
#   sh noir/make.sh info
#     Prints the opcode counts of each circuit.
#
#   sh noir/make.sh prove OUT
#     For each circuit P, nargo compiles it and calculates the witness of
#     its Prover.toml. Then bb writes OUT/P/proof, OUT/P/vk and
#     OUT/P/public_inputs and makes sure that the proof is correct. A new
#     run gives new proof bytes. The key and the public inputs stay the
#     same.
#
#   sh noir/make.sh lists OUT
#     Prints shareVk, sharePubA and sharePrfA from OUT/share/vk,
#     OUT/share/public_inputs and OUT/share/proof. Each Word is 4 bytes of
#     a file (stream order, the first byte is the high byte). Each chunk
#     holds 64 Words (8 values of 256 bits); the last chunk can be shorter.
#     This command does not run nargo or bb.
#
# The tools are nargo 1.0.0 and bb 6.0.0: set NARGO and BB if the tools are
# not in PATH, and set CRS to use a local CRS directory. The script stops
# with exit status 1 if a tool has a different version. nargo writes its
# files to noir/P/target.

usage() {
  echo "usage: sh noir/make.sh test|info|prove OUT|lists OUT" >&2
  exit 2
}

# words HEAD FILE: prints FILE as a chunk list def. The first line of the
# print is "HEAD : WLL :=".
words() {
  if [ ! -f "$2" ]; then
    echo "make.sh: $2 is not a file" >&2
    return 1
  fi
  od -v -An -tx1 "$2" | awk -v head="$1" -v file="$2" '
function word(w) { return "0x" b[4 * w] b[4 * w + 1] b[4 * w + 2] b[4 * w + 3] "w" }
{ for (i = 1; i <= NF; i++) b[n++] = $i }
END {
  if (n == 0 || n % 32 != 0) { print "make.sh: the length of " file " is not a multiple of 32 bytes" > "/dev/stderr"; exit 1 }
  nw = n / 4
  nc = int((nw + 63) / 64)
  printf "%s : WLL :=\n", head
  for (c = 0; c < nc; c++) {
    lo = 64 * c
    hi = lo + 64
    if (hi > nw) hi = nw
    printf "  wllCons ("
    for (w = lo; w < hi; w++) {
      if (w > lo && (w - lo) % 8 == 0) printf "\n    "
      if (w < hi - 1) printf "wlCons %s (", word(w)
      else printf "wlCons %s wlNil", word(w)
    }
    for (w = lo; w < hi - 1; w++) printf ")"
    printf ")"
    if (c < nc - 1) printf " (\n"
    else { printf " wllNil"; for (k = 0; k < nc - 1; k++) printf ")"; printf "\n" }
  }
}'
}

NARGO=${NARGO:-nargo}
BB=${BB:-bb}
PKGS="intent cross elig share"
nl='
'

case "$1" in
test | info) [ $# -eq 1 ] || usage ;;
prove | lists) [ $# -eq 2 ] || usage ;;
*) usage ;;
esac

# lists reads the 3 files only: no tool version is necessary.
if [ "$1" = lists ]; then
  words "opaque def shareVk" "$2/share/vk" || exit 1
  words "def sharePubA" "$2/share/public_inputs" || exit 1
  words "def sharePrfA" "$2/share/proof" || exit 1
  exit 0
fi

dir=$(cd "$(dirname "$0")" && pwd) || exit 1

# Line 1 of the version text of nargo must be the pinned version.
nargo_version=$("$NARGO" --version 2>/dev/null)
case "$nargo_version" in
"nargo version = 1.0.0" | "nargo version = 1.0.0$nl"*) ;;
*)
  echo "make.sh: nargo 1.0.0 is necessary" >&2
  exit 1
  ;;
esac

case "$1" in
test)
  for p in $PKGS; do
    "$NARGO" test --program-dir "$dir/$p" --test-threads 2 --deny-warnings || exit 1
  done
  ;;
info)
  for p in $PKGS; do
    "$NARGO" info --program-dir "$dir/$p" || exit 1
  done
  ;;
prove)
  if [ "$("$BB" --version 2>/dev/null)" != "6.0.0" ]; then
    echo "make.sh: bb 6.0.0 is necessary" >&2
    exit 1
  fi
  mkdir -p "$2" || exit 1
  out=$(cd "$2" && pwd) || exit 1
  for p in $PKGS; do
    mkdir -p "$out/$p" || exit 1
    "$NARGO" compile --program-dir "$dir/$p" || exit 1
    "$NARGO" execute --program-dir "$dir/$p" || exit 1
    set -- prove -b "$dir/$p/target/$p.json" -w "$dir/$p/target/$p.gz" -o "$out/$p" -t evm --write_vk --verify
    if [ -n "$CRS" ]; then
      set -- "$@" -c "$CRS"
    fi
    "$BB" "$@" || exit 1
  done
  ;;
esac
