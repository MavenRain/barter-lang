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
# The tools are nargo 1.0.0 and bb 6.0.0: set NARGO and BB if the tools are
# not in PATH, and set CRS to use a local CRS directory. The script stops
# with exit status 1 if a tool has a different version. nargo writes its
# files to noir/P/target.

usage() {
  echo "usage: sh noir/make.sh test|info|prove OUT" >&2
  exit 2
}

NARGO=${NARGO:-nargo}
BB=${BB:-bb}
PKGS="intent cross elig share"
nl='
'

case "$1" in
test | info) [ $# -eq 1 ] || usage ;;
prove) [ $# -eq 2 ] || usage ;;
*) usage ;;
esac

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
