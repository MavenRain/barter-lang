#!/bin/sh
# make.sh: makes the FB fixture of test/crypto/honk.lang. test/gate.sh does
# not run this script.
#
#   sh test/crypto/honk/fb/make.sh prove OUT
#     Copies the circuit to OUT. Then nargo compiles it and calculates the
#     witness, and bb writes OUT/proof, OUT/vk and OUT/public_inputs. The
#     tools are nargo 1.0.0 and bb 6.0.0: set NARGO and BB if the tools are
#     not in PATH, and set CRS to use a local CRS directory. A new run gives
#     new proof bytes. The key and the public inputs stay the same.
#     The prove run of record used 4403155648 bytes at its peak: above 4 GB.
#
#   sh test/crypto/honk/fb/make.sh lists OUT
#     Prints hkFbProof, hkFbVk and hkFbPub from the 3 files of OUT. Each
#     Word is 4 bytes of a file (stream order, the first byte is the high
#     byte). Each chunk holds 64 Words (8 values of 256 bits); the last
#     chunk can be shorter.

# words NAME FILE: prints FILE as a chunk list def.
words() {
  od -v -An -tx1 "$2" | awk -v name="$1" '
function word(w) { return "0x" b[4 * w] b[4 * w + 1] b[4 * w + 2] b[4 * w + 3] "w" }
{ for (i = 1; i <= NF; i++) b[n++] = $i }
END {
  if (n == 0 || n % 32 != 0) { print "make.sh: the length of " name " is not a multiple of 32 bytes" > "/dev/stderr"; exit 1 }
  nw = n / 4
  nc = int((nw + 63) / 64)
  printf "def %s : WLL :=\n", name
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

if [ $# -ne 2 ]; then
  echo "usage: sh test/crypto/honk/fb/make.sh prove|lists OUT" >&2
  exit 2
fi
case "$1" in
prove)
  src=$(dirname "$0")
  mkdir -p "$2/src" || exit 1
  out=$(cd "$2" && pwd) || exit 1
  cp "$src/Nargo.toml" "$src/Prover.toml" "$out/" || exit 1
  cp "$src/src/main.nr" "$out/src/" || exit 1
  "${NARGO:-nargo}" compile --program-dir "$out" >"$out/log.txt" 2>&1 || { echo "make.sh: nargo compile failed: see $out/log.txt" >&2; exit 1; }
  "${NARGO:-nargo}" execute --program-dir "$out" >>"$out/log.txt" 2>&1 || { echo "make.sh: nargo execute failed: see $out/log.txt" >&2; exit 1; }
  set -- prove -b "$out/target/f22m.json" -w "$out/target/f22m.gz" -o "$out" -t evm --write_vk --verify
  if [ -n "$CRS" ]; then
    set -- "$@" -c "$CRS"
  fi
  "${BB:-bb}" "$@" >>"$out/log.txt" 2>&1 || { echo "make.sh: bb prove failed: see $out/log.txt" >&2; exit 1; }
  ;;
lists)
  words hkFbProof "$2/proof" && words hkFbVk "$2/vk" && words hkFbPub "$2/public_inputs"
  ;;
*)
  echo "usage: sh test/crypto/honk/fb/make.sh prove|lists OUT" >&2
  exit 2
  ;;
esac
