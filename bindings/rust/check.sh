#!/bin/sh
# The binding's declarations against npf.h: the two checks of ctest
# (rust_layout, rust_abi) and of a release (README.md). Neither links libnpf
# nor uses the network.
#   check.sh layout    npf-sys's structures against the C compiler's sizes and
#                      offsets (npf-sys/tests/layout.rs, csrc/layout.c)
#   check.sh abi       its functions, structures, callback types and constants
#                      against what bindgen makes of npf.h (abi-check)
# Exit 77 (ctest: skipped) when it cannot run here: no cargo (NPF_CARGO, else
# cargo), its crates not in cargo's local cache, or (abi) no libclang.
set -eu
cargo=${NPF_CARGO:-cargo}
command -v "$cargo" > /dev/null || { echo "SKIP: no cargo"; exit 77; }
cd "$(dirname "$0")"
case ${1:-} in
layout) set -- test --offline -p npf-sys --test layout ;;
abi) cd abi-check; set -- run --offline --quiet ;;
*) echo "usage: check.sh layout|abi" >&2; exit 2 ;;
esac
why=$("$cargo" metadata --offline --format-version 1 2>&1 > /dev/null) || {
    echo "$why"
    echo "SKIP: the crates are not in cargo's local cache"
    exit 77
}
NPF_LINK=none exec "$cargo" "$@"
