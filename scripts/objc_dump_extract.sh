#!/bin/bash
# Offline ObjC metadata extraction for huge stripped Mach-O binaries.
# Rationale: on a 414 MB / 1.4 M-function binary, IDA-side wildcard searches
# hang; the symbol table is stripped, but __objc metadata is intact, so
# `otool -oV` gives every class, protocol, ivar and selector cheaply.

set -euo pipefail
BIN="${1:?usage: objc_dump_extract.sh <mach-o>}"
OUT="${2:-/tmp/objc_dump.txt}"

otool -oV "$BIN" > "$OUT"

# All unique class names
grep -E "^\s+name\s+0x[0-9a-f]+ " "$OUT" | awk '{print $3}' | sort -u > "${OUT%.txt}_classes.txt"

# Examples used in this research:
#   grep -E "^FP"  /tmp/objc_classes.txt          → fingerprint SDK class family
#   grep -E "^RST" /tmp/objc_classes.txt          → SberTech protocol family
#   grep -n "RSTFraudMonSDKInterface" /tmp/objc_dump.txt   → find conforming class
#   grep -n "吾马" /tmp/objc_dump.txt             → CJK-obfuscated screenshot provider
echo "classes: $(wc -l < "${OUT%.txt}_classes.txt")  dump lines: $(wc -l < "$OUT")"
