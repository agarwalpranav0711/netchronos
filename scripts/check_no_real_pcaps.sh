#!/usr/bin/env bash
# CI / pre-commit privacy & repo-hygiene guard:
# Rejects any committed .pcap/.pcapng/.nchr/.nagg/.nflw/.ninc/.key outside testdata/synth_*.pcap,
# checks binary magic signatures, and enforces total committed testdata/ < 500 KiB.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FAIL=0

while IFS= read -r -d '' f; do
  case "$f" in
    testdata/synth_*.pcap)
      ;;
    *.pcap|*.pcapng|*.nchr|*.nagg|*.nflw|*.ninc|*.key|*.pem)
      echo "FORBIDDEN COMMITTED FILE: $f" >&2
      FAIL=1
      ;;
  esac
done < <(git ls-files -z)

# Magic-byte check over all committed files outside testdata/synth_*.pcap, scripts/, crates/, web/, docs/
while IFS= read -r -d '' f; do
  case "$f" in
    testdata/synth_*.pcap|scripts/*|*.rs|*.md|*.ts|*.js|*.mjs|*.html|*.json|*.toml|*.sh|*.py|*.tsv|*.bin|*.dict)
      continue
      ;;
  esac
  if [ -f "$f" ]; then
    hdr="$(dd if="$f" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n' || true)"
    case "$hdr" in
      d4c3b2a1|a1b2c3d4|4d3cb2a1|a1b23c4d|0a0d0d0a|4e434852|4e414747|4e464c57|4e494e43)
        echo "FORBIDDEN BINARY MAGIC ($hdr) IN COMMITTED FILE: $f" >&2
        FAIL=1
        ;;
    esac
  fi
done < <(git ls-files -z)

TOTAL_TESTDATA=0
if [ -d testdata ]; then
  while IFS= read -r -d '' f; do
    if [ -f "$f" ]; then
      sz=$(wc -c < "$f")
      TOTAL_TESTDATA=$((TOTAL_TESTDATA + sz))
    fi
  done < <(git ls-files -z testdata)
fi

MAX_TESTDATA=$((500 * 1024))
if [ "$TOTAL_TESTDATA" -ge "$MAX_TESTDATA" ]; then
  echo "TESTDATA TOO LARGE: ${TOTAL_TESTDATA} bytes >= ${MAX_TESTDATA} byte limit" >&2
  FAIL=1
fi

if [ "$FAIL" -ne 0 ]; then
  exit 1
fi

echo "PASS check_no_real_pcaps: testdata=${TOTAL_TESTDATA} bytes (< ${MAX_TESTDATA}), 0 forbidden capture/store files"

