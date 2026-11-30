#!/usr/bin/env bash

# This code was AI generated (Claude) based on ech_probe_core_library.py 


# EECE655 - Internet Security, Dr Imad Elhajj
# Tamer Slim & Anwar El Fatayri
#
# Runs the browser x DNS matrix against ONE target in ONE attacker mode.
# The attacker mode (transparent / full strip / partial strip) is set on Kali;
# here it is only a label recorded in the CSV.
#
# Usage:
#   bash run_matrix.sh <target> <attacker-mode> [repeats]
#     target        : cloudflare | bye
#     attacker-mode : transparent | active-full | active-partial
#     repeats       : number of repeats per (browser,dns) combo (default 1)
#
# Phases from the project plan:
#   Phase 1  crypto.cloudflare.com (1 ech key): transparent , active-full
#   Phase 2  bye.ad    (2 ech keys)          : active-full , active-partial
#
# Output: /var/tmp/ech-runs/results_<target>_<mode>.csv  (fresh each run)

set -u

PY=~/ech-venv/bin/python
LAUNCHER=/root/auto/ech_probe_launcher.py
OUTDIR=/var/tmp/ech-runs

# Edit these to trim the sweep (e.g. DNSES="plain" to focus on the strippable case)
BROWSERS="firefox chrome edge"
DNSES="plain doh-optional doh-strict"

TKEY="${1:-}"
MODE="${2:-}"
REPEATS="${3:-1}"   # 3rd arg, default 1

# Resolve the target key to a URL + hostname
case "$TKEY" in
  cloudflare) URL="https://crypto.cloudflare.com/"; HOST="crypto.cloudflare.com";;
  bye)        URL="https://bye.ad";                 HOST="bye.ad";;
  *) echo "target must be: cloudflare | bye"; exit 1;;
esac

# Validate the attacker mode
case "$MODE" in
  transparent|active-full|active-partial) ;;
  *) echo "attacker-mode must be: transparent | active-full | active-partial"; exit 1;;
esac

CSV="$OUTDIR/results_${TKEY}_${MODE}.csv"

echo "[*] target = $TKEY ($URL)"
echo "[*] host   = $HOST"
echo "[*] mode   = $MODE   ->   $CSV"
echo "[!] Make sure the Kali attacker is set to: $MODE"
read -r -p "    Kali ready in '$MODE' mode? [y/N] " ans
if [ "$ans" != "y" ] && [ "$ans" != "Y" ]; then
    echo "[*] Aborted - set the attacker to '$MODE', then re-run."
    exit 1
fi
echo

rm -f "$CSV"   # fresh file every run (no duplicate rows)

for b in $BROWSERS; do
  for dns in $DNSES; do
    echo "=== $b / $dns ==="
    $PY "$LAUNCHER" --attacker "$MODE" --browser "$b" --dns "$dns" \
        --repeats "$REPEATS" --target "$URL" --host "$HOST" \
        --note "${TKEY}/${MODE}" --csv "$CSV"
    echo
  done
done

echo "[*] Done -> $CSV"
column -t -s, "$CSV"

