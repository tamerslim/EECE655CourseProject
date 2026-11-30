#!/usr/bin/env bash

# This code was AI generated (Claude) based on ech_probe_core_library.py 


# EECE655 - Internet Security, Dr Imad Elhajj
# Tamer Slim & Anwar El Fatayri
#
# Interactive orchestrator for the full ECH test plan.
# Walks every phase, announcing what it tests, letting you keep or change the
# target domain, and confirming the Kali attacker mode before each run.
#
# The attacker mode (transparent / full strip / partial strip) is set on Kali;
# here it is only a label recorded in the CSV.
#
# Output: /var/tmp/ech-runs/results_<host>_<mode>.csv  (fresh each run)

set -u

PY=~/ech-venv/bin/python
LAUNCHER=/root/auto/ech_probe_launcher.py
OUTDIR=/var/tmp/ech-runs

# Edit these to trim the sweep (e.g. DNSES="plain" to focus on the strippable case)
BROWSERS="firefox chrome edge"
DNSES="plain doh-optional doh-strict"

# ---------------------------------------------------------------------------
# Ask for the number of repeats up front
# ---------------------------------------------------------------------------
read -r -p "Number of repeats per (browser,dns) combo [default 3]: " REPEATS
REPEATS="${REPEATS:-3}"
echo "[*] Using REPEATS=$REPEATS"
echo "[*] Browsers: $BROWSERS"
echo "[*] DNS modes: $DNSES"
echo

# Globals set by ask_target
URL=""
HOST=""

# ask_target <default-domain>

ask_target() {
    local def="$1" ans
    read -r -p "  Target domain [default: $def] (ENTER to keep, or type another): " ans
    HOST="${ans:-$def}"
    URL="https://$HOST"
    echo "  -> using $URL (host $HOST)"
}

# run_block <url> <host> <mode>
# Confirms the Kali mode, then runs the browser x DNS matrix for that (target, mode).
run_block() {
    local url="$1" host="$2" mode="$3"
    local csv="$OUTDIR/results_${host}_${mode}.csv"
    echo
    echo "  >>> Set the Kali attacker to:  $mode"
    read -r -p "      Press ENTER when Kali is ready in '$mode' mode (Ctrl-C to abort)... " _
    rm -f "$csv"
    for b in $BROWSERS; do
        for dns in $DNSES; do
            echo "      === $b / $dns ==="
            $PY "$LAUNCHER" --attacker "$mode" --browser "$b" --dns "$dns" \
                --repeats "$REPEATS" --target "$url" --host "$host" \
                --note "${host}/${mode}" --csv "$csv"
        done
    done
    echo "      -> $csv"
    echo
}

# ---------------------------------------------------------------------------
# Phase 1 - single ech key
# ---------------------------------------------------------------------------
echo "=============================================================="
echo " PHASE 1 - target with ONE ech key"
echo "   Tests: transparent (baseline) vs full stripping"
echo "=============================================================="
ask_target "crypto.cloudflare.com"
run_block "$URL" "$HOST" transparent
run_block "$URL" "$HOST" active-full

# ---------------------------------------------------------------------------
# Phase 2 - target with TWO ech keys
# ---------------------------------------------------------------------------
echo "=============================================================="
echo " PHASE 2 - target with TWO ech keys"
echo "   Tests: full stripping vs partial stripping (strip one key)"
echo "=============================================================="
ask_target "bye.ad"
run_block "$URL" "$HOST" active-full
run_block "$URL" "$HOST" active-partial

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo "=============================================================="
echo " ALL PHASES DONE. Result files:"
ls -1 "$OUTDIR"/results_*.csv 2>/dev/null
echo "=============================================================="
