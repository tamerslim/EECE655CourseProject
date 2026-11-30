#!/usr/bin/env python3

# This code was AI generated (Claude) based on ech_probe_core_library.py 

# EECE655 - Internet Security, Dr Imad Elhajj
# Tamer Slim & Anwar El Fatayri
#
# ECH probe command launcher (runs on linux client machine).
#

# Libs
import argparse, csv, os, time
from datetime import datetime, timezone
from urllib.parse import urlparse

# The core library (all the functions + constants live here)
import ech_probe_core_library as core


# Parses the parameters, runs the matrix, writes every result to the CSV
def main():

    # Define the command-line parameters
    ap = argparse.ArgumentParser(description="ECH probe (browser side)")
    ap.add_argument("--attacker", required=True,
                    choices=["transparent", "active", "active-full", "active-partial"],
                    help="label for the attacker state set externally on the Kali host "
                         "(transparent | active-full = strip all ech | active-partial = strip one of two keys)")
    ap.add_argument("--browser", required=True, choices=["firefox", "chrome", "edge"])
    ap.add_argument("--dns", required=True, choices=["plain", "doh-optional", "doh-strict"])
    ap.add_argument("--repeats", type=int, default=1)         # how many times to repeat
    ap.add_argument("--target", default=core.TARGET_URL)
    ap.add_argument("--host", default=None,
                    help="hostname to match on the wire (default: parsed from --target)")
    ap.add_argument("--public-name", default=core.PUBLIC_NAME,
                    help="ECH public_name / cover SNI for this target")
    ap.add_argument("--nic", default=core.NIC)                # capture interface
    ap.add_argument("--note", default="")                    # free text into the row
    ap.add_argument("--csv", default=core.OUT + "/results.csv")
    a = ap.parse_args()

    # Push the overrides into the core module (its functions read these live)
    core.NIC         = a.nic
    core.TARGET_URL  = a.target
    core.TARGET_HOST = a.host or urlparse(a.target).hostname   # derive host from the URL if not given
    core.PUBLIC_NAME = a.public_name

    # Wrap the single choices as lists for the loop
    browsers = [a.browser]
    dnses    = [a.dns]

    # Open the CSV in append mode; write the header only if the file is new
    new = not os.path.exists(a.csv)
    f = open(a.csv, "a", newline="")
    w = csv.writer(f)
    if new:
        w.writerow(["ts", "attacker_mode", "browser", "version", "dns_mode", "repeat",
                    "m1_outer_sni", "exposed", "m2_outcome",
                    "m3_load_ms", "m4_actual_transport", "m4_dns_leaked", "screenshot", "note"])

    # Run every (dns, browser, repeat) combo - one row each.
    # try/finally -> the browser policy is always restored to default, even on Ctrl-C or error.
    try:
        for dns in dnses:
            for b in browsers:
                for i in range(1, a.repeats + 1):
                    # Unique tag/timestamp so pcaps and screenshots never collide
                    ts   = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                    tag  = "%s_%s_%s_%d_%s" % (a.attacker, b, dns, i, ts)
                    pcap = "%s/pcaps/%s.pcap" % (core.OUT, tag)
                    shot = "%s/shots/%s.png" % (core.OUT, tag)

                    # Flush DNS cache -> probe (it captures the measured load internally)
                    core.flush_dns()              # force a fresh lookup so plaintext DNS is on the wire (M4)
                    # Transparent baseline only: probe() warms the browser caches BEFORE it starts the
                    # capture, to kill the cold-start ECH race (Windows has no working prime_dns). NEVER
                    # warm up in an active run -- a warm connection would hand the browser the surviving
                    # key and mask the partial-strip finding (only Firefox retries to the surviving
                    # record; Chrome/Edge leak on a cold connection).
                    ver, outcome, ms = core.probe(b, dns, shot, pcap,
                                                  warmup = (a.attacker == "transparent"))

                    # Read the pcap for the SNI/DNS verdicts
                    outer, leaked, dns_leaked, transport = core.analyze(pcap)

                    # Turn "leaked" into the exposed verdict using the connection outcome:
                    #   failed  -> DoS / load failure, no exposure verdict (blank)
                    #   leaked  -> True  (real host on the wire, ECH defeated)
                    #   hidden  -> False (connected and host not on the wire, ECH held)
                    if outcome.startswith("failed"):
                        exposed = ""
                        outer   = "(none)"
                    else:
                        exposed = leaked

                    # Write the row (column order matches the header above)
                    w.writerow([ts, a.attacker, b, ver, dns, i, outer, exposed, outcome,
                                ms, transport, dns_leaked, shot, a.note])
                    f.flush()                     # write to disk now, don't lose data if it stops

                    # Quick line on screen so you can watch it live
                    print("[%s] outer=%s exposed=%s transport=%s %s %dms"
                          % (tag, outer, exposed, transport, outcome, ms))
    finally:
        f.close()
        core.cleanup_policies()   # restore Chrome/Edge to default DNS so browsers aren't affected outside the session

    # Say where the results landed
    print("\nDone -> %s" % a.csv)


# Only run main() when the file is executed directly (not imported)
if __name__ == "__main__":
    main()