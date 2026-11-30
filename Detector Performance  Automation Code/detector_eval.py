#!/usr/bin/env python3

# EECE655 - Internet Security, Dr Imad Elhajj
# Tamer Slim & Anwar El Fatayri
#
# Detector evaluation  (linux, firefox, DoH-optional).
#

# Libs...
import argparse, csv, os, re, sys, time, random
from datetime import datetime, timezone


# Reads he file size before a trial, so only lines written after that point are read
def log_size(path ):
    try:
        return os.path.getsize(path)
    except OSError:
    
        return 0

# Read only lines written after the offset (from previous log_size)
def log_new_lines(path, start_offset):
    try:
        with open(path, "r", errors = "ignore") as f:
            f.seek(start_offset)
            return f.read().splitlines()
    except OSError:
        return []


# AI Generated
# The subject domain of a detector line is the token after " for "
_SUBJ = re.compile(r" for ([^\s:]+)")
def line_subject(line):
    m = _SUBJ.search(line)
    return m.group(1).rstrip(".") if m else None


# checks whether a line concerns a domain, its www. version, or a subdomain...
def is_about(line, domain):
    s = line_subject(line)
    if s is None:
        return False
    return s == domain or s == "www." + domain or s.endswith("." + domain)


# Read the log every 0.4 seconds until a matching line appears or the timeout passes.
def wait_line(path, needle, domain, start_offset, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for line in log_new_lines(path, start_offset):
            if needle in line and is_about(line, domain):
                return line
        time.sleep(0.4)
    return None


# Finds the matching line NOW without waiting...
def find_line(path, needle, domain, start_offset):
    for line in log_new_lines(path, start_offset):
        if needle in line and is_about(line, domain):
            return line
    return None


# find_line for lines whose subject is exactly "subject"
def find_line_exact(path, needle, subject, start_offset):
    for line in log_new_lines(path, start_offset):
        if needle in line and line_subject(line) == subject:
            return line
    return None


# AI Generated
# -------- parse the detector's three line types --------
_M1_CNT = re.compile(r"saw (\d+) ClientHello")
def parse_m1(line):
    if line is None:
        return "none", None
    result = "conclusive" if "Conclusive" in line else "inconclusive"
    m = _M1_CNT.search(line)
    cnt = int(m.group(1)) if m else None
    return result, cnt

_M2 = re.compile(r"pin=([\d.]+) blackhole=([\d.]+) ipv4hint=([\d.]+) total=([\d.]+) alert=(True|False)")
def parse_m2(line):
    if line is None:
        return None, None, None, None, None
    m = _M2.search(line)
    if not m:
        return None, None, None, None, None
    return (float(m.group(1)), float(m.group(2)), float(m.group(3)),
            float(m.group(4)), m.group(5) == "True")

def parse_verdict(line):
    if line is None:
        return "no_alert", "none"            # no verdict printed -> detector never alerted
    if "DOWNGRADE DETECTED" in line:
        if "Method 1" in line:
            return "alert", "method1"
        if "Method 2" in line:
            return "alert", "method2"
        return "alert", "unknown"
    return "no_alert", "none"                 # "no downgrade ..."




# Returns "attack" only for an ECH domain in Phase 2 -> everything else is "benign".
def ground_truth(phase, domain_list):
    return "attack" if (phase == 2 and domain_list == "ech") else "benign"

# Combines ground truth and verdict into TP, FN, FP or TN.
def outcome(gt, verdict):
    alerted = (verdict == "alert")
    if gt == "attack":
        return "TP" if alerted else "FN"
    return "FP" if alerted else "TN"


# ROC Score -> 1.0 if Method 1 alerted, otherwise Method 2's total, otherwise 0
def roc_score(m1_result, m2_total):
    if m1_result == "conclusive":
        return 1.0
    if m2_total is not None:
        return m2_total
    return 0.0

# Reads a domain list file (ECH and non-ECH domains files)
def load_domains(path):
    out = []
    with open(path) as f:
        for line in f:
            d = line.strip().lower()
            if d and not d.startswith("#"):
                out.append(d)
    return out



# This main function is mostly AI generated based on specific prompts with Claude !
def main():
    ap = argparse.ArgumentParser(description = "Re-ECH detector two-phase evaluation (Firefox, plaintext DNS)")
    ap.add_argument("--core-dir",     default = "/root/auto/scripts")
    ap.add_argument("--detector-dir", default = "/home/anwar/Documents/defender_script")
    ap.add_argument("--detector-log", default = "/var/tmp/ech-runs/detector/detector.log")
    ap.add_argument("--out-dir",      default = "/var/tmp/ech-runs/detector")
    ap.add_argument("--ech-list",     default = None, help = "defaults to 'ech_domains.txt' next to this script")
    ap.add_argument("--nonech-list",  default = None, help = "defaults to 'non_ech_domains.txt' next to this script")
    ap.add_argument("--nic",          default = "ens3")
    ap.add_argument("--dns", default = "doh-optional", choices = ["doh-optional", "plain"],
                    help = "Firefox DNS mode (default doh-optional; detector needs the DoH->Do53 fallback)")
    ap.add_argument("--repeats", type = int, default = None, help = "passes per phase (otherwise prompted; default 2)")
    ap.add_argument("--limit", type = int, default = None,
                    help = "quick test: use only the first N domains from EACH list (N ECH + N non-ECH). Omit to use all.")
    ap.add_argument("--inject-wait",  type = float, default = 6.0,  help = "s to wait for an injection line before deciding 'no injection'")
    ap.add_argument("--verdict-timeout", type = float, default = 30.0, help = "s to wait for the final verdict once injected")
    ap.add_argument("--seed", type = int, default = None, help = "shuffle seed (default: random)")
    ap.add_argument("--no-reset-pin", action = "store_true", help = "do NOT delete the detector's pin store at startup")
    ap.add_argument("--phases", default = "12", choices = ["1", "2", "12"], help = "which phases to run (default both)")
    a = ap.parse_args()

    script_dir       = os.path.dirname(os.path.abspath(__file__))
    ech_list_path    = a.ech_list    or os.path.join(script_dir, "ech_domains.txt")
    nonech_list_path = a.nonech_list or os.path.join(script_dir, "non_ech_domains.txt")

    # Bring in the existing browser core and point it at Firefox / plaintext / our out-dir
    sys.path.insert(0, a.core_dir)
    import ech_probe_core_library as core
    core.NIC = a.nic
    core.OUT = a.out_dir
    core.WARMUP_URL = "http://neverssl.com/" if a.dns == "doh-optional" else None
    core.WARMUP_URL = "http://neverssl.com/" if a.dns == "doh-optional" else None
    core.WARMUP_URL = "http://ech-warmup-nx-7f3a9c.com/" if a.dns == "doh-optional" else None
    for d in (a.out_dir, a.out_dir + "/shots"):
        os.makedirs(d, exist_ok = True)

    # Load all domains from both lists, tagged by list
    ech    = [(d, "ech")    for d in load_domains(ech_list_path)]
    nonech = [(d, "nonech") for d in load_domains(nonech_list_path)]
    if a.limit is not None and a.limit > 0:     # quick-test mode: first N from each list
        ech    = ech[:a.limit]
        nonech = nonech[:a.limit]
        print("[*] --limit %d: using first %d ECH + %d non-ECH domains" % (a.limit, len(ech), len(nonech)))
    domains = ech + nonech
    if len(domains) == 0:
        print("! Error: no domains loaded from the two lists.")
        sys.exit(1)
    per_pass = len(domains)
    print("[*] Loaded %d ECH-enabled + %d non-ECH = %d domains; each pass visits all %d, shuffled"
          % (len(ech), len(nonech), per_pass, per_pass))

    # Number of repeats (passes) per phase
    if a.repeats is not None:
        repeats = a.repeats
    else:
        raw = input("-> Number of repeats (passes) per phase [default 2]: ").strip()
        repeats = int(raw) if raw else 2
    print("[*] Repeats per phase = %d  (so %d trials per phase, %d total)"
          % (repeats, repeats * per_pass, 2 * repeats * per_pass))

    rnd = random.Random(a.seed)

    # Reset the pin store so this run starts from a clean history.
    # NOTE: the detector reads the pin file only at startup, so after this reset you must
    # (re)start the detector before Phase 1 (the gate below reminds you).
    if not a.no_reset_pin:
        pin_path = os.path.join(a.detector_dir, "ech_pin_store.json")
        try:
            os.remove(pin_path)
            print("[*] Reset pin store: deleted %s" % pin_path)
        except FileNotFoundError:
            print("[*] Pin store already absent (%s)" % pin_path)

    csv_path = os.path.join(a.out_dir, "detector_eval_%s.csv" % a.dns)
    f = open(csv_path, "w", newline = "")
    w = csv.writer(f)
    w.writerow(["ts", "phase", "attacker_prob", "domain", "domain_list", "ground_truth", "repeat", "dns_mode",
                "load_outcome", "load_ms", "injected",
                "m1_result", "m1_ch_count", "m2_pin", "m2_blackhole", "m2_ipv4hint", "m2_total", "m2_alert",
                "detector_verdict", "decided_by", "roc_score", "result", "detector_line"])

    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    tp_by_method = {"method1": 0, "method2": 0}

    def run_phase(phase, prob):
        for rep in range(1, repeats + 1):
            # all domains, fresh random order every pass
            order = list(domains)
            rnd.shuffle(order)
            for (domain, dlist) in order:
                gt  = ground_truth(phase, dlist)
                ts  = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                shot = "%s/shots/p%d_r%d_%s_%s.png" % (a.out_dir, phase, rep, domain, ts)

                core.TARGET_URL  = "https://%s/" % domain
                core.TARGET_HOST = domain
                core.PUBLIC_NAME = ""

                start_offset = log_size(a.detector_log)
                core.flush_dns()
                ver, ldout, lms = core.probe("firefox", a.dns, shot)   # launch Firefox, load, close

                # Did the detector act on THIS domain? (fast path if it didn't inject)
                inj_line = wait_line(a.detector_log, "Injected fake ECH config", domain, start_offset, a.inject_wait)
                injected = inj_line is not None

                if injected:
                    # The visited site = the domain + its www. redirect. Wait until every one of those names
                    # that got injected has a verdict, then alert if ANY of them alerted.
                    names = [domain, "www." + domain]
                    vlines = {}
                    deadline = time.time() + a.verdict_timeout
                    while time.time() < deadline:
                        injected_names = set()
                        for line in log_new_lines(a.detector_log, start_offset):
                            subj = line_subject(line)
                            if subj in names:
                                if "Injected fake ECH config" in line:
                                    injected_names.add(subj)
                                if "Final verdict" in line and subj not in vlines:
                                    vlines[subj] = line
                        if injected_names and injected_names.issubset(vlines.keys()):
                            break
                        time.sleep(0.4)
                    alerts = [l for l in vlines.values() if "DOWNGRADE DETECTED" in l]
                    vline = alerts[0] if alerts else (list(vlines.values())[0] if vlines else None)
                    subj = line_subject(vline) if vline else domain
                    m1line = find_line_exact(a.detector_log, "Method 1 result", subj, start_offset)
                    m2line = find_line_exact(a.detector_log, "Method 2 score",  subj, start_offset)
                else:
                    vline = m1line = m2line = None

                m1_result, m1_cnt = parse_m1(m1line)
                m2_pin, m2_bh, m2_hint, m2_total, m2_alert = parse_m2(m2line)
                verdict, method = parse_verdict(vline)
                res = outcome(gt, verdict)
                counts[res] += 1
                if res == "TP" and method in tp_by_method:
                    tp_by_method[method] += 1
                score = roc_score(m1_result, m2_total)

                w.writerow([ts, phase, prob, domain, dlist, gt, rep, a.dns,
                            ldout, lms, injected,
                            m1_result, (m1_cnt if m1_cnt is not None else ""),
                            (m2_pin if m2_pin is not None else ""),
                            (m2_bh if m2_bh is not None else ""),
                            (m2_hint if m2_hint is not None else ""),
                            (m2_total if m2_total is not None else ""),
                            (m2_alert if m2_alert is not None else ""),
                            verdict, method, "%.3f" % score, res, (vline or "")])
                f.flush()

                print("[P%d r%d] %-28s %-7s gt=%-6s verdict=%-8s (%s) -> %s  [%s %dms]"
                      % (phase, rep, domain, dlist, gt, verdict, method, res, ldout, lms))

    try:
        if "1" in a.phases:
            # ---- Phase 1 gate ----
            print("\n==================  PHASE 1  (benign baseline)  ==================")
            print("Set the Kali attacker to PROBABILITY = 0: on-path but doing NOTHING")
            print("(DoH NOT blocked, nothing stripped). Firefox resolves over DoH normally.")
            print("Confirm the detector is running FRESH (restarted after the pin reset above)")
            print("and logging to %s" % a.detector_log)
            input("Press Enter when the attacker is at p=0 and the detector is running fresh... ")
            run_phase(1, 0)

        if "2" in a.phases:
            # ---- Phase 2 gate ----
            print("\n==================  PHASE 2  (full attack)  ==================")
            print("Phase 1 complete. NOW set the Kali attacker to PROBABILITY = 1: the full attack")
            print("(blocks the DoH resolvers -> forces the plaintext Do53 fallback -> strips the ech key).")
            print("Leave the detector running (do NOT restart it).")
            input("Press Enter when the attacker is at p=1... ")
            run_phase(2, 1)

    finally:
        f.close()

    # ---- Summary ----
    TP, FP, FN, TN = counts["TP"], counts["FP"], counts["FN"], counts["TN"]
    pos = TP + FN
    neg = FP + TN
    tpr = (TP / pos) if pos else float("nan")       # recall / sensitivity
    fpr = (FP / neg) if neg else float("nan")
    prec = (TP / (TP + FP)) if (TP + FP) else float("nan")
    acc  = ((TP + TN) / (TP + FP + FN + TN)) if (TP + FP + FN + TN) else float("nan")

    lines = []
    lines.append("Re-ECH Detector Evaluation Summary")
    lines.append("Generated: %s UTC" % datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    lines.append("DNS mode: %s%s" % (a.dns, "  (warm-up: %s)" % core.WARMUP_URL if core.WARMUP_URL else ""))
    lines.append("Repeats/phase: %d   Domains per pass: %d (%d ECH + %d non-ECH), shuffled"
                 % (repeats, per_pass, len(ech), len(nonech)))
    lines.append("")
    lines.append("Confusion matrix:")
    lines.append("  TP = %d   FN = %d   (positives = phase-2 ECH-enabled = %d)" % (TP, FN, pos))
    lines.append("  FP = %d   TN = %d   (negatives = everything else      = %d)" % (FP, TN, neg))
    lines.append("")
    lines.append("  TPR (recall / detection rate) = %.3f" % tpr)
    lines.append("  FPR (false-positive rate)     = %.3f" % fpr)
    lines.append("  Precision                     = %.3f" % prec)
    lines.append("  Accuracy                      = %.3f" % acc)
    lines.append("")
    lines.append("  TP decided by Method 1 = %d,  by Method 2 = %d" % (tp_by_method["method1"], tp_by_method["method2"]))
    lines.append("")
    lines.append("Per-trial data (ROC-ready): %s" % csv_path)
    lines.append("  -> use columns roc_score (0..1) and ground_truth to plot the ROC curve.")
    summary = "\n".join(lines)

    with open(os.path.join(a.out_dir, "detector_eval_%s_summary.txt" % a.dns), "w") as sf:
        sf.write(summary + "\n")

    print("\n" + summary)
    print("\nDone -> %s" % csv_path)


if __name__ == "__main__":
    main()
