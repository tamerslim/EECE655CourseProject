# ECH Downgrade Attacks: An Empirical Study and Defense

Final project for **EECE 655 - Internet Security** (American University of Beirut, instructor Dr. Imad Elhajj), by **Tamer Slim** and **Anwar El Fatayri**.

The project looks at TLS Encrypted Client Hello (ECH) from both sides of an on-path attacker:
1. **unECH** - an on-path downgrade attack that blocks DNS-over-HTTPS (DoH) to force a client onto plaintext DNS, then strips the `ech` key out of the HTTPS/SVCB DNS record so the real server name leaks in the TLS ClientHello.
2. **reECH** - a client-side detector that catches the stripped record using an active probe plus a passive, weighted multi-signal score.
3. **An empirical study** of how Chrome, Firefox and Edge actually behave (full strip vs. partial strip, different DoH policies) when ECH is downgraded.
4. **A detector evaluation** that scripts real browser visits to ECH-enabled and non-ECH domains and scores the detector's calls as TP/FP/FN/TN.

## Repository layout

| Path | Contents |
|---|---|
| `Attacker Script/` | `attacker.py` and its `helper_functs/` - the unECH downgrade attack |
| `Detector Script/` | `detector.py` and its `helper_functs/` - the reECH detector, plus `www.cloudflare.txt` (Cloudflare IPv4 ranges) |
| `Empirical Study Automation Codes/` | Selenium + tshark harness (separate `linux/` and `windows/` versions) that drives the three browsers through the attack/DNS matrix |
| `Empirical Study Results/` | CSV, Excel and screenshot output from the empirical study, split into `linux` and `win` runs |
| `Detector Performance  Automation Code/` | `detector_eval.py` - automates the detector's benign-vs-attack evaluation (note: this folder name has a double space) |
| `Detector Performance Results/` | CSV, summary and screenshots from the detector evaluation runs |
| `ECH-enabled Domain Lists/` | The two domain lists (ECH-enabled / non-ECH) used by the detector evaluation |
| `References.md` | Reference links used while building the attacker and detector |

All paths with spaces need to be quoted or escaped on the command line, e.g. `cd "Attacker Script"`.

## How the attack works (`Attacker Script`)

`attacker.py` sits on an on-path machine (a router/gateway between the victim and the internet) and manipulates the Linux `FORWARD` chain with `iptables` + NFQUEUE so it can inspect and rewrite packets in flight with Scapy. On exit (including Ctrl+C) it removes every rule it added.

It offers two modes, picked interactively:

- **Mode 1 - Do-Nothing (D-N):** a control baseline. No iptables rules are installed and traffic flows untouched.
- **Mode 2 - ECH Stripping In-Middle (ECHstripIM):** installs rules that redirect two kinds of traffic into two separate NFQUEUE queues (random queue numbers, picked at import time):
  - **DoH traffic** (TCP/UDP port 443 toward a built-in list of common public DoH resolvers - Cloudflare, Google, Quad9, AdGuard, DNS.SB, plus Chrome's and Firefox's own Trusted Recursive Resolver IPs) is simply dropped, forcing the victim's stub resolver to fall back to plaintext DNS.
  - **Plaintext DNS traffic** (TCP/UDP port 53, both directions) is parsed with Scapy; for every HTTPS/SVCB answer record (DNS type 65) it strips `SvcParamKey=5` (the `ech` key), recomputes the IP/UDP length and checksum, and re-injects the mutated packet.

  Mode 2 asks for a **scale**:
  - `a` - **Full**: strip ECH from every HTTPS record in the response.
  - `b` - **Partial**: strip ECH from only the first HTTPS record, leaving any additional record (a domain can publish more than one `ech` key) untouched - used to see whether a browser still picks up ECH from the surviving record.

  It also asks for an **attack probability** (0-1): each matched packet is only tampered with if a random draw falls under this probability, so the attack can be run as "always on" (`1`) or as an intermittent/selective on-path attacker for the empirical study and detector evaluation (`0` = benign baseline, `1` = full attack).

Both the victim's IP and OS/type are entered interactively and validated before anything is installed.

## How the detector works (`Detector Script`)

`detector.py` runs on the client machine itself. It inserts a single `iptables INPUT` rule (excluding loopback) that redirects **inbound plaintext DNS responses** into an NFQUEUE queue it owns, then inspects every HTTPS/SVCB record in the response.

Detection is a two-method pipeline, run per HTTPS record:

- **Method 1 - active ECH probe.** If a record has no `ech` key, the detector injects a *fake* ECHConfigList into it (generated on the fly via `openssl ech -public_name <domain>`) before releasing the packet, then opens a short Scapy sniff on the resolved IP's port 443. If the browser's own TLS stack gets back `retry_configs` for the fake config, it will immediately retry with a second, different ClientHello/config id - seeing 2 or more distinct configs for that domain within a retry window is treated as **conclusive**: the server really does support ECH, so the missing key was stripped in transit.
- **Method 2 - weighted passive score**, used only when Method 1 is inconclusive (e.g. the record carried no `ipv4hint` to sniff against):
  - **ECH pin** (`echPinning.py`) - a trust-on-first-use history per domain (minimum 3 observations, 30-entry/30-day window). A domain that has reliably carried `ech` in the past and suddenly doesn't is scored as suspicious; a domain with no consistent history, or one that never carried `ech`, stays neutral at 0.5.
  - **DoH blackhole probe** (`doHBlackholeCount.py`) - fires a handful of its own DoH queries at a known-reachable resolver and scores how many are lost, as a proxy for "was this client's DoH being blocked?".
  - **Cloudflare IPv4-hint check** (`ipv4CFHint.py`) - checks whether the record's `ipv4hint` falls inside Cloudflare's published IPv4 ranges (`www.cloudflare.txt`), since Cloudflare is one of the few major ECH-supporting providers.

  The three scores are combined as a weighted sum (`M2AlertTrig.py`): pin x 0.55 + blackhole x 0.35 + Cloudflare hint x 0.10, with an alert threshold of 0.75.

Either method firing a positive verdict raises a critical desktop notification via `notify-send` (`desktopAlert.py`). The pin history persists to `ech_pin_store.json` next to the script.

## Requirements

Both `attacker.py` and `detector.py` need:

- Linux with `iptables` and the `netfilter_queue` kernel support, run as **root** (raw sockets, iptables, NFQUEUE).
- Python 3 with:
  - `scapy` (with its optional TLS layer - `scapy.layers.tls` - for the detector's ClientHello sniffing)
  - `NetfilterQueue` (the `netfilterqueue` Python binding, needs `libnetfilter-queue` on the system)
  - `dnspython` (`dns.message` / `dns.query`, used for the detector's active DoH probe)
- An OpenSSL build that provides the `openssl ech` sub-command (used by the detector to mint the fake ECHConfigList for Method 1).
- `notify-send` (libnotify) for the detector's desktop alerts.

A lab network isolated from production traffic is strongly recommended, since the attacker actively rewrites DNS/DoH traffic on the path. The project's own setup used separate VMs for the on-path attacker and the client/detector.

The empirical-study and detector-evaluation automation (below) additionally need `selenium` with Firefox/Chrome/Edge + their drivers, and `tshark` (for packet capture) on the client machine.

## Running it

From the client machine (as root):

```bash
cd "Detector Script"
sudo python3 detector.py
# -> prompts for this client's IP address and OS/type
```

From the on-path attacker machine (as root):

```bash
cd "Attacker Script"
sudo python3 attacker.py
# -> choose mode 1 (Do-Nothing) or 2 (ECHstripIM: full/partial, with an attack probability)
# -> enter the victim's IP address and OS/type
```

Both scripts clean up their own iptables rules on Ctrl+C or on error.

## References

See `References.md` for the syntax references and background reading used while building the attacker and detector.

## AI Notice
Some of the code in this repository was written with AI assistance . The disclosure convention used across the project:
- AI-suggested code that was taken **as-is** is flagged with an inline comment in that file.
- AI-suggested code that was **not** taken as-is (adapted or rewritten before use) is not marked inline; that usage is documented separately via screenshots, kept outside this repository as part of the course's AI-disclosure requirement.
## AI-Notice
...
