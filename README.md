# ECH Downgrade Attacks: An Empirical Study and Defense

Final project for **EECE 655 - Internet Security** (American University of Beirut, instructor Dr. Imad Elhajj), by **Tamer Slim** and **Anwar El Fatayri**.

The project looks at TLS Encrypted Client Hello (ECH) from both sides of an on-path attacker:
1. **unECH** - an on-path downgrade attack that blocks DNS-over-HTTPS (DoH) to force a client onto plaintext DNS, then strips the `ech` key out of the HTTPS/SVCB DNS record so the real server name leaks in the TLS ClientHello.
2. **reECH** - a client-side detector that catches the stripped record using an active probe plus a passive, weighted multi-signal score.
3. **An empirical study** of how Chrome, Firefox and Edge actually behave (full strip vs. partial strip, different DoH policies) when ECH is downgraded.
4. **A detector evaluation** that scripts real browser visits to ECH-enabled and non-ECH domains and scores the detector's calls as TP/FP/FN/TN.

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
