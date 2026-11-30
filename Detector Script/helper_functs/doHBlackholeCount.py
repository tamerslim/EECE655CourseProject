#!/usr/bin/env python3

# EECE655 - Internet Security, Dr Imad Elhajj
# Tamer Slim & Anwar El Fatayri
#
# DoH blackhole detector - Layer 1 signal for the ECH downgrade detector.
#
# The attack blocks DoH per-endpoint so the client falls back to plaintext Do53, where the
# HTTPS/ECH record can be stripped. This module scores how badly DoH is being blocked and
# returns that as a number in [0, 1] (the DNS-interference term of the Layer 1 passive score).
#
# The main loop calls active_doh_probe() directly each round (by this point the client is
# always assumed to be on plaintext Do53); loss_score() is the one helper it leans on.

# Libs
import time
import dns.message
import dns.query
from scapy.all import IP, TCP, UDP, sniff


# Default constants (overridden by the main loop if needed)
RELIABLE_RESOLVER = "https://1.1.1.1/dns-query"   # a DoH endpoint we expect to work when nobody is blocking it
PROBE_CNT         = 4                             # how many active DoH queries to fire
PROBE_TIMEOUT     = 1.5                           # seconds per probe, keep this fast
OBSERVE_WINDOW    = 3.0                           # seconds to passively watch before deciding
RESOLVER_IPS      = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]   # known DoH resolver IPs we watch on 443


# Map a raw loss ratio to a 0..1 score the detector can weigh against its other signals
def loss_score(loss_ratio):

    # Clearly blackholed -> full score
    if loss_ratio >= 0.75:
        return 1.0

    # Basically healthy -> no signal
    if loss_ratio <= 0.1:
        return 0.0

    # Linear in between, keeps it simple
    return loss_ratio


# Active path: used when the client has ALREADY fallen back to plaintext Do53.
# There's no DoH flow left to watch, so we fire a few DoH queries ourselves at a resolver we
# know is normally reachable and count how many come back. If the client just dropped DoH and
# we can't reach it either, that fallback was forced -> high score. Small n + short timeout on
# purpose: the detector has to answer fast, not stall for minutes.
def active_doh_probe(test_domain = "example.com", n = PROBE_CNT, resolver_url = RELIABLE_RESOLVER, timeout = PROBE_TIMEOUT):

    # Count how many of our own DoH queries actually get an answer
    success_cnt = 0
    for i in range(n):
        try:
            # Build an A query for the test domain and send it over DoH
            q = dns.message.make_query(test_domain, "A")
            r = dns.query.https(q, resolver_url, timeout = timeout)

            # A reply means DoH is reachable for this probe
            if r is not None:
                success_cnt += 1

        # A timeout or blocked query counts as a loss, which is exactly what we want to measure
        except Exception:
            pass

    # Fraction of probes that never came back
    loss_ratio = 1.0 - (success_cnt / n)
    return loss_score(loss_ratio)