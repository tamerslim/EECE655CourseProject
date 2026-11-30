#!/usr/bin/env python3

# EECE655 - Internet Security, Dr Imad Elhajj
# Tamer Slim & Anwar El Fatayri
#
# ECH pinning - Layer 1 signal for the ECH downgrade detector.
#
# Trust-on-first-use pin for ECH, like HSTS but for the ech record. We remember, per domain,
# whether ECH was present on past lookups; if a domain that normally advertises ECH suddenly
# doesn't, that's the stripping signature. Returns a suspicion score in [0, 1]: below 0.5 means
# the current lookup matches the established pin, above 0.5 means it breaks it.
#
# The main loop calls pin_score(pin_store, domain, ech_present_now) each round and persists the
# store with pin_store_load / pin_store_save.
#

# Libs
import json
import os
import time


# Default constants
PIN_STORE_PATH   = "ech_pin_store.json"   # where the pin history lives on disk
WINDOW_SIZE      = 30                      # keep at most this many observations per domain
MIN_OBSERVATIONS = 3                       # below this we don't trust the pin either way
MAX_WINDOW_DAYS  = 30                      # forget observations older than this


# Load the pin store from disk -> an empty dict if nothing is saved yet
def pin_store_load(store_path = PIN_STORE_PATH):
    if os.path.exists(store_path):
        with open(store_path, "r") as f:
            return json.load(f)
    return {}


# Write the pin store back to disk as JSON
def pin_store_save(pin_store, store_path = PIN_STORE_PATH):
    with open(store_path, "w") as f:
        json.dump(pin_store, f, indent = 2)


# Drop observations older than the window and cap how many we keep for one domain
def pin_prune(pin_store, domain):

    # Anything older than MAX_WINDOW_DAYS is too stale to count
    obs    = pin_store[domain]["observations"]
    cutoff = time.time() - (MAX_WINDOW_DAYS * 86400)

    # Keep only the fresh observations
    pruned_obs = []
    obs_len    = len(obs)
    for i in range(obs_len):
        observation = obs[i]
        if observation[0] >= cutoff:
            pruned_obs.append(observation)

    # Cap at the newest WINDOW_SIZE so the store can't grow without bound
    pin_store[domain]["observations"] = pruned_obs[-WINDOW_SIZE:]


# Score the current lookup against the domain's history -> 0..1 (below 0.5 matches the pin, above breaks it)
def pin_score(pin_store, domain, ech_present_now):

    now = time.time()

    # First time we see this domain -> start an empty history for it
    if domain not in pin_store:
        pin_store[domain] = {"observations": []}

    # The history BEFORE this lookup -> we score "now" against the past, then record "now"
    obs     = pin_store[domain]["observations"]
    obs_len = len(obs)

    # Not enough history yet to trust a pin either way -> abstain, but still record this observation
    if obs_len < MIN_OBSERVATIONS:
        obs.append([now, ech_present_now])
        pin_prune(pin_store, domain)
        return 0.5

    # How often this domain has shown ECH in the past
    consistent_cnt = 0
    for i in range(obs_len):
        observation = obs[i]
        if observation[1]:
            consistent_cnt += 1

    # Does it NORMALLY carry ECH, and how sure are we (more history -> more confidence)
    is_normally_ech_present = (consistent_cnt / obs_len) > 0.5
    confidence              = min(obs_len / WINDOW_SIZE, 1.0)

    # Only a domain that normally has ECH can be "stripped" -> everything hinges on the pin
    if is_normally_ech_present:

        # Present now too -> matches the pin -> push suspicion DOWN, harder the surer we are
        if ech_present_now:
            score = 0.5 - (0.5 * confidence)

        # Gone now against an established pin -> exactly what stripping looks like -> push suspicion UP
        else:
            score = 0.5 + (0.5 * confidence)

    # Never reliably had ECH -> nothing meaningful to pin, stay neutral
    else:
        score = 0.5

    # Record this lookup and prune, then hand back the score
    obs.append([now, ech_present_now])
    pin_prune(pin_store, domain)
    return score