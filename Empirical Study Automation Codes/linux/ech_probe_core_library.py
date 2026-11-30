#!/usr/bin/env python3

# EECE655 - Internet Security, Dr Imad Elhajj
# Tamer Slim & Anwar El Fatayri
#
# ECH probe core library (runs on linux client VM).
#
# The launcher (ech_probe_launcher.py) imports this module as "core", overrides the
# constants from the command line (core.NIC = ..., core.TARGET_URL = ..., etc.),
# then calls core.start_cap / core.probe / core.stop_cap / core.analyze.
#

# Libs
import json, os, shutil, signal, subprocess, tempfile, time
from selenium import webdriver
from selenium.webdriver.firefox.options import Options as FxOptions
from selenium.webdriver.chrome.options import Options as CrOptions
from selenium.webdriver.edge.options import Options as EdOptions


# Default constants (TARGET_HOST / PUBLIC_NAME are just defaults -> overridden per run by the launcher)
NIC           = "ens3"
TARGET_URL    = "https://crypto.cloudflare.com/"
TARGET_HOST   = "crypto.cloudflare.com"
PUBLIC_NAME   = "cloudflare-ech.com"
FIREFOX_BIN   = "/opt/firefox/firefox"
EDGE_BIN      = "/usr/bin/microsoft-edge"
DOH_URI       = "https://chrome.cloudflare-dns.com/dns-query"
OUT           = "/var/tmp/ech-runs"

# DoH Resolver hostnames
DOH_MARKERS   = ("cloudflare-dns.com", "dns.google", "dns.quad9.net")


# Creates the output (results) directories
for d in (OUT, OUT + "/shots", OUT + "/pcaps"):
    os.makedirs(d, exist_ok = True) # no error if the directories already exist...


# Captures TLS/QUIC(443) and DNS(53)
def start_cap(pcap):
    # Start tshark in the background and capture -> tcp/443 (TLS), udp/443 (QUIC/HTTP3) and dns/53,
    p = subprocess.Popen(
        ["tshark", "-i", NIC, "-f", "port 443 or port 53", "-w", pcap, "-q"],
          stdout = subprocess.DEVNULL, stderr = subprocess.DEVNULL
        )

    # Let tshark bind before the browser starts
    time.sleep(1.5)

    # Return the child process object (to be used later to stop it)
    return p

# Clears the OS resolver cache so each run does a FRESH lookup
def flush_dns():
    subprocess.run(["resolvectl", "flush-caches"],
                   stdout = subprocess.DEVNULL, stderr = subprocess.DEVNULL)


# Pre-resolve the target (which carries the ECH key) into cache so the browser never connects before getting it...
def prime_dns():
    subprocess.run(["resolvectl", "query", "--type=HTTPS", TARGET_HOST],
                   stdout = subprocess.DEVNULL, stderr =subprocess.DEVNULL)


# Closes the tshark capture cleanly
def stop_cap(p):
    # Send Ctrl-C
    p.send_signal(signal.SIGINT)

    # wait 10 seconds...
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill() # force-kill if it hangs.


# Reads the pcap file captured and saved previously by start_cap(pcap)
def tfields(pcap, flt, fields):
    # Open the pcap file and apply the display filter (flt) to it...
    cmd = ["tshark", "-r", pcap, "-Y", flt, "-T", "fields"]

    # Append fields to the command...
    for f in fields:
        cmd += ["-e", f]

    # Run tshark and grab its stdout as a string
    out = subprocess.run(cmd, capture_output=True, text=True).stdout

    # Return the non-empty output lines as a list
    return [l for l in out.splitlines() if l.strip()]


# Reads a finished pcap (start + stop) and collects SNI values
def analyze(pcap):

    # Initialize an empty set to collect every SNI we capture
    snis = set()

    # Reads every ClientHello...
    for line in tfields(pcap, "tls.handshake.type==1",
                        ["tls.handshake.extensions_server_name"]):
        # Split, remove whitespaces and add all distinct SNIs observed to the set
        for s in line.split(","):
            if s.strip():
                snis.add(s.strip())

    # M1 (outer SNI): did the target host appear in a cleartext ClientHello SNI?
    leaked = TARGET_HOST in snis
    if leaked:
        outer = TARGET_HOST # real host exposed
    elif PUBLIC_NAME and PUBLIC_NAME in snis:
        outer = PUBLIC_NAME # known cover name seen -> ECH held
    else:
        outer = "(hidden)" # host not on the wire (held) or no capture

    # Check if the DNS request went out in plaintext
    # The length of an existing plaintext Do53 query should be > 0
    do53 = len(tfields(
              pcap, 'dns.flags.response==0 and dns.qry.name=="%s"' % TARGET_HOST, ["dns.qry.type"]
              )
            ) > 0

    # Decide the DNS transport: do53 / doh / none
    doh = any(marker in s for s in snis for marker in DOH_MARKERS)
    if do53:
        transport = "do53"
    elif doh:
        transport = "doh"
    else:
        transport = "none"

    # Return the outer SNI (M1 wire evidence), the leaked boolean, the do53 boolean, and transport label (M4)
    return outer, leaked, do53, transport



# Browsers config + launch...
# Builds a headless Firefox set to the DNS mode we want
def make_firefox(dns):

    # Initialize a fresh, empty Firefox options object.
    o = FxOptions()

    # Point to firefox binary -> /opt/firefox/firefox
    o.binary_location = FIREFOX_BIN

    # no window, runs in the background...
    o.add_argument("-headless")

    # Plain Do53
    if dns == "plain":
        o.set_preference("network.trr.mode", 5) # Turn Firefox's DoH (TRR) off, let the OS resolve

    # DoH but allowed to fall back to plain if DoH fails
    elif dns == "doh-optional":
        o.set_preference("network.trr.mode", 2)

    # DoH only -> never fall back (a block = no DNS at all)
    elif dns == "doh-strict":
        o.set_preference("network.trr.mode", 3)

    # Make sure ECH stays enabled (it's the default, we just pin it)
    o.set_preference("network.dns.echconfig.enabled", True)

    # Hand the configured options to Selenium and launch
    return webdriver.Firefox(options = o)


# Writes Chrome/Edge policy file
def write_chrome_edge_policy(browser, dns):

    # Pick the right policy folder depending on the browser...
    base = ("/etc/opt/chrome/policies/managed" if browser == "chrome"
            else "/etc/opt/edge/policies/managed")

    # Create the folder if it isn't there yet
    os.makedirs(base, exist_ok = True) # No error if it already exists

    # Plain Do53 -> turn secure DNS off
    if dns == "plain":
        pol = {"DnsOverHttpsMode": "off"}

    # DoH but allowed to fall back to plain if DoH fails
    elif dns == "doh-optional":
        pol = {"DnsOverHttpsMode": "automatic"}

    # DoH only -> never fall back (secure mode needs the server spelled out)
    else:  # doh-strict
        pol = {"DnsOverHttpsMode": "secure", "DnsOverHttpsTemplates": DOH_URI}

    # Write the policy to disk as JSON -> the browser reads it on startup
    with open(base + "/ech_doh.json", "w") as f:
        json.dump(pol, f)


# Remove the policy files we wrote -> Chrome/Edge return to their defaults..
def cleanup_policies():
    for path in ("/etc/opt/chrome/policies/managed/ech_doh.json",
                 "/etc/opt/edge/policies/managed/ech_doh.json"):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass


# Builds a headless Chrome or Edge set to the DNS mode we want
def make_chrome_edge(browser, dns):

    # Drop the DNS policy first so the browser picks it up when it launches
    write_chrome_edge_policy(browser, dns)

    # Chrome and Edge share the same options class, just a different name
    Opts = CrOptions if browser == "chrome" else EdOptions
    o = Opts()

    # Edge needs its binary pointed to (Chrome is found on PATH)
    if browser == "edge":
        o.binary_location = EDGE_BIN

    # Run headless (no visible window)
    o.add_argument("--headless=new")

    # Chrome & Edge won't run as root with the sandbox on -> we run as root, so disable it
    o.add_argument("--no-sandbox")

    # Skip the "welcome / first run" setup flow that would block automation
    o.add_argument("--no-first-run")

    # Suppress the "make me your default browser?" prompt
    o.add_argument("--no-default-browser-check")

    # Fresh empty profile folder each run -> no cached DNS/ECH
    prof = tempfile.mkdtemp( prefix= browser + "-", dir= "/var/tmp" )
    o.add_argument( "--user-data-dir=" + prof )

    # Launch Chrome or Edge with the options we built...
    if browser == "chrome":
        driver = webdriver.Chrome(options = o) # start Chrome
    else:
        driver = webdriver.Edge(options = o) # start Edge

    # Stash the temp profile path on the driver so the caller can remove it on quit
    driver._ech_profile = prof

    # Return the running browser back
    return driver


# Look at which browser was requested and call the matching builder
def make_driver(browser, dns):
    return make_firefox(dns) if browser == "firefox" else make_chrome_edge(browser, dns)


# Performs one full browser run -> launches the browser, loads the target and screenshots it
def probe(browser, dns, shot):

    # Start with no driver yet (so the finally block is safe if launch fails)
    d = None
    try:
        # Launch the configured browser and cap each page load at 30s
        d = make_driver(browser, dns)
        d.set_page_load_timeout(30)

        # Time the page load (M3) and record whether it worked (M2)
        t0 = time.time()
        try:
            d.get(TARGET_URL)
            ms = int((time.time() - t0) * 1000) # load time in ms
            outcome = "connected"
        except Exception as e:
            ms = int((time.time() - t0) * 1000)
            outcome = "failed:" + type(e).__name__ # timeout / DNS fail / etc.

        # Note the browser version and save a screenshot for evidence (M3)
        ver = d.capabilities.get("browserVersion", "?")
        try:
            d.save_screenshot(shot)
        except Exception:
            pass

        # Hand back version, the outcome, and load time
        return ver, outcome, ms

    # If the browser itself failed to launch, record that instead of crashing
    except Exception as e:
        return "?", "failed:" + type(e).__name__, -1

    # Always close the browser, even on error, so nothing is left running (and remove temp profile dir)
    finally:
        if d:
            prof = getattr(d, "_ech_profile", None)
            try:
                d.quit()
            except Exception:
                pass
            if prof:
                shutil.rmtree(prof, ignore_errors = True)

