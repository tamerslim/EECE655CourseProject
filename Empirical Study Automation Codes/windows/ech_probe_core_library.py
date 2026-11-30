#!/usr/bin/env python3

# EECE655 - Internet Security, Dr Imad Elhajj
# Tamer Slim & Anwar El Fatayri
#
# ECH probe - core library (WINDOWS client version).
#
# Similar to Linux version, only Windows minor changes...
#
# The launcher (ech_probe_launcher.py) imports this module as "core", overrides the
# constants from the command line (core.NIC = ..., core.TARGET_URL = ..., etc.),
# then calls core.start_cap / core.probe / core.stop_cap / core.analyze.

# Libs
import json, os, shutil, signal, subprocess, tempfile, time, winreg
from selenium import webdriver
from selenium.webdriver.firefox.options import Options as FxOptions
from selenium.webdriver.chrome.options import Options as CrOptions
from selenium.webdriver.edge.options import Options as EdOptions
from selenium.webdriver.chrome.service import Service as CrService



# Default constants (TARGET_HOST / PUBLIC_NAME are just defaults -> overridden per run by the launcher)
NIC = r"\Device\NPF_{9EE2ED67-5FAD-4D00-A014-E9E970F3ECF0}"
TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
FIREFOX_BIN = r"C:\Program Files\Mozilla Firefox\firefox.exe"
EDGE_BIN = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
CHROME_BIN = r"C:\Users\EECE655\Downloads\chrome-win64\chrome.exe"
CHROMEDRIVER = r"C:\Users\EECE655\Downloads\chromedriver-win64\chromedriver.exe"
OUT = os.path.join(os.path.expanduser("~"), "Desktop", "results")  
TARGET_URL = "https://crypto.cloudflare.com/"
TARGET_HOST = "crypto.cloudflare.com"
PUBLIC_NAME = "cloudflare-ech.com"
DOH_URI = "https://chrome.cloudflare-dns.com/dns-query" 
DOH_MARKERS = ("cloudflare-dns.com", "dns.google", "dns.quad9.net") # DoH Resolver hostnames

# Chrome-for-Testing may read policy under Google\Chrome AND/OR Chromium -> cover both
CHROME_POLICY_KEYS = (r"SOFTWARE\Policies\Google\Chrome", r"SOFTWARE\Policies\Chromium")
EDGE_POLICY_KEYS   = (r"SOFTWARE\Policies\Microsoft\Edge",)


# Create the output (results) directories
for d in (OUT, OUT + r"\shots", OUT + r"\pcaps"):
    os.makedirs(d, exist_ok=True) # no error if they already exist...


# Capture TLS/QUIC(443) and DNS(53)
def start_cap(pcap):
    # Start tshark in the background and capture -> tcp/443 (TLS), udp/443 (QUIC/HTTP3) and dns/53
    p = subprocess.Popen(
        [TSHARK, "-i", NIC, "-f", "port 443 or port 53", "-w", pcap, "-q"],
        stdout = subprocess.DEVNULL, stderr = subprocess.DEVNULL,
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
        )
    
    # Let tshark bind before the browser starts
    time.sleep(1.5)
    
    # Return the child process object (to be used later to stop it)
    return p



# Clears the OS resolver cache so each run does a FRESH lookup
def flush_dns():
    subprocess.run(["ipconfig", "/flushdns"],
                   stdout = subprocess.DEVNULL, stderr = subprocess.DEVNULL)


# Pre-resolve the target (which carries the ECH key) into cache so the browser never connects before getting it...
def prime_dns():
    subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "Resolve-DnsName -Type HTTPS -Name %s -ErrorAction SilentlyContinue | Out-Null" % TARGET_HOST],
        stdout = subprocess.DEVNULL, stderr =subprocess.DEVNULL)


# Closes the tshark capture cleanly
def stop_cap(p):
    try:
        p.send_signal(signal.CTRL_BREAK_EVENT) 
    except Exception:
        pass
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill() # force-kill if it hangs


# Reads the pcap file captured and saved previously by start_cap(pcap)
def tfields(pcap, flt, fields):
    # Open the pcap file and apply the display filter (flt) to it...
    cmd = [TSHARK, "-r", pcap, "-Y", flt, "-T", "fields"]
    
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
    o.set_preference("network.dns.native_https_query", False) 

    # Hand the configured options to Selenium and launch
    return webdriver.Firefox(options = o)


# Writes Chrome/Edge policy file
def write_chrome_edge_policy(browser, dns):

    # Pick the right policy folder depending on the browser...
    keys = CHROME_POLICY_KEYS if browser == "chrome" else EDGE_POLICY_KEYS

    # Plain Do53 -> turn secure DNS off
    if dns == "plain":
        values = {"DnsOverHttpsMode": "off"}
        
    # DoH but allowed to fall back to plain if DoH fails
    elif dns == "doh-optional":
        values = {"DnsOverHttpsMode": "automatic"}
        
    # DoH only -> never fall back (secure mode needs the server spelled out)
    else: # doh-strict
        values = {"DnsOverHttpsMode": "secure", "DnsOverHttpsTemplates": DOH_URI}


    # Write the policy to disk as JSON -> the browser reads it on startup
    # Clear any stale template first...
    for keypath in keys:
        
        k = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, keypath, 0, winreg.KEY_SET_VALUE)

        try:
            winreg.DeleteValue(k, "DnsOverHttpsTemplates")
        except FileNotFoundError:
            pass
        for name, val in values.items():
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, val)
        winreg.CloseKey(k)



# Remove the two DoH values we wrote, so the browsers return to their defaults...
def cleanup_policies():
    for keypath in CHROME_POLICY_KEYS + EDGE_POLICY_KEYS:
        try:
            k = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, keypath, 0, winreg.KEY_SET_VALUE)
            for name in ("DnsOverHttpsMode", "DnsOverHttpsTemplates"):
                try:
                    winreg.DeleteValue(k, name)
                except FileNotFoundError:
                    pass
            winreg.CloseKey(k)
        except OSError:
            pass


# The below 2 functions were AI Generated / Fixed (Claude) 
# I faced issues and AI was used to identify and fix them...
# 
#
# Chrome for Testing is an unregistered portable binary, so it ignores the HKLM DoH *policy* on
# Windows (unlike installed Chrome/Edge). It DOES read its own "Local State" user-pref, though, so
# we set the DoH mode there, written into the fresh --user-data-dir before launch.
#   plain -> off   |   doh-optional -> automatic (DoH, may fall back)   |   doh-strict -> secure (DoH only)
def write_local_state(prof, dns):
    if dns == "plain":
        doh = {"mode": "off"}
    elif dns == "doh-optional":
        doh = {"mode": "automatic"}
    else:  # doh-strict -> DoH only, never fall back (a block = DoS)
        doh = {"mode": "secure", "templates": DOH_URI}

    with open(os.path.join(prof, "Local State"), "w", encoding = "utf-8") as f:
        json.dump({"dns_over_https": doh}, f)

def make_chrome_edge(browser, dns):
    # Installed Edge honors the HKLM policy; write it for Edge's sake (harmless no-op for CfT)
    write_chrome_edge_policy(browser, dns)

    Opts = CrOptions if browser == "chrome" else EdOptions
    o = Opts()

    o.add_argument("--headless=new")
    o.add_argument("--no-sandbox")                 # harmless in the VM; avoids sandbox hiccups
    o.add_argument("--disable-gpu")                # steadier headless on a Windows VM
    o.add_argument("--no-first-run")
    o.add_argument("--no-default-browser-check")

    # Fresh empty profile each run -> no cached DNS/ECH carried over. Remember the path so probe()
    # can delete it (Selenium does NOT clean a --user-data-dir we pass in).
    prof = tempfile.mkdtemp(prefix = browser + "-")
    o.add_argument("--user-data-dir=" + prof)

    # Set the DoH mode via the profile's Local State -- this is what actually takes on CfT, since it
    # ignores the registry policy. (Edge reads the policy too, so this just agrees with it.)
    write_local_state(prof, dns)

    # Chrome = the Chrome-for-Testing binary + its matching chromedriver;
    # Edge   = the installed Edge + Selenium Manager's msedgedriver.
    if browser == "chrome":
        o.binary_location = CHROME_BIN
        driver = webdriver.Chrome(service = CrService(CHROMEDRIVER), options = o)
    else:
        o.binary_location = EDGE_BIN
        driver = webdriver.Edge(options = o)

    driver._ech_profile = prof
    return driver


# Look at which browser was requested and call the matching builder
def make_driver(browser, dns):
    return make_firefox(dns) if browser == "firefox" else make_chrome_edge(browser, dns)


# Performs one full browser run -> launches the browser, loads the target and screenshots it
def probe(browser, dns, shot, pcap, warmup = False):
    
    # Start with no driver yet (so the finally block is safe if launch fails)
    d   = None
    cap = None
    try:
        d = make_driver(browser, dns)
        d.set_page_load_timeout(30)

        
        
        # AI Generated (Claude) -> Windows version of prime_dns 
        #
        # Transparent baseline only: one throwaway load to warm the browser's own DNS/ECH caches
        # BEFORE we start capturing, so the cold-start ECH race can't be recorded. Windows has no
        # working prime_dns (Resolve-DnsName can't query type 65 on this build), so this is how we
        # kill the race here. NEVER warm up in an active run: a warm connection would hand the
        # browser the surviving key and mask whether it discovers it on a cold connection -- which
        # is exactly the partial-strip finding (only Firefox retries to the surviving record).
        if warmup:
            try:
                d.get(TARGET_URL)
            except Exception:
                pass

        # Start the capture after the warm-up so only the measured load lands on the pcap...
        cap = start_cap(pcap)

        # Time the page load (M3) and record whether it worked (M2)
        t0 = time.time()
        try:
            d.get(TARGET_URL)
            ms = int((time.time() - t0) * 1000)
            outcome = "connected"
        except Exception as e:
            ms = int((time.time() - t0) * 1000)
            outcome = "failed:" + type(e).__name__

        ver = d.capabilities.get("browserVersion", "?")
        try:
            d.save_screenshot(shot)
        except Exception:
            pass

        # let the last packets land before the capture stops
        time.sleep(1) 
        
        # Hand back version, the outcome, and load time
        return ver, outcome, ms

    # If the browser itself failed to launch, record that instead of crashing
    except Exception as e:
        return "?", "failed:" + type(e).__name__, -1
        
    # Always close the browser, even on error, so nothing is left running (and remove temp profile dir)
    finally:
        if cap:
            stop_cap(cap)
        if d:
            prof = getattr(d, "_ech_profile", None)
            try:
                d.quit()
            except Exception:
                pass
            if prof:
                shutil.rmtree(prof, ignore_errors = True)