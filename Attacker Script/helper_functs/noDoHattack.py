#DoH Drop Attack Function:

#Import Libraries:
from scapy.all import IP

# Quick Syntax & Values References: [commonDoHresolvers] - [ChromeCfDNS] - [FirefoxCfDNS]

#Common public DoH resolvers:
commDoHResolversIPs=[
    "1.1.1.1",#Cloudflare
    "1.0.0.1",
    "8.8.8.8",#Google Public DNS 
    "8.8.4.4",
    "9.9.9.9",#Quad9
    "149.112.112.112", 
    "94.140.14.14",#AdGuard DNS
    "94.140.15.15", 
    "185.222.222.222",#DNS.SB
    "45.11.45.11",
    "162.159.61.3", #Trusted Recursive Resolver (TRR) for Chrome (chrome.cloudflare-dns.com); added after initial empirical study
    "172.64.41.3",
    "162.159.61.4", #Trusted Recursive Resolver (TRR) for Firefox (mozilla.cloudflare-dns.com);added after initial empirical study
    "172.64.41.4"
    ]

def noDoHAttackParam(): #simply return the default common DoH resolver list (needed to create necessary Iptable rules)
    return commDoHResolversIPs 
