# Main Detector Code:

#General Libraries:
import sys
from netfilterqueue import NetfilterQueue

#Specific Helper Functions:
from helper_functs.iptableRulesGen import iptableRulesSet,iptableRulesDrop,dnsQueueNum
from helper_functs.ipFormCheck import ipFormCheck
from helper_functs.echPinning import pin_store_load
from helper_functs.detectorCallbackFunc import detectorCallback

ECHpinStore=pin_store_load()

print("\nRe-Encrypted Client Hello (Re-ECH) Detector")
print("\n")

clientIP=input("-> Please enter this client's own IP address: ").strip()
clientType=input("-> Please enter this client's type (OS): ").strip()

if ((clientIP=="") or (clientType=="")):
    print("! Error: Both the client's IP address and Type are required. Please try again!")
    sys.exit(1)

isClientIPValid=ipFormCheck(clientIP)

if (isClientIPValid==False):
    print("! Error: Client's IP address has the wrong form. Please re-enter it and try again!")
    sys.exit(1)

print("\n")
print("\nOVERVIEW:")
print("----------")

iptableRulesNum=iptableRulesSet() #we add the iptable rules to redirect plaintext DNS responses into our NFQUEUE

try:
    detectQueue=NetfilterQueue() #then we create the queue object the iptables rule above feeds to, so that we can inspect these plaintext DNS (using callback)
    detectQueue.bind(dnsQueueNum,detectorCallback(clientIP,clientType,ECHpinStore))#then we hand the queue our callback

    print("\n>>> The Detector is now running! Please press Ctrl+C to exit!")
    detectQueue.run()  #blocks here forever; unless of course interrupted by an interrput (such as KeyboardInterrupt)
except KeyboardInterrupt:
    print("\n>>> Detector stopped and removing IPtables rules...")
except Exception as error:
    print(f"! Error: Queue setup failed ({error}). Removing IPtables rules...")
finally:
    detectQueue.unbind() #after such an interrupt, we unbind the queue to clean up and remove the iptable rules
    iptableRulesDrop(iptableRulesNum)
    sys.exit(0)