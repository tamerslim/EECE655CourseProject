#Iptable Rules Generator Functions:

# General References: [DNSScapy] (note: we use subprocess instead of os.system as it is now deprecated)
# Quick Syntax & Values References: [iptablesCheatsheet]

#Import Libraries:
import subprocess
import random

# randomly set NFQUEUE number; used for linking the iptable rules to the NetfilterQueue callback that handles it
dnsQueueNum=random.randint(1,10) #for plaintext DNS

def forwardRuleAdd(ipTableRuleArgs): #we need to add FORWARD rules to redirected packets to NetfilterQuque (which we will later edit using scapy)
    ipTableRuleArgsLen=len(ipTableRuleArgs)

    forwardRule="iptables -I INPUT" #to insert the rules at top of the rules default position (1)

    for i in range(ipTableRuleArgsLen):
        ruleArg=ipTableRuleArgs[i]
        forwardRule=forwardRule+" "+ruleArg #combine base rules + additional arguments

    subprocess.run(forwardRule,shell=True) #pass created rule to shell to add it to iptables (effectively enabling forwarding)

def iptableRulesDisplay(forwardRuleAddNum): #Display results cleanly
    print(">>> The following IPtable rules were sucessfully created:")
    print("----------------------------------------------------------------------------------------------------------------------------")
    command=f"iptables -L INPUT -n -v --line-numbers | awk 'NR==2 || ($1 >= 1 && $1 <= {forwardRuleAddNum})'" 
    subprocess.run(command,shell=True)
    print("----------------------------------------------------------------------------------------------------------------------------")

def iptableRulesSet():
    rulePos=1

    DNSinRuleArgs=[str(rulePos),"!","-i","lo","-p","udp","--sport","53","-j","NFQUEUE","--queue-num",str(dnsQueueNum)]#for inbound traffic: from dns resolver to victim
    forwardRuleAdd(DNSinRuleArgs)

    forwardRuleAddNum=rulePos#the position of the last rule is effectively the number of rules created; we will use this to delete these rules

    iptableRulesDisplay(forwardRuleAddNum)

    return forwardRuleAddNum


def iptableRulesDrop(forwardRuleAddNum): #after we exit the attacker script, we delete all rules cleanly (in reverse order, by using the their position as reference)

    for i in range(forwardRuleAddNum, 0, -1):
        forwardRuleDel="iptables -D INPUT"+" "+str(i)
        subprocess.run(forwardRuleDel,shell=True)
    
    print(">>> All initially created IPtable rules were sucessfully deleted!")