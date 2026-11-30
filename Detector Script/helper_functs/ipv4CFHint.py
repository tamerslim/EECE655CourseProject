# IPv4 Cloudflare (CF) Hint:

#Import Libraries:
import ipaddress

cfRangesFile="www.cloudflare.txt" #Quick Syntax & Values References: [CFIpv4Ranges]
#list of all Cloudflare (CF) Ipv4 ranges. This list is download from above reference

def cfIpPoolsGen(cfRangesFile):#we read the CF ranges file and return them as list of ipv4 strings (in CIDR notation)

    CFipv4CIDRall=[]

    with open(cfRangesFile) as file:#then, we read the CF file lines (each line in the file is an Ipv4 in CIDR notation)
        CFipv4CIDRlines=file.readlines()

    CFipv4CIDRlinesNum=len(CFipv4CIDRlines)
    for i in range(CFipv4CIDRlinesNum):
        CFipv4CIDR=CFipv4CIDRlines[i].strip()
        if (CFipv4CIDR!=""):
            CFipv4CIDRall.append(CFipv4CIDR) # we extractt the specific CF CIDR range for each one and simply append them to the list

    return CFipv4CIDRall

def isIpv4CF(candidateIP,cfIpPools): #used to check if a given IP indeed is a CF ip
    CFipv4CIDRall=cfIpPoolsGen(cfIpPools) #we tranform the txt CF ranges to a clean list (for easier indexing)
    CFipv4CIDRallNum=len(CFipv4CIDRall)

    candidateIP=ipaddress.ip_address(candidateIP)#we then turn the ipv4 string into object (for membership to CF ranges check next)

    isIPv4CF=False
    for i in range(CFipv4CIDRallNum):
        CFipv4CIDR=CFipv4CIDRall[i]#for each CF address;
        CFipv4Range=ipaddress.ip_network(CFipv4CIDR) #we expand the Ipv4 CIDR string (of that address) to all ip ranges within its network

        if (candidateIP in CFipv4Range): #finally, we check if the given IP is within this specific CF range
            isIPv4CF=True #note: the given Ip will match to only one range; so we can break directly if we found this range
            break

    return isIPv4CF #after iterating through all the CF ranges, we return if the given IP is a CF ip or not


def ipv4HintScore(resolvedIpv4):
    isIPv4CF=isIpv4CF(resolvedIpv4,cfRangesFile) #we check if the given Ip is a CF one or not

    
    if (isIPv4CF==True): #Design choices (+based on probability study)
        ipv4CFHintScore=0.75
    else:
        ipv4CFHintScore=0.03

    return ipv4CFHintScore