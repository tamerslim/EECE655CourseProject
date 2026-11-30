#Client Hello (CH) Counter

#Import Libraries:
import time
from scapy.all import load_layer,AsyncSniffer
from scapy.layers.tls.all import TLS, TLSClientHello

load_layer("tls") #AI References: [CHScapy]

sniffTimeout=10 #we limit the sniff by 10 seconds; this is more than enough to observe 1 or multiple ClientHello exchange
retryWindow=5 #seconds after the first ClientHello in which another one still counts as its retry
echExtType=0xfe0d #the encrypted_client_hello extension

def isPacketCH(packet):#AI References: [CHScapy]
    isPacketCH=False
    
    isTLSpacket=packet.haslayer(TLS) #we first check if the packet is a TLS packet
    if (isTLSpacket==True):
        isPacketCHlayer=packet.haslayer(TLSClientHello) #afterwards we check if it is actually a ClientHello packet
        if (isPacketCHlayer==True):
            isPacketCH=True
        else:
            isPacketCH=False
            
    return isPacketCH

def getECHinfo(packet): #reads the SNI and the ECH config id out of a ClientHello packet; the config id stays None if the ClientHello has no ECH extension
    sni=""
    echConfigId=None

    extensions=packet[TLSClientHello].ext
    if (extensions is not None):
        extensionsLen=len(extensions)
        for i in range(extensionsLen):
            extension=extensions[i]
            if (extension.type==0)and(len(extension.servernames)>0): #0 is the server_name extension
                sni=extension.servernames[0].servername.decode("ascii","ignore").lower()
            if (extension.type==echExtType)and(len(extension.val)>5):
                echConfigId=extension.val[5] #the value starts with: type (1 byte) + cipher suite (4 bytes), then the config id

    return sni,echConfigId
    
def startClientHelloSniff(targetIps,targetPort): #opens the capture socket right away, so it's already armed before the DNS packet is released
    targetIpsLen=len(targetIps)
    ipFilter=""
    for i in range(targetIpsLen):
        ip=targetIps[i]
        if (i>0):
            ipFilter=ipFilter+" or "
        ipFilter=ipFilter+f"dst host {ip}"

    sniffer=AsyncSniffer(filter=f"tcp and dst port {targetPort} and ({ipFilter})",store=True)
    sniffer.start()
    return sniffer

def countClientHellosFromSniffer(sniffer,domain): #waits out the rest of the window, stops the sniffer, then counts exactly as countClientHellos used to
    # Github Copilot Helped fixed the isWithinWindow and isDifferentConfig logic to avoid counting the same config id multiple times within the retry window
    domain=domain.lower()
    time.sleep(sniffTimeout)
    capturedPackets=sniffer.stop()

    echHellos=[]
    capturedPacketsLen=len(capturedPackets)
    for i in range(capturedPacketsLen):
        packet=capturedPackets[i]
        isPacketCHFg=isPacketCH(packet)
        if (isPacketCHFg==True):
            sni,echConfigId=getECHinfo(packet)
            if (echConfigId is not None):
                echHellos.append({"Time":float(packet.time),"SNI":sni,"ConfigId":echConfigId})

    firstHello=None
    clientHelloCnt=0
    echHellosLen=len(echHellos)
    for i in range(echHellosLen):
        hello=echHellos[i]

        if (firstHello is None):
            if (hello["SNI"]==domain):
                firstHello=hello
                clientHelloCnt=1
            continue

        isWithinWindow=(hello["Time"]-firstHello["Time"])<=retryWindow
        isDifferentConfig=(hello["ConfigId"]!=firstHello["ConfigId"])
        if (isWithinWindow==True)and(isDifferentConfig==True):
            clientHelloCnt+=1

    return clientHelloCnt