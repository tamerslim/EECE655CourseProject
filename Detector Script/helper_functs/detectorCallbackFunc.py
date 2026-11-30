#Detector NFQUEUE Callback Function: (Method 1: fake ECH injection and ClientHello count, then Method 2: probabilities only if Method 1 is inconclusive)

#General Libraries:
import threading
from scapy.all import IP,DNS,UDP 

#Helper Functions:
from helper_functs.injectECHkey import injectECHkey
from helper_functs.CHcounter import startClientHelloSniff,countClientHellosFromSniffer
from helper_functs.echPinning import pin_score,pin_store_save
from helper_functs.doHBlackholeCount import active_doh_probe
from helper_functs.ipv4CFHint import ipv4HintScore
from helper_functs.M2AlertTrig import totalLayer1Score,layer1AlertTrig
from helper_functs.desktopAlert import desktopAlert

#The logic is my own but I had previously done then in seperate helper functions; github copliot helped me compbine them together.
M1Threshold=2 #2 ClientHellos means the browser's own TLS stack got retry_configs back, failed ECH, and retried
probePort=443
noHintScore=0.5 #used when the record has no ipv4hint; the Cloudflare hint signal has nothing to say, so it abstains with the same neutral 0.5 as the pin and blackhole signals

printLock=threading.Lock() #stops concurrent detection threads from interleaving mid-line and garbling terminal output

def detectionRun(DNSqueryName,recordLabel,resolvedIp,sniffer,pinScoreVal):
    try:
        M1Result="Inconclusive"
        if (sniffer is None):
            with printLock:
                print(f">>> Method 1 result for {DNSqueryName}{recordLabel}: {M1Result} (no ipv4hint to listen on)")
        else:
            clientHelloCnt=countClientHellosFromSniffer(sniffer,DNSqueryName)
            if (clientHelloCnt>=M1Threshold):
                M1Result="Conclusive"
            with printLock:
                print(f">>> Method 1 result for {DNSqueryName}{recordLabel}: {M1Result} (saw {clientHelloCnt} ClientHello(s))")

        if (M1Result=="Conclusive"): #the server answered our fake config with retry_configs, so it does support ECH and the real key must have been stripped; no need for Method 2
            with printLock:
                print(f">>>> Final verdict for {DNSqueryName}{recordLabel}: DOWNGRADE DETECTED (decided by Method 1)")
            desktopAlert("ECH Downgrade Detected!",f"{DNSqueryName} may be under an ECH downgrade attack (Method 1).")
            return

        #Method 2 second, now that Method 1 was inconclusive:
        blackholeScoreVal=active_doh_probe()
        if (resolvedIp is None):
            ipv4HintScoreVal=noHintScore
        else:
            ipv4HintScoreVal=ipv4HintScore(resolvedIp[0])
        totalScore=totalLayer1Score(pinScoreVal,blackholeScoreVal,ipv4HintScoreVal)
        M2Alert=layer1AlertTrig(totalScore)
        with printLock:
            print(f">>> Method 2 score for {DNSqueryName}{recordLabel}: pin={pinScoreVal:.2f} blackhole={blackholeScoreVal:.2f} ipv4hint={ipv4HintScoreVal:.2f} total={totalScore:.2f} alert={M2Alert}")

        #Conclude:
        if (M2Alert==True):
            with printLock:
                print(f">>>> Final verdict for {DNSqueryName}{recordLabel}: DOWNGRADE DETECTED (decided by Method 2)")
            desktopAlert("ECH Downgrade Detected!",f"{DNSqueryName} may be under an ECH downgrade attack (Method 2).")
        else:
            with printLock:
                print(f">>>> Final verdict for {DNSqueryName}{recordLabel}: no downgrade (Method 1 inconclusive and Method 2 below the alert threshold)")
    except Exception as error:
        with printLock:
            print(f"! Error: detection failed for {DNSqueryName}{recordLabel} ({error})")

def detectorCallback(clientIP,clientType,pinStore): #this is the callback function for the detector; it is called once at bind time and returns the actual handler that NFQUEUE invokes every time a packet matches our client-bound DNS iptables rule
    def detectorCallbackFunc(rawDNSpacket):
        isAccepted=False #tracks whether we've already given NFQUEUE a verdict, so we never try to accept the same packet twice

        try:
            parsedDNSpacket=IP(rawDNSpacket.get_payload())
            parsedDNSpayload=parsedDNSpacket[DNS]

            DNSqueryFlag=parsedDNSpayload.qr
            if (DNSqueryFlag!=1): #only care about responses, not the client's own outgoing queries
                rawDNSpacket.accept()
                isAccepted=True
                return

            resolverIP=parsedDNSpacket.src
            clientAddr=parsedDNSpacket.dst
            if (clientAddr==clientIP):
                clientMachine=f"{clientType} Client ({clientAddr})"
            else:
                clientMachine=f"Unknown Client ({clientAddr})"

            DNSqueryName=parsedDNSpayload.qd.qname.decode().rstrip(".")
            DNSanswerCnt=parsedDNSpayload.ancount

            isRebuildNeeded=False
            isEchPresentNow=True #stays True unless injectECHkey actually injects one below
            hasHttpsRecord=False
            injectedRecords=[] #one entry per HTTPS record that actually got a fake ECH injected, each holding its OWN resolvedIp (fixes partial-strip responses with multiple HTTPS records)
            for i in range(DNSanswerCnt):
                answerRecord=parsedDNSpayload.an[i]
                if (answerRecord.type!=65):
                    continue
                hasHttpsRecord=True

                recordResolvedIp=None #scoped to this record only, never shared across records
                svcParams=answerRecord.svc_params
                svcParamsLen=len(svcParams)
                for j in range(svcParamsLen):
                    if ((svcParams[j].key==4) and (len(svcParams[j].value)>0)): #ipv4hint
                        recordResolvedIp=svcParams[j].value

                wasInjected=injectECHkey(answerRecord,DNSqueryName) #also tells us whether ech was missing, no need to scan for key==5 ourselves
                if (wasInjected==True):
                    isRebuildNeeded=True
                    isEchPresentNow=False
                    injectedRecords.append(recordResolvedIp) #may be None if this specific record had no ipv4hint

            if (hasHttpsRecord==False): #plain A/AAAA response or similar, nothing for this detector to say about it
                rawDNSpacket.accept()
                isAccepted=True
                return

            pinScoreVal=pin_score(pinStore,DNSqueryName,isEchPresentNow) #always runs, every observation builds the domain's history; it stays here (not in the background thread) so pinStore is only ever touched by this one thread
            pin_store_save(pinStore)

            if (isEchPresentNow==True): #ech is already there in every record, nothing to probe or score further
                rawDNSpacket.accept()
                isAccepted=True
                return

            if (isRebuildNeeded==True):
                del parsedDNSpacket[IP].len
                del parsedDNSpacket[IP].chksum
                del parsedDNSpacket[UDP].len
                del parsedDNSpacket[UDP].chksum
                rawDNSpacket.set_payload(bytes(parsedDNSpacket))

            injectedRecordsLen=len(injectedRecords)
            with printLock:
                print(f">>> Injected fake ECH config into {injectedRecordsLen} HTTPS record(s) for {DNSqueryName} toward {clientMachine} from resolver ({resolverIP})!")

            #Arm one sniffer per injected record (each watches its own IP) and launch one detection thread per record, all synchronously before the packet is released:
            for k in range(injectedRecordsLen):
                recordResolvedIp=injectedRecords[k]
                if (injectedRecordsLen>1):
                    recordLabel=f" (record {k+1} of {injectedRecordsLen})"
                else:
                    recordLabel=""

                sniffer=None
                if (recordResolvedIp is not None):
                    sniffer=startClientHelloSniff(recordResolvedIp,probePort)

                detectionThread=threading.Thread(target=detectionRun,args=(DNSqueryName,recordLabel,recordResolvedIp,sniffer,pinScoreVal),daemon=True)
                detectionThread.start()

            rawDNSpacket.accept()
            isAccepted=True

        except Exception as error:
            with printLock:
                print(f"! Error: {error}")
        finally:
            if (isAccepted==False): #make sure every packet gets a verdict even if something above blew up
                try:
                    rawDNSpacket.accept()
                except Exception:
                    pass

    return detectorCallbackFunc