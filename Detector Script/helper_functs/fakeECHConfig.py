#Fake ECHConfigList Function:

#Import Libraries:
import subprocess #to run openssl
import os
import base64 #decode the ech config

#References: [openssl-ech] - [ECH-PEM]

def echConfigFakeGen(publicName): #makes a fake ECHConfigList, returns raw bytes
    echKeyOutPath="echKeyFAKE.pem.ech" #temp file
    #needs openssl 4.0+ for "openssl ech", list form so no shell (publicName comes from the DNS packet)
    subprocess.run(["openssl","ech","-public_name",publicName,"-out",echKeyOutPath])

    with open(echKeyOutPath) as file:
        pemLines=file.read().splitlines() #each line of the pem

    pemLinesLen=len(pemLines)

    os.remove(echKeyOutPath) #dont need the file anymore, already read
    isInsideEchConfig=False 
    echConfigBase64="" #base64 text gets built up here
    for i in range(pemLinesLen):
        line=pemLines[i].strip()
        if (line=="-----BEGIN ECHCONFIG-----"): #start collecting after this
            isInsideEchConfig=True
            continue
        if (line=="-----END ECHCONFIG-----"):
            break #done
        #only the lines between BEGIN and END
        if (isInsideEchConfig==True):
            echConfigBase64=echConfigBase64+line

    echKey=base64.b64decode(echConfigBase64) #base64 -> raw bytes
    return echKey #this is what gets injected into the HTTPS record