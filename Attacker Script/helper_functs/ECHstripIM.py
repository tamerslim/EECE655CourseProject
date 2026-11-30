#ECH Stripping Functions:

def ECHstrimIMAttack(httpsRecord): 
    svcParams=httpsRecord.svc_params #extract SVC Parameters (alpn,no-default-alpn,port,ipv4hint,echo, ...)
    svcParamsLen=len(svcParams)

    newSvcParams=[] #will be used to store the new parameters

    isTampered=False #keeps track if the ech key has been tampered with
    for i in range(svcParamsLen):
        svcParam=svcParams[i] #extract each SVC parameter

        if (svcParam.key==5): 
                isTampered=True
        else:
            newSvcParams.append(svcParam) 

    httpsRecord.svc_params=newSvcParams
    del httpsRecord.rdlen 

    return isTampered