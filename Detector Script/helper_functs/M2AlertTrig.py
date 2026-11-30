#Weighted Scoring

# All design choices:
echPinningWeight=0.55
doHBlackholeCountWeight=0.35
ipv4CFHintWeight=0.10

alertThreshold=0.75

def totalLayer1Score(echPinningScore,doHBlackholeCountScore,ipv4CFHintScore):
    echPinningTScore=echPinningWeight*echPinningScore
    doHBlackholeCountTScore=doHBlackholeCountWeight*doHBlackholeCountScore
    ipv4CFHintTScore=ipv4CFHintWeight*ipv4CFHintScore

    totalScore=echPinningTScore+doHBlackholeCountTScore+ipv4CFHintTScore

    return totalScore

def layer1AlertTrig(totalScore):
    if (totalScore>=alertThreshold):
        return True
    else:
        return False