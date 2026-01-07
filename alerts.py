import json

class Alerts:

    def __init__(self,
                 classifyViolationfile,
                 clasLevelCommFile,
                 clasLevelARPfile,
                 ):
        self.clasViolationfile = classifyViolationfile
        self.clasLevelCommFile = clasLevelCommFile
        self.clasLevelARPfile = clasLevelARPfile
        

    ## returns name of folder
    def getClasLevelArpUrl(self):
        return self.clasLevelARPfile        

    ## returns name of folder
    def getClasViolationUrl(self):
        return self.clasViolationfile
    
    ## returns name of folder
    def getClasLevelCommUrl(self):
        return self.clasLevelCommFile


    ## Counts how many times each communication reference appears.
    ## Also calculates the total sum and the mean value.
    def count(self, data, dataUnique):
        counts = {}
        numRef = 0
        sumCounts = 0
        for ref in dataUnique: 
            times = data.count(ref)
            sumCounts += times
            counts[ref] = times
            numRef = numRef + 1
        return counts, (sumCounts/numRef)   




# =================================================
#          BUSSINES RULES - I WILL CATCH THEM :D
# =================================================

    # Triggered when packets share the same IPS address but different MACs.
    def MACSpoofing(self, lineA, lineB):
        detectedMacSpoof = lineA["arp_mac_src"] == lineB["arp_mac_src"] and lineA["arp_ip_src"] != lineB["arp_ip_src"]
        return detectedMacSpoof
        
    # Triggered when packets share the same MAC address but different IPs.       
    def ARPSpoofing(self, lineA, lineB):
        detectedIpSpoof = lineA["arp_ip_src"] == lineB["arp_ip_src"] and lineA["arp_mac_src"] != lineB["arp_mac_src"] 
        return detectedIpSpoof


    # Triggers when both packets share the same IP'S and Gateway IP's,
    # but the MAC address and the Gateway MAC's address do not match 
    def MITMGatewayIP(self, line, gatewayIp, gatewayMac):
        return (
            line["arp_ip_src"] == gatewayIp and
            line["arp_mac_src"] != gatewayMac
    )
        

    # Triggers when both packets share the same MAC address and Gateway MAC address,
    # but the Gateway IP's and the IP'S do not match 
    def MITMGatewayMAC(self, line, gatewayIp, gatewayMac):
        return (
            line["arp_mac_src"] == gatewayMac and
            line["arp_ip_src"] != gatewayIp
        )


    ## when - level 1[suspect] | level 2[probable attack] | 3 network flood
    def ARPFloodingMetrics(self, lines, durationCapture):
        arp_per_second = len(lines) / durationCapture 
        if arp_per_second <= 1: 
            return 1 
        elif arp_per_second <= 5: 
            return 2 
        else: 
            return 3 
        

    ## Filter local traffic
    def filter_local(self, comms, localComms):
        print(localComms)
        return [
            comm for comm in comms
            if comm["ip_src"] in localComms and comm["ip_dst"] in localComms
    ]




    # =====================================
    #              Classify
    # =====================================
    ## Rules to classify the violations 
    def classifySpoofingViolation(self, commsARP, gatewayMac, gatewayIp):
        alerts = []
        for lineCommsA in commsARP:
            for lineCommsB in commsARP:
                if  self.MACSpoofing(lineCommsA,lineCommsB):
                    alerts.append({"type": "MACSpoofing", 
                            "description": "O mesmo MAC apareceu associado a vários IPs.",
                            "mac": lineCommsA["arp_mac_src"], 
                            "ips": [lineCommsA["arp_ip_src"], lineCommsB["arp_ip_src"]], 
                            "severity": "high"})
                if  self.ARPSpoofing(lineCommsA,lineCommsB):
                    alerts.append({"type": "ARPSpoofing", 
                            "description": "O mesmo IP apareceu associado a vários MACS.",
                            "macs": [lineCommsA["arp_mac_src"], lineCommsB["arp_mac_src"]],
                            "ip": lineCommsA["arp_ip_src"], 
                            "severity": "high"})
            if self.MITMGatewayIP(lineCommsA,  gatewayIp, gatewayMac):
                 alerts.append({"type": "ip_spoofing", 
                         "description": "O MAC do gateway apareceu associado a varios IPs",
                         "ipGateway": [lineCommsA["arp_ip_src"], gatewayIp],                          
                         "macs": lineCommsA["arp_mac_src"], 
                         "severity": "high"})
            if self.MITMGatewayMAC(lineCommsA,  gatewayIp, gatewayMac):
                 alerts.append({"type": "ip_spoofing", 
                         "description": "O IP do gateway apareceu associado a varios MACs",
                         "macGateway": [lineCommsA["arp_mac_src"], gatewayMac],
                         "ip": lineCommsA["arp_ip_src"], 
                         "severity": "high"})
                            
        return alerts            




    ## classify amount of ARP reply communication
    def classificationFloodLevel(self, commsARP, durationCapture):
        arpFloodQualif = self.ARPFloodingMetrics(commsARP, durationCapture)
        match arpFloodQualif:
            case 1:
                alerts={"type": "arpFloading - Normal", 
                        "description": "ARP amount seems normal.",
                        "severity": "NAN"}
            case 2:
                alerts={"type": "arpFloading - Suspect", 
                        "description": "ARP amount seems Suspect.",
                        "severity": "normal-high"}
            case 3:
                alerts={"type": "arpFloading - Flooding", 
                        "description": "ARP amount seems Flooding.",
                        "severity": "high"}   
        return alerts




    ## Rule to check if a communication is far from the mean       
    def classificationLevelComunication(self, ipCommCount, ipCommMeanCount, macCommCount, macCommMeanCount):
        alerts = []
        for ip in ipCommCount:
            if ipCommCount[ip] > (5 * ipCommMeanCount):
                alerts.append({"ip": ip, "severity": "high"})
            elif ipCommCount[ip] <= (4 * ipCommMeanCount):
                alerts.append({ "ip": ip, "severity": "medium-high"})
            elif ipCommCount[ip] <= (3 * ipCommMeanCount):
                alerts.append({"ip": ip, "severity": "medium"})
            elif ipCommCount[ip] <= (2 * ipCommMeanCount):
                alerts.append({"ip": ip, "severity": "medium-low"})
            else :
                alerts.append({"ip": ip, "severity": "low"})
        return alerts
            


    ## Save the JSON
    def save(self, file, data):
        with open(file, "w") as f:
            json.dump(data, f, indent=4)

    # =====================================
    #              RUN ALERT -- CALL
    # =====================================
    ## Request the filter abou type of traffic and sent to spoofing in that case
    def runAlert(self, commsARP, comms, localComms, gatewayMac, gatewayIp, durationCapture): 
        ## in the case of spoofing and ARP communication, it is not necessary  
        localTraffic = self.filter_local(comms, localComms)
        floodLevel = self.classificationFloodLevel(commsARP, durationCapture)
        spoofViolation = self.classifySpoofingViolation(commsARP, gatewayMac, gatewayIp)
        return spoofViolation, floodLevel
