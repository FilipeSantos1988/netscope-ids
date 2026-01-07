import subprocess
import re
import json

class Parse: 

    def __init__(self): 
        # Field names used to parse packets from capture files
        self.fieldnamePackets = ["ip.src", 
            "ip.dst", 
            "tcp.srcport", 
            "tcp.dstport", 
            "udp.srcport", 
            "udp.dstport", 
            "tcp.flags", 
            "dns.qry.name", 
            "dns.qry.type", 
            "arp.src.hw_mac", 
            "arp.src.proto_ipv4", 
            "arp.dst.hw_mac",
            "_ws.col.Protocol", 
            "arp.dst.proto_ipv4", 
            "icmp.type", 
            "icmp.code"]


    # =====================================================
    #                UNIQUE VALUES
    # =====================================================
    ## Returns a list of unique values from a source list
    def getUnike(self, src):
        try:
            unikeFieldSrc = (list(set(src)))
            return unikeFieldSrc
        except subprocess.CalledProcessError as e:
            print("[ERRO] - DE UNIFICACAO")




    # =====================================================
    #               STRUCTURE PACKETS
    # =====================================================
    ## Converts raw lines from capture file into structured dictionaries
    def structifyPackets(self, data):
        records = []
        for line in data.strip().splitlines():
            parts = line.split()
            record = {
                "timestamp": parts[0] if len(parts) > 0 else None,
                "mac_src": parts[1] if len(parts) > 1 else None,
                "mac_dst": parts[2] if len(parts) > 2 else None,
                "ip_src": parts[3] if len(parts) > 3 else None,
                "ip_dst": parts[4] if len(parts) > 4 else None,
                }
            records.append(record)
        return records



    def structifyPacketsARP(self, data):
        records = [] 
        for line in data.strip().splitlines():
             parts = line.split()
             record = { 
                "timestamp": parts[0] if len(parts) > 0 else None,
                "arp_ip_src": parts[1] if len(parts) > 1 else None,
                "arp_mac_src": parts[2] if len(parts) > 2 else None,
                "arp_ip_dst": parts[3] if len(parts) > 3 else None,
                "arp_mac_dst": parts[4] if len(parts) > 4 else None,
                  } 
             records.append(record) 
             print(records)
        return records


    # =====================================================
    #                   EXTRACT MACS /IPS
    # =====================================================
    # Returns a list of all source and destination MAC addresses
    def getMac(self, data):
        macs = []
        for lineData in data:
            if lineData["mac_src"] is not None:
                macs.append(lineData["mac_src"])
            if lineData["mac_dst"] is not None:
                macs.append(lineData["mac_dst"])
        return macs


    # Returns a list of all source and destination IP's 
    def getIp(self, data):
        ips = []
        for lineData in data:
            if lineData["ip_src"] is not None:
                ips.append(lineData["ip_src"])
            if lineData["ip_dst"] is not None:
                ips.append(lineData["ip_dst"])
        return ips
    




    # =====================================================
    #             EXTRACT COMMUNICATIONS
    # =====================================================
    def getComunication(self, data): 
        comms = [] 
        required = ["mac_src", "mac_dst", "ip_src", "ip_dst"]
        for line in data: 
            if all(line[k] is not None for k in required):
                 comms.append({ "ip_src":  line["ip_src"],
                                "ip_dst":  line["ip_dst"], 
                                "mac_src": line["mac_src"],
                                "mac_dst": line["mac_dst"] }) 
        return comms


    def getComunicationARP(self, data): 
        comms = [] 
        required = ["arp_ip_src", "arp_mac_src", "arp_ip_dst", "arp_mac_dst"]
        for line in data: 
            if all(line[k] is not None for k in required):
                 comms.append({ "arp_ip_src":  line["arp_ip_src"],
                                "arp_mac_src":  line["arp_mac_src"], 
                                "arp_ip_dst": line["arp_ip_dst"],
                                "arp_mac_dst": line["arp_mac_dst"] }) 
        return comms


    # =====================================================
    #                 PARSE ALERT DATA
    # =====================================================
    def parseAlert(self, src):
        parsedPackets = []
        srcLines = src.splitlines()
        for line in srcLines:
            packetFields = line.split("\t")
            packetFields = [f.strip('"') for f in packetFields]
            packet = {self.fieldnamePackets[i]: 
                      packetFields[i] 
                      for i in range(len(self.fieldnamePackets)) 
                      if packetFields[i]} 
            parsedPackets.append(packet)
        return json.dumps(parsedPackets, indent=2)
    
    
    


    # =====================================================
    #              PARSE INTERNAL IPS FROM NMAP
    # =====================================================
    def parseIntIp(self, dataMacHostname):
        supplyDate = {}
        if dataMacHostname is not None:
            for line in dataMacHostname.splitlines():
                if line.startswith("Nmap scan report for"):
                    part = line.replace("Nmap scan report for", "")
                    if " (" in part and ")" in part:
                        ip = part.split(" (")[1]
                        ip = ip.replace(")","")
                        hostname = part.split(" (")[0]
                        supplyDate[ip] = {}  
                        supplyDate[ip]["hostname"] = hostname
                    else:
                        supplyDate[ip] = {}   
 
                if line.startswith("MAC Address: "):
                    part = line.replace("MAC Address: ", "")
                    mac = part.split(" (")[0]
                    supplyDate[ip]["mac"] = mac
            
        return supplyDate
        
    

            



 

