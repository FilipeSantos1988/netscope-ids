import subprocess
import requests
from datetime import datetime, timedelta
import socket



class Extractor: 


    def __init__(self, interface="8", duration=120, output="capture.pcap", myNetwork ="192.168.1.0/24"): 
        self.interface = interface 
        self.duration = duration 
        self.output = output
        self.myNetwork = myNetwork
        self.TTLIPint = timedelta(seconds=43200)
        self.TTLIPext = timedelta(seconds=1800)



    # =====================================
    #             GET FUNCTIONS
    # =====================================
    def get_duration_capture(self):
        return self.duration




    # ============================================================
    #          DNS AND REVERSE DNS EXTRACTION (IPINFO + SOCKET)
    # =============================================================
    ## Enriches data with DNS information from ipinfo.io
    def ExtSolveDNS(self, IP):
        try:
            resolveIP = requests.get(f"https://ipinfo.io/{IP}/json")
            return resolveIP
        except:
            return None
        
    ## Uses socket to get Reverse DNS information
    def ExtSolveReverseDNS(self, IP): 
        try:
            rev = socket.gethostbyaddr(IP)[0]  
            return rev
        except: 
            return None





    # ============================================================
    #               WIRESHARK CAPTURE EXTRACTION
    # =============================================================
    ## Used to extract the Wireshark capture file
    def extractFile(self):
        cmd = [ 
            "tshark", 
            "-i", f"{self.interface}", 
            "-a", f"duration:{self.duration}", 
            "-w", f"{self.output}"
            ] 
        try:
            subprocess.run(cmd, text=True)
            print("[DONE] - IPS EXTRAIDOS")
        except subprocess.CalledProcessError as e:
            print("[ERRO] -ERRO DE EXTRACCAO")



    # ============================================================
    #               EXTRACT DATA FROM CAPTURE FILE
    # =============================================================
    ## Used to retrieve data from the capture file
    def getFromFile(self, getfromFrmtCap):
        try:
            pdu = subprocess.check_output(getfromFrmtCap, text=True)
            print(f"[DONE] - {(getfromFrmtCap[6].split('.', 1)[0]).upper()} COLETADOS ")
            return pdu
        except subprocess.CalledProcessError as e:
            print(f"[ERRO] - {(getfromFrmtCap[6].split('.', 1)[0]).upper()} NAO COLETADOS ")
            return ""
        


    ## Retrieves data: [destination IP, source IP, destination MAC, source MAC]
    def getIPMacPairs(self):
        cmd = [
            "tshark",
            "-r", f"{self.output}",
            "-T", "fields",
            "-e", "frame.time_epoch",
            "-e", "eth.src",
            "-e", "eth.dst",
            "-e", "ip.src",
            "-e", "ip.dst"
        ]
        return self.getFromFile(cmd)    



    def getIPMacPairsARPreply(self):
        cmd = [ "tshark", "-r",
                f"{self.output}", "-Y",
                "arp.opcode == 2", "-T",
                "fields", "-e",
                "frame.time_epoch", "-e",
                "arp.src.proto_ipv4", "-e",
                "arp.src.hw_mac", "-e",
                "arp.dst.proto_ipv4", "-e",
                "arp.dst.hw_mac" ]
        arpDataRaw = self.getFromFile(cmd)    
        return arpDataRaw    



    # ============================================================
    #                       MAP SCANNING
    # =============================================================
    ## Fetches data from Nmap
    def getLANNetwork(self):
        cmd = f"nmap -sn {self.myNetwork}"
        try:
            infoPrivateNetwork = subprocess.check_output(cmd, text=True)
            return infoPrivateNetwork
        except subprocess.CalledProcessError as e:
            return None


    ## Fetches data from Nmap
    def IntSolveIPnmap(self, IP):
        cmd = f"nmap -sn {IP}"
        try:
            pdu = subprocess.check_output(cmd, text=True)
            return pdu
        except subprocess.CalledProcessError as e:
            return None
    

    # ============================================================
    #                       HELPER FUNCTIONS
    # =============================================================
    ## Helper function to check if cached TTLs have expired 
    def is_expired(self, cache,timestamp,type):
        ts = datetime.fromisoformat(cache[timestamp])

        if type == "INT":
            if (datetime.now() - ts) > self.TTLIPint:
                return True
        if type == "EXT":
            if (datetime.now() - ts) > self.TTLIPext:
                return True         




    # ============================================================
    #                       EXTERNAL IP DATA                  
    # =============================================================
    ## Function to get external IP data
    def getIPExtData(self, cache, IP, ipClass):
        dataDNS = None
        dataRevDNS = None
        if ("timestampdns" not in cache[IP]) or (("timestampdns" in cache[IP]) and self.is_expired(cache[IP], "timestampdns", ipClass)):
            dataDNS = self.ExtSolveDNS(IP)
            print(f"[DONE][DNS] - cache atualizada para {IP}: {cache[IP]}")
        else:
            print(f"[DONE][DNS] - cache atualizada {IP}:")
        if ("timestamp_rev_dns" not in cache[IP]) or (("timestamp_rev_dns" in cache[IP]) and self.is_expired(cache[IP], "timestamp_rev_dns", ipClass)):
            print(f"[DONE][REVERSEDNS] - cache atualizada {IP}: {cache[IP].get('reverse_dns')}")
            dataRevDNS = self.ExtSolveReverseDNS(IP)
        else:
            print(f"[DONE][REVERSEDNS] Reverse DNS já atualizado para {IP}")
        return dataDNS, dataRevDNS
    

    ## Function to get internal IP data
    def getIPIntData(self, cache, IP , ipClass):
        dataIntIp = None
        if ("timestampIntIp" not in cache[IP]) or (("timestampIntIp" in cache[IP]) and self.is_expired(cache[IP], "timestampIntIp",ipClass)):
            dataIntIp = self.IntSolveIPnmap(IP)
            print(f"[DONE][IP][INT] - ip Interno Atualizado {IP}: {cache[IP]}")
        else:
            print(f"[DONE][IP][INT] - cache atualizada {IP}:")
        return dataIntIp