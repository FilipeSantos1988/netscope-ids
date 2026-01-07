import json
import os
import re
import requests
import socket
from datetime import datetime,timedelta
import ipaddress


class NetworkData: 

    def __init__(self, 
                    ipsComunicateFile,
                    ipsComunicateIntFile,
                    ipsComunicateExtFile,
                    macReconLocal,
                    macComunicationCountfile,
                    ipsComunicationCountfile): 
        
        self.TTL = timedelta(seconds=1800)
        self.macComunicationCountfile = macComunicationCountfile
        self.ipsComunicationCountfile = ipsComunicationCountfile
        self.ipsComunicateFile = ipsComunicateFile
        self.ipsComunicateIntFile = ipsComunicateIntFile
        self.ipsComunicateExtFile = ipsComunicateExtFile
        self.macReconLocal = macReconLocal
        self._ensure_file(ipsComunicateIntFile) 
        self._ensure_file(ipsComunicateExtFile) 
        self._ensure_file(macReconLocal) 



    # =====================================
    #             GET FUNCTIONS
    # =====================================
    def get_url_ipComm_Count(self):
        return self.ipsComunicationCountfile
        
    def get_url_macComm_Count(self):
        return self.macComunicationCountfile

    def get_url_ipComm(self):
        return self.ipsComunicateFile 

    def get_url_ipIntComm(self):
        return self.ipsComunicateIntFile
    
    def get_url_ipExtComm(self):
        return self.ipsComunicateExtFile
    
    def get_url_reconLocal(self):
        return self.macReconLocal
        
    def _ensure_file(self, file): 
        if not os.path.exists(file):
            with open(file, "w") as f:
                json.dump({}, f, indent=4)





    # ==================================================
    #        READING AND LOAD DATA FROM JSON FILE
    # ==================================================
    def load(self, file): 
        try: 
            with open(file, "r") as f:
                content = f.read().strip()
                if not content: 
                    return {} 
                data = json.loads(content) 
                if not isinstance(data, dict):
                     print("[ERRO] Conteúdo inválido no cache. Recriando.") 
                     return {} 
                return data 
        except Exception as e:
            print("[ERRO] Falha ao carregar cache:", e)
            return {}


    def save(self, file, data):
        with open(file, "w") as f:
            json.dump(data, f, indent=4)





    # ==================================================
    #       FUNCTIONS TO INSERT DNS, REV DNS, e INT IP
    # ==================================================
    ## Inserts DNS data for IPs involved in communication and update TTL
    def insertDNS(self, ipsComunicate, DNSdata, IP):
        if DNSdata is not None:
            ipsComunicate[IP] = DNSdata.json()
            ipsComunicate[IP]["timestampdns"] = datetime.now().isoformat()            
        return ipsComunicate
        
        
    ## Insert Reverse DNS data for IPs involved in communication and update TTL
    def insertRevDNS(self, ipsComunicate, revDNSdata, IP):
        if revDNSdata is not None:
            ipsComunicate[IP]["revdnsdata"] = revDNSdata
            ipsComunicate[IP]["timestamprevdns"] = datetime.now().isoformat() 
        return ipsComunicate
    
    ## Insert internal IP and update TTL
    def insertIPInt(self, ipsIntComunicate, IPIntData, IP):
        if IPIntData is not None:
            ipsIntComunicate[IP] = IPIntData
            ipsIntComunicate[IP]["timestampIntIp"] = datetime.now().isoformat()            
        return ipsIntComunicate
    

    def insertIP(self,data,IP):
        data[IP]={}
        return data
    
    


    # ==================================================
    #               HELPER FUNCTIONS
    # ==================================================
    ## Determines whether an IP is internal or external in the capture
    def is_extern_ip(self, ip): 
        try: 
            ip_obj = ipaddress.ip_address(ip) 
            return ip_obj.is_global 
        except ValueError: 
            return False
        

    ## Determines whether an IP is internal or external in the capture
    def is_internal_ip(self, ip):
         ip_obj = ipaddress.ip_address(ip)
         return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local       
    

    ## Method that uses is_internal and is_external to classify the IP
    def classify_ips(self, IP):
        if self.is_extern_ip(IP):
            return "EXT"
        if self.is_internal_ip(IP):
            return "INT"



