class Engine:
    def __init__(self, extractor, parse, networkData, alerts, gateway):
        self.extractor = extractor
        self.parse = parse
        self.networkData = networkData
        self.alerts = alerts
        self.gateway = gateway

        ## START THE VARIABLES
        self.raw_data = None
        self.raw_dataARP = None
        self.ip_all_comm = None
        self.ip_unik = None
        self.mac_all_comm = None
        self.mac_unik = None
        self.local_recon = None
        self.ip_local_comm = None
        self.ip_ext_comm = None
        self.ipCommCount = None
        self.ipCommMeanCount = None
        self.macCommCount = None
        self.macCommMeanCount = None
        self.AlertViolation = None
        self.AlertComm = None
        self.dataComunicationARP = None
        self.dataComunication = None

        

    # =====================================
    #              ALERT -- CALL
    # =====================================
    def alertData(self):
        

        self.AlertViolation, self.floadLevel = self.alerts.runAlert(self.dataComunicationARP, 
                                                            self.dataComunication,
                                                            self.ip_local_comm,
                                                             self.gateway.get_mac(),
                                                               self.gateway.get_ip(),
                                                               self.extractor.get_duration_capture())
        self.AlertComm = self.alerts.classificationLevelComunication(self.ipCommCount,
                                                    self.ipCommMeanCount,
                                                    self.macCommCount,
                                                    self.macCommMeanCount)
        self.alerts.save(self.alerts.getClasViolationUrl(), self.AlertViolation)
        self.alerts.save(self.alerts.getClasLevelCommUrl(), self.AlertComm)
        self.alerts.save(self.alerts.getClasLevelArpUrl(), self.floadLevel)
        

    # =====================================
    #          RECON THE LAN -- NMAP
    # =====================================
    def reconLAN(self):
        self.local_recon = self.extractor.getLANNetwork()
        self.local_recon = self.parse.parseIntIp(self.local_recon)
        self.networkData.save(self.networkData.get_url_reconLocal(), self.local_recon)



    # =====================================================
    #          EXTRACT FILES -- WIRESHARK
    # =====================================================
    def extractFiles(self):
        ## self.extractor.extractFile()
        self.raw_data = self.extractor.getIPMacPairs()
        self.raw_dataARP = self.extractor.getIPMacPairsARPreply()
     



    # =======================================================
    #          COUNT THE IP/MEAN QUANTITY COMMUNICATIONS 
    # =======================================================
    def countIpsComunication(self):
        self.ipCommCount, self.ipCommMeanCount = self.alerts.count(self.ip_all_comm, self.ip_unik)
        self.networkData.save(self.networkData.get_url_ipComm_Count(), self.ipCommCount)


    # =======================================================
    #          COUNT/MEAN THE MAC QUANTITY COMMUNICATIONS 
    # =======================================================
    def countMacsComunication(self):
        self.macCommCount, self.macCommMeanCount = self.alerts.count(self.mac_all_comm, self.mac_unik)
        self.networkData.save(self.networkData.get_url_macComm_Count(), self.macCommCount)



    # =======================================================
    #               COUNT/MEAN COMMUNICATIONS 
    # =======================================================
    def countComunication(self):
        self.countMacsComunication()
        self.countIpsComunication()    



    # =======================================================
    #                      PARSE DATA
    # =======================================================
    def parseData(self):
        dataStructured = self.parse.structifyPackets(self.raw_data)
        dataStructuredArp = self.parse.structifyPacketsARP(self.raw_dataARP)
        self.dataComunicationARP = self.parse.getComunicationARP(dataStructuredArp)
        self.dataComunication = self.parse.getComunication(dataStructured)
        self.ip_all_comm = self.parse.getIp(dataStructured)
        self.mac_all_comm = self.parse.getMac(dataStructured)
        self.mac_unik = self.parse.getUnike(self.mac_all_comm)
        self.ip_unik = self.parse.getUnike(self.ip_all_comm)



    # ===========================================================================
    #     ENRICHE DATA -- ipinfo.io(DNS) /socket(DNS REVERSE) -- local/extern IP
    # ===========================================================================
    def enrichIpData_DNS_RVSDNS(self):
        self.ip_local_comm = self.networkData.load(self.networkData.get_url_ipIntComm())
        self.ip_ext_comm = self.networkData.load(self.networkData.get_url_ipExtComm())
        for IP in self.ip_unik:
            ipClass = self.networkData.classify_ips(IP)
            if IP not in self.ip_ext_comm and ipClass == "EXT":
                self.ip_ext_comm = self.networkData.insertIP(self.ip_ext_comm , IP)
            if IP not in self.ip_local_comm and ipClass == "INT":
                self. ip_local_comm = self.networkData.insertIP(self.ip_local_comm , IP)
            match ipClass: 
                case "EXT":
                    dataDNS, dataRevDNS = self.extractor.getIPExtData(self.ip_ext_comm, IP, ipClass)
                    self.ip_ext_comm = self.networkData.insertDNS(self.ip_ext_comm, dataDNS, IP)
                    self.ip_ext_comm = self.networkData.insertRevDNS(self.ip_ext_comm, dataRevDNS, IP)
                case "INT":
                    dataMacHostname = self.extractor.getIPIntData(self.ip_local_comm, IP, ipClass)
                    dataMacHostname = self.parse.parseIntIp(dataMacHostname)
                    self.ip_local_comm = self.networkData.insertIPInt(self.ip_local_comm, dataMacHostname, IP)
                case _: 
                    print(f"[WARN] Classe de IP desconhecida: {ipClass}")
        self.networkData.save(self.networkData.get_url_ipIntComm(), self.ip_local_comm)
        self.networkData.save(self.networkData.get_url_ipExtComm(), self.ip_ext_comm)




    # =======================================================
    #     RUN RUN RUN...ORCHESTRATOR ENGINE
    # =======================================================
        """
        Main orchestrator:
        1. Extract packets
        2. Parse data
        3. Recon LAN via Nmap
        4. Count communications
        5. Enrich IP data
        6. Generate alerts
        """
    def running(self):
        self.extractFiles()
        self.parseData()
        self.reconLAN()
        self.countComunication()
        self.enrichIpData_DNS_RVSDNS()
        self.alertData()
    





















