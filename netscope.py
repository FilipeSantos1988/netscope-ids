# =================================
#           MODULE IMPORTS
# =================================

## Responsible for extracting data from different sources
from extractor import Extractor
## Handles gateway information management
from gateway import Gateway
## Main system engine / orchestrator
from engine import Engine
## module used to Parse Data
from parse import Parse
## module used to work with enrichment and data managment
from networkData import NetworkData
## module Used to create alerts 
from alerts import Alerts
from config import ( INTERFACE,
                    DURATIONEXTRACT,
                    OUTPUTEXTRACT,
                    IPSCOMUNICATE,
                    IPSCOMUNICATELOCAL,
                    IPSCOMUNICATEEXT,
                    MACCOMUNICATECOUNT,
                    IPSCOMUNICATECOUNT,
                    RECONMACLOCAL,
                    NETWORK,
                    ALERTVIOLATION,
                    COMMLEVERALERT,
                    GATEWAYMAC, 
                    GATEWAYIP,
                    ARPLEVELALERT)
                    



# =====================================
#              OBJECT INIT
# =====================================
extractor = Extractor(INTERFACE,
                      DURATIONEXTRACT,
                      OUTPUTEXTRACT, 
                      NETWORK)

networkData = NetworkData(IPSCOMUNICATE, 
              IPSCOMUNICATELOCAL, 
              IPSCOMUNICATEEXT, 
              RECONMACLOCAL,
              MACCOMUNICATECOUNT,
              IPSCOMUNICATECOUNT)


alerts = Alerts(ALERTVIOLATION,
                COMMLEVERALERT,
                ARPLEVELALERT)



parse = Parse()

gateway = Gateway(GATEWAYMAC, GATEWAYIP)


engine = Engine(extractor, parse, networkData, alerts, gateway)


# =====================================
#          ENGINE RUN, RUN, RUN...
# =====================================
engine.running()













