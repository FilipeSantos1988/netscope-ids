

# =================================
#               NOTE
# =================================
# In V1 all extracted and processed data
# is stored in JSON files inside /data
# and is collected from wireshark, nmap and ipinfo.io


# =================================
#           ALERT MODULE 
# =================================
#ALL THIS FILES ARE USED TO NAME DATA JSON
COMMLEVERALERT = "alertCommLevel.json"
ALERTVIOLATION = "alertViolation.json"
ARPLEVELALERT = "alertArpLevel.json"



# =================================
#           NETWORKDATA MODULE
# =================================
# ALL THIS FILES ARE USED TO NAMING DATA JSON
IPSCOMUNICATE = "ipsComunicate.json"
IPSCOMUNICATELOCAL = "ipsComunicateLocal.json"
IPSCOMUNICATEEXT = "ipsComunicateExt.json"
MACCOMUNICATECOUNT = "macCounts.json"
IPSCOMUNICATECOUNT = "ipCounts.json"
RECONMACLOCAL = "rnmaprecon.json"




# =================================
#           GATEWAY MODULE
# =================================
# GATEWAY IP
# GATEWAY MAC
GATEWAYIP =
GATEWAYMAC = 



# =================================
#           EXTRACT MODULE
# =================================
# INTERFACE: SENSOR INTERFACE
# DURATIONEXTRACT: CAPTURE DURATION
# OUTPUT EXTRACT: NAME FILE SAVE 
# NETWORK: USED FROM NMAP EXTRACT
INTERFACE = 5
DURATIONEXTRACT = 50
OUTPUTEXTRACT = "capture.pcap"
NETWORK =