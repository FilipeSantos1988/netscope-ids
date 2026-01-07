# Network Traffic Analysis & Spoofing Detection Tool – V1

## Description

This project was born from a simple question:  
**How can someone efficiently analyze network traffic using Wireshark when it produces such an overwhelming amount of raw data?**

To solve this problem, I built a tool that:
- Captures and processes network traffic
- Enriches it with DNS and Reverse DNS information
- Detects suspicious behavior and spoofing activity
- Generates structured JSON data and alerts that are readable and actionable
    

It was developed out of curiosity, a strong interest in networking and cybersecurity, and the desire to transform raw packet data into meaningful insights.



-----

### Lessons Learned While Implementing ARP Spoofing Detection

During the development of this project, I ran into several issues that helped me understand ARP spoofing and LAN‑level attacks much more deeply.

At first, my detection logic was picking up **external IP addresses**, which made no sense — ARP spoofing is a **local attack**, performed strictly inside the same LAN segment. This was my first clue that something was wrong with the data I was feeding into the engine.

Later, I noticed that my system was raising spoofing alerts because it detected **two different MAC addresses associated with the same IP**. Initially, this looked like a real attack, but after digging deeper I realized the problem was in my packet selection: I was analyzing **all types of communication**, without filtering by protocol.

This led to a second discovery: in real networks, packets can appear with the **same source IP but coming from different hops**, especially when captured at the packet level instead of at the router level. This can happen due to routing loops, asymmetric paths, or simply because the capture point is not the authoritative source of truth for IP‑to‑MAC mappings.

In other words: **I was detecting “spoofing” that wasn’t spoofing at all — just normal network behavior.**

The solution was straightforward but important: I restricted the analysis to **ARP protocol traffic only**, since ARP is the protocol responsible for mapping IP addresses to MAC addresses inside a LAN. This instantly removed false positives and aligned the detection logic with how spoofing actually works.

It also makes sense historically: ARP is an old protocol, designed with almost no security in mind, which is exactly why it’s so vulnerable to spoofing and why it remains a common target for MITM attacks today.

---

## Features

- Captures network traffic using **Wireshark (TShark)**
- Extracts communication metadata (IP & MAC addresses)
- Enriches IP data using:
    - DNS information (ipinfo.io)
    - Reverse DNS lookup (socket)
- Performs network discovery with **Nmap**
- Counts total and unique communications
- Detects anomalies using statistical thresholds
- Classifies IPs as **internal or external**
- Generates multiple types of alerts:
    - MAC spoofing
    - IP spoofing
    - Gateway spoofing
- Saves all processed data into structured **JSON files**
- Uses **TTL-based caching** to avoid unnecessary external lookups
    

---

## Project Structure

### `Extractor.py`

Responsible for collecting data from Wireshark, Nmap, socket lookups, and ipinfo.io responses.

### `Gateway.py`

Utility/helper module supporting gateway-related logic.

### `Engine.py`

The main orchestrator of the system.  
Runs execution cycles throughout the day to continuously monitor network behavior.

### `Config.py`

Stores configuration variables.  
Must be adapted by the user before execution.

### `Parse.py`

Parses and structures raw captured traffic into clean, usable data formats.

### `NetworkData.py`

Stores DNS and Reverse DNS information.  
Handles JSON storage and TTL logic to prevent excessive repeated lookups.

### `Alerts.py`

Processes communication statistics, detects spoofing and anomaly scenarios, and generates alert JSON files.

<img width="734" height="571" alt="image" src="https://github.com/user-attachments/assets/995f391c-c80e-4f72-91e3-751867a61e8c" />


## Requirements

- **Python 3.14.0**
- **TShark (Wireshark CLI)** – 4.6.2
- **Nmap** – 7.98
- Python libraries:
    - subprocess
    - requests
    - socket
    - json
    - os
    - ipaddress
        

---

## Usage

Before running, configure `config.py`.

### Configure storage file names (JSON knowledge base):

COMMLEVERALERT  
ALERTVIOLATION  
IPSCOMUNICATE  
IPSCOMUNICATELOCAL  
IPSCOMUNICATEEXT  
MACCOMUNICATE  
MACCOMUNICATECOUNT  
IPSCOMUNICATECOUNT  
RECONMACLOCAL

### Configure gateway information of the host machine:

GATEWAYIP  
GATEWAYMAC

### Define execution parameters:

interface # network interface to capture from  
duractionExtract # capture duration  
outputExtract # TShark output file, e.g., "capture.pcap"  
network # network range, e.g., "192.168.1.0/24"

**Then simply run:**

`python engine.py`

---

### Notes

- This is **Version 1**, fully JSON‑based.
- Future versions will include:
    - Dashboard visualization
    - Time-based triggers
    - Logging module
    - Database support
    - create table map to relationship new changes on LAN
    - Improved automation logic
        


---

## Spoofing Types


<img width="2224" height="1424" alt="Pasted image 20260106152906" src="https://github.com/user-attachments/assets/82ca89cc-24f3-4616-9649-a3fa25c30d3f" />

**MAC Spoofing**  
Triggered when the same MAC address appears associated with multiple IP addresses within the local network.  
Typically indicates:

- MAC cloning
- ARP spoofing / poisoning
- Misconfigured DHCP environments
    

**IP Spoofing**  
Triggered when the same IP appears associated with multiple MAC addresses.  
May indicate:

- Identity impersonation
- Rogue devices
- Layer 2 conflicts
    

**Gateway Spoofing**  
Detected when a device pretends to be the default gateway.  
This is **critical** because it enables:

- Man-in-the-Middle (MITM) attacks
    
- Traffic interception
    
- Possible credential theft
    

**Man-in-the-Middle (MITM)**  
A well-known attack where an attacker positions themselves between two communicating parties.  
A simple analogy: imagine a “fake mailman” intercepting a letter, reading its contents, and then delivering it to the intended recipient without breaking the mail flow. Communication continues normally, but sensitive information is exposed.


----

Output File Formats

## Output File Formats

**IP Counts:**
`{     "10.15.05.1": 2,     "16.20.1.100": 2 }`



**MAC Counts:**
`{     "10:10:6a:4:cc:ea": 679,     "ff:ff:ff:ff:ff:ff": 2 }`



**Communication Level Alerts:**
`{     "ip": "35.190.80.1",     "severity": "medium-high" }`



**Violation Alerts:**
`{"type": "mac_spoofing",`
    `"description": "The same MAC address was associated with multiple IPs.",`
    `"mac": "9c:5a:3b:71:f2:8d",`
    `"ips": [`
        `"52.174.112.34",`
        `"18.203.91.77"`
    `],`
    `"severity": "high"}`



**IPS Comunication Ext**
`{`
    `"34.117.98.44": {`
        `"ip": "34.117.98.44",`
        `"city": "Dublin",`
        `"region": "Leinster",`
        `"country": "IE",`
        `"loc": "53.3498,-6.2603",`
        `"org": "AS15169 Google LLC",`
        `"postal": "D02",`
        `"timezone": "Europe/Dublin",`
        `"readme": "https://ipinfo.io/missingauth",`
        `"timestampdns": "2026-01-06T16:12:41.523914"`
    `},`
    `"91.108.56.140": {`
        `"ip": "91.108.56.140",`
        `"hostname": "edge-messaging-01-eu.telegram.net",`
        `"city": "Frankfurt",`
        `"region": "Hesse",`
        `"country": "DE",`
        `"loc": "50.1109,8.6821",`
        `"org": "AS62041 Telegram Messenger Network",`
        `"postal": "60313",`
        `"timezone": "Europe/Berlin",`
        `"timestampdns": "2026-01-06T16:12:44.883022"`
    `}`
`}`


**IPS Comunication Local**
`{`
    `"192.168.10.255": {`
        `"timestampIntIp": "2026-01-06T16:25:14.982310"`
    `},`
    `"192.168.10.42": {`
        `"192.168.10.42": {`
            `"hostname": "Office-PC.home"`
        `},`
        `"timestampIntIp": "2026-01-06T16:25:49.137221"`
    `}`
`}`



**Nmap Recon**
`"192.168.1.233": {`
    `"hostname": "mydevice.home",`
    `"mac": "9A:3F:B2:7C:18:4D",`
    `"timestampIntIp": "2026-01-07T10:05:12.123456"`
`}`



**Alert ARP Level**
`{`
    `"type": "arpFloading - Normal",`
    `"description": "ARP amount seems normal.",`
    `"severity": "NAN"`
`}`


