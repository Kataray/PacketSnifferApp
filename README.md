# Packet Sniffer

This is Wireshark style packet analyzer. It captures live packets from a Wi-Fi interface, and it allows the user to import saved PCAP/PCAPNG files for analysis. Packet analysis is difficult for beginners who prefer using the Wi-Fi interface. This application makes it simpler by providing a straightforward GUI and informative packet details (without overwhelming the user). 

## Tech Stack
Programming Language: Python

| Layer | External Python Library |
|-------|-----------|
| Backend | Scapy |
| Frontend | PyQt6 |

## Setup & Installation

### Prerequisites/Instructions
Python 3.10+
<br>
Windows: Npcap + Run terminal/IDE as administrator
<br>
Mac/Linux: Prepend "sudo" to commands

### 1. Clone the repository

```bash
git clone https://github.com/Kataray/PacketSnifferApp.git
cd PacketSnifferApp 
```

### 2. Create a virtual environment (optional but recommended)
Active environment each time terminal/IDE is reopened.

```bash
python -m venv venv
source venv/bin/activate        # Linux/Mac
venv\Scripts\activate           # Windows
```

### 3. Install requirements

```bash
pip install -r requirements.txt
```

### 4. Run the application

```bash
sudo venv/bin/python main.py # Linux/Mac
python main.py # Windows
```

## Usage:
Once main window is displayed, the user has 2 options for populating the table.
<br>
<br>

### Option 1: Live Packet Capture
Click the "Start Button"
Packets will begin appearing on the screen
Click "Stop" to end live capture session
<br>
 
### Option 2: Open a .pcap/.pcapng file
Click "Open File..."
Select a PCAP or PCAPNG file to open in the main window
<br>
<br>

### Populated Table Analysis
The filters in the pane below Start/Stop can be used to sift through and find specific packets.
Available filters:
- Protocol (TCP, UDP, ICMP, Other)
- Source IP address
- Source port number
- Destination IP address
- Destination port number
Clicking "Clear Filters" brings all captured packets back to the table view.

Individual packets can be clicked on to inspect packet-specific details.
Some examples of information that can be seen here (depending on the packet):
- Ethernet: Source MAC Address, Destination MAC Address, EtherType
- IP: Time to Live
- TCP: Flags, Sequence Number, Acknowledgement Number

Pay attention to popup windows in case there is an error. 

## Team

- Katarina Mantay
- Kavish Palan
- Kulsum Khan
- Lara Shreim
- Yasmeen Elbik
