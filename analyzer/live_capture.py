# TODO: kulsum - live capture thread
import queue
import threading

import platform, os

from scapy.all import AsyncSniffer, conf

# variables
PACKET_QUEUE = queue.Queue(maxsize=20000)

_sniffer = None
_sniffer_lock = threading.Lock()

_dropped_packets = 0
_dropped_lock = threading.Lock()

# method: callback for scapy asyncsniffer, adds packet to queue
def packet_callback(raw_packet):
    global _dropped_packets
    try:
        PACKET_QUEUE.put_nowait(raw_packet)
    except queue.Full:
        with _dropped_lock: # manipulate variable with a lock for thread safety
            _dropped_packets += 1

# method: get the wifi interface name based on the OS (3 main OSes: windows, linux, mac)
def get_wifi_interface():
    sys = platform.system().lower()
    wifi_iface = None

    if sys == "windows":
        # windows has different names for its wifi interface -> check keywords
        for iface in conf.ifaces.values():
            info = (iface.description or "").lower()
            name = (iface.name or "").lower()
            if "virtual" in info:
                continue
            if "wi-fi" in info or "wi-fi" in name or "wireless" in info or "wlan" in name:
                wifi_iface = iface.name
                break

    if sys == "linux":
        # for linux, check if interface has a wireless directory
        for iface in conf.ifaces.values():
            name = (iface.name or "").lower()
            if os.path.exists(f"/sys/class/net/{name}/wireless"):
                wifi_iface = iface.name
                break

    if sys == "darwin":
        # mac uses usually en0 = wifi
        wifi_iface = conf.iface.name

    if wifi_iface is None:
        raise Exception("No wifi interface found")

    return wifi_iface

# method: start live capture, uses scapy AsyncSniffer to capture packets on the wifi interface
def start_live_capture():
    with _sniffer_lock:
        global _sniffer

        # if capture is already running, return existing sniffer
        if _sniffer is not None:
            return _sniffer

        # clear dropped packet count [avoiding race condition]
        with _dropped_lock:
            global _dropped_packets
            _dropped_packets = 0

        # clear packet queue 
        while not PACKET_QUEUE.empty():
            try:
                PACKET_QUEUE.get_nowait()
            except queue.Empty:
                break

        # create and start sniffer
        _sniffer = AsyncSniffer(iface=get_wifi_interface(), prn=packet_callback, store=False)
        _sniffer.start()

    return 

# method: stop live capture, stops the sniffer and clears the packet queue
def stop_live_capture():
    with _sniffer_lock:
        global _sniffer

        if _sniffer is not None:
            if _sniffer.running:
                _sniffer.stop()
            _sniffer = None 

        if _sniffer is not None:
            raise Exception("Failed to stop live capture")
    return

# method: get the number of packets dropped during live capture
def get_dropped_packet_count():

    # _dropped_lock ensures thread safety when accessing variable
    with _dropped_lock:
        return _dropped_packets