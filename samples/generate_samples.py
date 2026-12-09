from pathlib import Path
from scapy.all import rdpcap
from scapy.utils import wrpcapng

SAMPLE_DIR = Path(__file__).resolve().parent


def generate_pcapng_samples():
    for source in sorted(SAMPLE_DIR.glob("*.pcap")):
        packets = rdpcap(str(source))
        destination = source.with_suffix(".pcapng")
        wrpcapng(str(destination), packets)
        print(f"Created {destination.name} with {len(packets)} packets.")


if __name__ == "__main__":
    generate_pcapng_samples()
