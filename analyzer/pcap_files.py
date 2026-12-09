import csv
import os
from pathlib import Path
import struct
import tempfile

from scapy.all import PcapWriter, conf, rdpcap
from scapy.utils import PcapNgWriter

CSV_FIELDS = (
    "timestamp", "src_ip", "src_port", "dest_ip", "dest_port",
    "protocol", "length", "info",
)
PCAP_BYTE_ORDERS = {
    b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">",
}
PCAP_MAGIC_NUMBERS = set(PCAP_BYTE_ORDERS)
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class CaptureFileError(Exception):
    """A capture could not be read or exported; safe to display in the GUI."""


def detect_capture_format(stream):
    stream.seek(0)
    magic = stream.read(4)
    stream.seek(0)
    if magic in PCAP_MAGIC_NUMBERS:
        return "PCAP"
    if magic == PCAPNG_MAGIC:
        return "PCAPNG"
    raise ValueError("Unsupported or invalid capture file.")


def _validate_pcap(stream):
    header = stream.read(24)
    if len(header) != 24 or header[:4] not in PCAP_BYTE_ORDERS:
        raise ValueError("Invalid or truncated classic PCAP header.")
    order = PCAP_BYTE_ORDERS[header[:4]]
    major, minor, _, _, snaplen, _ = struct.unpack(order + "HHiIII", header[4:])
    if (major, minor) != (2, 4) or snaplen == 0:
        raise ValueError("The PCAP header is invalid or uses an unsupported version.")
    file_size = os.fstat(stream.fileno()).st_size
    count = 0
    while True:
        packet_header = stream.read(16)
        if not packet_header:
            break
        if len(packet_header) != 16:
            raise ValueError("The PCAP contains a truncated packet header.")
        _, _, captured_length, wire_length = struct.unpack(order + "IIII", packet_header)
        if captured_length > snaplen or captured_length > wire_length:
            raise ValueError("The PCAP contains invalid packet lengths.")
        if captured_length > file_size - stream.tell():
            raise ValueError("The PCAP contains truncated packet data.")
        stream.seek(captured_length, os.SEEK_CUR)
        count += 1
    stream.seek(0)
    return count


def _validate_pcapng(stream):
    """Validate block framing and common packet/interface fields, not every option."""
    stream.seek(0)
    file_size = os.fstat(stream.fileno()).st_size
    order = None
    interfaces = []
    count = 0
    minimum_lengths = {1: 20, 2: 32, 3: 16, 6: 32}
    while stream.tell() < file_size:
        start = stream.tell()
        header = stream.read(8)
        if len(header) != 8:
            raise ValueError("Truncated PCAPNG block header.")
        section = header[:4] == PCAPNG_MAGIC
        if section:
            magic = stream.read(4)
            if magic == b"\x4d\x3c\x2b\x1a":
                order = "<"
            elif magic == b"\x1a\x2b\x3c\x4d":
                order = ">"
            else:
                raise ValueError("Invalid PCAPNG byte order.")
            interfaces = []
        elif order is None:
            raise ValueError("Missing PCAPNG section header.")
        kind, length = struct.unpack(order + "II", header)
        minimum = 28 if section else minimum_lengths.get(kind, 12)
        if length < minimum or length % 4 or length > file_size - start:
            raise ValueError("Invalid or truncated PCAPNG block.")
        stream.seek(start + length - 4)
        if struct.unpack(order + "I", stream.read(4))[0] != length:
            raise ValueError("PCAPNG block lengths do not match.")
        stream.seek(start + 8)
        if section:
            _, major, minor, _ = struct.unpack(order + "IHHq", stream.read(16))
            if major != 1:
                raise ValueError("Unsupported PCAPNG section version.")
        elif kind == 1:
            _, _, snaplen = struct.unpack(order + "HHI", stream.read(8))
            interfaces.append(snaplen)
        elif kind in (2, 6):
            if kind == 6:
                interface, _, _, captured, wire = struct.unpack(order + "IIIII", stream.read(20))
            else:
                interface, _, _, _, captured, wire = struct.unpack(order + "HHIIII", stream.read(20))
            if interface >= len(interfaces):
                raise ValueError("PCAPNG packet references an unknown interface.")
            snaplen = interfaces[interface]
            if captured > wire or (snaplen and captured > snaplen):
                raise ValueError("Invalid PCAPNG packet lengths.")
            if ((captured + 3) & ~3) > length - 32:
                raise ValueError("Truncated PCAPNG packet data.")
            count += 1
        elif kind == 3:
            if not interfaces:
                raise ValueError("PCAPNG simple packet has no interface.")
            wire, = struct.unpack(order + "I", stream.read(4))
            captured = min(wire, interfaces[0]) if interfaces[0] else wire
            if ((captured + 3) & ~3) != length - 16:
                raise ValueError("Invalid PCAPNG simple packet length.")
            count += 1
        stream.seek(start + length)
    if order is None:
        raise ValueError("Missing PCAPNG section header.")
    stream.seek(0)
    return count


def read_capture(path):
    """Read a PCAP or PCAPNG file without silently accepting partial reads."""
    try:
        with open(path, "rb") as stream:
            file_format = detect_capture_format(stream)
            expected = (_validate_pcap(stream) if file_format == "PCAP"
                        else _validate_pcapng(stream))
            packets = list(rdpcap(stream))
            if len(packets) != expected:
                raise ValueError("Capture reader did not return every packet.")
            return packets
    except Exception as error:
        raise CaptureFileError(f"Could not open capture: {error}") from error


def read_pcap(path):
    return read_capture(path)


def _atomic_export(path, write):
    destination = Path(path)
    temporary = None
    try:
        descriptor, name = tempfile.mkstemp(prefix=".packet-export-", dir=destination.parent)
        temporary = Path(name)
        os.close(descriptor)
        write(temporary)
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _single_linktype(packets):
    linktypes = {conf.l2types.layer2num.get(type(packet)) for packet in packets}
    if None in linktypes:
        raise ValueError("Capture contains an unsupported link type.")
    if len(linktypes) > 1:
        raise ValueError("Mixed link-type export is not currently supported; export separately.")
    return next(iter(linktypes), 1)


def export_pcap(path, records):
    try:
        packets = [record.raw_scapy_packet for record in records]
        linktype = _single_linktype(packets)

        def write(temporary):
            with PcapWriter(str(temporary), linktype=linktype, nano=True) as writer:
                writer.write_header(packets[0] if packets else None)
                for packet in packets:
                    writer.write(packet)

        _atomic_export(path, write)
    except Exception as error:
        raise CaptureFileError(f"Could not export PCAP: {error}") from error


def export_pcapng(path, records):
    """Export packets as PCAPNG; not a lossless metadata conversion."""
    try:
        packets = [record.raw_scapy_packet for record in records]
        linktype = _single_linktype(packets)

        def write(temporary):
            with PcapNgWriter(str(temporary)) as writer:
                if not packets:
                    writer.linktype = linktype
                    writer.write_header(None)
                else:
                    for packet in packets:
                        writer.write(packet)

        _atomic_export(path, write)
    except Exception as error:
        raise CaptureFileError(f"Could not export PCAPNG: {error}") from error


def export_csv(path, records):
    try:
        def write(temporary):
            with open(temporary, "w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(CSV_FIELDS)
                for record in records:
                    writer.writerow(getattr(record, field) for field in CSV_FIELDS)

        _atomic_export(path, write)
    except Exception as error:
        raise CaptureFileError(f"Could not export CSV: {error}") from error
