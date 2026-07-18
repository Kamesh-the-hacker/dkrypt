"""
DKRYPT PCAP Utilities
Developed by Kamesh S
"""

from pathlib import Path
from scapy.all import rdpcap


class PCAP:

    @staticmethod
    def read(path):

        return rdpcap(path)

    @staticmethod
    def packet_count(path):

        return len(rdpcap(path))

    @staticmethod
    def is_supported(path):

        suffix = Path(path).suffix.lower()

        return suffix in {
            ".pcap",
            ".pcapng"
        }


pcap = PCAP()