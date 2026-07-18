"""
DKRYPT PCAP Analyzer
Developed by Kamesh S
"""

import re
from pathlib import Path

from scapy.layers.http import HTTPRequest
from scapy.layers.inet import TCP, UDP
from scapy.layers.dns import DNSQR
from scapy.packet import Raw

from dkrypt.ai.pcap import pcap
from dkrypt.ai.flags import flags


class PCAPAnalyzer:

    URL_PATTERN = re.compile(
        r"https?://[^\s]+",
        re.IGNORECASE
    )

    @staticmethod
    def analyze(path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        packets = pcap.read(path)

        http = []
        dns = []
        payloads = []

        tcp = 0
        udp = 0

        for pkt in packets:

            if pkt.haslayer(TCP):
                tcp += 1

            if pkt.haslayer(UDP):
                udp += 1

            if pkt.haslayer(HTTPRequest):

                try:

                    host = pkt[HTTPRequest].Host.decode()

                    url = pkt[HTTPRequest].Path.decode()

                    http.append(
                        f"http://{host}{url}"
                    )

                except Exception:
                    pass

            if pkt.haslayer(DNSQR):

                try:
                    dns.append(
                        pkt[DNSQR].qname.decode()
                    )
                except Exception:
                    pass

            if pkt.haslayer(Raw):

                try:
                    payloads.append(
                        bytes(pkt[Raw]).decode(
                            errors="ignore"
                        )
                    )
                except Exception:
                    pass

        text = "\n".join(payloads)

        urls = sorted(
            set(
                http +
                PCAPAnalyzer.URL_PATTERN.findall(text)
            )
        )

        found_flags = flags.extract(payloads)

        report = {

            "file": file.name,

            "packets": len(packets),

            "protocols": {

                "tcp": tcp,

                "udp": udp

            },

            "http": {

                "count": len(http),

                "items": sorted(set(http))

            },

            "dns": {

                "count": len(dns),

                "items": sorted(set(dns))

            },

            "urls": {

                "count": len(urls),

                "items": urls

            },

            "flags": {

                "count": len(found_flags),

                "items": found_flags

            },

            "summary": {

                "status":
                    "Flag Found"
                    if found_flags
                    else "No Flag Found"

            }

        }

        report["flag"] = (
            found_flags[0]
            if found_flags
            else None
        )

        return report


pcap_analyzer = PCAPAnalyzer()