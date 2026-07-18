"""
DKRYPT IOC Extraction Engine
Developed by Kamesh S
"""

import re


class IOC:
    # ----------------------------------------------------
    # Compiled Regular Expression Patterns
    # ----------------------------------------------------
    
    # Matches common URL structures (e.g., http, https, ftp, etc.)
    URL = re.compile(
        r"\b(?:https?|ftp|file)://[-a-zA-Z0-9+&@#/%?=~_|!:,.;]*[-a-zA-Z0-9+&@#/%=~_|]"
    )

    # Standard Domain validation pattern
    DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|org|net|edu|gov|io|co|ai|app|dev|xyz|info|biz|me|in|uk|us|jp|de|fr|ru|cn|au|ca)\b",
    re.IGNORECASE,
)
    # IPv4 Addresses
    IPV4 = re.compile(
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
    )

    # IPv6 Addresses (Matches common colon-delimited hex representations)
    IPV6 = re.compile(
        r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"
    )

    # Standard email formatting
    EMAIL = re.compile(
        r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
    )

    # Cryptographic Hashes
    MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
    SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
    SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")

    @staticmethod
    def extract(text: str) -> dict:
        """
        Parses text to isolate and extract standard indicators of compromise.
        Excludes individual domains already encapsulated within extracted URLs.
        """
        if not text:
            return {
                "urls": [], "domains": [], "ipv4": [], "ipv6": [], 
                "emails": [], "md5": [], "sha1": [], "sha256": []
            }

        # 1. Extract URLs first to build the containment baseline
        urls = sorted(set(IOC.URL.findall(text)))

        # 2. De-duplicate and filter domains that live inside those URLs
        domains = sorted(
            {
                d
                for d in IOC.DOMAIN.findall(text)
                if not any(d in url for url in urls)
            }
        )

        # 3. Assemble and return the sorted payload structures
        return {
            "urls": urls,
            "domains": domains,
            "ipv4": sorted(set(IOC.IPV4.findall(text))),
            "ipv6": sorted(set(IOC.IPV6.findall(text))),
            "emails": sorted(set(IOC.EMAIL.findall(text))),
            "md5": sorted(set(IOC.MD5.findall(text))),
            "sha1": sorted(set(IOC.SHA1.findall(text))),
            "sha256": sorted(set(IOC.SHA256.findall(text)))
        }