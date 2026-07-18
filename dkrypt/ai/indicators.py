"""
DKRYPT Indicator Extractor
Developed by Kamesh S
"""

import re


class IndicatorExtractor:

    URL = re.compile(
        r"https?://[^\s\"'<>]+",
        re.IGNORECASE
    )

    EMAIL = re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    )

    IPV4 = re.compile(
        r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
        r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b"
    )

    DOMAIN = re.compile(
        r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b"
    )

    MD5 = re.compile(
        r"\b[a-fA-F0-9]{32}\b"
    )

    SHA1 = re.compile(
        r"\b[a-fA-F0-9]{40}\b"
    )

    SHA256 = re.compile(
        r"\b[a-fA-F0-9]{64}\b"
    )

    JWT = re.compile(
        r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+\.[A-Za-z0-9._-]+"
    )

    BASE64 = re.compile(
        r"\b(?:[A-Za-z0-9+/]{16,}={0,2})\b"
    )

    HEX = re.compile(
        r"\b(?:[A-Fa-f0-9]{8,})\b"
    )

    WINDOWS_PATH = re.compile(
        r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]*"
    )

    UNIX_PATH = re.compile(
        r"(?:/[^/\s]+)+"
    )

    @staticmethod
    def extract(strings):

        indicators = {
            "urls": [],
            "emails": [],
            "ipv4": [],
            "domains": [],
            "md5": [],
            "sha1": [],
            "sha256": [],
            "jwt": [],
            "base64": [],
            "hex": [],
            "windows_paths": [],
            "unix_paths": []
        }

        for text in strings:

            indicators["urls"].extend(
                IndicatorExtractor.URL.findall(text)
            )

            indicators["emails"].extend(
                IndicatorExtractor.EMAIL.findall(text)
            )

            indicators["ipv4"].extend(
                IndicatorExtractor.IPV4.findall(text)
            )

            indicators["domains"].extend(
                IndicatorExtractor.DOMAIN.findall(text)
            )

            indicators["md5"].extend(
                IndicatorExtractor.MD5.findall(text)
            )

            indicators["sha1"].extend(
                IndicatorExtractor.SHA1.findall(text)
            )

            indicators["sha256"].extend(
                IndicatorExtractor.SHA256.findall(text)
            )

            indicators["jwt"].extend(
                IndicatorExtractor.JWT.findall(text)
            )

            indicators["base64"].extend(
                IndicatorExtractor.BASE64.findall(text)
            )

            indicators["hex"].extend(
                IndicatorExtractor.HEX.findall(text)
            )

            indicators["windows_paths"].extend(
                IndicatorExtractor.WINDOWS_PATH.findall(text)
            )

            indicators["unix_paths"].extend(
                IndicatorExtractor.UNIX_PATH.findall(text)
            )

        # Remove duplicates

        for key in indicators:

            indicators[key] = sorted(
                list(set(indicators[key]))
            )

        return indicators


indicators = IndicatorExtractor()