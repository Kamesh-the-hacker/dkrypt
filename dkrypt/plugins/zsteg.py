"""
DKRYPT Zsteg Plugin
Developed by Kamesh S
"""

import re
import shutil
import subprocess


class ZstegPlugin:

    FLAG_PATTERNS = [

        r"flag\{.*?\}",
        r"FLAG\{.*?\}",
        r"HTB\{.*?\}",
        r"THM\{.*?\}",
        r"picoCTF\{.*?\}",
        r"CTF\{.*?\}"

    ]

    URL_PATTERN = re.compile(
        r"https?://[^\s]+"
    )

    BASE64_PATTERN = re.compile(
        r"(?:[A-Za-z0-9+/]{20,}={0,2})"
    )

    HEX_PATTERN = re.compile(
        r"\b[a-fA-F0-9]{16,}\b"
    )

    @staticmethod
    def installed():

        return shutil.which("zsteg") is not None

    @staticmethod
    def version():

        if not ZstegPlugin.installed():
            return None

        try:

            result = subprocess.run(
                ["zsteg", "--version"],
                capture_output=True,
                text=True
            )

            return result.stdout.strip()

        except Exception:

            return None

    @staticmethod
    def run(path):

        if not ZstegPlugin.installed():

            return None

        result = subprocess.run(

            [

                "zsteg",

                "-a",

                path

            ],

            capture_output=True,

            text=True

        )

        return result.stdout

    @staticmethod
    def parse(output):

        report = {

            "flags": [],

            "urls": [],

            "base64": [],

            "hex": [],

            "possible_files": []

        }

        # -------------------------
        # Flags
        # -------------------------

        for pattern in ZstegPlugin.FLAG_PATTERNS:

            report["flags"].extend(

                re.findall(

                    pattern,

                    output,

                    re.IGNORECASE

                )

            )

        # -------------------------
        # URLs
        # -------------------------

        report["urls"] = list(

            set(

                ZstegPlugin.URL_PATTERN.findall(

                    output

                )

            )

        )

        # -------------------------
        # Base64
        # -------------------------

        report["base64"] = list(

            set(

                ZstegPlugin.BASE64_PATTERN.findall(

                    output

                )

            )

        )

        # -------------------------
        # Hex
        # -------------------------

        report["hex"] = list(

            set(

                ZstegPlugin.HEX_PATTERN.findall(

                    output

                )

            )

        )

        # -------------------------
        # Embedded Files
        # -------------------------

        signatures = [

            "ZIP",

            "PNG",

            "JPEG",

            "BMP",

            "GIF",

            "ELF",

            "PDF",

            "RAR",

            "7Z"

        ]

        for sig in signatures:

            if sig.lower() in output.lower():

                report["possible_files"].append(sig)

        return report

    @staticmethod
    def analyze(path):

        report = {

            "tool": "Zsteg",

            "installed": ZstegPlugin.installed(),

            "version": ZstegPlugin.version(),

            "success": False,

            "analysis": {},

            "raw_output": ""

        }

        if not report["installed"]:

            return report

        try:

            output = ZstegPlugin.run(path)

            report["raw_output"] = output

            report["analysis"] = ZstegPlugin.parse(output)

            report["success"] = True

        except Exception as e:

            report["error"] = str(e)

        return report


zsteg = ZstegPlugin()