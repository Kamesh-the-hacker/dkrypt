"""
DKRYPT Steganography Analyzer
Developed by Kamesh S
"""

from pathlib import Path

# Optional plugins
try:
    from dkrypt.plugins.steghide import steghide
except Exception:
    steghide = None

try:
    from dkrypt.plugins.zsteg import zsteg
except Exception:
    zsteg = None

try:
    from dkrypt.plugins.binwalk import binwalk
except Exception:
    binwalk = None

try:
    from dkrypt.plugins.exiftool import exiftool
except Exception:
    exiftool = None


class StegAnalyzer:

    @staticmethod
    def analyze(path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        report = {

            "steghide": None,

            "zsteg": None,

            "binwalk": None,

            "exiftool": None,

            "summary": {

                "tools_used": 0,

                "findings": 0
            }
        }

        # ----------------------------------
        # Steghide
        # ----------------------------------

        if steghide:

            try:

                result = steghide.analyze(path)

                report["steghide"] = result

                report["summary"]["tools_used"] += 1

                if result.get("success"):

                    report["summary"]["findings"] += 1

            except Exception as e:

                report["steghide"] = {

                    "success": False,

                    "error": str(e)

                }

        # ----------------------------------
        # Zsteg
        # ----------------------------------

        if zsteg:

            try:

                result = zsteg.analyze(path)

                report["zsteg"] = result

                report["summary"]["tools_used"] += 1

                if result.get("success"):

                    report["summary"]["findings"] += 1

            except Exception as e:

                report["zsteg"] = {

                    "success": False,

                    "error": str(e)

                }

        # ----------------------------------
        # Binwalk
        # ----------------------------------

        if binwalk:

            try:

                result = binwalk.analyze(path)

                report["binwalk"] = result

                report["summary"]["tools_used"] += 1

                if result.get("success"):

                    report["summary"]["findings"] += 1

            except Exception as e:

                report["binwalk"] = {

                    "success": False,

                    "error": str(e)

                }

        # ----------------------------------
        # ExifTool
        # ----------------------------------

        if exiftool:

            try:

                result = exiftool.analyze(path)

                report["exiftool"] = result

                report["summary"]["tools_used"] += 1

                if result.get("success"):

                    report["summary"]["findings"] += 1

            except Exception as e:

                report["exiftool"] = {

                    "success": False,

                    "error": str(e)

                }

        return report


steg_analyzer = StegAnalyzer()