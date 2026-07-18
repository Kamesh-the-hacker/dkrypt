"""
DKRYPT IOC Analyzer
Developed by Kamesh S
"""

from pathlib import Path

from dkrypt.ai.ioc import ioc


class IOCAnalyzer:

    @staticmethod
    def analyze(path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        try:

            text = file.read_text(
                errors="ignore"
            )

        except Exception:

            text = file.read_bytes().decode(
                errors="ignore"
            )

        results = ioc.extract(text)

        total = sum(
            len(v)
            for v in results.values()
        )

        report = {

            "file": file.name,

            "ioc": {

                "urls": {
                    "count": len(results["urls"]),
                    "items": results["urls"]
                },

                "domains": {
                    "count": len(results["domains"]),
                    "items": results["domains"]
                },

                "ipv4": {
                    "count": len(results["ipv4"]),
                    "items": results["ipv4"]
                },

                "emails": {
                    "count": len(results["emails"]),
                    "items": results["emails"]
                },

                "md5": {
                    "count": len(results["md5"]),
                    "items": results["md5"]
                },

                "sha1": {
                    "count": len(results["sha1"]),
                    "items": results["sha1"]
                },

                "sha256": {
                    "count": len(results["sha256"]),
                    "items": results["sha256"]
                }

            },

            "summary": {

                "total_iocs": total,

                "status":
                    "IOC Found"
                    if total
                    else "No IOC Found"

            }

        }

        return report


ioc_analyzer = IOCAnalyzer()