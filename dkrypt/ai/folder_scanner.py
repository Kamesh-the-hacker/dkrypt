"""
DKRYPT Folder Scanner
Developed by Kamesh S
"""

import time
from pathlib import Path

from dkrypt.ai.universal_analyzer import universal_analyzer


class FolderScanner:

    @staticmethod
    def scan(folder):

        folder = Path(folder)

        if not folder.exists():
            raise FileNotFoundError(folder)

        if not folder.is_dir():
            raise NotADirectoryError(folder)

        start = time.perf_counter()

        reports = []

        summary = {

            "files": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "safe": 0,

            "flags": 0,
            "iocs": 0,
            "secrets": 0

        }

        for file in folder.rglob("*"):

            if not file.is_file():
                continue

            try:

                result = universal_analyzer.analyze(file)

                reports.append(result)

                summary["files"] += 1

                risk = (
                    result.get("risk", {})
                    .get("level", "SAFE")
                    .upper()
                )

                if risk == "CRITICAL":
                    summary["critical"] += 1

                elif risk == "HIGH":
                    summary["high"] += 1

                elif risk == "MEDIUM":
                    summary["medium"] += 1

                elif risk == "LOW":
                    summary["low"] += 1

                else:
                    summary["safe"] += 1

                report = result.get("report", {})

                if report.get("flag"):
                    summary["flags"] += 1

                ioc = report.get("ioc", {})

                summary["iocs"] += sum(
                    len(v)
                    for v in ioc.values()
                    if isinstance(v, list)
                )

                secrets = report.get("secrets", {})

                summary["secrets"] += sum(
                    item.get("count", 0)
                    for item in secrets.values()
                    if isinstance(item, dict)
                )

            except Exception as e:

                reports.append({

                    "file": str(file),

                    "error": str(e)

                })

        reports.sort(

            key=lambda x:
            x.get("risk", {})
            .get("score", 0),

            reverse=True

        )

        elapsed = round(
            time.perf_counter() - start,
            3
        )

        return {

            "folder": str(folder),

            "summary": summary,

            "analysis_time": elapsed,

            "reports": reports

        }


folder_scanner = FolderScanner()