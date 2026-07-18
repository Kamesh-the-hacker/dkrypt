"""
DKRYPT APK Analyzer
Developed by Kamesh S
"""

import re
from pathlib import Path

from dkrypt.ai.apk import apk
from dkrypt.ai.flags import flags


class APKAnalyzer:

    URL_PATTERN = re.compile(
        r"https?://[^\s\"'>]+",
        re.IGNORECASE
    )

    API_KEY_PATTERN = re.compile(
        r'AIza[0-9A-Za-z\-_]{35}'
    )

    @staticmethod
    def analyze(path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        app = apk.open(path)

        package = app.get_package()

        permissions = sorted(app.get_permissions())

        activities = sorted(app.get_activities())

        services = sorted(app.get_services())

        receivers = sorted(app.get_receivers())

        providers = sorted(app.get_providers())

        files = app.get_files()

        urls = set()
        api_keys = set()
        texts = []

        for name in files:

            try:

                data = app.get_file(name)

                text = data.decode(errors="ignore")

                texts.append(text)

                urls.update(
                    APKAnalyzer.URL_PATTERN.findall(text)
                )

                api_keys.update(
                    APKAnalyzer.API_KEY_PATTERN.findall(text)
                )

            except Exception:
                pass

        found_flags = flags.extract(texts)

        report = {

            "file": file.name,

            "package": package,

            "version": app.get_androidversion_name(),

            "permissions": {
                "count": len(permissions),
                "items": permissions
            },

            "activities": {
                "count": len(activities),
                "items": activities
            },

            "services": {
                "count": len(services),
                "items": services
            },

            "receivers": {
                "count": len(receivers),
                "items": receivers
            },

            "providers": {
                "count": len(providers),
                "items": providers
            },

            "urls": {
                "count": len(urls),
                "items": sorted(urls)
            },

            "api_keys": {
                "count": len(api_keys),
                "items": sorted(api_keys)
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


apk_analyzer = APKAnalyzer()