"""
DKRYPT APK Utilities
Developed by Kamesh S
"""

from pathlib import Path
from androguard.core.apk import APK


class APKUtils:

    @staticmethod
    def open(path):
        return APK(path)

    @staticmethod
    def is_supported(path):
        return Path(path).suffix.lower() == ".apk"


apk = APKUtils()