"""
DKRYPT Secret Scanner
Developed by Kamesh S
"""

import re


class Secret:

    PATTERNS = {

        "aws_access_key": re.compile(
            r"\bAKIA[0-9A-Z]{16}\b"
        ),

        "google_api_key": re.compile(
            r"\bAIza[0-9A-Za-z\-_]{35}\b"
        ),

        "github_token": re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b"
        ),

        "slack_token": re.compile(
            r"\bxox[baprs]-[A-Za-z0-9-]+\b"
        ),

        "jwt": re.compile(
            r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"
        ),

        "rsa_private_key": re.compile(
            r"-----BEGIN RSA PRIVATE KEY-----.*?-----END RSA PRIVATE KEY-----",
            re.DOTALL
        ),

        "private_key": re.compile(
            r"-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----",
            re.DOTALL
        ),

        "ssh_private_key": re.compile(
            r"-----BEGIN OPENSSH PRIVATE KEY-----.*?-----END OPENSSH PRIVATE KEY-----",
            re.DOTALL
        ),

        "firebase_url": re.compile(
            r"https://[A-Za-z0-9-]+\.firebaseio\.com",
            re.IGNORECASE
        ),

        "discord_token": re.compile(
            r"[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}"
        ),

        "bearer_token": re.compile(
            r"Bearer\s+[A-Za-z0-9._\-]+",
            re.IGNORECASE
        )

    }

    @staticmethod
    def extract(text):

        report = {}

        for name, pattern in Secret.PATTERNS.items():

            matches = sorted(set(pattern.findall(text)))

            report[name] = {

                "count": len(matches),

                "items": matches

            }

        return report


secret = Secret()