"""
DKRYPT HTML Decoder
Developed by Kamesh S
"""

import html
import re


class HtmlDecoder:

    NAME = "html"

    @staticmethod
    def validate(text: str) -> bool:

        text = text.strip()

        if not text:
            return False

        # HTML entities
        if re.search(r"&[A-Za-z0-9#]+;", text):
            return True

        # HTML tags
        if re.search(r"<[^>]+>", text):
            return True

        return False

    @staticmethod
    def can_decode(text: str) -> bool:

        return HtmlDecoder.validate(text)

    @staticmethod
    def decode(text: str) -> str:

        if not HtmlDecoder.validate(text):
            raise ValueError("Invalid HTML input.")

        return html.unescape(text)

    @staticmethod
    def encode(text: str) -> str:

        return html.escape(text)

    @staticmethod
    def strip_tags(text: str) -> str:

        return re.sub(
            r"<[^>]+>",
            "",
            html.unescape(text)
        )

    @staticmethod
    def explain(text: str):

        reasons = []

        if "&" in text:
            reasons.append(
                "Contains HTML entities."
            )

        if "<" in text and ">" in text:
            reasons.append(
                "Contains HTML tags."
            )

        reasons.append(
            "Successfully decoded HTML entities."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "HTML",
            "category": "Encoding",
            "reversible": True,
            "description": "HTML Entity Decoder"
        }