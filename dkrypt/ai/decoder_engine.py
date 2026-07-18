"""
DKRYPT Decoder Engine
Developed by Kamesh S
"""

import base64
import binascii
import gzip
import html
import io
import re
import urllib.parse
import zlib
import codecs

from dkrypt.ai.flags import flags


class DecoderEngine:

    MAX_DEPTH = 5

    @staticmethod
    def decode(text):

        return DecoderEngine._decode(
            text=text,
            depth=0,
            layers=[]
        )

    @staticmethod
    def _decode(text, depth, layers):

        if depth >= DecoderEngine.MAX_DEPTH:

            return {
                "status": "No Flag Found",
                "flag": None,
                "layers": layers,
                "decoded": text
            }

        found = flags.extract([text])

        if found:

            return {
                "status": "Flag Found",
                "flag": found[0],
                "layers": layers,
                "decoded": text
            }

        decoders = [

            ("base64", DecoderEngine.try_base64),
            ("base32", DecoderEngine.try_base32),
            ("hex", DecoderEngine.try_hex),
            ("url", DecoderEngine.try_url),
            ("html", DecoderEngine.try_html),
            ("rot13", DecoderEngine.try_rot13),
            ("gzip", DecoderEngine.try_gzip),
            ("zlib", DecoderEngine.try_zlib)

        ]

        for name, func in decoders:

            try:

                decoded = func(text)

                if not decoded:

                    continue

                if decoded == text:

                    continue

                result = DecoderEngine._decode(
                    decoded,
                    depth + 1,
                    layers + [name]
                )

                if result["flag"]:

                    return result

            except Exception:

                pass

        return {
            "status": "No Flag Found",
            "flag": None,
            "layers": layers,
            "decoded": text
        }

    @staticmethod
    def try_base64(text):

        try:

            data = base64.b64decode(
                text,
                validate=True
            )

            return data.decode(errors="ignore")

        except Exception:

            return None

    @staticmethod
    def try_base32(text):

        try:

            data = base64.b32decode(text)

            return data.decode(errors="ignore")

        except Exception:

            return None

    @staticmethod
    def try_hex(text):

        try:

            data = bytes.fromhex(text.strip())

            return data.decode(errors="ignore")

        except Exception:

            return None

    @staticmethod
    def try_url(text):

        decoded = urllib.parse.unquote(text)

        if decoded == text:

            return None

        return decoded

    @staticmethod
    def try_html(text):

        decoded = html.unescape(text)

        if decoded == text:

            return None

        return decoded

    @staticmethod
    def try_rot13(text):

        decoded = codecs.decode(text, "rot_13")

        if decoded == text:

            return None

        return decoded

    @staticmethod
    def try_gzip(text):

        try:

            raw = base64.b64decode(text)

            data = gzip.GzipFile(
                fileobj=io.BytesIO(raw)
            ).read()

            return data.decode(errors="ignore")

        except Exception:

            return None

    @staticmethod
    def try_zlib(text):

        try:

            raw = base64.b64decode(text)

            data = zlib.decompress(raw)

            return data.decode(errors="ignore")

        except Exception:

            return None


decoder_engine = DecoderEngine()