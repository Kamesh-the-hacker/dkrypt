"""
DKRYPT Decoder Manager
Developed by Kamesh S
"""

from dkrypt.decoders.base64_decoder import Base64Decoder
from dkrypt.decoders.base32_decoder import Base32Decoder
from dkrypt.decoders.base58_decoder import Base58Decoder
from dkrypt.decoders.base85_decoder import Base85Decoder
from dkrypt.decoders.binary_decoder import BinaryDecoder
from dkrypt.decoders.hex_decoder import HexDecoder
from dkrypt.decoders.octal_decoder import OctalDecoder
from dkrypt.decoders.url_decoder import UrlDecoder
from dkrypt.decoders.html_decoder import HtmlDecoder
from dkrypt.decoders.jwt_decoder import JwtDecoder
from dkrypt.decoders.gzip_decoder import GzipDecoder
from dkrypt.decoders.zlib_decoder import ZlibDecoder
from dkrypt.decoders.morse_decoder import MorseDecoder
from dkrypt.decoders.rot_decoder import RotDecoder
from dkrypt.decoders.caesar_decoder import CaesarDecoder


class DecoderManager:

    DECODERS = {
        "base64": Base64Decoder,
        "base32": Base32Decoder,
        "base58": Base58Decoder,
        "base85": Base85Decoder,
        "binary": BinaryDecoder,
        "hex": HexDecoder,
        "octal": OctalDecoder,
        "url": UrlDecoder,
        "html": HtmlDecoder,
        "jwt": JwtDecoder,
        "gzip": GzipDecoder,
        "zlib": ZlibDecoder,
        "morse": MorseDecoder,
        "rot": RotDecoder,
        "rot13": RotDecoder,
        "caesar": CaesarDecoder,
    }

    @staticmethod
    def supported():

        return sorted(DecoderManager.DECODERS.keys())

    @staticmethod
    def get(name: str):

        return DecoderManager.DECODERS.get(
            name.lower()
        )

    @staticmethod
    def validate(name: str, text: str):

        decoder = DecoderManager.get(name)

        if decoder is None:
            return False

        return decoder.validate(text)

    @staticmethod
    def can_decode(name: str, text: str):

        decoder = DecoderManager.get(name)

        if decoder is None:
            return False

        return decoder.can_decode(text)

    @staticmethod
    def decode(name: str, text: str, **kwargs):

        decoder = DecoderManager.get(name)

        if decoder is None:
            return (
                False,
                f"Unsupported decoder: {name}"
            )

        try:

            if name.lower() == "rot":

                shift = kwargs.get("shift", 13)

                return (
                    True,
                    decoder.decode(text, shift)
                )

            if name.lower() == "rot13":

                return (
                    True,
                    decoder.decode(text, 13)
                )

            if name.lower() == "caesar":

                shift = kwargs.get("shift")

                if shift is None:

                    return (
                        True,
                        decoder.brute_force(text)
                    )

                return (
                    True,
                    decoder.decode(text, shift)
                )

            return (
                True,
                decoder.decode(text)
            )

        except Exception as e:

            return (
                False,
                str(e)
            )

    @staticmethod
    def encode(name: str, text: str, **kwargs):

        decoder = DecoderManager.get(name)

        if decoder is None:
            return (
                False,
                f"Unsupported encoder: {name}"
            )

        try:

            if name.lower() == "rot":

                shift = kwargs.get("shift", 13)

                return (
                    True,
                    decoder.encode(text, shift)
                )

            if name.lower() == "caesar":

                shift = kwargs.get("shift", 3)

                return (
                    True,
                    decoder.encode(text, shift)
                )

            return (
                True,
                decoder.encode(text)
            )

        except Exception as e:

            return (
                False,
                str(e)
            )

    @staticmethod
    def explain(name: str, text: str):

        decoder = DecoderManager.get(name)

        if decoder is None:
            return []

        return decoder.explain(text)

    @staticmethod
    def info(name: str):

        decoder = DecoderManager.get(name)

        if decoder is None:
            return None

        return decoder.info()