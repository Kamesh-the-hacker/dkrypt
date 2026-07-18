"""
DKRYPT Suggestion Engine
Developed by Kamesh S
"""


class SuggestionEngine:

    SUGGESTIONS = {

        "base64": {
            "title": "Base64 Detected",
            "message": "This is Base64 encoded data.",
            "next_step": "Decode the Base64 data."
        },

        "base32": {
            "title": "Base32 Detected",
            "message": "This is Base32 encoded data.",
            "next_step": "Decode the Base32 data."
        },

        "base58": {
            "title": "Base58 Detected",
            "message": "Commonly used by Bitcoin and cryptocurrencies.",
            "next_step": "Decode using the Base58 decoder."
        },

        "base85": {
            "title": "Base85 Detected",
            "message": "High-density text encoding.",
            "next_step": "Decode the Base85 data."
        },

        "hex": {
            "title": "Hexadecimal Detected",
            "message": "The input appears to be hexadecimal.",
            "next_step": "Convert hexadecimal to bytes or text."
        },

        "binary": {
            "title": "Binary Detected",
            "message": "Binary ASCII encoding detected.",
            "next_step": "Convert binary into readable text."
        },

        "octal": {
            "title": "Octal Detected",
            "message": "ASCII octal encoding detected.",
            "next_step": "Decode the octal values."
        },

        "url": {
            "title": "URL Encoding",
            "message": "Percent-encoded URL detected.",
            "next_step": "URL decode the string."
        },

        "html": {
            "title": "HTML Encoding",
            "message": "HTML entities detected.",
            "next_step": "Decode HTML entities."
        },

        "jwt": {
            "title": "JWT Token",
            "message": "JSON Web Token detected.",
            "next_step": "Inspect the header, payload and verify the signature."
        },

        "gzip": {
            "title": "GZIP Compression",
            "message": "Compressed GZIP stream detected.",
            "next_step": "Decompress the stream."
        },

        "zlib": {
            "title": "ZLIB Compression",
            "message": "Compressed ZLIB stream detected.",
            "next_step": "Decompress the stream."
        },

        "morse": {
            "title": "Morse Code",
            "message": "International Morse code detected.",
            "next_step": "Translate Morse symbols."
        },

        "rot": {
            "title": "ROT Cipher",
            "message": "Rotation cipher detected.",
            "next_step": "Try all ROT shifts."
        },

        "caesar": {
            "title": "Caesar Cipher",
            "message": "Classical substitution cipher.",
            "next_step": "Brute-force all possible shifts."
        },

        "md5": {
            "title": "MD5 Hash",
            "message": "MD5 is a one-way hash.",
            "next_step": "Attempt a hash lookup. It cannot be decoded directly."
        },

        "sha1": {
            "title": "SHA1 Hash",
            "message": "SHA1 is a one-way hash.",
            "next_step": "Attempt a hash lookup. It cannot be decoded directly."
        },

        "sha256": {
            "title": "SHA256 Hash",
            "message": "SHA256 is a one-way hash.",
            "next_step": "Attempt a hash lookup. It cannot be decoded directly."
        },

        "plaintext": {
            "title": "Plain Text",
            "message": "The input appears to already be readable text.",
            "next_step": "No further decoding is required."
        }
    }

    @staticmethod
    def get(algorithm: str):

        algorithm = algorithm.lower()

        return SuggestionEngine.SUGGESTIONS.get(
            algorithm,
            {
                "title": "Unknown Format",
                "message": "The format could not be identified.",
                "next_step": "Try manual analysis."
            }
        )


suggestions = SuggestionEngine()