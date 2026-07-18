"""
DKRYPT Hash Engine
Developed by Kamesh S
"""

import hashlib


class HashEngine:

    @staticmethod
    def calculate(data: bytes):

        if not isinstance(data, bytes):
            raise TypeError("Input must be bytes.")

        return {

            "md5":
                hashlib.md5(data).hexdigest(),

            "sha1":
                hashlib.sha1(data).hexdigest(),

            "sha224":
                hashlib.sha224(data).hexdigest(),

            "sha256":
                hashlib.sha256(data).hexdigest(),

            "sha384":
                hashlib.sha384(data).hexdigest(),

            "sha512":
                hashlib.sha512(data).hexdigest(),

            "sha3_224":
                hashlib.sha3_224(data).hexdigest(),

            "sha3_256":
                hashlib.sha3_256(data).hexdigest(),

            "sha3_384":
                hashlib.sha3_384(data).hexdigest(),

            "sha3_512":
                hashlib.sha3_512(data).hexdigest(),

            "blake2b":
                hashlib.blake2b(data).hexdigest(),

            "blake2s":
                hashlib.blake2s(data).hexdigest(),

            "shake128_32":
                hashlib.shake_128(data).hexdigest(32),

            "shake256_64":
                hashlib.shake_256(data).hexdigest(64)
        }


hash_engine = HashEngine()