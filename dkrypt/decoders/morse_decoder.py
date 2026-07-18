"""
DKRYPT Morse Decoder
Developed by Kamesh S
"""

class MorseDecoder:

    NAME = "morse"

    MORSE = {
        ".-":"A","-...":"B","-.-.":"C","-..":"D",".":"E",
        "..-.":"F","--.":"G","....":"H","..":"I",".---":"J",
        "-.-":"K",".-..":"L","--":"M","-.":"N","---":"O",
        ".--.":"P","--.-":"Q",".-.":"R","...":"S","-":"T",
        "..-":"U","...-":"V",".--":"W","-..-":"X","-.--":"Y",
        "--..":"Z",

        "-----":"0",".----":"1","..---":"2","...--":"3",
        "....-":"4",".....":"5","-....":"6","--...":"7",
        "---..":"8","----.":"9",

        ".-.-.-":".",
        "--..--":",",
        "..--..":"?",
        "-.-.--":"!",
        "-..-.":"/",
        "-....-":"-",
        "-.--.":"(",
        "-.--.-":")",
        ".----.":"'",
        "---...":":",
        "-.-.-.":";",
        "-...-":"=",
        ".-.-.":"+",
        "..--.-":"_",
        ".-..-.":'"',
        "...-..-":"$",
        ".--.-.":"@"
    }

    REVERSE = {v: k for k, v in MORSE.items()}

    @staticmethod
    def validate(text: str):

        text = text.strip()

        if not text:
            return False

        allowed = {".", "-", "/", " "}

        return all(c in allowed for c in text)

    @staticmethod
    def can_decode(text: str):

        return MorseDecoder.validate(text)

    @staticmethod
    def decode(text: str):

        if not MorseDecoder.validate(text):
            raise ValueError("Invalid Morse Code.")

        words = text.strip().split(" / ")

        output = []

        for word in words:

            chars = []

            for symbol in word.split():

                chars.append(
                    MorseDecoder.MORSE.get(symbol, "?")
                )

            output.append("".join(chars))

        return " ".join(output)

    @staticmethod
    def encode(text: str):

        words = []

        for word in text.upper().split():

            letters = []

            for ch in word:

                letters.append(
                    MorseDecoder.REVERSE.get(ch, "?")
                )

            words.append(" ".join(letters))

        return " / ".join(words)

    @staticmethod
    def explain(text: str):

        reasons = []

        reasons.append(
            "Contains only '.', '-' and '/' symbols."
        )

        reasons.append(
            "Matches Morse code format."
        )

        reasons.append(
            "Successfully decoded."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "Morse Code",
            "category": "Encoding",
            "reversible": True,
            "description": "International Morse Code"
        }