import os
import random
import string

OUTPUT_DIR = "dataset"
SAMPLES = 2000

os.makedirs(OUTPUT_DIR, exist_ok=True)

MORSE = {
    'A':'.-','B':'-...','C':'-.-.','D':'-..','E':'.',
    'F':'..-.','G':'--.','H':'....','I':'..','J':'.---',
    'K':'-.-','L':'.-..','M':'--','N':'-.','O':'---',
    'P':'.--.','Q':'--.-','R':'.-.','S':'...','T':'-',
    'U':'..-','V':'...-','W':'.--','X':'-..-','Y':'-.--',
    'Z':'--..',
    '0':'-----','1':'.----','2':'..---','3':'...--',
    '4':'....-','5':'.....','6':'-....','7':'--...',
    '8':'---..','9':'----.',
    ' ':'/'
}


def random_text():
    chars = string.ascii_uppercase + string.digits + " "
    length = random.randint(5, 40)
    return "".join(random.choice(chars) for _ in range(length))


def to_morse(text):
    return " ".join(MORSE[c] for c in text)


filename = os.path.join(OUTPUT_DIR, "morse.txt")

with open(filename, "w", encoding="utf-8") as f:
    for _ in range(SAMPLES):
        text = random_text()
        f.write(to_morse(text) + "\n")

print("=" * 50)
print("Morse dataset generated successfully!")
print(f"File: {filename}")
print(f"Samples: {SAMPLES}")
print("=" * 50)