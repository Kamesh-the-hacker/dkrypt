from rich import print

from dkrypt.ai.archive_analyzer import archive_analyzer

while True:

    path = input("\nArchive > ")

    if path.lower() == "exit":
        break

    print()

    print(

        archive_analyzer.analyze(path)

    )