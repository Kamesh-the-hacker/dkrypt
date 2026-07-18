"""
DKRYPT Risk Engine
Developed by Kamesh S
"""


class RiskEngine:

    LEVELS = (
        (0, "SAFE"),
        (20, "LOW"),
        (40, "MEDIUM"),
        (60, "HIGH"),
        (80, "CRITICAL"),
    )

    @staticmethod
    def calculate(result):

        score = 0
        reasons = []

        report = result.get("report", {})

        # ------------------------
        # Flag Detection
        # ------------------------

        flag = report.get("flag")

        if flag:
            score += 40
            reasons.append("Flag detected")

        # ------------------------
        # IOC Detection
        # ------------------------

        ioc = report.get("ioc", {})

        total_ioc = sum(
            len(v)
            for v in ioc.values()
            if isinstance(v, list)
        )

        if total_ioc:

            score += min(total_ioc * 2, 20)

            reasons.append(
                f"{total_ioc} IOC(s) found"
            )

        # ------------------------
        # Secret Detection
        # ------------------------

        secrets = report.get("secrets", {})

        total_secret = sum(
            item.get("count", 0)
            for item in secrets.values()
            if isinstance(item, dict)
        )

        if total_secret:

            score += min(total_secret * 5, 25)

            reasons.append(
                f"{total_secret} Secret(s) detected"
            )

        # ------------------------
        # Entropy
        # ------------------------

        entropy = result.get("entropy", {})

        value = entropy.get("entropy", 0)

        if value >= 7.5:

            score += 20

            reasons.append(
                "Very high entropy"
            )

        elif value >= 6.5:

            score += 10

            reasons.append(
                "High entropy"
            )

        # ------------------------
        # Executable Types
        # ------------------------

        file_type = result.get("type", "").lower()

        if any(x in file_type for x in (
            "windows",
            "elf",
            "apk"
        )):

            score += 5

            reasons.append(
                "Executable file"
            )

        # ------------------------
        # Decoder
        # ------------------------

        decoded = report.get("decoded", {})

        if decoded.get("flag"):

            score += 10

            reasons.append(
                "Decoded hidden content"
            )

        # ------------------------
        # Final Score
        # ------------------------

        score = min(score, 100)

        level = "SAFE"

        for minimum, name in RiskEngine.LEVELS:
            if score >= minimum:
                level = name

        return {

            "score": score,

            "level": level,

            "reasons": reasons,

            "summary": f"{level} Risk"

        }


risk = RiskEngine()