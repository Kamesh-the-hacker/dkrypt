"""
DKRYPT Confidence Engine
Developed by Kamesh S
"""


class Confidence:

    @staticmethod
    def calculate(
        validator_algorithm,
        ai_algorithm,
        ai_confidence
    ):

        # ----------------------------
        # Validator matched
        # ----------------------------

        if validator_algorithm:

            if validator_algorithm == ai_algorithm:

                validator_score = 100.0
                final_score = (
                    validator_score * 0.70
                    + ai_confidence * 0.30
                )

                return {
                    "validator": validator_score,
                    "ai": ai_confidence,
                    "final": round(final_score, 2),
                    "verified": True
                }

            validator_score = 100.0

            final_score = (
                validator_score * 0.40
                + ai_confidence * 0.60
            )

            return {
                "validator": validator_score,
                "ai": ai_confidence,
                "final": round(final_score, 2),
                "verified": False
            }

        # ----------------------------
        # AI only
        # ----------------------------

        return {
            "validator": 0.0,
            "ai": ai_confidence,
            "final": round(ai_confidence, 2),
            "verified": False
        }

    @staticmethod
    def level(score):

        if score >= 95:
            return "Very High"

        if score >= 85:
            return "High"

        if score >= 70:
            return "Medium"

        if score >= 50:
            return "Low"

        return "Very Low"

    @staticmethod
    def color(score):

        if score >= 95:
            return "green"

        if score >= 80:
            return "cyan"

        if score >= 60:
            return "yellow"

        return "red"