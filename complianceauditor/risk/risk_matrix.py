"""
Risk heat map / matrix visualization.

Generates a text-based 5×5 Likelihood × Impact risk matrix
showing where findings fall. Also renders a color-coded ASCII table.
"""

from typing import Dict, List, Tuple

from .risk_engine import RiskAssessment, RiskFinding

# ANSI color codes
_RED = "\033[91m"
_ORANGE = "\033[93m"
_YELLOW = "\033[33m"
_GREEN = "\033[92m"
_BLUE = "\033[94m"
_RESET = "\033[0m"
_BOLD = "\033[1m"


def _color(text: str, risk_score: int) -> str:
    """Apply ANSI color based on risk score."""
    if risk_score >= 20:
        return f"{_RED}{text}{_RESET}"
    elif risk_score >= 15:
        return f"{_ORANGE}{text}{_RESET}"
    elif risk_score >= 10:
        return f"{_YELLOW}{text}{_RESET}"
    elif risk_score >= 5:
        return f"{_GREEN}{text}{_RESET}"
    else:
        return f"{_BLUE}{text}{_RESET}"


class RiskMatrix:
    """
    Renders a 5×5 Likelihood × Impact risk matrix.

    Each cell shows the count of failed controls at that L×I combination.
    """

    LIKELIHOOD_LABELS = ["", "Rare", "Unlikely", "Possible", "Likely", "Almost\nCertain"]
    IMPACT_LABELS = ["", "Negligible", "Minor", "Moderate", "Major", "Catastrophic"]

    RISK_LEGEND = {
        (1, 1): "I", (1, 2): "I", (1, 3): "L", (1, 4): "L", (1, 5): "M",
        (2, 1): "I", (2, 2): "L", (2, 3): "L", (2, 4): "M", (2, 5): "M",
        (3, 1): "L", (3, 2): "L", (3, 3): "M", (3, 4): "M", (3, 5): "H",
        (4, 1): "L", (4, 2): "M", (4, 3): "M", (4, 4): "H", (4, 5): "C",
        (5, 1): "M", (5, 2): "M", (5, 3): "H", (5, 4): "C", (5, 5): "C",
    }

    LEVEL_COLORS = {"C": _RED, "H": _ORANGE, "M": _YELLOW, "L": _GREEN, "I": _BLUE}

    def render(self, assessment: RiskAssessment, color: bool = True) -> str:
        """Render a text-based risk heat map."""
        # Build count grid: matrix[likelihood][impact] = count
        grid: Dict[Tuple[int, int], int] = {}
        for bucket in [assessment.critical, assessment.high, assessment.medium,
                       assessment.low, assessment.info]:
            for f in bucket:
                key = (f.likelihood, f.impact)
                grid[key] = grid.get(key, 0) + 1

        lines = []
        lines.append(f"\n{_BOLD}RISK HEAT MAP  (L=Likelihood, I=Impact  Scale: 1=Low → 5=High){_RESET}")
        lines.append("")

        # Header
        header = f"{'':>12} {'I=1':>8} {'I=2':>8} {'I=3':>8} {'I=4':>8} {'I=5':>8}"
        lines.append(header)
        lines.append(f"{'':>12} {'Negligible':>8} {'Minor':>8} {'Moderate':>8} {'Major':>8} {'Catastrophic':>12}")
        lines.append("─" * 64)

        likelihood_names = {1: "L=1 Rare", 2: "L=2 Unlikely", 3: "L=3 Possible",
                            4: "L=4 Likely", 5: "L=5 Almost"}
        for lik in range(5, 0, -1):
            row_parts = [f"{likelihood_names[lik]:>12}"]
            for imp in range(1, 6):
                score = lik * imp
                count = grid.get((lik, imp), 0)
                level = self.RISK_LEGEND.get((lik, imp), "I")
                label = f"{level}:{count}" if count > 0 else f"{level}"
                cell = f"{label:>8}"
                if color:
                    c = self.LEVEL_COLORS.get(level, "")
                    cell = f"{c}{cell}{_RESET}"
                row_parts.append(cell)
            lines.append("".join(row_parts))

        lines.append("─" * 64)
        lines.append(f"\nLegend: {_RED}C=Critical{_RESET} {_ORANGE}H=High{_RESET} "
                     f"{_YELLOW}M=Medium{_RESET} {_GREEN}L=Low{_RESET} {_BLUE}I=Info{_RESET}  "
                     f"(number = findings count)")

        return "\n".join(lines)

    def render_summary_table(self, assessment: RiskAssessment, color: bool = True) -> str:
        """Render a compact risk summary table."""
        lines = []
        lines.append(f"\n{_BOLD}RISK SUMMARY BY FRAMEWORK{_RESET}")
        lines.append("─" * 80)
        lines.append(f"{'Framework':<30} {'Compliance':>10} {'Critical':>8} {'High':>6} "
                     f"{'Medium':>8} {'Low':>6} {'Risk Score':>10}")
        lines.append("─" * 80)

        for fw_id, fw_data in assessment.per_framework.items():
            name = fw_data["framework_name"][:28]
            pct = f"{fw_data['compliance_percentage']}%"
            crit = fw_data["critical"]
            high = fw_data["high"]
            med = fw_data["medium"]
            low = fw_data["low"]
            score = fw_data["aggregate_risk_score"]

            crit_s = f"{_RED}{crit}{_RESET}" if color and crit > 0 else str(crit)
            high_s = f"{_ORANGE}{high}{_RESET}" if color and high > 0 else str(high)
            score_s = _color(str(score), score) if color else str(score)

            lines.append(f"{name:<30} {pct:>10} {crit_s:>8} {high_s:>6} {med:>8} {low:>6} {score_s:>10}")

        lines.append("─" * 80)
        total_score = assessment.aggregate_score
        score_label = _color(str(total_score), total_score) if color else str(total_score)
        lines.append(f"{'TOTAL':<30} {'':>10} {len(assessment.critical):>8} "
                     f"{len(assessment.high):>6} {len(assessment.medium):>8} "
                     f"{len(assessment.low):>6} {score_label:>10}")
        return "\n".join(lines)
