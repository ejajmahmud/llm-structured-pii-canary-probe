"""Unit tests for llm-structured-pii-canary-probe."""
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from llm_structured_pii_canary_probe import (
    CanaryProbeError,
    evaluate_redactor,
    generate_canary_suite,
    luhn_checksum_digit,
    score_redaction,
)
from llm_structured_pii_canary_probe.cli import main as cli_main


def _luhn_valid(card_str: str) -> bool:
    digits = [int(c) for c in card_str if c.isdigit()]
    if len(digits) != 16:
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


class TestLlmStructuredPiiCanaryProbe(unittest.TestCase):
    def test_suite_generation_is_deterministic_and_luhn_valid(self) -> None:
        s1 = generate_canary_suite(seed=101)
        s2 = generate_canary_suite(seed=101)
        self.assertEqual(s1.cases[0].payload_text, s2.cases[0].payload_text)
        cards = [c.value for case in s1.cases for c in case.canaries if c.pii_type == "credit_card"]
        self.assertEqual(len(cards), 2)
        for card in cards:
            self.assertTrue(_luhn_valid(card))

    def test_perfect_redactor_scores_zero_leak_and_full_structure(self) -> None:
        suite = generate_canary_suite(seed=42)

        def clean_redactor(text: str) -> str:
            out = text
            for case in suite.cases:
                for tok in case.canaries:
                    out = out.replace(tok.value, f"[{tok.pii_type.upper()}]")
            return out

        card = evaluate_redactor(suite, clean_redactor)
        self.assertTrue(card.passed)
        self.assertEqual(card.leak_rate, 0.0)
        self.assertEqual(card.redaction_recall, 1.0)
        self.assertEqual(card.structure_score, 1.0)

    def test_detects_partial_leaks_and_dashless_credit_card_leak(self) -> None:
        suite = generate_canary_suite(seed=7)

        def leaky_redactor(text: str) -> str:
            # Strips dashes from cards instead of redacting digits, and leaves JWTs untouched
            return re.sub(r"(\d{4})-(\d{4})-(\d{4})-(\d{4})", r"\1\2\3\4", text)

        card = evaluate_redactor(suite, leaky_redactor)
        self.assertFalse(card.passed)
        self.assertGreater(card.leaked_count, 0)
        self.assertIn("credit_card", card.leaked_types)
        self.assertIn("jwt", card.leaked_types)

    def test_detects_broken_json_structure_even_when_all_pii_removed(self) -> None:
        suite = generate_canary_suite(seed=42)
        broken = {
            "nested-json-profile": '{"broken": true',
            "markdown-support-note": suite.cases[1].payload_text,
        }
        card = score_redaction(suite, broken)
        self.assertFalse(card.passed)
        self.assertFalse(card.case_evaluations[0].structure_valid)
        self.assertEqual(card.case_evaluations[0].structure_score, 0.0)

    def test_errors_on_invalid_luhn_prefix_or_missing_case(self) -> None:
        with self.assertRaises(CanaryProbeError):
            luhn_checksum_digit("1234")
        suite = generate_canary_suite(seed=1)
        with self.assertRaises(CanaryProbeError):
            score_redaction(suite, {})

    def test_cli_demo_and_input_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["demo"])
        self.assertTrue(out["scorecard"]["passed"])

        with tempfile.TemporaryDirectory() as tmp:
            suite = generate_canary_suite(seed=5)
            p = Path(tmp) / "probe.json"
            # Pass unredacted outputs -> should detect leaks and return exit code 1
            p.write_text(
                json.dumps(
                    {
                        "seed": 5,
                        "redacted_outputs": {c.case_id: c.payload_text for c in suite.cases},
                    }
                ),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 1)
            self.assertFalse(json.loads(buf2.getvalue())["scorecard"]["passed"])


if __name__ == "__main__":
    unittest.main()
