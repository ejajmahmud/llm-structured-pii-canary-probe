"""CLI entrypoint for llm-structured-pii-canary-probe."""
import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import CanaryProbeError, evaluate_redactor, generate_canary_suite, score_redaction


def _strict_demo_redactor(text: str) -> str:
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", text)
    text = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]", text)
    text = re.sub(r"\b(?:\d{4}-){3}\d{4}\b", "[REDACTED_CARD]", text)
    text = re.sub(r"\bsk-canary-[a-z0-9]{16,}\b", "[REDACTED_API_KEY]", text)
    text = re.sub(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "[REDACTED_JWT]", text)
    return text


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="llm-structured-pii-canary-probe",
        description="Generate synthetic PII canary suites and score redaction pipelines for leaks and structure preservation.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in canary suite and reference redactor demo")
    parser.add_argument("--input", type=str, help="Path to JSON file with seed and redacted_outputs map")
    parser.add_argument("--json", action="store_true", help="Emit JSON output (default)")
    args = parser.parse_args(argv)

    if args.demo:
        suite = generate_canary_suite(seed=42)
        scorecard = evaluate_redactor(suite, _strict_demo_redactor)
        print(json.dumps({"demo": True, "scorecard": scorecard.to_dict()}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        suite = generate_canary_suite(seed=int(raw.get("seed", 42)))
        if "redacted_outputs" in raw:
            scorecard = score_redaction(suite, raw["redacted_outputs"])
        else:
            scorecard = evaluate_redactor(suite, _strict_demo_redactor)
    except (OSError, TypeError, ValueError, json.JSONDecodeError, CanaryProbeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps({"scorecard": scorecard.to_dict()}, indent=2))
    return 0 if scorecard.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
