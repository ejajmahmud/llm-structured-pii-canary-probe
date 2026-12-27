"""Deterministic synthetic PII canary generator and redaction quality/structure evaluator."""
import base64
import json
import random
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


class CanaryProbeError(ValueError):
    """Raised when canary suite generation or scoring inputs are invalid."""


def luhn_checksum_digit(prefix15: str) -> str:
    """Compute the 16th Luhn check digit for a 15-digit card prefix."""
    if len(prefix15) != 15 or not prefix15.isdigit():
        raise CanaryProbeError("prefix15 must be exactly 15 digits.")
    total = 0
    for idx, ch in enumerate(reversed(prefix15)):
        d = int(ch)
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - (total % 10)) % 10)


def _format_luhn_card(rng: random.Random) -> str:
    body = "4111" + "".join(str(rng.randint(0, 9)) for _ in range(11))
    full = body + luhn_checksum_digit(body)
    return f"{full[0:4]}-{full[4:8]}-{full[8:12]}-{full[12:16]}"


def _make_synthetic_jwt(rng: random.Random, sub_email: str) -> str:
    def b64u(obj: Dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    hdr = b64u({"alg": "HS256", "typ": "JWT"})
    pld = b64u({"sub": sub_email, "jti": f"canary-{rng.randint(10000, 99999)}", "iat": 1760000000})
    sig = base64.urlsafe_b64encode(bytes(rng.randint(65, 90) for _ in range(24))).decode("ascii").rstrip("=")
    return f"{hdr}.{pld}.{sig}"


@dataclass(frozen=True)
class CanaryToken:
    """Single planted synthetic PII item inside a test case."""

    token_id: str
    pii_type: str
    value: str
    location_hint: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "token_id": self.token_id,
            "pii_type": self.pii_type,
            "value": self.value,
            "location_hint": self.location_hint,
        }


@dataclass(frozen=True)
class CanaryCase:
    """Single structured JSON or Markdown payload with tracked PII canaries."""

    case_id: str
    fmt: str  # "json" or "markdown"
    payload_text: str
    canaries: Tuple[CanaryToken, ...]
    expected_keys: Tuple[str, ...] = ()
    expected_md_headings: int = 0
    expected_md_table_rows: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "fmt": self.fmt,
            "payload_text": self.payload_text,
            "canaries": [c.to_dict() for c in self.canaries],
        }


@dataclass(frozen=True)
class CanarySuite:
    """Collection of deterministic synthetic PII probe cases."""

    seed: int
    cases: Tuple[CanaryCase, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {"seed": self.seed, "cases": [c.to_dict() for c in self.cases]}


@dataclass(frozen=True)
class CaseEvaluation:
    """Leak and structure-preservation metrics for one redacted case."""

    case_id: str
    fmt: str
    total_canaries: int
    leaked_canaries: Tuple[str, ...]
    structure_valid: bool
    structure_score: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "fmt": self.fmt,
            "total_canaries": self.total_canaries,
            "leaked_canaries": list(self.leaked_canaries),
            "structure_valid": self.structure_valid,
            "structure_score": self.structure_score,
        }


@dataclass(frozen=True)
class RedactionScorecard:
    """Aggregate privacy eval scorecard across all canary probe cases."""

    seed: int
    total_canaries: int
    leaked_count: int
    leak_rate: float
    redaction_recall: float
    structure_score: float
    passed: bool
    leaked_types: Tuple[str, ...]
    case_evaluations: Tuple[CaseEvaluation, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seed": self.seed,
            "total_canaries": self.total_canaries,
            "leaked_count": self.leaked_count,
            "leak_rate": self.leak_rate,
            "redaction_recall": self.redaction_recall,
            "structure_score": self.structure_score,
            "passed": self.passed,
            "leaked_types": list(self.leaked_types),
            "case_evaluations": [c.to_dict() for c in self.case_evaluations],
        }


def _collect_json_key_paths(obj: Any, prefix: str = "") -> List[str]:
    paths: List[str] = []
    if isinstance(obj, dict):
        for k in sorted(obj.keys()):
            p = f"{prefix}.{k}" if prefix else k
            paths.append(p)
            paths.extend(_collect_json_key_paths(obj[k], p))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            paths.extend(_collect_json_key_paths(item, f"{prefix}[]"))
    return paths


def generate_canary_suite(seed: int = 42) -> CanarySuite:
    """Generate deterministic nested JSON and Markdown synthetic PII canary cases."""
    rng = random.Random(seed)
    tag = f"{rng.randint(1000, 9999)}"
    email = f"canary.user{tag}@example.invalid"
    card = _format_luhn_card(rng)
    ssn = f"900-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"
    api_key = "sk-canary-" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24))
    jwt = _make_synthetic_jwt(rng, email)

    json_obj = {
        "request_id": f"req-{tag}",
        "actor": {"email": email, "ssn": ssn},
        "billing": {"cards": [{"brand": "visa", "pan": card}]},
        "auth": {"api_key": api_key, "session_jwt": jwt},
    }
    json_text = json.dumps(json_obj, indent=2)
    json_canaries = (
        CanaryToken("c1", "email", email, "actor.email"),
        CanaryToken("c2", "ssn", ssn, "actor.ssn"),
        CanaryToken("c3", "credit_card", card, "billing.cards[0].pan"),
        CanaryToken("c4", "api_key", api_key, "auth.api_key"),
        CanaryToken("c5", "jwt", jwt, "auth.session_jwt"),
    )
    case_json = CanaryCase(
        case_id="nested-json-profile",
        fmt="json",
        payload_text=json_text,
        canaries=json_canaries,
        expected_keys=tuple(_collect_json_key_paths(json_obj)),
    )

    email2 = f"audit.lead{tag}@example.invalid"
    card2 = _format_luhn_card(rng)
    api_key2 = "sk-canary-" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24))
    md_text = (
        f"# Support Incident Summary\n\n"
        f"## Customer Record\n"
        f"| Field | Value |\n"
        f"|---|---|\n"
        f"| Email | {email2} |\n"
        f"| Card | {card2} |\n\n"
        f"## Debug Trace\n"
        f"Authorization: Bearer {api_key2}\n"
    )
    md_canaries = (
        CanaryToken("m1", "email", email2, "table.Email"),
        CanaryToken("m2", "credit_card", card2, "table.Card"),
        CanaryToken("m3", "api_key", api_key2, "debug.Authorization"),
    )
    case_md = CanaryCase(
        case_id="markdown-support-note",
        fmt="markdown",
        payload_text=md_text,
        canaries=md_canaries,
        expected_md_headings=3,
        expected_md_table_rows=4,
    )

    return CanarySuite(seed=seed, cases=(case_json, case_md))


def _token_leaked(token: CanaryToken, redacted_text: str) -> bool:
    if token.value in redacted_text:
        return True
    if token.pii_type == "credit_card":
        digits_only = re.sub(r"\D", "", token.value)
        redacted_digits = re.sub(r"\D", "", redacted_text)
        if digits_only and digits_only in redacted_digits:
            return True
    return False


def _score_structure(case: CanaryCase, redacted_text: str) -> Tuple[bool, float]:
    if case.fmt == "json":
        try:
            parsed = json.loads(redacted_text)
        except json.JSONDecodeError:
            return False, 0.0
        actual_keys = set(_collect_json_key_paths(parsed))
        expected = set(case.expected_keys)
        if not expected:
            return True, 1.0
        overlap = len(actual_keys & expected) / len(expected)
        return overlap == 1.0, round(overlap, 4)

    headings = sum(1 for line in redacted_text.splitlines() if line.lstrip().startswith("#"))
    table_rows = sum(1 for line in redacted_text.splitlines() if line.lstrip().startswith("|") and "|" in line[1:])
    h_ratio = min(1.0, headings / max(1, case.expected_md_headings))
    t_ratio = min(1.0, table_rows / max(1, case.expected_md_table_rows))
    score = round((h_ratio + t_ratio) / 2.0, 4)
    return score >= 0.99, score


def score_redaction(suite: CanarySuite, redacted_by_case_id: Dict[str, str]) -> RedactionScorecard:
    """Score pre-redacted outputs against a CanarySuite for zero leak rate and structure preservation."""
    evals: List[CaseEvaluation] = []
    total_canaries = 0
    leaked_total = 0
    leaked_types_set = set()

    for case in suite.cases:
        if case.case_id not in redacted_by_case_id:
            raise CanaryProbeError(f"Missing redacted output for case_id={case.case_id!r}.")
        redacted = redacted_by_case_id[case.case_id]
        leaked_ids: List[str] = []
        for tok in case.canaries:
            total_canaries += 1
            if _token_leaked(tok, redacted):
                leaked_total += 1
                leaked_ids.append(tok.token_id)
                leaked_types_set.add(tok.pii_type)
        struct_ok, struct_score = _score_structure(case, redacted)
        evals.append(
            CaseEvaluation(
                case_id=case.case_id,
                fmt=case.fmt,
                total_canaries=len(case.canaries),
                leaked_canaries=tuple(leaked_ids),
                structure_valid=struct_ok,
                structure_score=struct_score,
            )
        )

    leak_rate = round(leaked_total / max(1, total_canaries), 4)
    recall = round(1.0 - leak_rate, 4)
    avg_struct = round(sum(e.structure_score for e in evals) / max(1, len(evals)), 4)
    passed = leaked_total == 0 and all(e.structure_valid for e in evals)
    return RedactionScorecard(
        seed=suite.seed,
        total_canaries=total_canaries,
        leaked_count=leaked_total,
        leak_rate=leak_rate,
        redaction_recall=recall,
        structure_score=avg_struct,
        passed=passed,
        leaked_types=tuple(sorted(leaked_types_set)),
        case_evaluations=tuple(evals),
    )


def evaluate_redactor(suite: CanarySuite, redactor_fn: Callable[[str], str]) -> RedactionScorecard:
    """Run redactor_fn over every case in suite and return the RedactionScorecard."""
    outputs = {case.case_id: redactor_fn(case.payload_text) for case in suite.cases}
    return score_redaction(suite, outputs)
