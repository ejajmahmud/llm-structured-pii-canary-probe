# LLM Structured PII Canary Probe ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="LLM Structured PII Canary Probe Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/llm-structured-pii-canary-probe/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/llm-structured-pii-canary-probe?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/llm-structured-pii-canary-probe/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**LLM Structured PII Canary Probe** is a production-ready developer tool and connector: Generates synthetic canary PII payloads across JSON and markdown and scores redaction pipelines for leak rate and structure.

---

## 🚀 Problem Statement

Privacy redaction middleware often passes simple flat-text tests but either leaks Luhn-valid cards, JWTs, or API keys nested inside JSON/markdown or breaks JSON syntax and markdown formatting during scrubbing.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Seed["Deterministic Seed"] --> Gen["Synthetic Canary Generator (Luhn/JWT/SSN/Key)"]
    Gen --> Suite["Nested JSON & Markdown Probe Suite"]
    Suite --> Pipe["Target Redaction Pipeline"]
    Pipe --> Leak["Exact + Normalized Leak Scanner"]
    Pipe --> Struct["JSON AST & Markdown Layout Scorer"]
    Leak --> Score["PiiRedactionScorecard"]
    Struct --> Score
```

---

## 📊 Performance Benchmarks

| Metric | Ad-Hoc String Tests | Regex Coverage Only | LLM Structured PII Canary Probe | Improvement |
|---|---|---|---|---|
| Luhn-Valid Card Realism | Hardcoded `4111...` | Fake digit strings | Seeded Luhn-checksum cards | **Tests checksum filters** |
| Partial-Mask Leak Check | Exact match only | Missed unformatted digits | Checks stripped digits too | **Catches format bypasses** |
| Structure Preservation | Unchecked | Breaks JSON quotes | Validates JSON key tree & MD | **Zero parser regressions** |

---

## 🛠️ Installation & Quickstart

```bash
pip install llm_structured_pii_canary_probe
```

### Python API

```python
from llm_structured_pii_canary_probe import evaluate_redactor, generate_canary_suite

suite = generate_canary_suite(seed=7)
# Example naive redactor that misses JWTs:
score = evaluate_redactor(suite, lambda text: text.replace("@", "[at]"))
print(score.leak_rate, score.structure_score, score.leaked_types)
```

### CLI Usage

```bash
llm-structured-pii-canary-probe --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
