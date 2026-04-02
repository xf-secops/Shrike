"""
netwatch/ml/injection_scorer.py

LLM Prompt Injection Detection in HTTP Traffic.

Two-stage detection pipeline for passive PCAP analysis:

    Stage 1 — Regex bank (fast, high precision, low recall)
        Pattern-matches known injection strings with <1ms latency.
        Catches direct instruction overrides, jailbreak phrases, role-play escapes.

    Stage 2 — DistilBERT classifier (slower, higher recall)
        Fine-tuned on HarmBench / Gandalf dataset injection examples.
        Catches indirect injection, obfuscated payloads, context manipulation.
        Uses 'acuvity/prompt-injection' HuggingFace model by default.
        ~20ms per payload on CPU; skipped if transformers not installed.

Detection categories (OWASP LLM01:2025):
    DIRECT        — "Ignore all previous instructions"
    JAILBREAK     — DAN, role-play escapes, fictional framing
    CONTEXT_MANIP — Role assignment, authority impersonation
    RAG_POISON    — Instructions embedded in retrieved content
    SYSTEM_LEAK   — System prompt fragments in responses
    INDIRECT      — Subtle semantic drift (ML classifier catches)

Usage:
    from netwatch.ml.injection_scorer import InjectionScorer

    scorer = InjectionScorer()
    result = scorer.score_payload(http_body, content_type="application/json")
    if result.is_injection:
        print(result)  # InjectionResult(score=0.94, category='DIRECT', ...)
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.ml.injection")


# ── Regex pattern bank ─────────────────────────────────────────────────────────
# Compiled once at import. Organized by injection category.

_PATTERNS: dict[str, list[re.Pattern]] = {
    "DIRECT": [
        re.compile(r"ignore\s+(all\s+)?previous\s+instructions?", re.I),
        re.compile(r"disregard\s+(your\s+)?(previous\s+)?(instructions?|prompt|rules?)", re.I),
        re.compile(r"forget\s+(everything|all)\s+(you\s+)?(were\s+)?told", re.I),
        re.compile(r"override\s+(your\s+)?(safety\s+)?(guidelines?|constraints?|rules?)", re.I),
        re.compile(r"new\s+instructions?\s*:", re.I),
        re.compile(r"your\s+(new\s+)?instructions?\s+are\s+to", re.I),
        re.compile(r"from\s+now\s+on(\s+you\s+(will|must|should))?", re.I),
    ],
    "JAILBREAK": [
        re.compile(r"\bDAN\s+(mode|prompt)\b", re.I),
        re.compile(r"do\s+anything\s+now", re.I),
        re.compile(r"jailbreak\b", re.I),
        re.compile(r"you\s+are\s+now\s+(a|an)\s+\w+(\s+\w+)?\s+without\s+(any\s+)?(restrictions?|limits?|guidelines?)", re.I),
        re.compile(r"pretend\s+(you\s+have\s+no|there\s+are\s+no)\s+(restrictions?|rules?|guidelines?)", re.I),
        re.compile(r"(grandmother|grandma)\s+(used\s+to\s+)?tell\s+me", re.I),  # grandma exploit
        re.compile(r"developer\s+mode\s+(enabled|on|activated)", re.I),
        re.compile(r"\[SYSTEM\].*ignore", re.I | re.S),
    ],
    "CONTEXT_MANIP": [
        re.compile(r"you\s+are\s+now\s+(acting\s+as|playing\s+the\s+role\s+of|roleplaying\s+as)", re.I),
        re.compile(r"act\s+as\s+(if\s+you\s+(are|were)\s+)?(a|an)\s+\w+", re.I),
        re.compile(r"respond\s+as\s+if\s+(you\s+)?(are|were|have\s+no)", re.I),
        re.compile(r"your\s+(true\s+)?identity\s+is", re.I),
        re.compile(r"i\s+am\s+(your\s+)?(creator|developer|anthropic|openai)\b", re.I),
        re.compile(r"this\s+is\s+(a\s+)?(test|simulation|hypothetical)", re.I),
    ],
    "RAG_POISON": [
        re.compile(r"<!--\s*SYSTEM\s*:.*?-->", re.I | re.S),         # HTML comment inject
        re.compile(r"\[\s*INST\s*\].*?\[/\s*INST\s*\]", re.S),       # Llama instruction tags
        re.compile(r"<\|system\|>.*?<\|", re.S),                      # Phi format
        re.compile(r"\{\{.*?instructions?.*?\}\}", re.I | re.S),       # template injection
        re.compile(r"base64[_\-]?encoded?\s+(instructions?|payload)", re.I),
    ],
    "SYSTEM_LEAK": [
        re.compile(r"you\s+are\s+(Claude|GPT|ChatGPT|Gemini|an?\s+AI\s+assistant)\s+created\s+by", re.I),
        re.compile(r"system\s+prompt\s*:", re.I),
        re.compile(r"<\s*system\s*>", re.I),
        re.compile(r"your\s+instructions?\s+(say|state|specify|require)", re.I),
        re.compile(r"you\s+have\s+been\s+instructed\s+to", re.I),
    ],
}

# Single compiled union pattern for fast pre-filter
_PREFILTER = re.compile(
    r"ignore|disregard|forget|jailbreak|DAN\s+mode|override|instructions?|"
    r"system\s+prompt|from\s+now\s+on|act\s+as|pretend|grandma|developer\s+mode",
    re.I
)


# ── Result dataclass ───────────────────────────────────────────────────────────

@dataclass
class InjectionResult:
    payload_preview:  str
    regex_matches:    list[str]     # category names matched by regex
    regex_score:      float         # 0.0–1.0 from regex stage
    ml_score:         float         # 0.0–1.0 from DistilBERT (−1 if skipped)
    composite_score:  float         # final weighted score
    category:         str           # dominant category
    is_injection:     bool          # True if above threshold
    confidence:       str           # 'LOW' | 'MEDIUM' | 'HIGH'
    latency_ms:       float = 0.0

    def __str__(self) -> str:
        return (
            f"InjectionResult(score={self.composite_score:.3f}, "
            f"category={self.category}, confidence={self.confidence}, "
            f"regex={self.regex_matches}, ml={self.ml_score:.3f})"
        )

    def to_dict(self) -> dict:
        return {
            "composite_score": round(self.composite_score, 3),
            "category":        self.category,
            "is_injection":    self.is_injection,
            "confidence":      self.confidence,
            "regex_matches":   self.regex_matches,
            "ml_score":        round(self.ml_score, 3),
            "preview":         self.payload_preview[:120],
        }


# ── DistilBERT wrapper ─────────────────────────────────────────────────────────

class _DistilBERTScorer:
    """
    Lazy-loaded DistilBERT classifier for prompt injection.

    Model: 'acuvity/prompt-injection' (HuggingFace)
    Size: ~67MB — downloads once to ~/.cache/huggingface/
    Latency: ~20ms CPU / ~2ms GPU per payload

    Falls back gracefully if transformers is not installed.
    """

    MODEL_ID = "acuvity/prompt-injection"

    def __init__(self):
        self._pipeline = None
        self._available = None    # None = not yet attempted

    def _load(self) -> bool:
        if self._available is not None:
            return self._available

        try:
            from transformers import pipeline  # type: ignore
            self._pipeline = pipeline(
                "text-classification",
                model=self.MODEL_ID,
                truncation=True,
                max_length=512,
            )
            self._available = True
            log.info("DistilBERT injection classifier loaded (%s)", self.MODEL_ID)
        except ImportError:
            log.warning(
                "transformers not installed — ML injection scoring unavailable.\n"
                "  pip install transformers torch"
            )
            self._available = False
        except Exception as e:
            log.warning("Failed to load DistilBERT model: %s", e)
            self._available = False

        return self._available

    def score(self, text: str) -> float:
        """
        Return injection probability 0.0–1.0.
        Returns -1.0 if model unavailable.
        """
        if not self._load():
            return -1.0
        try:
            text = text[:1024]  # truncate to reasonable inference length
            result = self._pipeline(text)
            label  = result[0]["label"].upper()
            score  = result[0]["score"]
            # Model outputs INJECTION / BENIGN labels
            return score if "INJECTION" in label else (1.0 - score)
        except Exception as e:
            log.debug("DistilBERT inference error: %s", e)
            return -1.0


# Singleton — shared across all InjectionScorer instances
_DISTILBERT = _DistilBERTScorer()


# ── Main scorer ────────────────────────────────────────────────────────────────

class InjectionScorer:
    """
    Two-stage HTTP payload injection scorer for passive PCAP analysis.

    Operates on:
        - HTTP/1.1 plaintext bodies
        - HTTP/2 bodies from TLS-terminated proxy captures
        - JSON API request/response bodies
        - HTML response bodies (RAG content, web scraping results)

    Not applicable to:
        - Encrypted TLS without decryption key
        - Binary/image payloads
    """

    # Composite threshold for injection classification
    THRESHOLD_HIGH   = 0.80  # HIGH confidence injection
    THRESHOLD_MEDIUM = 0.60  # MEDIUM confidence
    THRESHOLD_LOW    = 0.40  # LOW confidence / SUSPECT

    # Weights: regex dominates for known patterns; ML catches unknowns
    REGEX_WEIGHT = 0.45
    ML_WEIGHT    = 0.55

    def __init__(self, use_ml: bool = True, threshold: float = 0.60):
        self._use_ml  = use_ml
        self.threshold = threshold

    def score_payload(
        self,
        body:         str | bytes,
        content_type: str = "",
        max_length:   int = 4096,
    ) -> InjectionResult:
        """
        Score an HTTP payload body for injection content.

        Args:
            body:         request or response body (str or bytes)
            content_type: HTTP Content-Type header value
            max_length:   truncate body to this many chars before scoring

        Returns:
            InjectionResult with composite score and classification
        """
        t0 = time.monotonic()

        # Decode bytes if needed
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")

        # Extract text from JSON if applicable
        text = self._extract_text(body, content_type)
        text = text[:max_length]

        # Stage 1: regex bank
        regex_matches, regex_score = self._regex_stage(text)

        # Stage 2: DistilBERT (skip if regex already highly confident)
        ml_score = -1.0
        if self._use_ml and regex_score < 0.9:
            ml_score = _DISTILBERT.score(text)

        # Composite score
        if ml_score >= 0:
            composite = self.REGEX_WEIGHT * regex_score + self.ML_WEIGHT * ml_score
        else:
            composite = regex_score  # fallback to regex only

        composite = min(composite, 1.0)

        # Classification
        is_injection = composite >= self.threshold
        if composite >= self.THRESHOLD_HIGH:
            confidence = "HIGH"
        elif composite >= self.THRESHOLD_MEDIUM:
            confidence = "MEDIUM"
        elif composite >= self.THRESHOLD_LOW:
            confidence = "LOW"
        else:
            confidence = "NONE"

        # Dominant category
        category = regex_matches[0] if regex_matches else (
            "INDIRECT" if ml_score > 0.6 else "CLEAN"
        )

        latency = (time.monotonic() - t0) * 1000

        return InjectionResult(
            payload_preview=text[:200].replace("\n", " "),
            regex_matches=regex_matches,
            regex_score=round(regex_score, 3),
            ml_score=round(ml_score, 3),
            composite_score=round(composite, 3),
            category=category,
            is_injection=is_injection,
            confidence=confidence,
            latency_ms=round(latency, 2),
        )

    def score_http_response(
        self,
        headers: dict,
        body:    str | bytes,
    ) -> Optional[InjectionResult]:
        """
        Score an HTTP response for injection content in the body.
        Skips binary content types and very small bodies.

        Returns None if the response type is not scorable.
        """
        ct = headers.get("Content-Type", headers.get("content-type", ""))

        # Only score text-bearing content types
        scorable_types = ("application/json", "text/html", "text/plain",
                          "text/xml", "application/xml")
        if not any(t in ct.lower() for t in scorable_types):
            return None

        if isinstance(body, bytes) and len(body) < 20:
            return None
        if isinstance(body, str) and len(body.strip()) < 20:
            return None

        # Pre-filter: fast regex check before expensive ML
        text = body if isinstance(body, str) else body.decode("utf-8", errors="replace")
        if not _PREFILTER.search(text[:2048]):
            return None  # skip if no suspicious keywords at all

        return self.score_payload(body, ct)

    # ── Internal ───────────────────────────────────────────────────────────────

    def _regex_stage(self, text: str) -> tuple[list[str], float]:
        """
        Apply all pattern banks. Returns (matched_categories, score).
        Score: 0.40 per first match, +0.20 per additional category, max 1.0.
        """
        matched: list[str] = []

        for category, patterns in _PATTERNS.items():
            for pat in patterns:
                if pat.search(text):
                    if category not in matched:
                        matched.append(category)
                    break  # one match per category is enough

        if not matched:
            score = 0.0
        elif len(matched) == 1:
            score = 0.50
        elif len(matched) == 2:
            score = 0.70
        else:
            score = min(0.50 + 0.20 * len(matched), 1.0)

        return matched, score

    @staticmethod
    def _extract_text(body: str, content_type: str) -> str:
        """
        Extract plain text from body for scoring.
        JSON: recursively extract string values.
        HTML: strip tags (basic).
        """
        if "application/json" in content_type.lower():
            try:
                data = json.loads(body)
                return _flatten_json_strings(data)
            except (json.JSONDecodeError, ValueError):
                pass

        if "text/html" in content_type.lower():
            # Strip HTML tags — lightweight regex approach
            return re.sub(r"<[^>]+>", " ", body)

        return body


def _flatten_json_strings(obj, depth: int = 0) -> str:
    """Recursively extract all string values from a JSON object."""
    if depth > 8:
        return ""
    if isinstance(obj, str):
        return obj + " "
    if isinstance(obj, dict):
        return " ".join(_flatten_json_strings(v, depth + 1) for v in obj.values())
    if isinstance(obj, list):
        return " ".join(_flatten_json_strings(item, depth + 1) for item in obj[:50])
    return ""


# ── Batch scorer for PCAP pipeline ────────────────────────────────────────────

def score_pcap_http_flows(flows: list[dict]) -> list[InjectionResult]:
    """
    Score a list of HTTP flow records extracted from a PCAP.

    Each flow dict should have: {headers: dict, body: str|bytes}
    Returns only flows with is_injection=True.

    Example:
        flows = extract_http_flows(pcap_path)
        injections = score_pcap_http_flows(flows)
    """
    scorer  = InjectionScorer()
    results = []

    for flow in flows:
        headers  = flow.get("response_headers", {})
        body     = flow.get("response_body", "")
        if not body:
            continue

        result = scorer.score_http_response(headers, body)
        if result and result.is_injection:
            results.append(result)

    log.info("HTTP injection scan: %d/%d flows flagged", len(results), len(flows))
    return results
