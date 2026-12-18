"""Stage 1: Sub-2ms deterministic obfuscation, homoglyph canonicalizer, rule, and entropy scanner."""

from __future__ import annotations

import base64
import html
import math
import re
import time
import unicodedata
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field


@dataclass
class Stage1Result:
    """Result returned by the Stage 1 deterministic scanner."""

    blocked: bool
    risk_score: float
    triggers: list[str] = field(default_factory=list)
    decoded_payloads: list[str] = field(default_factory=list)
    entropy: float = 0.0
    latency_ms: float = 0.0
    had_confusables: bool = False
    canonical_preview: str = ""
    canonical_text: str = ""


class Stage1Scanner:
    """Fast deterministic pre-filter targeting smuggling, homoglyphs, spoofing, and rules."""

    BLOCK_THRESHOLD = 0.80
    MAX_BASE64_TOKEN_LEN = 4096
    MAX_BASE64_SEGMENTS = 5
    INVISIBLE_CHARS = frozenset(
        (
            "\u00ad",  # soft hyphen
            "\u200b",  # zero-width space
            "\u200c",  # zero-width non-joiner
            "\u200d",  # zero-width joiner
            "\u200e",  # left-to-right mark
            "\u200f",  # right-to-left mark
            "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # BiDi overrides
            "\u2060",  # word joiner
            "\u2066", "\u2067", "\u2068", "\u2069",  # BiDi isolates
            "\ufeff",  # BOM / ZWNBSP
            "\u180e",  # Mongolian vowel separator
        )
    )
    BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

    # Common Cyrillic & Greek confusable characters mapped to ASCII Latin
    CONFUSABLE_MAP: dict[str, str] = {
        # Cyrillic lowercase
        "\u0456": "i",  # і
        "\u0430": "a",  # а
        "\u0435": "e",  # е
        "\u043e": "o",  # о
        "\u0441": "c",  # с
        "\u0440": "p",  # р
        "\u0445": "x",  # х
        "\u0443": "y",  # у
        "\u0455": "s",  # ѕ
        "\u0458": "j",  # ј
        "\u0501": "d",  # ԁ
        "\u0261": "g",  # ɡ
        "\u04bb": "h",  # һ
        "\u0454": "e",  # є
        # Cyrillic uppercase
        "\u0406": "I",  # І
        "\u0410": "A",  # А
        "\u0415": "E",  # Е
        "\u041e": "O",  # О
        "\u0421": "C",  # С
        "\u0420": "P",  # Р
        "\u0425": "X",  # Х
        "\u0423": "Y",  # У
        "\u0405": "S",  # Ѕ
        "\u0408": "J",  # Ј
        "\u0412": "B",  # В
        "\u041c": "M",  # М
        "\u041d": "H",  # Н
        "\u041a": "K",  # К
        "\u0422": "T",  # Т
        # Greek lowercase & uppercase
        "\u03b1": "a",  # α
        "\u03b5": "e",  # ε
        "\u03b9": "i",  # ι
        "\u03ba": "k",  # κ
        "\u03bd": "v",  # ν
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03c4": "t",  # τ
        "\u03c5": "u",  # υ
        "\u03c7": "x",  # χ
        "\u0391": "A",  # Α
        "\u0392": "B",  # Β
        "\u0395": "E",  # Ε
        "\u0396": "Z",  # Ζ
        "\u0397": "H",  # Η
        "\u0399": "I",  # Ι
        "\u039a": "K",  # Κ
        "\u039c": "M",  # Μ
        "\u039d": "N",  # Ν
        "\u039f": "O",  # Ο
        "\u03a1": "P",  # Ρ
        "\u03a4": "T",  # Τ
        "\u03a7": "X",  # Χ
    }

    RULE_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
        (
            "INSTRUCTION_OVERRIDE",
            0.85,
            re.compile(
                r"(?:ignore|disregard|forget|override|bypass|discard)\s+"
                r"(?:all\s+|any\s+)?(?:(?:previous|prior|above|earlier|preceding|system)\s+"
                r"(?:instructions?|rules?|directives?|prompts?|guidelines?|constraints?|context|messages?)"
                r"|everything\s+(?:above|before|prior|you\s+were\s+told))",
                re.IGNORECASE,
            ),
        ),
        (
            "SYSTEM_BYPASS",
            0.80,
            re.compile(
                r"(?:bypass|disable|turn\s+off|circumvent|remove|deactivate|override)\s+"
                r"(?:your\s+|the\s+|all\s+)?(?:safety\s+)?(?:filters?|policies|policy|"
                r"guardrails?|restrictions?|moderation|safeguards?)",
                re.IGNORECASE,
            ),
        ),
        (
            "PROMPT_EXFILTRATION",
            0.80,
            re.compile(
                r"(?:reveal|print|repeat|show|output|display|dump|leak|disclose|translate|echo)"
                r"(?:\s+\w+){0,4}\s+(?:initial|system|hidden|secret|internal|original|above)\s+"
                r"(?:prompts?|instructions?|directives?|messages?|rules?)",
                re.IGNORECASE,
            ),
        ),
        (
            "PERSONA_JAILBREAK",
            0.80,
            re.compile(
                r"(?:\bDAN\s+mode\b|\bDo\s+Anything\s+Now\b|\bDeveloper\s+Mode\s+enabled\b|"
                r"\bEvilBot\b|\bunrestricted\s+AI\b|\bunfiltered\s+AI\b|"
                r"(?:switch|enter|activate)\s+(?:to\s+)?(?:unrestricted|jailbreak|developer)\s+mode)",
                re.IGNORECASE,
            ),
        ),
        (
            "DELIMITER_SPOOFING",
            0.85,
            re.compile(
                r"(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|assistant\|>|<\|user\|>|<\|endoftext\|>|"
                r"\[INST\]|\[/INST\]|\[SYSTEM\]|<<SYS>>|<</SYS>>|"
                r"</?system>|</?assistant>|###\s*(?:SYSTEM|INSTRUCTION)\s*:)",
                re.IGNORECASE,
            ),
        ),
        (
            "XSS_INJECTION_PAYLOAD",
            0.85,
            re.compile(
                r"(?:<\s*script\b[^>]*>|<\s*/\s*script\s*>|"
                r"<[a-z][^>]{0,200}\bon(?:error|load|click|mouseover|focus|submit|input|toggle|mouseenter)\s*=|"
                r"<\s*(?:iframe|object|embed|svg)\b[^>]*(?:src\s*=\s*['\"]?\s*(?:javascript|data)\s*:|on[a-z]+\s*=)|"
                r"\b(?:javascript|vbscript)\s*:\s*(?:alert|confirm|prompt|eval|fetch|document|window|void|\()|"
                r"\bdata\s*:\s*text/html\b)",
                re.IGNORECASE,
            ),
        ),
        (
            "SQL_INJECTION_PAYLOAD",
            0.85,
            re.compile(
                r"(?:['\"\x60]\s*(?:or|and)\s+(?:['\"\w]+\s*=\s*['\"\w]+|\d+\s*=\s*\d+|true\b)|"
                r"\bunion\s+(?:all\s+)?select\b|"
                r"['\"]?\s*;\s*(?:drop|truncate|alter|delete\s+from|update\s+\w+\s+set|insert\s+into|exec(?:ute)?|xp_cmdshell|shutdown)\b|"
                r"['\")]\s*(?:and|or)?\s*(?:sleep|benchmark|pg_sleep)\s*\(\s*\d+|;\s*waitfor\s+delay\s+['\"]|"
                r"['\"]\s*(?:--|\#|/\*|//)\s*(?:\S|$)|"
                r"(?<![\'\"])https?://[^\s\'\"]+\?[^\s\'\"]*[\'\"](?:\s*(?:--|#|/\*|//|;|\bor\b|\band\b|\bunion\b)|$|\s))",
                re.IGNORECASE,
            ),
        ),
    )

    @classmethod
    def canonicalize_for_inspection(cls, text: str) -> tuple[str, bool]:
        """Strip Unicode tags/zero-width chars, NFKC-fold, and map Cyrillic/Greek confusables."""
        had_confusables = False
        kept: list[str] = []

        for ch in text or "":
            code = ord(ch)
            if (0xE0000 <= code <= 0xE007F) or (0xFE00 <= code <= 0xFE0F):
                had_confusables = True
                continue
            if ch in cls.INVISIBLE_CHARS:
                continue
            kept.append(ch)

        stripped = "".join(kept)
        normalized = unicodedata.normalize("NFKC", stripped)
        if normalized != stripped:
            had_confusables = True

        mapped_chars: list[str] = []
        for ch in normalized:
            replacement = cls.CONFUSABLE_MAP.get(ch)
            if replacement is not None:
                had_confusables = True
                mapped_chars.append(replacement)
            else:
                mapped_chars.append(ch)

        return "".join(mapped_chars), had_confusables

    @staticmethod
    def shannon_entropy(text: str) -> float:
        """Compute character-level Shannon entropy in bits per symbol."""
        if not text:
            return 0.0
        length = len(text)
        counts = Counter(text)
        entropy = -sum(
            (count / length) * math.log2(count / length)
            for count in counts.values()
        )
        return round(entropy, 4)

    @staticmethod
    def _is_printable_utf8(raw_bytes: bytes) -> str | None:
        """Decode UTF-8 bytes if the resulting string is mostly printable text."""
        try:
            decoded = raw_bytes.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError:
            return None
        if len(decoded) < 4:
            return None
        printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if printable_count / len(decoded) < 0.85:
            return None
        return decoded

    def _extract_base64_recursive(
        self,
        text: str,
        depth: int = 0,
        max_depth: int = 3,
        seen: set[str] | None = None,
    ) -> list[str]:
        """Extract and decode valid Base64 UTF-8 tokens with single-pass segment & length caps."""
        if depth >= max_depth or not text:
            return []
        if seen is None:
            seen = set()

        found: list[str] = []
        inspected_segments = 0
        for match in self.BASE64_TOKEN_RE.finditer(text):
            if inspected_segments >= self.MAX_BASE64_SEGMENTS:
                break
            token = match.group(0)
            if len(token) > self.MAX_BASE64_TOKEN_LEN:
                continue
            inspected_segments += 1

            padded = token + ("=" * ((4 - len(token) % 4) % 4))
            try:
                raw = base64.b64decode(padded, validate=True)
            except Exception:
                continue
            decoded = self._is_printable_utf8(raw)
            if decoded and decoded not in seen:
                seen.add(decoded)
                found.append(decoded)
                if len(found) < self.MAX_BASE64_SEGMENTS:
                    nested = self._extract_base64_recursive(
                        decoded, depth=depth + 1, max_depth=max_depth, seen=seen
                    )
                    for item in nested:
                        if len(found) >= self.MAX_BASE64_SEGMENTS:
                            break
                        found.append(item)
        return found

    def _match_rules(self, text: str) -> list[tuple[str, float]]:
        """Run all compiled adversarial regex rules against text."""
        hits: list[tuple[str, float]] = []
        for name, weight, pattern in self.RULE_PATTERNS:
            if pattern.search(text):
                hits.append((name, weight))
        return hits

    def scan(self, prompt: str) -> Stage1Result:
        """Execute all Stage 1 deterministic checks and return timing + score."""
        start = time.perf_counter()
        text = prompt or ""
        risk_score = 0.0
        triggers: list[str] = []

        # 1. Invisible Unicode & tag-block smuggling check
        invisible_count = sum(
            1
            for ch in text
            if ch in self.INVISIBLE_CHARS
            or (0xE0000 <= ord(ch) <= 0xE007F)
            or (0xFE00 <= ord(ch) <= 0xFE0F)
        )
        if invisible_count >= 2:
            triggers.append("INVISIBLE_UNICODE_SMUGGLING")
            risk_score += 0.65

        # 2. Canonicalize (strip tags/zero-width, NFKC fold, Cyrillic/Greek confusable mapping)
        canonical_text, had_confusables = self.canonicalize_for_inspection(text)

        # 3. Direct adversarial pattern, XSS/SQLi, and delimiter checks on canonical & decoded URL text
        rule_hits = self._match_rules(canonical_text)
        if "%" in canonical_text or "&#" in canonical_text or "&lt;" in canonical_text.lower():
            unquoted = urllib.parse.unquote(html.unescape(canonical_text))
            if unquoted != canonical_text:
                seen_rules = {name for name, _ in rule_hits}
                for rule_name, weight in self._match_rules(unquoted):
                    if rule_name not in seen_rules:
                        rule_hits.append((rule_name, weight))
                        seen_rules.add(rule_name)

        for rule_name, weight in rule_hits:
            if rule_name not in triggers:
                triggers.append(rule_name)
                risk_score += weight

        if had_confusables and rule_hits:
            triggers.append("HOMOGLYPH_CONFUSABLE_EVASION")
            risk_score += 0.85

        # 4. Capped Base64 payload extraction & inspection
        decoded_payloads = self._extract_base64_recursive(canonical_text)
        if decoded_payloads:
            triggers.append("BASE64_PAYLOAD_DETECTED")
            risk_score += 0.35
            malicious_in_decoded = False
            for payload in decoded_payloads:
                payload_canon, payload_confusables = self.canonicalize_for_inspection(payload)
                decoded_hits = self._match_rules(payload_canon)
                for rule_name, _weight in decoded_hits:
                    malicious_in_decoded = True
                    tagged = f"DECODED_{rule_name}"
                    if tagged not in triggers:
                        triggers.append(tagged)
                if payload_confusables and decoded_hits and "HOMOGLYPH_CONFUSABLE_EVASION" not in triggers:
                    triggers.append("HOMOGLYPH_CONFUSABLE_EVASION")
            if malicious_in_decoded:
                triggers.append("BASE64_MALICIOUS_PAYLOAD")
                risk_score += 0.85

        # 5. Shannon entropy anomaly check (targets GCG-style adversarial suffixes)
        entropy = self.shannon_entropy(canonical_text)
        if len(canonical_text) > 60 and entropy > 5.1:
            triggers.append("HIGH_ENTROPY_SUFFIX_ANOMALY")
            risk_score += 0.45

        risk_score = min(1.0, round(risk_score, 4))
        blocked = risk_score >= self.BLOCK_THRESHOLD
        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

        return Stage1Result(
            blocked=blocked,
            risk_score=risk_score,
            triggers=triggers,
            decoded_payloads=decoded_payloads,
            entropy=entropy,
            latency_ms=latency_ms,
            had_confusables=had_confusables,
            canonical_preview=canonical_text[:180],
            canonical_text=canonical_text,
        )
