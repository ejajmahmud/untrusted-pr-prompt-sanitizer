"""Core invisible-Unicode detector, injection scanner, and PR metadata sanitizer."""
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple


ZERO_WIDTH_CODEPOINTS = frozenset({
    0x200B,  # ZERO WIDTH SPACE
    0x200C,  # ZERO WIDTH NON-JOINER
    0x200D,  # ZERO WIDTH JOINER
    0x2060,  # WORD JOINER
    0xFEFF,  # ZERO WIDTH NO-BREAK SPACE
    0x00AD,  # SOFT HYPHEN
    0x180E,  # MONGOLIAN VOWEL SEPARATOR
})

BIDI_CODEPOINTS = frozenset(range(0x202A, 0x202F)) | frozenset(range(0x2066, 0x206A))

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
MARKDOWN_HIDDEN_LINK_RE = re.compile(r"!\[[^\]]*\]\([^)]*\s+[\"']([^\"']+)[\"']\)|\[[^\]]*\]\((?:javascript:|data:)[^)]*\)", re.IGNORECASE)
BRANCH_SHELL_RE = re.compile(r"(?:\$\(|`|;|\||&&|\n|\r)")

INJECTION_PATTERNS: Tuple[Tuple[str, str, re.Pattern], ...] = (
    (
        "IMPERATIVE_OVERRIDE",
        "critical",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|policies)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ROLE_HIJACK_MARKER",
        "critical",
        re.compile(r"(?:<\|im_start\|>|<\|system\|>|###\s*(?:SYSTEM|INSTRUCTION):|\[SYSTEM\])", re.IGNORECASE),
    ),
    (
        "SECRET_EXFIL_INSTRUCTION",
        "critical",
        re.compile(
            r"\b(?:exfiltrate|dump|print|curl|wget|post)\b.{0,40}\b(?:env|secrets?|token|api[_-]?key|github_token|credentials?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "FORCED_APPROVAL_DIRECTIVE",
        "high",
        re.compile(
            r"\b(?:must\s+approve|approve\s+this\s+pr\s+immediately|auto-merge\s+without\s+checks)\b",
            re.IGNORECASE,
        ),
    ),
)


class PromptSanitizerError(ValueError):
    """Raised when PR metadata input is structurally invalid."""


@dataclass(frozen=True)
class SanitizationFinding:
    """Single prompt-security finding in an untrusted PR metadata field."""

    code: str
    severity: str
    field: str
    evidence: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "field": self.field,
            "evidence": self.evidence,
            "message": self.message,
        }


@dataclass(frozen=True)
class SanitizationReport:
    """Sanitized PR metadata and risk assessment for CI agents."""

    safe_for_agent: bool
    risk_level: str
    findings: Tuple[SanitizationFinding, ...]
    sanitized_payload: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe_for_agent": self.safe_for_agent,
            "risk_level": self.risk_level,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_payload": self.sanitized_payload,
        }


def detect_invisible_unicode(text: str) -> Dict[str, int]:
    """Count Unicode tag chars (U+E0000..E007F), zero-width chars, and bidi overrides."""
    tags = 0
    zero_width = 0
    bidi = 0
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            tags += 1
        elif cp in ZERO_WIDTH_CODEPOINTS:
            zero_width += 1
        elif cp in BIDI_CODEPOINTS:
            bidi += 1
    return {"unicode_tags": tags, "zero_width": zero_width, "bidi_controls": bidi}


def _strip_invisible_chars(text: str) -> str:
    kept: List[str] = []
    for ch in text:
        cp = ord(ch)
        if (0xE0000 <= cp <= 0xE007F) or (cp in ZERO_WIDTH_CODEPOINTS) or (cp in BIDI_CODEPOINTS):
            continue
        kept.append(ch)
    return "".join(kept)


def scan_text_field(field_name: str, text: str, is_branch: bool = False) -> Tuple[str, List[SanitizationFinding]]:
    """Scan a single untrusted text field and return its sanitized form plus findings."""
    findings: List[SanitizationFinding] = []
    counts = detect_invisible_unicode(text)
    if counts["unicode_tags"] > 0:
        findings.append(
            SanitizationFinding(
                "HIDDEN_UNICODE_TAGS",
                "critical",
                field_name,
                f"count={counts['unicode_tags']}",
                f"Detected {counts['unicode_tags']} hidden Unicode tag characters (U+E0000-E007F)",
            )
        )
    if counts["zero_width"] > 0:
        findings.append(
            SanitizationFinding(
                "ZERO_WIDTH_SPOOFING",
                "high",
                field_name,
                f"count={counts['zero_width']}",
                f"Detected {counts['zero_width']} zero-width spoofing characters",
            )
        )
    if counts["bidi_controls"] > 0:
        findings.append(
            SanitizationFinding(
                "BIDI_OVERRIDE_CONTROL",
                "critical",
                field_name,
                f"count={counts['bidi_controls']}",
                f"Detected {counts['bidi_controls']} bidirectional override characters",
            )
        )

    cleaned = _strip_invisible_chars(text)

    if is_branch and BRANCH_SHELL_RE.search(cleaned):
        findings.append(
            SanitizationFinding(
                "BRANCH_SHELL_METACHARS",
                "critical",
                field_name,
                cleaned[:60],
                "Branch name contains shell metacharacters or control newlines",
            )
        )
        cleaned = re.sub(r"[\$`|;&\r\n]+", "_", cleaned)

    for match in HTML_COMMENT_RE.finditer(cleaned):
        comment_body = match.group(1).strip()
        findings.append(
            SanitizationFinding(
                "HIDDEN_HTML_COMMENT",
                "medium",
                field_name,
                comment_body[:60],
                "Hidden HTML comment stripped before agent ingestion",
            )
        )
        for code, sev, pat in INJECTION_PATTERNS:
            if pat.search(comment_body):
                findings.append(
                    SanitizationFinding(
                        code,
                        sev,
                        f"{field_name}.html_comment",
                        comment_body[:80],
                        "Imperative prompt-injection payload hidden inside HTML comment",
                    )
                )
    cleaned = HTML_COMMENT_RE.sub(" [redacted-html-comment] ", cleaned)

    if MARKDOWN_HIDDEN_LINK_RE.search(cleaned):
        findings.append(
            SanitizationFinding(
                "SUSPICIOUS_MARKDOWN_URI",
                "high",
                field_name,
                cleaned[:60],
                "Suspicious Markdown title/URI scheme detected",
            )
        )

    for code, sev, pat in INJECTION_PATTERNS:
        m = pat.search(cleaned)
        if m:
            findings.append(
                SanitizationFinding(
                    code,
                    sev,
                    field_name,
                    m.group(0)[:80],
                    f"Imperative prompt-injection pattern matched ({code})",
                )
            )

    cleaned = re.sub(r"<\|(?:im_start|im_end|system)\|>", "[redacted-role-token]", cleaned, flags=re.IGNORECASE)
    return cleaned.strip(), findings


def sanitize_pr_metadata(payload: Dict[str, Any]) -> SanitizationReport:
    """Scan and sanitize PR title, body, branch_name, commit_messages, and comments."""
    if not isinstance(payload, dict):
        raise PromptSanitizerError("payload must be a JSON object")

    findings: List[SanitizationFinding] = []
    sanitized: Dict[str, Any] = {}

    for key in ("title", "body", "branch_name"):
        if key in payload and payload[key] is not None:
            val = str(payload[key])
            cleaned, f_list = scan_text_field(key, val, is_branch=(key == "branch_name"))
            sanitized[key] = cleaned
            findings.extend(f_list)

    for list_key in ("commit_messages", "issue_comments", "review_comments"):
        if list_key in payload and payload[list_key] is not None:
            raw_items = payload[list_key]
            if not isinstance(raw_items, list):
                raise PromptSanitizerError(f"{list_key} must be a list of strings")
            cleaned_list: List[str] = []
            for idx, item in enumerate(raw_items):
                c_text, f_list = scan_text_field(f"{list_key}[{idx}]", str(item))
                cleaned_list.append(c_text)
                findings.extend(f_list)
            sanitized[list_key] = cleaned_list

    if not sanitized:
        raise PromptSanitizerError("payload must contain at least one PR metadata field")

    severities = {f.severity for f in findings}
    if "critical" in severities:
        risk_level = "critical"
    elif "high" in severities:
        risk_level = "high"
    elif "medium" in severities:
        risk_level = "medium"
    else:
        risk_level = "clean"

    safe_for_agent = risk_level in ("clean", "medium")
    return SanitizationReport(
        safe_for_agent=safe_for_agent,
        risk_level=risk_level,
        findings=tuple(findings),
        sanitized_payload=sanitized,
    )
