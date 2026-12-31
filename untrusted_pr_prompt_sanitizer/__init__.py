"""Unicode tag, zero-width, branch metachar, and prompt-injection sanitizer for PR metadata."""
from .core import (
    PromptSanitizerError,
    SanitizationFinding,
    SanitizationReport,
    detect_invisible_unicode,
    sanitize_pr_metadata,
    scan_text_field,
)

__version__ = "0.1.0"
__all__ = [
    "PromptSanitizerError",
    "SanitizationFinding",
    "SanitizationReport",
    "detect_invisible_unicode",
    "sanitize_pr_metadata",
    "scan_text_field",
]
