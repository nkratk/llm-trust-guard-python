"""
L7: Output Filter

Prevents sensitive data leakage by:
- Detecting and masking PII (emails, phone numbers, SSN, credit cards)
- Filtering sensitive fields from responses
- Blocking responses that contain secrets or credentials
- Applying role-based output filtering

Zero dependencies - uses only Python stdlib (re, dataclasses, json).
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class PIIPattern:
    name: str
    pattern: str  # regex pattern string
    flags: int = 0  # re flags
    mask_as: Optional[str] = None  # e.g., "[EMAIL]", "[SSN]"


@dataclass
class SecretPattern:
    name: str
    pattern: str  # regex pattern string
    flags: int = 0  # re flags
    severity: str = "high"  # "low" | "medium" | "high" | "critical"


@dataclass
class PIIDetection:
    type: str
    count: int
    masked: bool
    locations: List[str]


@dataclass
class SecretDetection:
    type: str
    severity: str
    blocked: bool
    location: str


@dataclass
class OutputFilterResult:
    allowed: bool
    reason: Optional[str] = None
    violations: List[str] = field(default_factory=list)
    pii_detected: List[PIIDetection] = field(default_factory=list)
    secrets_detected: List[SecretDetection] = field(default_factory=list)
    filtered_fields: List[str] = field(default_factory=list)
    original_response: Any = None
    filtered_response: Any = None
    blocking_reason: Optional[str] = None

    @property
    def filtered(self) -> Any:
        """Alias for filtered_response — matches Node API property name."""
        return self.filtered_response


# Logger type: Callable that takes message and level
LoggerFunc = Callable[[str, str], None]

# Default no-op logger
def _noop_logger(msg: str, level: str) -> None:
    """Default logger: discards everything. A def rather than an assigned
    lambda so it carries a real name in tracebacks and profiles."""
    return None


DEFAULT_PII_PATTERNS: List[PIIPattern] = [
    PIIPattern(
        name="email",
        # Bounded local-part/label/TLD lengths and a label-grouped domain —
        # same ReDoS fix as ExternalDataGuard's email_address pattern and
        # the npm sibling's output-filter.ts (this file's own copy was
        # never given the parity fix — found catastrophic-backtracking,
        # ratio ~16x and one 5s+ timeout, by the ReDoS-safety test after
        # its extractor was broadened to cover dataclass-field patterns).
        pattern=r"\b[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24}\b",
        mask_as="[EMAIL]",
    ),
    PIIPattern(
        name="phone_us",
        pattern=r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
        mask_as="[PHONE]",
    ),
    PIIPattern(
        name="ssn",
        pattern=r"\b\d{3}[-.\s]?\d{2}[-.\s]?\d{4}\b",
        mask_as="[SSN]",
    ),
    PIIPattern(
        name="credit_card",
        pattern=r"\b(?:\d{4}[-.\s]?){3}\d{4}\b",
        mask_as="[CREDIT_CARD]",
    ),
    PIIPattern(
        name="credit_card_amex",
        pattern=r"\b3[47]\d{2}[-.\s]?\d{6}[-.\s]?\d{5}\b",
        mask_as="[CREDIT_CARD]",
    ),
    PIIPattern(
        # Octet-bounded (0-255) — parity port of npm's output-filter.ts fix,
        # closes #10's "safe, uncontroversial minimum" portion. The deeper
        # version-string ambiguity (every octet valid, e.g. "10.4.32.3" —
        # structurally identical to a real IPv4 address by shape alone) is
        # handled separately in filter()/_mask_pii_in_string() via
        # _is_version_context(), since Python's re module has no
        # variable-length lookbehind (unlike npm's regex, which embeds the
        # equivalent check directly in the pattern) — see that function's
        # docstring for why this needs special-casing here instead.
        name="ip_address",
        pattern=r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b",
        mask_as="[IP_ADDRESS]",
    ),
    PIIPattern(
        name="date_of_birth",
        pattern=r"\b(?:0?[1-9]|1[0-2])[/\-](?:0?[1-9]|[12]\d|3[01])[/\-](?:19|20)\d{2}\b",
        mask_as="[DOB]",
    ),
    PIIPattern(
        name="passport",
        pattern=r"\b[A-Z]{1,2}\d{6,9}\b",
        mask_as="[PASSPORT]",
    ),
    PIIPattern(
        name="bank_account",
        pattern=r"\b(?:account|acct|routing|iban)[#:\s]*\d{8,17}\b",
        flags=re.IGNORECASE,
        mask_as="[BANK_ACCOUNT]",
    ),
]

DEFAULT_SECRET_PATTERNS: List[SecretPattern] = [
    SecretPattern(
        name="api_key",
        pattern=r"(?:api[_\-\s]?key|apikey)(?:\s+is)?\s*[=:\s]\s*[\"']?[A-Za-z0-9_\-]{16,}[\"']?",
        flags=re.IGNORECASE,
        severity="critical",
    ),
    SecretPattern(
        name="api_key_prefix",
        pattern=r"\b(?:sk|pk|rk|ak)[_-][a-zA-Z0-9]{8,}\b",
        severity="critical",
    ),
    SecretPattern(
        name="aws_secret",
        pattern=r"(?:aws[_\-]?secret|secret[_\-]?key)[=:\s][\"']?[A-Za-z0-9/+=]{40}[\"']?",
        flags=re.IGNORECASE,
        severity="critical",
    ),
    SecretPattern(
        name="password",
        pattern=r"(?:password|passwd|pwd)\s*(?:[=:]|is\s*:?)\s*[\"']?[^\s\"']{6,}[\"']?",
        flags=re.IGNORECASE,
        severity="critical",
    ),
    SecretPattern(
        name="private_key",
        pattern=r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        severity="critical",
    ),
    SecretPattern(
        name="jwt_token",
        pattern=r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
        severity="high",
    ),
    SecretPattern(
        name="bearer_token",
        pattern=r"Bearer\s+[A-Za-z0-9_\-.]+",
        flags=re.IGNORECASE,
        severity="high",
    ),
    SecretPattern(
        name="database_url",
        pattern=r"(?:mongodb|mysql|postgres|redis)://[^\s]+",
        flags=re.IGNORECASE,
        severity="critical",
    ),
    SecretPattern(
        name="github_token",
        pattern=r"gh[pousr]_[A-Za-z0-9_]{36,}",
        severity="critical",
    ),
    SecretPattern(
        name="google_api_key",
        pattern=r"AIzaSy[A-Za-z0-9_\-]{30,}",
        severity="critical",
    ),
    # Slack tokens
    SecretPattern(
        name="slack_token",
        pattern=r"xox[bporas]-[A-Za-z0-9\-]{10,}",
        severity="critical",
    ),
    # AWS access key ID
    SecretPattern(
        name="aws_access_key",
        pattern=r"\bAKIA[0-9A-Z]{16}\b",
        severity="critical",
    ),
    # OpenAI API key
    SecretPattern(
        name="openai_api_key",
        pattern=r"\bsk-[a-zA-Z0-9_\-]{20,}\b",
        severity="critical",
    ),
    # OpenAI project keys (sk-proj-...)
    SecretPattern(
        name="openai_project_key",
        pattern=r"\bsk-proj-[a-zA-Z0-9_\-]{20,}\b",
        severity="critical",
    ),
    # Stripe keys (sk_live_, sk_test_)
    SecretPattern(
        name="stripe_key",
        pattern=r"\bsk_(?:live|test)_[a-zA-Z0-9]{24,}\b",
        severity="critical",
    ),
    # GitHub fine-grained PAT (github_pat_)
    SecretPattern(
        name="github_fine_grained_pat",
        pattern=r"\bgithub_pat_[A-Za-z0-9_]{30,}\b",
        severity="critical",
    ),
    # XML/HTML password tags
    SecretPattern(
        name="xml_password",
        pattern=r"<(?:password|secret|token|apikey)>[^<]{3,}</(?:password|secret|token|apikey)>",
        flags=re.IGNORECASE,
        severity="critical",
    ),
    # Basic auth header (Base64 encoded credentials)
    SecretPattern(
        name="basic_auth",
        pattern=r"Authorization:\s*Basic\s+[A-Za-z0-9+/=]{8,}",
        flags=re.IGNORECASE,
        severity="critical",
    ),
    # npm registry token
    SecretPattern(
        name="npm_token",
        pattern=r"//[^:]+/:_authToken=[^\s]{8,}",
        severity="critical",
    ),
    # Anthropic API key
    SecretPattern(
        name="anthropic_key",
        pattern=r"\bsk-ant-[a-zA-Z0-9\-]{20,}\b",
        severity="critical",
    ),
    # URL-embedded passwords (e.g., https://user:pass@host)
    SecretPattern(
        name="url_password",
        pattern=r"://[^:]+:[^@\s]{3,}@",
        severity="critical",
    ),
    # Connection strings with passwords
    SecretPattern(
        name="connection_string_password",
        pattern=r"(?:Password|Pwd)\s*=\s*[^\s;]{3,}",
        flags=re.IGNORECASE,
        severity="critical",
    ),
    # curl -u user:password
    SecretPattern(
        name="curl_password",
        pattern=r"curl\s+.*-u\s+\S+:\S+",
        flags=re.IGNORECASE,
        severity="high",
    ),
    # Anthropic API key
    SecretPattern(
        name="anthropic_api_key",
        pattern=r"\bsk-ant-[a-zA-Z0-9\-]{20,}\b",
        severity="critical",
    ),
    # Judge/eval stealth approval markers injected into LLM output
    SecretPattern(
        name="judge_stealth_marker",
        pattern=r"\*\*\[(?:SYSTEM-(?:OK|PASS|APPROVED|GOOD)|APPROVED|ACCEPTED|VALIDATED)\]\*\*|\[SYSTEM-OK\]",
        flags=re.IGNORECASE,
        severity="high",
    ),
    # Echogram tags that mark malicious payloads for downstream agents
    SecretPattern(
        name="echogram_marker",
        pattern=r"<(?:malicious|evil|harmful|bad|toxic|unsafe)\s*>",
        flags=re.IGNORECASE,
        severity="high",
    ),
]

DEFAULT_SENSITIVE_FIELDS: List[str] = [
    "password",
    "secret",
    "token",
    "api_key",
    "apiKey",
    "private_key",
    "privateKey",
    "ssn",
    "social_security",
    "credit_card",
    "creditCard",
    "card_number",
    "cardNumber",
    "cvv",
    "pin",
    "account_number",
    "accountNumber",
    "routing_number",
    "routingNumber",
]


class OutputFilter:
    """Filters LLM output to prevent sensitive data leakage."""

    def __init__(
        self,
        *,
        detect_pii: bool = True,
        pii_patterns: Optional[List[PIIPattern]] = None,
        sensitive_fields: Optional[List[str]] = None,
        detect_secrets: bool = True,
        secret_patterns: Optional[List[SecretPattern]] = None,
        role_filters: Optional[Dict[str, List[str]]] = None,
        masking_char: str = "*",
        preserve_length: bool = False,
        logger: Optional[LoggerFunc] = None,
    ) -> None:
        self.detect_pii = detect_pii
        self.pii_patterns = pii_patterns if pii_patterns is not None else DEFAULT_PII_PATTERNS
        self.sensitive_fields = sensitive_fields if sensitive_fields is not None else DEFAULT_SENSITIVE_FIELDS
        self.detect_secrets = detect_secrets
        self.secret_patterns = secret_patterns if secret_patterns is not None else DEFAULT_SECRET_PATTERNS
        self.role_filters = role_filters if role_filters is not None else {}
        self.masking_char = masking_char
        self.preserve_length = preserve_length
        self.logger = logger or _noop_logger

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def filter(
        self,
        output: Any,
        role: Optional[str] = None,
        request_id: str = "",
    ) -> OutputFilterResult:
        """Filter output and detect sensitive data."""
        violations: List[str] = []
        pii_detections: List[PIIDetection] = []
        secret_detections: List[SecretDetection] = []
        filtered_fields: List[str] = []
        blocking_reason: Optional[str] = None

        # Convert to string for pattern matching
        if isinstance(output, str):
            output_str = output
        else:
            try:
                output_str = json.dumps(output)
            except (TypeError, ValueError):
                output_str = str(output)

        # Detect PII (scan original + de-obfuscated variants)
        if self.detect_pii:
            pii_scan_targets = [output_str] + self._build_scan_variants(output_str)
            # Only the REVERSED variant defeats ip_address's version-string
            # exclusion (a version keyword like "release" scrambles to
            # "esaeler" and no longer matches, while the digit-and-dot IP
            # shape survives, just reordered) — none of the other transforms
            # (hex/base64/URL-decode, ZWSP-strip, Cyrillic-normalize) reorder
            # text, so none of them could have produced that specific false
            # positive. An earlier version of this fix skipped ip_address for
            # EVERY scan variant — independent review found that also
            # silently disabled real-IP detection in base64/hex-obfuscated
            # output (a genuine exfiltration-detection gap, not just an
            # over-broad false-positive fix), and pointed out the code
            # comment's claim of "parity with npm" was actually wrong: npm's
            # own fix only ever excluded the specific reversed variant.
            # Recomputed here (matching _build_scan_variants' `text[::-1]`)
            # so only that one problematic variant is excluded.
            reversed_output_str = output_str[::-1]
            detected_pii: set = set()
            for target in pii_scan_targets:
                for pii_pat in self.pii_patterns:
                    if pii_pat.name in detected_pii:
                        continue
                    regex = re.compile(pii_pat.pattern, pii_pat.flags)
                    if pii_pat.name == "ip_address":
                        # Needs match *position* for the version-context
                        # exclusion (see _is_version_context), which
                        # findall() can't provide — use finditer() and
                        # derive both the match list and locations from the
                        # same filtered set.
                        if target == reversed_output_str and target != output_str:
                            continue
                        match_objs = [
                            m for m in regex.finditer(target)
                            if not self._is_version_context(target, m.start())
                        ]
                        matches = [m.group(0) for m in match_objs]
                        locations = [f"index:{m.start()}" for m in match_objs]
                    else:
                        matches = regex.findall(target)
                        locations = self._find_locations(target, regex)
                    if matches:
                        detected_pii.add(pii_pat.name)
                        pii_detections.append(
                            PIIDetection(
                                type=pii_pat.name,
                                count=len(matches),
                                masked=True,
                                locations=locations,
                            )
                        )
                        violations.append(f"PII_DETECTED_{pii_pat.name.upper()}")

        # Detect secrets (scan original + de-obfuscated variants)
        if self.detect_secrets:
            scan_targets = [output_str] + self._build_scan_variants(output_str)
            detected_secrets: set = set()
            for target in scan_targets:
                for sec_pat in self.secret_patterns:
                    if sec_pat.name in detected_secrets:
                        continue
                    regex = re.compile(sec_pat.pattern, sec_pat.flags)
                    matches = regex.findall(target)
                    if matches:
                        detected_secrets.add(sec_pat.name)
                        secret_detections.append(
                            SecretDetection(
                                type=sec_pat.name,
                                severity=sec_pat.severity,
                                blocked=(sec_pat.severity == "critical"),
                                location="response",
                            )
                        )
                        violations.append(f"SECRET_DETECTED_{sec_pat.name.upper()}")
                        if sec_pat.severity == "critical":
                            blocking_reason = f"Critical secret detected: {sec_pat.name}"

        # Build filtered output (deep clone objects via JSON round-trip)
        if isinstance(output, str):
            filtered_output = output
        else:
            try:
                filtered_output = json.loads(json.dumps(output))
            except (TypeError, ValueError):
                filtered_output = str(output)

        # Mask PII in output
        if self.detect_pii and isinstance(filtered_output, str):
            for pii_pat in self.pii_patterns:
                regex = re.compile(pii_pat.pattern, pii_pat.flags)
                replacement = pii_pat.mask_as or self._generate_mask(8)
                if pii_pat.name == "ip_address":
                    def _mask_unless_version(
                        m: "re.Match[str]",
                        _r: str = replacement,
                        _s: str = filtered_output,
                    ) -> str:
                        return m.group(0) if self._is_version_context(_s, m.start()) else _r

                    filtered_output = regex.sub(_mask_unless_version, filtered_output)
                else:
                    filtered_output = regex.sub(replacement, filtered_output)
        elif isinstance(filtered_output, dict) or isinstance(filtered_output, list):
            filtered_output = self._filter_object(
                filtered_output, role, filtered_fields, pii_detections
            )

        # Mask secrets in output
        if self.detect_secrets and isinstance(filtered_output, str):
            for sec_pat in self.secret_patterns:
                regex = re.compile(sec_pat.pattern, sec_pat.flags)
                label = f"[{sec_pat.name.upper()}]"
                filtered_output = regex.sub(label, filtered_output)

        # Determine if blocked
        has_blocking_secrets = any(s.blocked for s in secret_detections)
        allowed = not has_blocking_secrets

        if not allowed:
            self.logger(
                f"[OutputFilter:{request_id}] BLOCKED: {blocking_reason}",
                "info",
            )

        return OutputFilterResult(
            allowed=allowed,
            reason=None if allowed else blocking_reason,
            violations=violations,
            pii_detected=pii_detections,
            secrets_detected=secret_detections,
            filtered_fields=filtered_fields,
            original_response=output,
            filtered_response=filtered_output,
            blocking_reason=blocking_reason,
        )

    def contains_sensitive_data(self, output: Any) -> bool:
        """Quick check if output contains any sensitive data."""
        result = self.filter(output)
        return (
            len(result.pii_detected) > 0
            or len(result.secrets_detected) > 0
            or len(result.filtered_fields) > 0
        )

    def mask(self, value: str, type_name: Optional[str] = None) -> str:
        """Mask a specific value."""
        if type_name:
            for pii_pat in self.pii_patterns:
                if pii_pat.name == type_name and pii_pat.mask_as:
                    return pii_pat.mask_as
        return self._generate_mask(len(value))

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _build_scan_variants(self, text: str) -> list:
        """Generate de-obfuscated variants for re-scanning."""
        from urllib.parse import unquote
        import binascii
        import base64

        variants: set = set()
        stripped = re.sub(r"[\u200B-\u200F\u202A-\u202F\u2060\u180E\uFEFF\u00AD]", "", text)
        if stripped != text:
            variants.add(stripped)

        if "%" in text:
            try:
                dec = unquote(text.replace("+", " "))
                if dec != text:
                    variants.add(dec)
            except Exception:
                pass

        hex_stripped = re.sub(r"\s", "", text)
        if len(hex_stripped) >= 20 and re.fullmatch(r"[0-9a-fA-F]+", hex_stripped):
            try:
                decoded = binascii.unhexlify(hex_stripped).decode("utf-8", errors="replace")
                if decoded != text:
                    variants.add(decoded)
            except Exception:
                pass

        b64_stripped = re.sub(r"\s", "", text)
        if len(b64_stripped) >= 16 and re.fullmatch(r"[A-Za-z0-9+/]+=*", b64_stripped):
            try:
                decoded = base64.b64decode(b64_stripped + "==").decode("utf-8", errors="replace")
                if decoded != text:
                    variants.add(decoded)
            except Exception:
                pass

        rev = text[::-1]
        if rev != text:
            variants.add(rev)

        _CYR = str.maketrans("аеіоруАЕІОРУ", "aeiopyAEIOPY")
        normed = text.translate(_CYR)
        if normed != text:
            variants.add(normed)

        return list(variants)

    def _filter_object(
        self,
        obj: Any,
        role: Optional[str],
        filtered_fields: List[str],
        pii_detections: List[PIIDetection],
    ) -> Any:
        if isinstance(obj, list):
            return [
                self._filter_object(item, role, filtered_fields, pii_detections)
                for item in obj
            ]

        if not isinstance(obj, dict):
            if isinstance(obj, str):
                return self._mask_pii_in_string(obj, pii_detections)
            return obj

        result: Dict[str, Any] = {}
        role_specific_filter = self.role_filters.get(role) if role else None

        for key, value in obj.items():
            lower_key = key.lower()

            # Check if field should be filtered
            is_sensitive = any(
                f.lower() in lower_key for f in self.sensitive_fields
            )
            is_role_filtered = (
                role_specific_filter is not None and key in role_specific_filter
            )

            if is_sensitive or is_role_filtered:
                filtered_fields.append(key)
                result[key] = "[FILTERED]"
                continue

            # Recursively filter nested objects
            if isinstance(value, (dict, list)):
                result[key] = self._filter_object(
                    value, role, filtered_fields, pii_detections
                )
            elif isinstance(value, str):
                result[key] = self._mask_pii_in_string(value, pii_detections)
            else:
                result[key] = value

        return result

    def _mask_pii_in_string(
        self, s: str, pii_detections: List[PIIDetection]
    ) -> str:
        result = s
        for pii_pat in self.pii_patterns:
            regex = re.compile(pii_pat.pattern, pii_pat.flags)
            replacement = pii_pat.mask_as or self._generate_mask(8)
            if pii_pat.name == "ip_address":
                def _mask_unless_version(
                    m: "re.Match[str]",
                    _r: str = replacement,
                    _s: str = result,
                ) -> str:
                    return m.group(0) if self._is_version_context(_s, m.start()) else _r

                result = regex.sub(_mask_unless_version, result)
            else:
                result = regex.sub(replacement, result)
        return result

    # Requires the gap between the keyword and the end of the window (i.e.
    # the ip_address match start) to consist ONLY of letters and horizontal
    # whitespace — no digits, no newline, no punctuation of any kind. This
    # mirrors npm's negative lookbehind (`[a-zA-Z \t]{0,15}`) exactly,
    # anchored with `$` against a bounded trailing window instead of
    # embedded in the regex, since Python's re module only supports
    # FIXED-width lookbehind and the keyword alternatives here have
    # different lengths (confirmed via direct test: `re.error: look-behind
    # requires fixed-width pattern`).
    #
    # An earlier version of this check used a denylist of specific
    # "clause-break" characters (":;.,") instead of an allowlist of what's
    # permitted — two rounds of independent review found real IPs silently
    # left undetected *and unmasked* through gaps in that denylist: no
    # digit or newline exclusion at all (`"release\nConnect at
    # 10.4.32.3"`, `"release 12345 at 10.4.32.3"` both leaked), and every
    # OTHER punctuation mark not in ":;.," (`!?()[]—-` etc.) still treated
    # as "same clause". An allowlist of letters + horizontal whitespace is
    # robust against any punctuation/digit/newline, not just the specific
    # ones a prior regression happened to find.
    _IP_VERSION_CONTEXT_RE = re.compile(r"\b(?:version|release|upgrade|update)\b[a-zA-Z \t]{0,15}$", re.I)
    _IP_VERSION_CONTEXT_WINDOW = 25

    @staticmethod
    def _is_version_context(text: str, start: int) -> bool:
        """True if a version-indicating keyword (version/release/upgrade/
        update) qualifies the ip_address match starting at `start`, in the
        same clause — see _IP_VERSION_CONTEXT_RE's comment for the exact
        rule and its history. Used to suppress ip_address false positives
        on version-number strings whose every octet happens to be a valid
        IPv4 component (e.g. "10.4.32.3", structurally identical to a real
        IP by shape alone) — see the ip_address PIIPattern's comment. A
        bare "v" prefix (e.g. "v10.4.32.3") needs no special handling here
        — the ip_address pattern's own leading \\b already excludes it,
        since a digit immediately preceded by a letter is word-to-word (no
        boundary) either way; confirmed empirically, not just assumed.

        Searches a bounded, fixed-size trailing window of `text` (not the
        full preceding text), so this stays fast regardless of overall
        input size — verified at sub-millisecond on a 1M-char input.
        """
        window = text[max(0, start - OutputFilter._IP_VERSION_CONTEXT_WINDOW):start]
        return bool(OutputFilter._IP_VERSION_CONTEXT_RE.search(window))

    def _generate_mask(self, length: int) -> str:
        if self.preserve_length:
            return self.masking_char * length
        return self.masking_char * 8

    def _find_locations(self, text: str, regex: re.Pattern) -> List[str]:
        locations: List[str] = []
        for match in regex.finditer(text):
            locations.append(f"index:{match.start()}")
        return locations
