"""Detection and classification. Detectors are extensible: anything with
scan(text) -> iterable of (category, classification, start, end) works."""
import base64, binascii, hashlib, json, re, unicodedata, urllib.parse
from dataclasses import dataclass
from enum import IntEnum


class Classification(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3
    CRITICAL = 4


C = Classification


@dataclass(frozen=True)
class Finding:
    category: str
    level: Classification
    location: str
    start: int
    end: int
    redactable: bool = True   # False if only visible after decoding


class RegexDetector:
    """If the pattern has a group named 'v', only that group is flagged."""
    def __init__(self, category, level, pattern, flags=0, validator=None):
        self.category, self.level = category, level
        self.rx, self.validator = re.compile(pattern, flags), validator

    def scan(self, text):
        for m in self.rx.finditer(text):
            g = "v" if "v" in self.rx.groupindex else 0
            if self.validator and not self.validator(m.group(g)):
                continue
            yield self.category, self.level, m.start(g), m.end(g)


class DocumentFingerprintDetector:
    """Flags text reusing any 8-word run from a registered confidential document."""
    N = 8

    def __init__(self, level=C.CONFIDENTIAL):
        self.level, self._hashes = level, set()

    def _shingles(self, text):
        words = list(re.finditer(r"\w+", text))
        for i in range(len(words) - self.N + 1):
            chunk = " ".join(w.group().lower() for w in words[i:i + self.N])
            yield hashlib.sha256(chunk.encode()).digest(), words[i].start(), words[i + self.N - 1].end()

    def register(self, text):
        self._hashes.update(h for h, _, _ in self._shingles(text))

    def scan(self, text):
        merged = []
        for h, s, e in self._shingles(text):
            if h in self._hashes:
                if merged and s <= merged[-1][1]:
                    merged[-1][1] = e
                else:
                    merged.append([s, e])
        for s, e in merged:
            yield "confidential_document", self.level, s, e


def _luhn(s):
    d = [int(c) for c in s if c.isdigit()]
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    return sum(x if i % 2 == 0 else (x * 2 - 9 if x > 4 else x * 2)
               for i, x in enumerate(reversed(d))) % 10 == 0


_KEYWORD = r"(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|client[_-]?secret)"


def default_detectors():
    R, I = RegexDetector, re.I
    return [
        R("private_key", C.CRITICAL, r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[\s\S]*)"),
        R("certificate", C.CONFIDENTIAL, r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----"),
        R("api_key", C.CRITICAL, r"\b(?:sk-[A-Za-z0-9_\-]{8,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AIza[0-9A-Za-z_\-]{35}|xox[abprs]-[A-Za-z0-9\-]{10,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|nvapi-[A-Za-z0-9_\-]{20,})"),
        R("access_token", C.CRITICAL, r"\beyJ[\w\-]{8,}\.[\w\-]{8,}\.[\w\-]{8,}"),
        R("bearer_token", C.CRITICAL, r"\b(?:Bearer|Basic)\s+(?P<v>[A-Za-z0-9._~+/\-]{8,}=*)", I),
        R("credential_assignment", C.CRITICAL,
          _KEYWORD + r"""["']?\s*[:=]\s*(?P<v>"(?!\[REDACTED\])[^"\n]{3,}"|'(?!\[REDACTED\])[^'\n]{3,}'|(?!\[REDACTED\])[^\s"'&,;}{]{3,})""", I),
        R("connection_string", C.CRITICAL, r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s\"']+:[^\s\"']+@[^\s\"']+"),
        R("session_cookie", C.CRITICAL, r"\b(?:session(?:id)?|sid|csrftoken|connect\.sid)=(?P<v>(?!\[REDACTED\])[^;\s&\"']{8,})", I),
        R("payment_card", C.RESTRICTED, r"(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])", validator=_luhn),
        R("aadhaar_number", C.RESTRICTED, r"(?<![\w-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\w-])"),
        R("pan_number", C.RESTRICTED, r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b"),
        R("us_ssn", C.RESTRICTED, r"\b\d{3}-\d{2}-\d{4}\b"),
        R("bank_account", C.RESTRICTED, r"(?:account|a/c)(?:\s*(?:no|number))?[\"']?\s*[:#=.]?\s*[\"']?(?P<v>\d{9,18})\b", I),
        R("email_address", C.CONFIDENTIAL, r"\b[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+\b"),
        R("phone_number", C.CONFIDENTIAL, r"(?<![\w+])(?:\+\d{1,3}[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\w)"),
        R("confidential_marker", C.CONFIDENTIAL, r"\b(?:strictly confidential|confidential|do not distribute|trade secret)\b", I),
        R("internal_marker", C.INTERNAL, r"\binternal(?: use)? only\b", I),
        R("private_endpoint", C.INTERNAL, r"\bhttps?://(?:localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[\w.\-]+\.(?:internal|local|corp))(?::\d+)?[^\s\"']*", I),
        R("database_records", C.CONFIDENTIAL, r"\bINSERT\s+INTO\s+\S+[\s\S]{0,500}?\bVALUES\b", I),
        R("source_code", C.INTERNAL, r"(?m)(?:^\s*(?:def |class |import |from \S+ import |function |const |public |#include).*\n?){3,}"),
    ]


_B64 = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))


def _json_strings(obj, key=None):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _json_strings(v, k)
    elif isinstance(obj, list):
        for v in obj:
            yield from _json_strings(v, key)
    elif key is not None:
        yield f"{key}={obj}"
    else:
        yield str(obj)


def decoded_views(text):
    """Best-effort single-layer decodings. Not exhaustive by design."""
    for view in (urllib.parse.unquote_plus(text),
                 unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)):
        if view != text:
            yield view
    try:
        yield "\n".join(_json_strings(json.loads(text)))
    except (ValueError, RecursionError):
        pass
    for m in _B64.finditer(text):
        raw = m.group().rstrip("=").replace("-", "+").replace("_", "/")
        try:
            yield base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        except (binascii.Error, ValueError):
            pass


class Inspector:
    def __init__(self, extra=(), detectors=None):
        self.detectors = list(default_detectors() if detectors is None else detectors) + list(extra)

    def _raw(self, text):
        for d in self.detectors:
            yield from d.scan(text)

    def scan(self, text, location):
        found = [Finding(c, l, location, s, e) for c, l, s, e in self._raw(text)]
        seen = {(f.category, text[f.start:f.end]) for f in found}
        values = [v for _, v in seen]
        for view in decoded_views(text):
            for c, l, s, e in self._raw(view):
                hit = view[s:e]
                if (c, hit) in seen or any(hit in v or v in hit for v in values):
                    continue
                seen.add((c, hit))
                found.append(Finding(c, l, location, 0, 0, redactable=False))
        return found


def redact_text(text, findings):
    spans = sorted((f.start, f.end) for f in findings if f.redactable)
    merged = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(e, merged[-1][1])
        else:
            merged.append([s, e])
    for s, e in reversed(merged):
        # keep surrounding quotes so JSON stays valid
        q = text[s] if e - s > 1 and text[s] in "\"'" and text[e - 1] == text[s] else ""
        text = text[:s] + q + "[REDACTED]" + q + text[e:]
    return text
