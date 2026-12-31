import urllib.parse
from dataclasses import dataclass
from enum import Enum
from .detectors import Classification as C


class Action(str, Enum):
    ALLOW = "ALLOW"
    HOLD = "HOLD"
    BLOCK = "BLOCK"
    REDACT = "REDACT"


@dataclass(frozen=True)
class Destination:
    host: str
    internal: bool = False
    methods: tuple = ("GET", "POST")
    port: int = 443
    # (header name, secret name, prefix): injected by the guard AFTER inspection
    credential: tuple = None


DEFAULT_EXTERNAL = {C.PUBLIC: Action.ALLOW, C.INTERNAL: Action.HOLD, C.CONFIDENTIAL: Action.HOLD,
                    C.RESTRICTED: Action.HOLD, C.CRITICAL: Action.BLOCK}
DEFAULT_INTERNAL = {**DEFAULT_EXTERNAL, C.INTERNAL: Action.ALLOW}


class Policy:
    def __init__(self, destinations, external_rules=None, internal_rules=None, max_bytes=1_000_000):
        self.destinations = {(d.host.lower(), d.port): d for d in destinations}
        self.external = {**DEFAULT_EXTERNAL, **(external_rules or {})}
        self.internal = {**DEFAULT_INTERNAL, **(internal_rules or {})}
        self.max_bytes = max_bytes
        for rules in (self.external, self.internal):
            if rules[C.CRITICAL] not in (Action.BLOCK, Action.REDACT):
                raise ValueError("CRITICAL data may only be BLOCK or REDACT")

    def resolve(self, url, method):
        """Return the allowlisted Destination, or None (default deny)."""
        if any(c <= " " or c == "\\" or c > "~" for c in url):
            return None
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or "@" in u.netloc or u.fragment or not u.hostname:
            return None
        d = self.destinations.get((u.hostname.lower(), u.port or 443))
        return d if d and method in d.methods else None

    def decide(self, destination, level):
        return (self.internal if destination.internal else self.external)[level]
