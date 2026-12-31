import hashlib, hmac, json
from dataclasses import dataclass, field


class Uninspectable(Exception):
    pass


@dataclass(frozen=True)
class Attachment:
    filename: str
    content: bytes


@dataclass(frozen=True)
class OutboundRequest:
    method: str
    url: str
    initiator: str
    headers: tuple = ()          # ((name, value), ...)
    body: bytes = b""
    attachments: tuple = ()      # (Attachment, ...)

    def snapshot(self):
        """Deep immutable copy so the caller cannot mutate it after inspection."""
        return OutboundRequest(
            str(self.method).upper(), str(self.url), str(self.initiator),
            tuple((str(k), str(v)) for k, v in self.headers), bytes(self.body),
            tuple(Attachment(str(a.filename), bytes(a.content)) for a in self.attachments))

    def fingerprint(self, key: bytes) -> str:
        """Keyed hash of the exact action, so low-entropy data can't be brute-forced."""
        doc = [self.method, self.url, self.initiator, self.headers,
               hashlib.sha256(self.body).hexdigest(),
               [(a.filename, hashlib.sha256(a.content).hexdigest()) for a in self.attachments]]
        return hmac.new(key, json.dumps(doc).encode(), hashlib.sha256).hexdigest()


def as_text(data: bytes) -> str:
    """Only plain UTF-8 text is inspectable. Everything else fails closed."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Uninspectable("binary or non-UTF-8 content")
    if "\x00" in text or text.startswith(("%PDF", "PK\x03\x04")):
        raise Uninspectable("binary or container format")
    return text
