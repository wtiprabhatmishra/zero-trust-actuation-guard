"""HMAC hash-chained JSONL audit log. Single writer process. No payloads."""
import hashlib, hmac, json, os, threading, time, uuid

FIELDS = ("initiator", "action", "destination", "classification", "risk", "decision",
          "approval_status", "reason", "redacted", "categories", "approval_id", "approver")


class AuditLog:
    def __init__(self, path, key: bytes):
        if len(key) < 32:
            raise ValueError("audit key must be at least 32 bytes")
        self.path, self.key, self.lock = path, key, threading.Lock()
        os.close(os.open(path, os.O_CREAT | os.O_APPEND, 0o600))
        ok, self.head = self._walk()
        if not ok:
            raise RuntimeError("audit log failed integrity check")

    def _mac(self, rec):
        return hmac.new(self.key, json.dumps(rec, sort_keys=True).encode(), hashlib.sha256).hexdigest()

    def _walk(self):
        prev = ""
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    mac = rec.pop("mac")
                    if rec["prev"] != prev or not hmac.compare_digest(mac, self._mac(rec)):
                        return False, prev
                except (ValueError, KeyError, TypeError):
                    return False, prev
                prev = mac
        return True, prev

    def verify(self):
        with self.lock:
            ok, head = self._walk()
            return ok and head == self.head

    def write(self, **fields):
        unknown = set(fields) - set(FIELDS)
        if unknown:
            raise ValueError("unknown audit field")
        with self.lock:
            rec = {"event_id": str(uuid.uuid4()), "timestamp": time.time(), "prev": self.head, **fields}
            mac = self._mac(rec)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps({**rec, "mac": mac}) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self.head = mac
