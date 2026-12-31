"""Single-use, expiring approvals bound to the exact action. Stores no payloads."""
import hashlib, hmac, json, secrets, sqlite3, threading, time


class ApprovalError(Exception):
    pass


class ApprovalStore:
    def __init__(self, key: bytes, path=":memory:", ttl=300, clock=time.time):
        if len(key) < 32:
            raise ValueError("approval key must be at least 32 bytes")
        self.key, self.ttl, self.clock = key, ttl, clock
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.Lock()
        self.db.execute("CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, action TEXT,"
                        " destination TEXT, expires REAL, status TEXT, approver TEXT, sig TEXT)")

    def _sig(self, *fields):
        return hmac.new(self.key, json.dumps(fields).encode(), hashlib.sha256).hexdigest()

    def create(self, action_hash, destination):
        aid = secrets.token_urlsafe(16)
        with self.lock:
            self.db.execute("INSERT INTO approvals VALUES(?,?,?,?,'PENDING','','')",
                            (aid, action_hash, destination, self.clock() + self.ttl))
        return aid

    def get(self, aid):
        with self.lock:
            row = self.db.execute("SELECT action,destination,expires,status,approver,sig"
                                  " FROM approvals WHERE id=?", (aid,)).fetchone()
        if not row:
            raise ApprovalError("unknown approval")
        return dict(zip(("action", "destination", "expires", "status", "approver", "sig"), row))

    def resolve(self, aid, status, approver):
        if status not in ("APPROVED", "REDACT", "DENIED"):
            raise ApprovalError("invalid decision")
        r = self.get(aid)
        if self.clock() >= r["expires"]:
            raise ApprovalError("approval expired")
        sig = self._sig(aid, r["action"], r["destination"], r["expires"], status, approver)
        with self.lock:
            n = self.db.execute("UPDATE approvals SET status=?,approver=?,sig=? WHERE id=? AND status='PENDING'",
                                (status, approver, sig, aid)).rowcount
        if n != 1:
            raise ApprovalError("already decided")

    def consume(self, aid, action_hash, destination):
        """Atomically spend an approval. Returns 'APPROVED' or 'REDACT'."""
        r = self.get(aid)
        if r["status"] not in ("APPROVED", "REDACT"):
            raise ApprovalError(f"not approved (status {r['status']})")
        good = self._sig(aid, r["action"], r["destination"], r["expires"], r["status"], r["approver"])
        if not hmac.compare_digest(good, r["sig"]):
            raise ApprovalError("approval record tampered with")
        if self.clock() >= r["expires"]:
            raise ApprovalError("approval expired")
        with self.lock:
            # a mismatch burns the approval: changed payloads need a fresh review
            match = r["action"] == action_hash and r["destination"] == destination
            n = self.db.execute("UPDATE approvals SET status=? WHERE id=? AND status=?",
                                ("USED" if match else "INVALIDATED", aid, r["status"])).rowcount
        if n != 1:
            raise ApprovalError("approval already used")
        if not match:
            raise ApprovalError("payload or destination changed after approval")
        return r["status"]

    def purge(self, retain_seconds=86400):
        with self.lock:
            self.db.execute("DELETE FROM approvals WHERE expires < ?", (self.clock() - retain_seconds,))
