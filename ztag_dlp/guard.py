"""The enforcement boundary: inspect -> classify -> decide -> (hold) -> revalidate -> send."""
import threading, urllib.parse
from dataclasses import dataclass, replace
from .approvals import ApprovalError
from .detectors import Classification as C, redact_text
from .policy import Action
from .request import Attachment, Uninspectable, as_text

WHY = {
    C.PUBLIC: "no sensitive data detected",
    C.INTERNAL: "internal information",
    C.CONFIDENTIAL: "personal or confidential information",
    C.RESTRICTED: "financial or government identity data",
    C.CRITICAL: "a credential that could give someone access to your systems",
}
RISK = {C.PUBLIC: "LOW", C.INTERNAL: "MEDIUM", C.CONFIDENTIAL: "HIGH",
        C.RESTRICTED: "HIGH", C.CRITICAL: "CRITICAL"}
FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection"}
SENSITIVE_HEADERS = {"authorization", "cookie", "proxy-authorization", "x-api-key"}


@dataclass
class Result:
    status: str                  # SENT | HELD | BLOCKED | ERROR
    message: str
    approval_id: str = None
    response: tuple = None
    redacted: bool = False


class Guard:
    def __init__(self, inspector, policy, approvals, audit, transport, secrets=None, notify=print):
        self.inspector, self.policy, self.approvals = inspector, policy, approvals
        self.audit, self.transport, self.secrets, self.notify = audit, transport, secrets, notify
        self.pending = {}                # approval_id -> review details, memory only
        self.lock = threading.Lock()

    # ---- inspection -------------------------------------------------
    def _inspect(self, req):
        size = len(req.url) + len(req.body) + sum(len(a.content) for a in req.attachments) \
            + sum(len(k) + len(v) for k, v in req.headers)
        if size > self.policy.max_bytes:
            raise Uninspectable("request exceeds inspection size limit")
        parts = {"url": req.url, "initiator": req.initiator, "body": as_text(req.body)}
        for i, (k, v) in enumerate(req.headers):
            if k.lower() in FORBIDDEN_HEADERS or any(c in k + v for c in "\r\n\0"):
                raise Uninspectable("disallowed header")
            if k.lower() == "content-encoding":
                raise Uninspectable("encoded body")
            parts[f"header-name:{i}"], parts[f"header:{i}"] = k, v
        for i, a in enumerate(req.attachments):
            parts[f"filename:{i}"], parts[f"file:{i}"] = a.filename, as_text(a.content)
        findings = []
        for loc, text in parts.items():
            findings += self.inspector.scan(text, loc)
        from .detectors import Finding
        for i, (k, v) in enumerate(req.headers):
            if k.lower() in SENSITIVE_HEADERS and v and v != "[REDACTED]" \
                    and not v.endswith(" [REDACTED]"):
                if not any(f.location == f"header:{i}" and f.level == C.CRITICAL for f in findings):
                    findings.append(Finding("auth_header", C.CRITICAL, f"header:{i}", 0, len(v)))
        return parts, findings

    def _redact(self, req, parts, findings):
        """Return a redacted request only if re-inspection comes back clean."""
        if any(not f.redactable or f.location == "initiator" or f.location.startswith("header-name")
               for f in findings):
            return None
        new = {loc: redact_text(t, [f for f in findings if f.location == loc]) for loc, t in parts.items()}
        out = replace(
            req, url=new["url"], body=new["body"].encode(),
            headers=tuple((k, new[f"header:{i}"]) for i, (k, _) in enumerate(req.headers)),
            attachments=tuple(Attachment(new[f"filename:{i}"], new[f"file:{i}"].encode())
                              for i in range(len(req.attachments))))
        _, left = self._inspect(out)
        return None if left else out

    def _forget_if_decided(self, aid):
        """Keep review details while still pending (an early execute must not erase them)."""
        try:
            if self.approvals.get(aid)["status"] == "PENDING":
                return
        except ApprovalError:
            pass
        with self.lock:
            self.pending.pop(aid, None)

    # ---- helpers ----------------------------------------------------
    def _clean(self, text):
        """Strip anything sensitive before it reaches logs or alerts."""
        found = self.inspector.scan(text, "x")
        return "[REDACTED]" if any(not f.redactable for f in found) else redact_text(text, found)[:200]

    def _describe(self, req, findings):
        level = max((f.level for f in findings), default=C.PUBLIC)
        u = urllib.parse.urlsplit(req.url)
        return {"initiator": self._clean(req.initiator), "action": self._clean(req.method),
                "destination": self._clean(f"{u.scheme}://{u.netloc.rpartition('@')[2]}{u.path}"),
                "classification": level.name, "risk": RISK[level],
                "categories": sorted({f.category for f in findings})}

    def _finish(self, info, status, reason, **kw):
        approval = kw.pop("approval_status", "NONE")
        aid = kw.get("approval_id")
        self.audit.write(**info, decision=status, reason=reason, approval_status=approval,
                         redacted=kw.get("redacted", False), approval_id=aid)
        self.notify(f"[DLP {status}] {info['initiator']} -> {info['destination']} | "
                    f"found: {', '.join(info['categories']) or 'nothing'} | risk {info['risk']} | {reason}")
        return Result(status, reason, **kw)

    def _fail(self):
        msg = "Security check failed, so nothing was sent. Fix the guard and submit the action again."
        try:
            self.audit.write(decision="BLOCKED", reason="internal security failure")
        except Exception:
            pass
        return Result("BLOCKED", msg)

    # ---- public API (this is all an agent should be able to reach) --
    def submit(self, request):
        try:
            return self._process(request.snapshot(), None)
        except Exception:
            return self._fail()

    def execute(self, approval_id, request):
        try:
            return self._process(request.snapshot(), approval_id)
        except Exception:
            return self._fail()

    def _process(self, req, aid):
        blank = {"classification": "CRITICAL", "risk": "CRITICAL", "categories": []}  # unclassified
        dest = self.policy.resolve(req.url, req.method)
        if dest is None:
            return self._finish({**self._describe(req, []), **blank}, "BLOCKED", "destination or method is not on the allowlist")
        try:
            parts, findings = self._inspect(req)
        except Uninspectable as e:
            return self._finish({**self._describe(req, []), **blank}, "BLOCKED", f"cannot inspect: {e}")
        info = self._describe(req, findings)
        level = C[info["classification"]]
        action = self.policy.decide(dest, level)
        why = WHY[level]
        out, approval = req, "NONE"

        if action == Action.BLOCK:
            return self._finish(info, "BLOCKED", f"policy forbids sending {why}")
        if action == Action.REDACT:
            out = self._redact(req, parts, findings)
            if out is None:
                return self._finish(info, "BLOCKED", "could not redact safely")
        fp = req.fingerprint(self.approvals.key)
        if action == Action.HOLD:
            if aid is None:
                new_id = self.approvals.create(fp, info["destination"])
                with self.lock:
                    self.pending[new_id] = {**info, "why": why, **self._preview(req, parts, findings)}
                return self._finish(info, "HELD", f"waiting for your approval: {why}",
                                    approval_id=new_id, approval_status="PENDING")
            try:
                approval = self.approvals.consume(aid, fp, info["destination"])
            except ApprovalError as e:
                return self._finish(info, "BLOCKED", str(e), approval_id=aid, approval_status="REJECTED")
            finally:
                self._forget_if_decided(aid)
            if approval == "REDACT":
                out = self._redact(req, parts, findings)
                if out is None:
                    return self._finish(info, "BLOCKED", "could not redact safely", approval_id=aid)
        return self._send(out, dest, info, out is not req, approval, aid)

    def _send(self, req, dest, info, redacted, approval, aid):
        headers = list(req.headers)
        key = None
        if dest.credential:
            name, secret, prefix = dest.credential
            headers = [(k, v) for k, v in headers if k.lower() != name.lower()]
            key = self.secrets.get(secret)
            headers.append((name, prefix + key))
        common = dict(redacted=redacted, approval_status=approval, approval_id=aid)
        # If this audit write fails, nothing is sent.
        self._finish(info, "SENDING", "authorised", **common)
        try:
            response = self.transport(req.method, req.url, headers, req.body, req.attachments)
        except Exception:
            try:
                return self._finish(info, "ERROR", "network failure; delivery status unknown", **common)
            except Exception:
                return Result("ERROR", "network failure; delivery status unknown")
        if key:   # a destination that echoes the credential must not leak it to the agent
            response = (response[0], response[1].replace(key.encode(), b"[REDACTED]"))
        try:
            result = self._finish(info, "SENT", "redacted copy sent" if redacted else "sent", **common)
        except Exception:   # already transmitted: never report this as blocked
            result = Result("SENT", "sent, but the final audit event could not be written",
                            redacted=redacted)
        result.response = response
        return result

    def _preview(self, req, parts, findings):
        preview = {loc: redact_text(t, [f for f in findings if f.location == loc])
                   for loc, t in parts.items() if not loc.startswith("header-name")}
        hidden = any(not f.redactable for f in findings)
        if hidden:
            preview = {"note": "encoded sensitive data present; preview withheld"}
        items = []
        for f in findings:
            value = parts[f.location][f.start:f.end]
            shown = "(encoded)" if not f.redactable else f"{len(value)} characters"
            if f.redactable and f.level < C.CRITICAL and len(value) > 8:
                shown = value[:2] + "***" + value[-2:]
            items.append((f.category, f.location, shown))
        return {"items": items, "preview": preview, "can_redact": self._redact(req, parts, findings) is not None}
