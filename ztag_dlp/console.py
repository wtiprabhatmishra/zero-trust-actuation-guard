"""Human side. Never hand this object (or the approval keys) to an agent."""


class ApprovalConsole:
    CHOICES = {"1": "APPROVED", "2": "DENIED", "3": "REDACT"}

    def __init__(self, guard):
        self.guard = guard

    def alert(self, aid):
        d = self.guard.pending[aid]
        found = "\n".join(f"  - {c.replace('_', ' ')}" for c in d["categories"])
        return (f"SECURITY ALERT\n\n{d['initiator']} wants to share sensitive information.\n\n"
                f"Found:\n{found}\n\nWhy it matters: {d['why']}\nGoing to: {d['destination']}\n"
                f"Risk: {d['risk']}\n\n1 APPROVE ONCE   2 DENY   "
                f"{'3 REDACT   ' if d['can_redact'] else ''}4 REVIEW DETAILS")

    def details(self, aid):
        d = self.guard.pending[aid]
        lines = [f"{c} in {loc}: {shown}" for c, loc, shown in d["items"]]
        lines += ["", "Content (sensitive values hidden):"]
        lines += [f"[{loc}] {text}" for loc, text in d["preview"].items() if text]
        # repr-style escaping stops payloads from spoofing the terminal
        return "\n".join("".join(c if c.isprintable() else repr(c)[1:-1] for c in s) for s in lines)

    def decide(self, aid, choice, approver):
        d = self.guard.pending[aid]
        status = self.CHOICES.get(choice)
        if status is None or (status == "REDACT" and not d["can_redact"]):
            return None              # anything unclear is NOT approval
        self.guard.approvals.resolve(aid, status, approver)
        self.guard.audit.write(approval_id=aid, approver=approver, approval_status=status,
                               decision=status, destination=d["destination"], initiator=d["initiator"])
        return status

    def prompt(self, aid, approver, ask=input, show=print):
        show(self.alert(aid))
        while True:
            choice = ask("> ").strip()
            if choice == "4":
                show(self.details(aid))
                continue
            return self.decide(aid, choice, approver)
