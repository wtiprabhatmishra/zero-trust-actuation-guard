"""Interactive demo. Nothing leaves your machine (fake transport)."""
import os, tempfile
from ztag_dlp import *

audit = AuditLog(os.path.join(tempfile.mkdtemp(), "audit.jsonl"), os.urandom(32))
guard = Guard(Inspector(), Policy([Destination("api.vendor.example")]), ApprovalStore(os.urandom(32)),
              audit, lambda *a: (print("-> transmitted body:", a[3].decode()), (200, b"ok"))[1])
request = OutboundRequest("POST", "https://api.vendor.example/v1/send", "sales-agent",
                          body=b'{"note": "follow up", "email": "asha@example.com"}')
result = guard.submit(request)
ApprovalConsole(guard).prompt(result.approval_id, approver="operator")
print(guard.execute(result.approval_id, request).message)
