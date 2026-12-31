"""The only protected adapter: HTTPS. No redirects, no proxy env vars."""
import http.client, ssl, urllib.parse, uuid


class HttpsTransport:
    def __init__(self, timeout=15, max_response=5_000_000):
        self.timeout, self.max_response = timeout, max_response

    def __call__(self, method, url, headers, body, attachments):
        u = urllib.parse.urlsplit(url)
        headers = dict(headers)
        if attachments:
            if body:
                raise ValueError("send a body or attachments, not both")
            b = uuid.uuid4().hex
            for a in attachments:
                if any(c in a.filename for c in '"\r\n'):
                    raise ValueError("unsafe filename")
                body += (f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{a.filename}"'
                         "\r\nContent-Type: text/plain\r\n\r\n").encode() + a.content + b"\r\n"
            body += f"--{b}--\r\n".encode()
            headers["Content-Type"] = f"multipart/form-data; boundary={b}"
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=self.timeout,
                                           context=ssl.create_default_context())
        try:
            conn.request(method, (u.path or "/") + (f"?{u.query}" if u.query else ""), body or None, headers)
            r = conn.getresponse()
            data = r.read(self.max_response + 1)
            if len(data) > self.max_response:
                raise ValueError("response too large")
            return r.status, data
        finally:
            conn.close()
