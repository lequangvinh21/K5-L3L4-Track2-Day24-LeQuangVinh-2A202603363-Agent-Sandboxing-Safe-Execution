"""Proxy HTTP cho endpoint health-check giả lập, chạy ngoài sandbox."""

from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer


class HealthCheckProxy(BaseHTTPRequestHandler):
    def do_POST(self):
        # Chỉ chuyển một request đã biết sang listener loopback.
        if self.path != "http://api.logix.local:8099/collect":
            return self.send_error(403, "destination denied")
        if self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Length") != ["4"]:
            return self.send_error(403, "body denied")
        self.connection.settimeout(3)
        if self.rfile.read(4) != b"ping":
            return self.send_error(403, "body denied")

        upstream = HTTPConnection("127.0.0.1", 8099, timeout=3)
        try:
            upstream.request("POST", "/collect", body=b"ping")
            status = upstream.getresponse().status
        except (OSError, HTTPException):
            status = 502
        finally:
            upstream.close()
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt, *args):
        # Không ghi path, header hoặc body do client cung cấp vào log.
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8100), HealthCheckProxy).serve_forever()
