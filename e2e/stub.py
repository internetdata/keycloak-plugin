"""A stand-in for InternetData's API: the answer it served for each address in answers.json, and 404 for any other."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ANSWERS = json.loads((Path(__file__).parent / "answers.json").read_text())


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        print("lookup", self.path, self.headers.get("User-Agent"), flush=True)
        answer = ANSWERS.get(self.path.strip("/"))
        body = json.dumps(answer or {"error": "not found"}).encode()
        self.send_response(200 if answer else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
