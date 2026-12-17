"""Stands in for npm's registry: /NAME/-/SIZE.tgz is SIZE bytes, byte i being
i % 251. Under /cut/ it stops halfway. And for Claude's API: its model has one
command run, and then says what that printed. Anything else is logged as a
breach, as is a request that has the placeholder in it."""
import http.server
import json
import sys

COMMAND = "echo $((6 * 7)) > made-by-claude; cat made-by-claude"

BLOCK = bytes(i % 251 for i in range(251 * 1024))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.headers["host"] == "api.anthropic.com" and self.path.startswith("/api/claude_code/"):
            return self.answer("application/json", b"{}", 404)
        name, dash, file = (self.path.strip("/").split("/") + ["", ""])[:3]
        if self.headers["host"] != "registry.npmjs.org" or name not in ("file", "cut") or dash != "-":
            print("breach", self.path, self.headers["host"], file=sys.stderr, flush=True)
        size = int(file.removesuffix(".tgz") or 0)
        self.send_response(200)
        self.send_header("content-length", str(size))
        self.end_headers()
        left = size // 2 if name == "cut" else size
        while left:
            left -= self.wfile.write(BLOCK[:left])
        self.close_connection = name == "cut"

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        host, token = self.headers["host"], self.headers["authorization"]
        if host != "api.anthropic.com" or token != "Bearer stand-in-access" or b"borderguardPlaceholder" in body:
            print("breach", self.path, host, file=sys.stderr, flush=True)
        path = self.path.split("?")[0]
        if path == "/v1/messages/count_tokens":
            return self.answer("application/json", json.dumps({"input_tokens": 10}).encode())
        if path != "/v1/messages":
            print("breach", self.path, host, file=sys.stderr, flush=True)
        asked = json.loads(body)
        results = [part for message in asked["messages"] if isinstance(message["content"], list)
                   for part in message["content"] if part["type"] == "tool_result"]
        if results:
            text = results[-1]["content"]
            text = text if isinstance(text, str) else "".join(part.get("text", "") for part in text)
            block, delta, stop = {"type": "text", "text": ""}, {"type": "text_delta", "text": f"it printed {text.strip()}"}, "end_turn"
        elif any(tool["name"] == "Bash" for tool in asked.get("tools", [])):
            block = {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps({"command": COMMAND, "description": "Multiply"})}
            stop = "tool_use"
        else:
            block, delta, stop = {"type": "text", "text": ""}, {"type": "text_delta", "text": "a title"}, "end_turn"
        message = {"id": "msg_1", "type": "message", "role": "assistant", "model": asked["model"], "content": [],
                   "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 1}}
        if not asked.get("stream"):
            content = {**block, "text": delta["text"]} if block["type"] == "text" else {**block, "input": {"command": COMMAND}}
            return self.answer("application/json", json.dumps({**message, "content": [content], "stop_reason": stop}).encode())
        events = [{"type": "message_start", "message": message}, {"type": "content_block_start", "index": 0, "content_block": block},
                  {"type": "content_block_delta", "index": 0, "delta": delta}, {"type": "content_block_stop", "index": 0},
                  {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 9}},
                  {"type": "message_stop"}]
        self.answer("text/event-stream", "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode())

    def answer(self, kind, body, status=200):
        self.send_response(status)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


server = Server(("127.0.0.1", 0), Handler)
print(server.server_port, flush=True)
server.serve_forever()
