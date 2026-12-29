#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""日志接收端：在 PC 上跑，收手机上传的 ac_bypass.log，实时覆盖写入 ac_bypass_remote.log。

用法：
    python tools/log_sink.py            # 监听 0.0.0.0:8080
    python tools/log_sink.py 9000       # 自定义端口

手机端：
    在 App 沙盒 Documents 里建 bob_upload_url.txt，内容一行：
        http://<PC局域网IP>:8080/log
    （重启游戏后插件每 10 秒 POST 一次整份日志；长度没变就不发）
"""
import http.server
import os
import socketserver
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ac_bypass_remote.log")
OUT = os.path.abspath(OUT)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            n = 0
        data = self.rfile.read(n)
        with open(OUT, "wb") as f:
            f.write(data)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")
        print("[%s] %d bytes <- %s  -> %s" % (time.strftime("%H:%M:%S"), len(data),
                                              self.client_address[0], OUT), flush=True)

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, *a):
        pass


class Reuse(socketserver.TCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    with Reuse(("0.0.0.0", PORT), Handler) as srv:
        print("listening 0.0.0.0:%d ; saving to %s" % (PORT, OUT))
        srv.serve_forever()
