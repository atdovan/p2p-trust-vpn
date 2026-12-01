#!/usr/bin/env python3
"""Peer Downloader. Run: python3 app.py"""
import sys

if sys.version_info < (3, 11):
    sys.exit("Peer Downloader needs Python 3.11 or newer")

import argparse
import asyncio
import json
import os
import secrets
import socket
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from p2p import discovery, link
from p2p.download import Download
from p2p.node import PORT, Node

HERE = os.path.dirname(os.path.abspath(__file__))


class App:
    def __init__(self, folder):
        self.folder = folder
        self.name = socket.gethostname().removesuffix(".local")
        self._reset()

    def _reset(self):
        self.public = False
        self.mode = self.code = self.key = self.node = self.finder = None
        self.download = self.job = self.beacon = None

    async def join(self, code="", public=False, **_):
        if public:
            code, key = None, link.PUBLIC_KEY
        else:
            code = code.strip() or link.new_code()
            key = link.parse_code(code)
        await self.stop()
        node = await asyncio.to_thread(Node, key, public=bool(public))
        await node.start()
        finder = discovery.Finder(key, {"id": node.id, "name": self.name[:40], "port": node.port})
        try:
            await finder.start()
        except OSError:
            await node.stop()
            raise
        node.on_visit = finder.visit
        self.public = bool(public)
        self.mode, self.code, self.key, self.node = "node", code, key, node
        self.finder = finder
        self.beacon = asyncio.ensure_future(
            discovery.announce(key, node.id, self.name, node.port))

    async def use(self, code="", **_):
        code = code.strip()
        key = link.parse_code(code) if code else link.PUBLIC_KEY
        await self.stop()
        finder = discovery.Finder(key)
        await finder.start()
        self.public = not code
        self.mode, self.code, self.key, self.finder = "user", code, key, finder

    async def add(self, addr="", **_):
        if self.mode != "user":
            raise link.LinkError("Not in download mode")
        host, _, port = addr.strip().partition(":")
        if not host or (port and not port.isdigit()):
            raise link.LinkError("Addresses look like 192.168.1.20:47800")
        await self.finder.add_manual(host, int(port or 47800))

    async def start_download(self, url="", **_):
        if self.mode != "user":
            raise link.LinkError("Not in download mode")
        if self.job and not self.job.done():
            raise link.LinkError("A download is already running")
        self.download = Download(url.strip(), self.finder.live(), self.key, self.folder)
        self.job = asyncio.ensure_future(self.download.run())

    async def stop(self, **_):
        if self.job:
            self.job.cancel()
            await asyncio.gather(self.job, return_exceptions=True)
        if self.beacon:
            self.beacon.cancel()
        if self.node:
            await self.node.stop()
        if self.finder:
            self.finder.stop()
        self._reset()

    async def state(self, **_):
        s = {"mode": self.mode, "code": self.code, "name": self.name, "public": self.public}
        if self.node:
            s["addr"] = f"{discovery.lan_ip()}:{self.node.port}"
            ts = discovery.tailscale_ip()
            s["remote"] = ts and f"{ts}:{self.node.port}"
            s["port_ok"] = self.node.port == PORT
            s["log"] = self.node.log[::-1]
        if self.finder:
            s["peers"] = [{k: p[k] for k in ("id", "name", "host", "port", "usable")}
                          for p in self.finder.listing()]
            s["trouble"] = self.finder.trouble
            s["download"] = self.download and self.download.snapshot()
        return s


def make_ui(app, loop, port=0):
    token = secrets.token_urlsafe(24)
    actions = {"state": app.state, "join": app.join, "use": app.use, "add": app.add,
               "download": app.start_download, "stop": app.stop}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, status, body, ctype):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; "
                             "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def allowed(self, tok):
            # The token and Host check stop other websites driving this app.
            return (self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"
                    and secrets.compare_digest((tok or "").encode(), token.encode()))

        def do_GET(self):
            path, _, tok = self.path.partition("?t=")
            if path != "/" or not self.allowed(tok):
                return self.reply(403, b"Open the link printed in the terminal.", "text/plain")
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                self.reply(200, f.read(), "text/html; charset=utf-8")

        def do_POST(self):
            fn = actions.get(self.path.removeprefix("/api/"))
            if not fn or not self.allowed(self.headers.get("X-Token")):
                return self.reply(403, b"{}", "application/json")
            try:
                n = min(int(self.headers.get("Content-Length") or 0), 10000)
                args = json.loads(self.rfile.read(n) or b"{}")
                out = asyncio.run_coroutine_threadsafe(fn(**args), loop).result(40)
                status = 200
            except Exception as e:
                status, out = 400, {"error": str(e) or type(e).__name__}
            self.reply(status, json.dumps(out or {}).encode(), "application/json")

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}/?t={token}"


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--folder", default=os.path.expanduser("~/Downloads"))
    p.add_argument("--no-browser", action="store_true")
    a = p.parse_args()
    app = App(a.folder)
    _, url = make_ui(app, asyncio.get_running_loop())
    print(f"Peer Downloader is running at:\n  {url}\nPress Ctrl+C to quit.", flush=True)
    if not a.no_browser:
        webbrowser.open(url)
    try:
        await asyncio.Event().wait()
    finally:
        await app.stop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
