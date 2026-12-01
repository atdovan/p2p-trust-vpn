"""Split a file into chunks, fetch each through one node, join and hash them."""
import asyncio
import hashlib
import os
import re
import shutil
import ssl
from urllib.parse import unquote, urljoin, urlsplit

from . import link

READ_TIMEOUT = 30
CHUNKS = 96
MIN_CHUNK = 16 * 1024


class DownloadError(Exception):
    """A problem that trying another node won't fix."""


def web_tls():
    ctx = ssl.create_default_context()
    if not ctx.get_ca_certs() and os.path.exists("/etc/ssl/cert.pem"):
        ctx.load_verify_locations("/etc/ssl/cert.pem")  # python.org builds on macOS
    return ctx


class Site:
    """A keep-alive HTTPS connection to the website, through one node."""

    def __init__(self, peer, key, tls):
        self.peer, self.key, self.tls = peer, key, tls
        self.origin = self.w = None

    def close(self):
        if self.w:
            self.w.close()
        self.w = self.origin = None

    async def get(self, url, headers):
        """Returns (status, headers). Read the body from self.r."""
        u = urlsplit(url)
        host, port = u.hostname, u.port or 443
        if u.scheme != "https" or not host or u.username:
            raise DownloadError("Only plain https:// links are supported")
        if not host.isascii():
            host = host.encode("idna").decode()
        if self.origin != (host, port):
            self.close()
            self.r, self.w = await link.dial_through(
                self.peer["host"], self.peer["port"], self.key, f"{host}:{port}")
            # TLS to the website inside the TLS link, so the node sees ciphertext.
            await asyncio.wait_for(self.w.start_tls(self.tls, server_hostname=host), 20)
            self.origin = (host, port)
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        path = re.sub(r"[^\x21-\x7e]", lambda m: "".join(
            f"%{b:02X}" for b in m[0].encode()), path)
        hostname = host if port == 443 else f"{host}:{port}"
        req = {"Host": hostname, "User-Agent": "Mozilla/5.0", "Accept": "*/*",
               "Accept-Encoding": "identity", **headers}
        self.w.write((f"GET {path} HTTP/1.1\r\n" +
                      "".join(f"{k}: {v}\r\n" for k, v in req.items()) + "\r\n").encode("latin-1"))
        await self.w.drain()
        head = await asyncio.wait_for(self.r.readuntil(b"\r\n\r\n"), READ_TIMEOUT)
        lines = head.decode("latin-1").split("\r\n")
        h = {}
        for line in lines[1:]:
            k, sep, v = line.partition(":")
            if sep:
                h[k.strip().lower()] = v.strip()
        return int(lines[0].split()[1]), h

    async def read(self, n):
        data = await asyncio.wait_for(self.r.read(min(n, 65536)), READ_TIMEOUT)
        if not data:
            raise ConnectionError("connection closed early")
        return data

    async def body(self, h):
        """Yield a whole body, for sites that don't support ranges."""
        if "chunked" in h.get("transfer-encoding", "").lower():
            while True:
                line = await asyncio.wait_for(self.r.readline(), READ_TIMEOUT)
                left = int(line.split(b";")[0], 16)
                if not left:
                    return
                while left:
                    d = await self.read(left)
                    left -= len(d)
                    yield d
                await self.r.readexactly(2)
        elif "content-length" in h:
            left = int(h["content-length"])
            while left:
                d = await self.read(left)
                left -= len(d)
                yield d
        else:
            raise DownloadError("The site didn't say how long the file is")


def content_range(h):
    m = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", h.get("content-range", ""))
    return tuple(map(int, m.groups())) if m else None


def safe_name(url):
    name = unquote(urlsplit(url).path).replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"[^\w.\- ()]", "_", name).strip(". ")[-120:]
    return name or "download"


class Download:
    def __init__(self, url, peers, key, folder, tls=None):
        self.url, self.peers, self.key, self.folder = url, peers, key, folder
        self.tls = tls or web_tls()
        self.status, self.message = "running", "Asking the site about the file"
        self.size = self.chunk = 0
        self.cells = []   # per chunk: [node index or -1, bytes done]
        self.got = [0] * len(peers)
        self.errors = {}
        self.path = self.sha256 = None
        self.split = False

    def snapshot(self):
        return {k: getattr(self, k) for k in (
            "url", "status", "message", "size", "chunk", "cells", "got", "errors",
            "path", "sha256", "split")} | {
                "nodes": [{"id": p["id"], "name": p["name"]} for p in self.peers]}

    async def run(self):
        part = None
        try:
            if not self.peers:
                raise DownloadError("No nodes found yet")
            os.makedirs(self.folder, exist_ok=True)
            f, part = self._open_part()
            with f:
                await self._fetch(f)
            self.message = "Hashing the joined file"
            self.sha256 = await asyncio.to_thread(self._hash, part)
            self.path = self._publish(part)
            part = None
            self.status, self.message = "done", "Joined and saved"
        except asyncio.CancelledError:
            self.status, self.message = "failed", "Stopped"
            raise
        except Exception as e:
            self.status, self.message = "failed", str(e) or type(e).__name__
        finally:
            if part and os.path.exists(part):
                os.remove(part)

    def _open_part(self):
        path = os.path.join(self.folder, f".p2p-{os.getpid()}-{os.urandom(4).hex()}.part")
        return open(path, "xb"), path

    def _publish(self, part):
        stem, ext = os.path.splitext(safe_name(self.url))
        for i in range(1000):
            path = os.path.join(self.folder, stem + (f" ({i})" if i else "") + ext)
            try:
                os.close(os.open(path, os.O_CREAT | os.O_EXCL))  # never overwrite
            except FileExistsError:
                continue
            os.replace(part, path)
            return path
        raise DownloadError("Too many files with that name")

    @staticmethod
    def _hash(path):
        with open(path, "rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()

    async def _fetch(self, f):
        final, h, size = await self._probe(f)
        if size is None:
            return
        if size > shutil.disk_usage(self.folder).free:
            raise DownloadError("Not enough disk space")
        self.size, self.split = size, len(self.peers) > 1
        etag = h.get("etag", "")
        self.etag = etag if etag.startswith('"') else None
        self.chunk = max(MIN_CHUNK, -(-size // CHUNKS))
        n = -(-size // self.chunk)
        alive = [i for i in range(len(self.peers)) if i not in self.errors]
        self.cells = [[-1, 0] for _ in range(n)]
        self.message = "Downloading"
        todo = list(range(n))
        while todo:
            if not alive:
                raise DownloadError("Every node failed: " + "; ".join(self.errors.values()))
            # Fixed round-robin, so no node gets more than its share.
            work = {i: todo[k::len(alive)] for k, i in enumerate(alive)}
            results = await self._gather([self._worker(i, work[i], final, f) for i in alive])
            alive = [i for i, ok in zip(alive, results) if ok]
            todo = [c for c in range(n) if self.cells[c][1] != self._len(c)]

    @staticmethod
    async def _gather(coros):
        tasks = [asyncio.ensure_future(c) for c in coros]
        try:
            return await asyncio.gather(*tasks)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _probe(self, f):
        """Follow redirects and learn the size. Saves the whole file through
        one node if the site can't do ranges (then size is None)."""
        for i, peer in enumerate(self.peers):
            site = Site(peer, self.key, self.tls)
            try:
                url = self.url
                for _ in range(6):
                    st, h = await site.get(url, {"Range": "bytes=0-0"})
                    if st not in (301, 302, 303, 307, 308):
                        break
                    url = urljoin(url, h.get("location", ""))
                    site.close()
                if st == 206 and content_range(h):
                    return url, h, content_range(h)[2]
                if st != 200:
                    raise DownloadError(f"The site answered with HTTP {st}")
                self.message = "This site can't send ranges, so one node carries the whole file"
                self.size = self.chunk = int(h.get("content-length", 0))
                self.cells = [[i, 0]]
                async for d in site.body(h):
                    f.write(d)
                    self.cells[0][1] += len(d)
                    self.got[i] += len(d)
                return url, h, None
            except DownloadError:
                raise
            except Exception as e:
                self.errors[i] = f"{peer['name']}: {e or type(e).__name__}"
                self.got[i] = 0
                self.cells = []
                f.seek(0)
                f.truncate()
            finally:
                site.close()
        raise DownloadError("; ".join(self.errors.values()))

    def _len(self, c):
        return min(self.chunk, self.size - c * self.chunk)

    async def _worker(self, i, chunks, url, f):
        site = Site(self.peers[i], self.key, self.tls)
        fails = 0
        try:
            for c in chunks:
                while True:
                    try:
                        await self._get_chunk(site, i, c, url, f)
                        fails = 0
                        break
                    except DownloadError:
                        raise
                    except Exception as e:
                        self.cells[c] = [-1, 0]
                        site.close()
                        fails += 1
                        if fails > 1:  # one reconnect, then give its chunks away
                            self.errors[i] = f"{self.peers[i]['name']}: {e or type(e).__name__}"
                            return False
            return True
        finally:
            site.close()

    async def _get_chunk(self, site, i, c, url, f):
        start, n = c * self.chunk, self._len(c)
        hdr = {"Range": f"bytes={start}-{start + n - 1}"}
        if self.etag:
            hdr["If-Range"] = self.etag
        st, h = await site.get(url, hdr)
        if st == 200 or (st == 206 and self.etag and h.get("etag", self.etag) != self.etag):
            raise DownloadError("The file changed on the server during the download")
        if st != 206:
            raise ConnectionError(f"site answered HTTP {st}")
        if content_range(h) != (start, start + n - 1, self.size):
            raise DownloadError("The site sent different bytes than requested")
        self.cells[c] = [i, 0]
        left = n
        while left:
            d = await site.read(left)
            f.seek(start + n - left)
            f.write(d)
            left -= len(d)
            self.cells[c][1] += len(d)
            self.got[i] += len(d)
        if h.get("connection", "").lower() == "close":
            site.close()
