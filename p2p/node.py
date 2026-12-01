"""Node mode: relay HTTPS connections, and record what this node could see."""
import asyncio
import collections
import ipaddress
import json
import secrets
import socket
import time

from . import link

PORT = 47800
MAX_CONNS = 64
PUBLIC_PER_USER = 8
IDLE = 60
TRANSLATED = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "2002::/16")]


def is_public(ip):
    a = ipaddress.ip_address(ip)
    a = getattr(a, "ipv4_mapped", None) or a
    if a.version == 6 and any(a in n for n in TRANSLATED):
        return False
    return a.is_global and not a.is_multicast


class Node:
    def __init__(self, key, allow_private=False, public=False):
        self.key, self.allow_private, self.public = key, allow_private, public
        self.on_visit = None  # called with (details, ip) when a node says hello
        self.users = collections.Counter()  # open connections per address
        self.id = secrets.token_hex(link.ID_LEN // 2)
        self.tls, self.cert = link.make_server_tls()
        self.log, self.active, self.port = [], 0, None
        self.tasks = set()

    async def start(self, port=PORT):
        try:
            self.server = await asyncio.start_server(self._serve, "0.0.0.0", port, ssl=self.tls)
        except OSError:  # port taken: use any free one
            self.server = await asyncio.start_server(self._serve, "0.0.0.0", 0, ssl=self.tls)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self):
        self.server.close()
        for t in list(self.tasks):
            t.cancel()

    async def _serve(self, r, w):
        task = asyncio.current_task()
        self.tasks.add(task)
        ip = w.get_extra_info("peername")[0]
        self.active += 1
        self.users[ip] += 1
        try:
            if self.active <= MAX_CONNS and self._welcome(ip):
                await self._handle(r, w)
        except (link.LinkError, OSError, asyncio.IncompleteReadError, asyncio.TimeoutError,
                asyncio.CancelledError, ValueError):
            pass
        finally:
            self.active -= 1
            self.users[ip] -= 1
            if not self.users[ip]:
                del self.users[ip]
            self.tasks.discard(task)
            w.close()

    def _welcome(self, ip):
        # A public node serves its Wi-Fi and Tailscale, never the open
        # internet, so a forwarded port can't make it everyone's proxy.
        return not self.public or (not is_public(ip) and self.users[ip] <= PUBLIC_PER_USER)

    async def _handle(self, r, w):
        async with asyncio.timeout(link.TIMEOUT):
            await link.accept_peer(r, w, self.cert, self.key, self.id)
            n = (await r.readexactly(1))[0]
            if n == 0:
                # Just a ping. Another node may add its details.
                n = (await r.readexactly(1))[0]
                hello = json.loads(await r.readexactly(n))
                if self.on_visit:
                    self.on_visit(hello, w.get_extra_info("peername")[0])
                return
            dest = (await r.readexactly(n)).decode("ascii", "replace")
        try:
            ur, uw = await self._connect(dest)
        except (OSError, ValueError, asyncio.TimeoutError, link.LinkError) as e:
            msg = (str(e) or "connection timed out").encode()[:255]
            w.write(bytes([1, len(msg)]) + msg)
            await w.drain()
            return
        entry = {"time": time.time(), "from": w.get_extra_info("peername")[0], "dest": dest,
                 "up": 0, "down": 0, "sample": "", "open": True}
        self.log.append(entry)
        del self.log[:-100]
        try:
            w.write(b"\0\0")
            await w.drain()
            pumps = [asyncio.ensure_future(self._pump(r, uw, entry, "up")),
                     asyncio.ensure_future(self._pump(ur, w, entry, "down"))]
            try:
                await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for p in pumps:
                    p.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        finally:
            entry["open"] = False
            uw.close()

    async def _connect(self, dest):
        host, _, port = dest.rpartition(":")
        if not self.allow_private and port != "443":
            raise link.LinkError("only HTTPS (port 443) is relayed")
        infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(
            host.strip("[]"), int(port), type=socket.SOCK_STREAM), 10)
        infos.sort(key=lambda i: i[0] != socket.AF_INET)
        # Never relay into this laptop's own network. Dial the checked IP
        # itself so a second DNS answer can't swap it.
        ips = [i[4][0] for i in infos if self.allow_private or is_public(i[4][0])]
        if not ips:
            raise link.LinkError("refusing to connect to a private address")
        err = None
        for ip in ips[:3]:
            try:
                return await asyncio.wait_for(asyncio.open_connection(ip, int(port)), 6)
            except (OSError, asyncio.TimeoutError) as e:
                err = e
        raise err

    async def _pump(self, r, w, entry, way):
        while data := await asyncio.wait_for(r.read(65536), IDLE):
            entry[way] += len(data)
            if way == "down":
                entry["sample"] = data[:32].hex(" ")
            w.write(data)
            await w.drain()
