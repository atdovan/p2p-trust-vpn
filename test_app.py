"""Run: python3 -m unittest -v"""
import asyncio
import hashlib
import os
import ssl
import subprocess
import tempfile
import unittest

from p2p import discovery, link
from p2p.download import Download, safe_name
from p2p.node import Node, is_public

DATA = os.urandom(3_000_000)


class Website:
    """Small HTTPS server with range support."""

    def __init__(self, ranges=True):
        self.ranges = ranges

    async def start(self, d):
        key, crt = os.path.join(d, "k"), os.path.join(d, "c")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", key, "-out", crt], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0, ssl=ctx)
        self.tls = ssl.create_default_context(cafile=crt)
        self.url = f"https://localhost:{self.server.sockets[0].getsockname()[1]}/a/file.bin"

    async def serve(self, r, w):
        try:
            while True:
                head = (await r.readuntil(b"\r\n\r\n")).decode()
                rng = [x for x in head.split("\r\n") if x.lower().startswith("range:")]
                if self.ranges and rng:
                    a, b = map(int, rng[0].split("=")[1].split("-"))
                    b = min(b, len(DATA) - 1)
                    body = DATA[a:b + 1]
                    top = f"206 X\r\nContent-Range: bytes {a}-{b}/{len(DATA)}\r\nETag: \"v1\""
                else:
                    body, top = DATA, "200 OK"
                w.write(f"HTTP/1.1 {top}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
                await w.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            w.close()


class Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = link.parse_code(link.new_code())
        self.nodes, self.peers = [], []
        for i in range(2):
            n = Node(self.key, allow_private=True)
            await n.start(0)
            self.nodes.append(n)
            self.peers.append({"id": n.id, "name": f"n{i}", "host": "127.0.0.1", "port": n.port})

    async def asyncTearDown(self):
        for n in self.nodes:
            await n.stop()

    async def download(self, site):
        await site.start(self.tmp.name)
        out = os.path.join(self.tmp.name, "out")
        d = Download(site.url, self.peers, self.key, out, site.tls)
        await asyncio.wait_for(d.run(), 60)
        return d

    def check(self, d):
        self.assertEqual(d.status, "done", d.message)
        self.assertEqual(d.sha256, hashlib.sha256(DATA).hexdigest())
        self.assertEqual(os.listdir(os.path.dirname(d.path)), ["file.bin"])

    async def test_split_evenly(self):
        d = await self.download(Website())
        self.check(d)
        for i, n in enumerate(self.nodes):
            self.assertAlmostEqual(d.got[i] / len(DATA), 0.5, delta=0.02)
            # The node's own record agrees, allowing for encryption overhead.
            self.assertLess(sum(e["down"] for e in n.log), len(DATA) * 0.56)

    async def test_no_range_support(self):
        d = await self.download(Website(ranges=False))
        self.check(d)
        self.assertFalse(d.split)

    async def test_dead_node(self):
        self.peers[1]["port"] = 1
        self.check(await self.download(Website()))

    async def test_node_dies_midway(self):
        site = Website()
        real = site.serve
        async def slow(r, w):
            drain = w.drain
            async def d():
                await drain()
                await asyncio.sleep(0.02)
            w.drain = d
            await real(r, w)
        site.serve = slow
        async def kill():
            while sum(e["down"] for e in self.nodes[1].log) < 300_000:
                await asyncio.sleep(0.01)
            await self.nodes[1].stop()
        k = asyncio.ensure_future(kill())
        d = await self.download(site)
        await asyncio.wait_for(k, 5)
        self.check(d)
        self.assertIn(1, d.errors)
        self.assertGreater(d.got[1], 0)

    async def test_untrusted_website_cert(self):
        site = Website()
        await site.start(self.tmp.name)
        d = Download(site.url, self.peers, self.key, self.tmp.name + "/out")
        await d.run()
        self.assertEqual(d.status, "failed")
        self.assertEqual(os.listdir(self.tmp.name + "/out"), [])

    async def test_wrong_code(self):
        with self.assertRaises(link.LinkError):
            await link.ping("127.0.0.1", self.nodes[0].port, link.parse_code(link.new_code()))

    async def test_node_refuses_private_and_other_ports(self):
        n = Node(self.key)
        await n.start(0)
        self.nodes.append(n)
        for dest in ("127.0.0.1:443", "localhost:443", "192.168.1.1:443", "1.1.1.1:22"):
            with self.assertRaises(link.LinkError):
                await link.dial_through("127.0.0.1", n.port, self.key, dest)

    async def test_public_lobby(self):
        n = Node(link.PUBLIC_KEY, allow_private=True, public=True)
        await n.start(0)
        self.nodes.append(n)
        self.assertEqual(await link.ping("127.0.0.1", n.port, link.PUBLIC_KEY), n.id)
        # The lobby key doesn't open private nodes, nor a private code a public one.
        with self.assertRaises(link.LinkError):
            await link.ping("127.0.0.1", self.nodes[0].port, link.PUBLIC_KEY)
        with self.assertRaises(link.LinkError):
            await link.ping("127.0.0.1", n.port, self.key)
        self.assertFalse(n._welcome("8.8.8.8"))
        self.assertTrue(n._welcome("100.85.1.2"))
        n.users["10.0.0.9"] = 9
        self.assertFalse(n._welcome("10.0.0.9"))
        self.peers = [{"id": n.id, "name": "pub", "host": "127.0.0.1", "port": n.port}]
        self.key = link.PUBLIC_KEY
        self.check(await self.download(Website()))

    async def test_tailscale_scan(self):
        machines = discovery.tailscale_peers({"Peer": {
            "a": {"Online": True, "HostName": "pal", "TailscaleIPs": ["fd7a::1", "127.0.0.1"]},
            "b": {"Online": False, "HostName": "off", "TailscaleIPs": ["100.64.0.9"]},
            "c": {"Online": True, "HostName": "none", "TailscaleIPs": None}}})
        self.assertEqual(machines, [("127.0.0.1", "pal")])
        self.assertEqual(discovery.tailscale_peers({"Peer": None}), [])
        f = discovery.Finder(self.key)
        await f.scan(machines, self.nodes[0].port)
        self.assertEqual([(p["id"], p["name"]) for p in f.live()], [(self.nodes[0].id, "pal")])
        other = discovery.Finder(link.PUBLIC_KEY)
        await other.scan(machines, self.nodes[0].port)
        self.assertEqual(other.live(), [])

    async def test_nodes_see_each_other(self):
        a, b = self.nodes
        fa, fb = (discovery.Finder(self.key, {"id": n.id, "name": f"n{i}", "port": n.port})
                  for i, n in enumerate((a, b)))
        a.on_visit, b.on_visit = fa.visit, fb.visit
        # Only a can reach b, as with a one-way Tailscale share.
        await fa.scan([("127.0.0.1", "b")], b.port)
        for _ in range(50):
            if fb.visitors:
                break
            await asyncio.sleep(0.02)
        self.assertEqual([(p["id"], p["usable"]) for p in fa.listing()], [(b.id, True)])
        self.assertEqual([(p["id"], p["usable"]) for p in fb.listing()], [(a.id, False)])
        self.assertEqual(fb.live(), [])
        # Once b can reach a too, it is usable and listed once.
        await fb.scan([("127.0.0.1", "a")], a.port)
        self.assertEqual([(p["id"], p["usable"]) for p in fb.listing()], [(a.id, True)])
        # A node never lists itself, and bad introductions are ignored.
        await fa.scan([("127.0.0.1", "me")], a.port)
        self.assertNotIn(a.id, [p["id"] for p in fa.live()])
        fa.visitors.clear()
        for bad in ([], {}, {"id": 1, "name": "x", "port": "y"}, None):
            fa.visit(bad, "127.0.0.1")
        self.assertEqual(fa.visitors, {})

    async def test_scan_says_why(self):
        f = discovery.Finder(link.PUBLIC_KEY)
        await f.scan([("127.0.0.1", "pal")], self.nodes[0].port)
        self.assertIn("different network", f.trouble["pal"])
        await f.scan([("127.0.0.1", "pal")], 1)
        self.assertIn("not running as a node", f.trouble["pal"])

    def test_helpers(self):
        for ip in ("10.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "100.64.0.1",
                   "64:ff9b::a00:1", "224.0.0.1"):
            self.assertFalse(is_public(ip), ip)
        self.assertTrue(is_public("1.1.1.1"))
        self.assertEqual(safe_name("https://x/a/..%2f..%2fetc%2fpasswd"), "passwd")
        self.assertEqual(safe_name("https://x/"), "download")


if __name__ == "__main__":
    unittest.main()
