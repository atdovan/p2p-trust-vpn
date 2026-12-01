"""Finding nodes on the same Wi-Fi. Announcements are signed with the code."""
import asyncio
import hmac
import ipaddress
import json
import os
import shutil
import socket
import struct
import time

from . import link, node

GROUP, PORT = "239.77.80.67", 47801


def _local_ip(dest):
    """This laptop's address on the route to dest. Sends nothing."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dest, 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def lan_ip():
    return _local_ip("192.0.2.1") or "127.0.0.1"


def tailscale_ip():
    """This laptop's Tailscale address, or None. 100.100.100.100 is Tailscale's own."""
    ip = _local_ip("100.100.100.100")
    if ip and ipaddress.ip_address(ip) in ipaddress.ip_network("100.64.0.0/10"):
        return ip
    return None


def tailscale_peers(status):
    """(ip, name) of the reachable online machines in `tailscale status --json` output."""
    out = []
    for p in (status.get("Peer") or {}).values():
        v4 = [ip for ip in p.get("TailscaleIPs") or [] if "." in ip]
        if p.get("Online") and v4 and not p.get("ShareeNode"):
            out.append((v4[0], str(p.get("HostName") or v4[0])[:40]))
    return out


async def tailscale_status():
    exe = shutil.which("tailscale")
    mac_app = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
    if not exe and os.path.exists(mac_app):
        exe = mac_app
    if not exe:
        return {}
    p = None
    try:
        p = await asyncio.create_subprocess_exec(
            exe, "status", "--json", stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(p.communicate(), 10)
        return json.loads(out)
    except (OSError, ValueError, asyncio.TimeoutError):
        return {}
    finally:
        if p and p.returncode is None:
            p.kill()


async def announce(key, node_id, name, port):
    body = json.dumps({"id": node_id, "name": name, "port": port}).encode()
    pkt = link.mac(key, b"announce", body) + body
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    try:
        while True:
            # Networks and VPNs often block some of these, so try all three. The
            # last assumes a /24, which nearly all home and hotspot networks are.
            subnet = lan_ip().rsplit(".", 1)[0] + ".255"
            for addr in (GROUP, "255.255.255.255", subnet):
                try:
                    s.sendto(pkt, (addr, PORT))
                except OSError:
                    pass
            await asyncio.sleep(2)
    finally:
        s.close()


class Finder(asyncio.DatagramProtocol):
    """Keeps self.peers: node id -> {id, name, host, port, until, manual}."""

    def __init__(self, key, me=None):
        """me: this laptop's {id, name, port} if it is a node itself."""
        self.key, self.me, self.peers = key, me, {}
        self.visitors = {}  # nodes that reached us; maybe we can't reach them
        self.trouble = {}   # Tailscale machines that didn't answer: name -> why

    async def start(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("", PORT))
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         struct.pack("4s4s", socket.inet_aton(GROUP), b"\0\0\0\0"))
        except OSError:
            pass
        s.setblocking(False)
        self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: self, sock=s)
        self.scanner = asyncio.ensure_future(self._scan_forever())

    def stop(self):
        self.scanner.cancel()
        self.transport.close()

    async def _scan_forever(self):
        while True:
            try:
                await self.scan(tailscale_peers(await tailscale_status()))
            except Exception as e:  # keep looking whatever happens
                print("Tailscale scan failed:", e)
            await asyncio.sleep(10)

    async def scan(self, machines, port=node.PORT):
        """Broadcasts don't cross Tailscale, so ask each machine directly."""
        trouble = {}

        async def check(ip, name):
            try:
                nid = await asyncio.wait_for(link.ping(ip, port, self.key, self.me), 5)
                self._add(nid, name, ip, port, False, 30)
            except asyncio.TimeoutError:
                trouble[name] = (f"no answer on port {port}. Its firewall is blocking the app, "
                                 "or it isn't running as a node.")
            except ConnectionRefusedError:
                trouble[name] = "reachable, but not running as a node."
            except link.LinkError:
                trouble[name] = "running as a node, but in a different network (public or code)."
            except (OSError, ValueError) as e:
                trouble[name] = str(e) or type(e).__name__
        await asyncio.gather(*(check(*m) for m in machines))
        self.trouble = trouble

    def visit(self, hello, ip):
        """Another node reached this one and introduced itself."""
        try:
            nid, name, port = str(hello["id"])[:16], str(hello["name"])[:40], int(hello["port"])
        except (ValueError, KeyError, TypeError):
            return
        now = time.time()
        self.visitors = {k: v for k, v in self.visitors.items() if v["until"] > now}
        if len(self.visitors) < 100 or nid in self.visitors:
            self.visitors[nid] = {"id": nid, "name": name, "host": ip, "port": port,
                                  "until": now + 30}

    def listing(self):
        """Every active node we know of, for display. Only live() can be used."""
        live = self.live()
        ids, now = {p["id"] for p in live}, time.time()
        return [p | {"usable": True} for p in live] + [
            p | {"usable": False} for p in self.visitors.values()
            if p["id"] not in ids and p["until"] > now]

    def datagram_received(self, data, addr):
        sig, body = data[:32], data[32:]
        if not hmac.compare_digest(sig, link.mac(self.key, b"announce", body)):
            return
        try:
            m = json.loads(body)
            self._add(str(m["id"]), str(m["name"])[:40], addr[0], int(m["port"]), False, 8)
        except (ValueError, KeyError, TypeError):
            pass

    def _add(self, nid, name, host, port, manual, ttl=0):
        if self.me and nid == self.me["id"]:
            return  # our own announcement
        old = self.peers.get(nid)
        # One entry per node, even if it is reachable at several addresses.
        if old and not manual and (old["manual"] or
                                   (old["host"] != host and time.time() < old["until"])):
            return
        self.peers[nid] = {"id": nid, "name": name, "host": host, "port": port,
                           "until": time.time() + ttl, "manual": manual}

    async def add_manual(self, host, port):
        nid = await link.ping(host, port, self.key)
        self._add(nid, host, host, port, True)

    def live(self):
        now = time.time()
        return sorted((p for p in self.peers.values() if p["manual"] or now < p["until"]),
                      key=lambda p: p["id"])
