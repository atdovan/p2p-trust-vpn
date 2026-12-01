"""Finding nodes on the same Wi-Fi. Announcements are signed with the code."""
import asyncio
import hmac
import ipaddress
import json
import socket
import struct
import time

from . import link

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
    """Keeps self.peers: node id -> {id, name, host, port, seen, manual}."""

    def __init__(self, key):
        self.key, self.peers = key, {}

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

    def stop(self):
        self.transport.close()

    def datagram_received(self, data, addr):
        sig, body = data[:32], data[32:]
        if not hmac.compare_digest(sig, link.mac(self.key, b"announce", body)):
            return
        try:
            m = json.loads(body)
            self._add(str(m["id"]), str(m["name"])[:40], addr[0], int(m["port"]), False)
        except (ValueError, KeyError, TypeError):
            pass

    def _add(self, nid, name, host, port, manual):
        old = self.peers.get(nid)
        # One entry per node, even if it is reachable at several addresses.
        if old and not manual and (old["manual"] or
                                   (old["host"] != host and time.time() - old["seen"] < 8)):
            return
        self.peers[nid] = {"id": nid, "name": name, "host": host, "port": port,
                           "seen": time.time(), "manual": manual}

    async def add_manual(self, host, port):
        nid = await link.ping(host, port, self.key)
        self._add(nid, host, host, port, True)

    def live(self):
        now = time.time()
        return sorted((p for p in self.peers.values() if p["manual"] or now - p["seen"] < 8),
                      key=lambda p: p["id"])
