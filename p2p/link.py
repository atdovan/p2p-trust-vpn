"""The encrypted link between two laptops.

Each node makes a throwaway TLS certificate at launch. The certificate proves
nothing by itself, so both sides also prove they know the network code with an
HMAC that covers that certificate. A man in the middle has to present a
different certificate, so its proofs never match.
"""
import asyncio
import base64
import hashlib
import hmac
import os
import secrets
import ssl
import subprocess
import tempfile

ID_LEN = 8
TIMEOUT = 15


class LinkError(Exception):
    pass


def new_code():
    s = base64.b32encode(secrets.token_bytes(10)).decode()
    return "-".join(s[i:i + 4] for i in range(0, 16, 4))


def parse_code(code):
    """Turn a typed network code into a key."""
    s = "".join(c for c in code.upper() if c not in "- \t\r\n")
    try:
        if len(s) != 16:
            raise ValueError
        raw = base64.b32decode(s)
    except ValueError:
        raise LinkError("Network codes look like ABCD-EFGH-IJKL-MNOP") from None
    return mac(raw, b"p2p key v1")


def mac(key, *parts):
    h = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        h.update(len(p).to_bytes(4, "big") + p)
    return h.digest()


# The public lobby's key is in the source, so it keeps nobody out and doesn't
# authenticate nodes. HTTPS to the website still protects the file.
PUBLIC_KEY = mac(b"peer downloader public lobby", b"p2p key v1")


def make_server_tls():
    """Returns (ssl context, certificate bytes). Uses the openssl command."""
    with tempfile.TemporaryDirectory() as d:
        key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
        try:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-days", "365", "-subj", "/CN=node", "-keyout", key, "-out", crt],
                check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            raise LinkError("Nodes need the 'openssl' command, which failed or is missing") from e
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(crt, key)
        with open(crt) as f:
            return ctx, ssl.PEM_cert_to_DER_cert(f.read())


async def accept_peer(reader, writer, cert, key, node_id):
    """Node side. Raises LinkError unless the peer knows the code."""
    nonce = secrets.token_bytes(16)
    writer.write(nonce)
    hello = await reader.readexactly(16 + 32)
    cnonce, proof = hello[:16], hello[16:]
    if not hmac.compare_digest(proof, mac(key, b"client", nonce, cnonce, cert)):
        raise LinkError("wrong network code")
    nid = node_id.encode()
    writer.write(mac(key, b"node", nonce, cnonce, cert, nid) + nid)
    await writer.drain()


async def dial_peer(host, port, key):
    """Connect to a node. Returns (reader, writer, node_id)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False          # safe: the HMAC below authenticates
    ctx.verify_mode = ssl.CERT_NONE     # the certificate instead
    r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx), TIMEOUT)
    try:
        cert = w.get_extra_info("ssl_object").getpeercert(binary_form=True)
        nonce = await asyncio.wait_for(r.readexactly(16), TIMEOUT)
        cnonce = secrets.token_bytes(16)
        w.write(cnonce + mac(key, b"client", nonce, cnonce, cert))
        reply = await asyncio.wait_for(r.readexactly(32 + ID_LEN), TIMEOUT)
        if not hmac.compare_digest(reply[:32], mac(key, b"node", nonce, cnonce, cert, reply[32:])):
            raise LinkError("node could not prove it knows the network code")
        return r, w, reply[32:].decode()
    except asyncio.IncompleteReadError:
        w.close()
        raise LinkError("node refused the connection (different network code?)") from None
    except BaseException:
        w.close()
        raise


async def ping(host, port, key):
    _, w, node_id = await dial_peer(host, port, key)
    w.write(b"\0")
    w.close()
    return node_id


async def dial_through(host, port, key, dest):
    """Ask a node to connect to dest. The node does the DNS lookup."""
    d = dest.encode("idna" if not dest.isascii() else "ascii")
    if not 0 < len(d) < 256:
        raise LinkError("bad destination name")
    r, w, _ = await dial_peer(host, port, key)
    try:
        w.write(bytes([len(d)]) + d)
        status, n = await asyncio.wait_for(r.readexactly(2), 25)
        msg = await asyncio.wait_for(r.readexactly(n), TIMEOUT)
        if status:
            raise LinkError("node: " + msg.decode(errors="replace"))
        return r, w
    except BaseException:
        w.close()
        raise
