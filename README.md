# Peer Downloader

Download a file through several volunteers' laptops at once. Each volunteer
("node") carries only some of the file, encrypted. Your laptop joins the pieces
and prints the SHA-256 of the result.

This is a learning project about trust. A VPN moves your trust from your ISP to
one VPN company; this spreads it over several people instead. It is not a
system-wide VPN, and you should not rely on it for real anonymity.

**Contents:** [Quick start](#quick-start) · [The idea](#the-idea) ·
[A download, step by step](#a-download-step-by-step) ·
[Encryption](#encryption) · [Finding nodes](#finding-nodes) ·
[What a node does](#what-a-node-does) · [The web page](#the-web-page) ·
[Who learns what](#who-learns-what) · [Limitations](#limitations) ·
[Using nodes on other networks](#using-nodes-on-other-networks) ·
[Troubleshooting](#troubleshooting) · [Code map](#code-map) ·
[Testing](#testing) · [Related work](#related-work)

## Quick start

You need Python 3.11 or newer. There are no packages to install. Nodes also need
the `openssl` command, which macOS and most Linux systems have. Windows is
untested.

Copy this folder to each laptop and run:

    python3 app.py

Your browser opens a local page. Then:

1. **Laptop A:** click **Join as a node** with the code blank. It shows a code.
2. **Laptop B:** enter that code and click **Join as a node**.
3. **Laptop C:** enter that code, click **Download files**, and paste an
   `https://` link, such as `https://proof.ovh.net/files/10Mb.dat`.

On the same Wi-Fi, nodes should appear by themselves. If one doesn't, type the
address shown on its page into **Not listed?**. If macOS asks about local network
access or incoming connections, allow it.

| Option | Meaning |
|---|---|
| `--folder PATH` | Where to save files (default `~/Downloads`) |
| `--no-browser` | Print the page's link instead of opening it |

## The idea

```
          ┌──> node A ──┐
   you ───┤             ├──> website
          └──> node B ──┘
```

The original idea was to split each packet over several nodes. An ordinary
website can't rejoin packets like that: TCP identifies a connection by its
addresses, so pieces arriving from different IPs look like different visitors.

So this splits *requests* instead. HTTP lets a client ask for part of a file
("give me bytes 0 to 999"). Each node carries separate, normal connections to
the website, and your laptop does the joining. The website needs no changes.

Words used below:

| Word | Meaning |
|---|---|
| User | The laptop downloading a file |
| Node | A laptop relaying connections for users |
| Network code | The shared secret that lets laptops use each other |
| Chunk | One byte range of the file |
| Link | The encrypted connection between a user and a node |

## A download, step by step

1. **Choose nodes.** The download uses every node listed when you click
   Download. Nodes that appear later wait for the next download.
2. **Ask about the file.** Through the first working node, the app requests one
   byte of the file. It follows up to 5 redirects, HTTPS only. The reply gives
   the file's size and, usually, an ETag (a version label).
3. **Cut it into chunks.** There are at most 96, and each is at least 16 KB. A
   file of 16 KB or less is therefore one chunk, and isn't really split.
4. **Assign chunks.** They are dealt out like cards: A, B, A, B. This is fixed up
   front, so a fast node doesn't end up with more than its share.
5. **Fetch.** All nodes work at once, each fetching its chunks in order over a
   reused connection. Each reply must match the exact range and total size
   requested. If the site gave a strong ETag, a changed file stops the download.
6. **Write.** Bytes go straight to their position in a hidden `.part` file.
7. **Handle failures.** If a chunk fails, the node gets one reconnect. If it
   fails again, its unfinished chunks are dealt to the surviving nodes, which
   then see more than their original share. If no nodes survive, the download
   fails.
8. **Finish.** The app hashes the file and moves it into place under a safe name.
   It never overwrites an existing file (`file (1).zip`, and so on). A failed or
   stopped download removes its `.part` file.

If the site ignores ranges, one node carries the whole file, and the page says so.

The SHA-256 is displayed, not checked against anything. Compare it with one
published by the file's author if there is one.

## Encryption

There are two layers, one inside the other:

```
you ═══════ link (TLS + network code) ═══════ node ─────────────── website
you ─────────────── HTTPS, checked against the website's certificate ─ website
```

### Inner layer: you to the website

This is ordinary HTTPS from your laptop all the way to the website. The website's
certificate is checked on your laptop. A node can drop or delay data, but it
can't read or alter it without breaking the connection.

### Outer layer: you to the node

This hides the website's name from people on your network and proves both sides
know the network code.

Each node makes a throwaway TLS certificate when it starts. By itself that proves
nothing, so after the TLS handshake:

| Step | Sender | Message |
|---|---|---|
| 1 | Node | 16 random bytes |
| 2 | User | 16 random bytes + `HMAC(key, "client", both randoms, node certificate)` |
| 3 | Node | `HMAC(key, "node", both randoms, node certificate, node ID)` + node ID |
| 4 | User | Destination length + `host:port` (length 0 means "just checking") |
| 5 | Node | Status byte + message length + error message, if any |
| 6 | Both | Bytes are relayed unchanged |

Because the proofs cover the certificate, someone in the middle would have to
present a different one, and the proofs wouldn't match. A node disconnects anyone
who fails step 2 before accepting a destination.

### The network code

A code is 80 random bits written as 16 letters and digits. It is turned into a
key and never sent itself. Being random and long is what stops people guessing
it offline, so codes are generated rather than chosen.

Everyone shares one code. There are no accounts, and you can't remove one person:
you need to start a new network with a new code.

## Finding nodes

Every 2 seconds, a node announces its random ID, computer name and port on UDP
port 47801. It tries multicast, global broadcast and the local subnet's
broadcast, because some networks or VPNs block one or more of these.

Announcements carry an HMAC, so a laptop without the code can't invent one. They
aren't encrypted: others on the network can see that a node exists, and its name.
A copied announcement could list a wrong address, but whatever is there would
still fail the link's proof.

A node that goes quiet for 8 seconds drops off the list. Nodes are listed once by
ID even if reachable in several ways. Nodes added by hand stay until you leave.

Announcements don't cross the internet, so remote nodes are added by hand. There
is no central directory.

## What a node does

A node listens on TCP port 47800, or any free port if that is taken. For each
authenticated user it looks up the website's name and relays bytes both ways. The
lookup happens on the node, so your own DNS provider doesn't see it.

To limit misuse, a node:

- relays only to port 443
- refuses private, loopback, link-local and other non-public addresses, so users
  can't reach its home network
- connects to the exact IP it checked, so a second DNS answer can't swap it
- handles at most 64 connections and closes idle ones after 60 seconds

Its page lists the latest 100 connections: who asked, which site, bytes each way,
and the latest 32 bytes, which are encrypted. This record is kept in memory and
disappears when you leave node mode. It shows what *any* node could record; a
dishonest one could save it forever.

## The web page

A browser tab can't accept connections from other laptops, so `app.py` does the
networking and the page is its display. The page asks for an update four times a
second.

- **Dots** are drawn when bytes really arrived through a node. They are not
  individual network packets, which the operating system handles.
- **Squares** are the file's chunks, colored by the node that carried each one.

The page is served only on `127.0.0.1` at a random port. Its link holds a random
token, and requests without it are refused, so other websites can't control the
app. Don't share that link.

## Who learns what

| | Your IP | The site | File contents | Full file path |
|---|---|---|---|---|
| Your ISP | yes | no* | no | no |
| Node | yes | yes | no | no |
| Website | no* | yes | yes | yes |
| Others on your Wi-Fi | local address | no* | no | no |

\* Only when no node shares your internet connection. A node on your own network
makes its requests from your public IP, visible to your ISP and the website.

Also:

- A node on an overlay such as Tailscale sees your address there, which may
  identify you just as well.
- A node learns roughly how many bytes it carried and when. From its share and
  the number of nodes, it could estimate the file's size.
- The website can tell that the pieces belong together by their timing and
  matching ranges. It can also see that the requests didn't come from a browser.
- The app sends no cookies or login. A link containing a personal token still
  identifies you to the website.

### Compared with other setups

| | Direct | One VPN | This | This + second hop (not built) |
|---|---|---|---|---|
| Website sees your IP | yes | no | no* | no* |
| ISP sees the site | yes | no | no* | no* |
| Parties knowing both you and the site | ISP, website | VPN | every node used | none alone |
| Share of the file one relay carries | - | all | part | part |

### What splitting does, and doesn't

Splitting limits how much each node handles and makes the file's size harder to
see. It does **not** hide that you visited the site: one chunk reveals that as
well as the whole file. In fact, more nodes means more people who know. HTTPS,
not splitting, is what hides the contents.

The fix is a second hop:

```
you ──> A1 ──> B1 ──> website
you ──> A2 ──> B2 ──> website
```

The A nodes would know you but not the site, and the B nodes the site but not
you. They could still work together or compare timing.

## Limitations

- HTTPS downloads only. It doesn't carry browsing or other apps' traffic.
- No logins, cookies, custom headers, pausing or resuming.
- One download at a time.
- Links tied to one IP address can fail, since each node has a different one.
- Empty files may fail, because there is no first byte to ask for.
- Without a strong ETag, a file that changes mid-download but keeps its size
  isn't detected.
- The slowest node sets the pace, because shares are fixed.
- Each layer adds some overhead. In one 10 MB test, nodes relayed about 2.6% more
  than the file data.
- Anyone with the code can run many nodes and see more of your activity.

**If you run a node:** websites see your IP for other people's downloads. Give
the code only to people you trust, and stop the app when you are done.

## Using nodes on other networks

Home routers usually block incoming connections. Only the node needs to be
reachable. Tailscale is the simplest way:

1. Node owner: install Tailscale and share just that machine with you from its
   admin page (Machines > ⋯ > Share).
2. Node owner: run the app, join as a node, and privately send you the code and
   their `100.x.x.x` Tailscale address.
3. You: install Tailscale, accept the share, and run the app with that code.
4. Under **Not listed?**, add `100.x.x.x:47800`, using the port shown on the
   node's page. That page's own address is probably a home address that won't
   work from outside.

Forwarding TCP port 47800 on the node's router also works, but exposes the port
to the internet, with the code as its protection.

To hide your IP, every node must be off your internet connection. To check which
IP a website sees, compare these with one remote node added:

- in the app, download `https://api.ipify.org` and open the saved file
- in a terminal, run `curl -4 https://api.ipify.org`

## Troubleshooting

| Problem | Try |
|---|---|
| No nodes appear | Check that the codes match, allow local network access, or add the address by hand. Guest Wi-Fi often blocks laptops from each other. |
| "node refused the connection" | The code is different |
| Connection times out | Firewall, router, wrong address or port, or another VPN |
| "Only plain https:// links are supported" | The link, or a redirect, isn't HTTPS |
| "refusing to connect to a private address" | The site's name points to a private network |
| "The site answered with HTTP 403" | The site refused the node or needs a login |
| Certificate error | The site's certificate is invalid, or Python has no root certificates (on macOS, run Python's "Install Certificates") |
| "Nodes need the 'openssl' command" | Install OpenSSL on that node |
| Page says it lost contact | Restart `app.py` and use its new link |

## Code map

| File | Job |
|---|---|
| `app.py` | Starts everything; switches modes; serves the local page |
| `index.html` | The page and its animation |
| `p2p/link.py` | Network code, encrypted link and its handshake |
| `p2p/node.py` | Relaying, safety rules, and the record of what a node saw |
| `p2p/discovery.py` | Announcing and finding nodes |
| `p2p/download.py` | Chunks, HTTP requests, failures, joining and hashing |
| `test_app.py` | Tests |

The networking runs in one asyncio loop. The page's web server runs in threads
and hands actions to that loop.

## Testing

    python3 -m unittest -v

The tests run real nodes and a small HTTPS site on your own machine. Some break
connections on purpose, so tracebacks can appear in a passing run; look for `OK`
at the end. They cover an even split, sites without ranges, a dead node, a node
dying mid-download, an untrusted website certificate, a wrong code, refused
destinations, and safe file names.

Three copies on one Mac have also downloaded a 10 MB file from a real website: the
split was 50/50 and the hash matched a direct download. Separate laptops,
Tailscale, Linux and Windows have not been confirmed.

## Related work

- **Tor** and **I2P**: volunteer networks with several hops
- **Tor Conflux** and **TrafficSliver**: splitting traffic over Tor circuits
- **Information Slicing** (2007): sending pieces along separate peer-to-peer paths
- **Nym**: a mixnet where packets take independent routes
- **BitTorrent** and **aria2**: downloading pieces and joining them, for speed

Next steps: add the second hop, and measure what each node learns with one path,
split paths, and split paths with two hops.
