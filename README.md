# Peer Downloader

Download a file through several volunteers' laptops at once. Each volunteer
("node") carries only some of the file, encrypted. Your laptop joins the pieces
and prints the SHA-256 of the result.

This is a learning project about trust. A VPN moves your trust from your ISP to
one VPN company; this spreads it over several people instead. It is not a
system-wide VPN, and you should not rely on it for real anonymity.

**Contents:** [Set it up](#set-it-up) ·
[Make a node reachable](#make-a-node-reachable) · [The idea](#the-idea) ·
[A download, step by step](#a-download-step-by-step) ·
[Encryption](#encryption) · [Finding nodes](#finding-nodes) ·
[What a node does](#what-a-node-does) · [The web page](#the-web-page) ·
[Who learns what](#who-learns-what) · [Limitations](#limitations) ·
[Troubleshooting](#troubleshooting) · [Code map](#code-map) ·
[Testing](#testing) · [Related work](#related-work)

## Set it up

### 1. Pick a role

| You want to | Role | Must others be able to reach you? |
|---|---|---|
| Download files | User | No. You need no router changes. |
| Relay for others | Node | Yes. See [Make a node reachable](#make-a-node-reachable). |

There are two ways to find each other:

- **Public lobby:** no code. Nodes that chose **Join as public** are listed for
  anyone on their Wi-Fi, or anyone who can reach their machine over Tailscale.
- **Network code:** private. Only people with the same code can use the nodes.

There is no internet-wide list. A laptop has one role at a time.

### 2. Install

You need Python 3.11 or newer and Git. There are no Python packages to install.

| System | Python and Git | Nodes also need OpenSSL |
|---|---|---|
| macOS | Python from [python.org](https://www.python.org/downloads/); Git comes with `xcode-select --install` | Already there |
| Debian 12+, Ubuntu 24.04+ | `sudo apt install python3 git openssl` | Included in that command |
| Windows (untested) | Python from python.org, and [Git](https://git-scm.com/downloads) | Found inside Git for Windows |

On Windows, nodes also need the [firewall step](#windows-firewall).

Check with `python3 --version` (on Windows, `python --version`). On a macOS
or Linux node, also run `openssl version`.

    git clone https://github.com/atdovan/p2p-trust-vpn.git
    cd p2p-trust-vpn
    python3 app.py

On Windows, use `python app.py`. A local page opens in your browser. Keep the
terminal open while you use it, and press Ctrl+C to quit. To update later, run
`git pull` and start it again.

### 3a. Be a node

**Public:** click **Join as public**. That's all. On Wi-Fi you are listed by
yourself. Over Tailscale, you are listed for people you shared the machine with,
as long as the node uses port 47800 (the page warns you if not).

**With a code:** enter an existing code, or leave it blank to make one, and click
**Join with a code**. Privately send users the code, and your address if they
aren't on your Wi-Fi or Tailscale.

Allow incoming connections if your system asks. Leave the app running, and the
laptop awake, while others use it. See [Make a node
reachable](#make-a-node-reachable) for people on other networks.

Websites will see *your* IP for other people's downloads. Read [Before you run a
node](#before-you-run-a-node) first.

### 3b. Download through nodes

1. Click **Download files**. Leave the code blank for the public lobby, or enter
   a code to use only that network's nodes.
2. Nodes on your Wi-Fi and Tailscale are listed by themselves, usually within 15
   seconds. For others, type the address into **Not listed?** and click **Add**.
3. Wait until you have at least two nodes if you want the file to be split.
4. Paste an `https://` link, such as `https://proof.ovh.net/files/10Mb.dat`, and
   click **Download**. Files go to `~/Downloads`.

### 4. Check that your IP is hidden

Add only nodes outside your own network. Download `https://api.ipify.org` in the
app and open the saved file, then compare it with:

    curl -4 https://api.ipify.org

Different addresses mean the website saw a node instead of you. Same address
means the node shares your internet connection. Repeat for each node.

### Options

| Option | Meaning |
|---|---|
| `--folder PATH` | Where to save files (default `~/Downloads`) |
| `--no-browser` | Print the page's link instead of opening it |

## Make a node reachable

Public nodes accept only Wi-Fi and Tailscale users, so methods B and C need a
code.

Only nodes need this. Users just connect outward. Choose one:

| Method | Cost | Needs an account? | Good for |
|---|---|---|---|
| A. Same Wi-Fi | Free | No | Trying it out (doesn't hide your IP) |
| B. Port forwarding | Free | No | A home node whose router you control |
| C. Rented server | Paid | With the host | A node that is always on |
| D. Tailscale | Free for personal use | Yes, both people | Routers you can't change |

### Windows firewall

Windows often blocks the node silently: it looks fine on that laptop, but others
get no answer. On the Windows laptop, open PowerShell **as administrator**.

First see whether Windows saved a block for Python, which would override an allow:

    Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True | Where-Object { ($_ | Get-NetFirewallApplicationFilter).Program -like '*python*' } | Format-Table Name, DisplayName

If any are listed and you want to remove a block, disable it by its name:
`Disable-NetFirewallRule -Name 'NAME'`. That affects other Python programs too.

Then allow the app for Tailscale and the local network only:

    New-NetFirewallRule -DisplayName "Peer Downloader" -Direction Inbound -Protocol TCP -LocalPort 47800 -RemoteAddress 100.64.0.0/10,LocalSubnet -Action Allow

To undo it later: `Remove-NetFirewallRule -DisplayName "Peer Downloader"`. To check
that the node is running: `Get-NetTCPConnection -LocalPort 47800 -State Listen`.

### A. Same Wi-Fi

Nothing to set up. Guest networks often block laptops from reaching each other.

### B. Port forwarding (no Tailscale)

1. On the node's page, note **Address on this Wi-Fi**, such as
   `192.168.1.20:47800`.
2. In your router's settings, reserve that local IP for the laptop so it doesn't
   change.
3. Forward external **TCP port 47800** to that local IP, port 47800. UDP isn't
   needed. If the page shows a port other than 47800, another copy of the app is
   probably running: close it and start again.
4. Allow Python through the laptop's firewall.
5. Find your public IPv4 address: `curl -4 https://api.ipify.org`
6. Give users `PUBLIC_IP:47800` and the code.

Test it from **another** network, such as a phone hotspot, since many routers
can't reach their own public address from inside. If the router's WAN address
doesn't match the one in step 5, your ISP probably shares addresses (CGNAT) and
forwarding won't work: use C or D. Home IPs can change, so recheck if users lose
the node. Remove the forward when you stop being a node.

### C. Rented server (no Tailscale)

Check that your host's rules allow relaying traffic for others.

1. Install as above on a Linux server with a public IPv4 address.
2. Allow TCP port 47800 in the server's and the host's firewalls.
3. Run `python3 app.py --no-browser`. It prints a link such as
   `http://127.0.0.1:51234/?t=...`.
4. On your own computer, using the port from that link:
   `ssh -L 51234:127.0.0.1:51234 you@SERVER_IP`
5. Open the printed link in your own browser and join as a node. Never open that
   page's port to the internet.
6. Give users `SERVER_IP:47800` and the code.

The app stops when its terminal closes, so run it inside `tmux`. Your hosting
company can see the server's traffic, as an ISP would.

### D. Tailscale

Tailscale gives the user a private route to the node, so no router changes are
needed. Having it installed isn't enough: the node's owner must also share their
machine with the user, and both must run this app.

**Node owner, once:**

1. Install [Tailscale](https://tailscale.com/download), sign in and turn it on.
2. In the [admin page](https://login.tailscale.com/admin/machines), open
   Machines > ⋯ next to the node's laptop > Share, and send the link to the user.
   This shares only that laptop.
3. Install this app ([step 2](#2-install)).

**User, once:**

1. Install Tailscale, sign in and turn it on.
2. Open the share link and accept it.
3. Install this app.

**Node owner, each time:**

1. Check that Tailscale is on, and turn off exit nodes and other VPNs: websites
   would see their IP instead of this connection's.
2. Run `python3 app.py` and click **Join as public**. Or use **Join with a code**
   and privately send the user the code.
3. Check for **Address over Tailscale** on the page. If it's missing, Tailscale is
   off.
4. Keep the laptop awake and the app running.

**User, each time:**

1. Check that Tailscale is on and other VPNs are off.
2. Run `python3 app.py` and click **Download files**, with the code blank for the
   public lobby.
3. Wait for the node to appear. If it doesn't, paste its address into **Not
   listed?** and click **Add**.
4. [Check that your IP is hidden](#4-check-that-your-ip-is-hidden), then download.

If **Add** fails, run `tailscale ping 100.x.x.x` with the node's address. No
reply means a Tailscale problem: check that the share was accepted and both sides
are on. A reply means Tailscale is fine: check the port, the app and the node's
firewall.

On a Mac without the `tailscale` command, use
`/Applications/Tailscale.app/Contents/MacOS/Tailscale ping 100.x.x.x`.

For several nodes, all join as public or all use the same code, and each owner shares their
machine with the user. Nodes don't need access to each other. One node hides your
IP; two or more also split the file.

### How public is the public lobby?

It is open to anyone who can already reach the node's laptop: people on the same
Wi-Fi, and people given access over Tailscale. It is not internet-wide, because
that needs a hosted directory and a way through routers.

The lobby's key is in the source code, so it keeps nobody out. To limit misuse,
public nodes refuse users from internet addresses (so a forwarded port doesn't
turn one into an open proxy) and allow 8 connections per address. Don't join as
public on Wi-Fi with people you don't trust, such as in a cafe.

The lobby doesn't prove who a node is. A fake node can see which sites you use and
can refuse to work, but can't read or change HTTPS downloads.

### Before you run a node

- Websites, and your ISP, will see downloads coming from your connection. You may
  get complaints, or be blocked, because of what someone else fetched.
- Public: anyone on your Wi-Fi or with Tailscale access can use you, and you
  can't block one person.
- With a code: share it only with people you trust. If it leaks, everyone must move to a
  new one.
- Check your ISP's or host's terms, and the rules of a work or school network.
- Stop the app when you are done.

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

The public lobby uses a fixed key from the source instead, so there the outer
layer authenticates nobody, and someone in the middle could see the site's name.

Everyone shares one code. There are no accounts, and you can't remove one person:
you need to start a new network with a new code.

## Finding nodes

Every 2 seconds, a node announces its random ID, computer name and port on UDP
port 47801. It tries multicast, global broadcast and the local subnet's
broadcast, because some networks or VPNs block one or more of these.

Announcements carry an HMAC, so a laptop without the code can't invent one
(for the public lobby, anyone can). They
aren't encrypted: others on the network can see that a node exists, and its name.
A copied announcement could list a wrong address, but whatever is there would
still fail the link's proof.

A node that goes quiet for 8 seconds drops off the list. Nodes are listed once by
ID even if reachable in several ways. Nodes added by hand stay until you leave.

Announcements don't cross Tailscale. So a user's app also runs `tailscale status`
every 10 seconds and checks port 47800 on each online machine it lists for a node
with the same code (or the public lobby). Other remote nodes are added by hand.
There is no central directory.

Nodes look for each other too, so every page shows the same kind of **Active
nodes** list. When one node reaches another, it introduces itself, so both are
listed even if only one can connect to the other. A node that can reach you, but
that you can't reach, is marked and isn't used for downloads. Tailscale machines
that don't answer are shown with the reason.

A Tailscale share works one way: the person it was shared with can connect to the
machine, but not the reverse. For both to use each other, each must share their
machine with the other.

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

## Troubleshooting

| Problem | Try |
|---|---|
| No nodes appear | Check that both sides use the same code or both use the public lobby, update both with `git pull`, allow local network access, or add the address by hand. Guest Wi-Fi often blocks laptops from each other. |
| "node refused the connection" | The code is different |
| "no answer on port 47800" | Join as a node on that laptop, and check its firewall ([Windows](#windows-firewall)) |
| "can reach you, but you can't reach it" | Same, or its owner hasn't shared the machine with you in Tailscale |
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
dying mid-download, an untrusted website certificate, a wrong code, the public
lobby, the Tailscale scan, nodes seeing each other, refused destinations, and safe file names.

Copies on one Mac have also downloaded a 10 MB file from a real website: the
split was 50/50 and the hash matched a direct download. One copy also reached
another through that Mac's Tailscale address. Not yet confirmed: separate
laptops, two different networks, port forwarding, a rented server, Linux and
Windows.

## Related work

- **Tor** and **I2P**: volunteer networks with several hops
- **Tor Conflux** and **TrafficSliver**: splitting traffic over Tor circuits
- **Information Slicing** (2007): sending pieces along separate peer-to-peer paths
- **Nym**: a mixnet where packets take independent routes
- **BitTorrent** and **aria2**: downloading pieces and joining them, for speed

Next steps: add the second hop, and measure what each node learns with one path,
split paths, and split paths with two hops.
