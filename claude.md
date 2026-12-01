
Overview:

An application to create zero trust principles but with vpns. The problem with vpns is you take the trust from your ISP to your VPN provider. Now, we will do a p2p vpn client (just for theory) where anyone can download the repo/run the app. where there will be a list of nodes (people running the app that opted in to be a node) then when you connect, you send your traffic to or through multiple different nodes at once. so say you send a packet that gets split into 3 parts, each part goes through a different node and then gets pieced back together before arrival. so each node only sees part of the picture. is this possible? so for example.

user: 0.0.0.0
node1: 1.0.0.0
node2: 2.0.0.0
node3: 3.0.0.0

dst: 4.0.0.0 (website)

user sends packet to dst, app splits that packet into 3, then sends them through the nodes, the website is listening and gets the 3 packets in order, which then sends it back to one or some of the nodes which forward it back to user