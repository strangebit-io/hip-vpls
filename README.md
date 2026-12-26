# About

Virtual Private LAN Services are common place in modern networking. 
This repository contains implementation of VPLS based on Host Identity Protocol.

# Introduction

Host Identity Protocol, or HIP, is layer 3.5 solution,
which was initially designed to split the dual role of the IP address: 
locator and identifier. Using HIP protocol one can solve not
only mobility problems, but also establish authenticated secure
channel. This repository contains simple implementation of HIP-VPLS.

HIP-VPLS runs on Linux. On macOS, Docker Desktop provides the Linux kernel
for the Mininet lab.

# Run Mininet from a Mac

Start Docker Desktop, then run these commands in the repository directory
in Terminal.

```sh
docker compose up -d --build
docker compose attach mininet
```

Press **Enter** if the prompt was already printed before you attached.
At `mininet>`, run these commands one at a time. The lab has four hosts, four
HIP routers and five Open vSwitch switches. The first few pings may time
out while the routers establish their HIP associations. If needed, wait
about 20 seconds and repeat the ping.

```text
mininet> nodes
mininet> h1 ping -c 5 h2
mininet> h3 ping -c 5 h4
```

Press **Ctrl+P**, then **Ctrl+Q** to detach and keep the lab running.
Docker may print `read escape sequence` when you detach.
Reconnect with `docker compose attach mininet`. Typing `exit` at the Mininet
prompt shuts down the topology and stops the container. Use
`docker compose up -d` to start it again or `docker compose down` to remove it.

## Observe a rekey

Compose defaults to `threads` mode with INFO logging. The routers check the
100-packet rekey threshold once per second. After the first ping succeeds,
send enough traffic to trigger a rekey and check r1's log.

```text
mininet> h1 ping -i 0.05 -c 150 h2
mininet> sh grep 'ESP rekey complete' router1/hipls.log
```

You can also watch the log from a second Mac terminal in the same directory.

```sh
docker compose exec mininet tail -f /lab/router1/hipls.log
```

## How the container starts

Docker runs `deploy.sh --install` when building the image. On every container
start, `deploy.sh --docker` copies the read-only router and topology mounts
into `/lab`, starts Open vSwitch and runs `hipls-mn.py`. The container has
its own network namespaces and no external network connection. Docker
provides terminal access without an SSH service or published ports.
Mininet may warn about resource limits because Docker restricts system-wide
kernel settings. If startup appears to stall, run
`docker compose logs --tail 30 mininet` and look for `*** Starting CLI`.

Use `docker compose restart mininet` after editing the router files. Rebuild
with `docker compose up -d --build` after editing `deploy.sh` or the Dockerfile.
The working copy and logs in `/lab` disappear on stop. Save any logs you want
to keep before stopping or restarting.

```sh
docker compose cp mininet:/lab/router1/hipls.log ./router1-docker.log
```

# Run directly on Linux

On Debian or Ubuntu, clone the repository and run the installer as root.
```
$ cd ~
$ git clone https://github.com/strangebit-io/hip-vpls.git
$ cd hip-vpls
$ sudo bash deploy.sh
```
The script installs Mininet and starts the topology. To start it again
without reinstalling dependencies, run the following in the project directory.

```
$ sudo bash deploy.sh --start
```

Base exchange should complete its execution in a few seconds. 

Once BEX is done, you should be able to ping h2 from h1 as follows (from the mininet):

```
mininet> h1 ping h2
```

You can view the progress of the BEX and other interaction in the logs:

```
$ tail -f router1/hipls.log
```

Other useful commands:

View ports' statuses
```
mininet> s4 ovs-ofctl show "s4"
```

Capture the packets between HIP switches:

```
mininet> r2 tcpdump -n -i r2-eth1 -w ipsec.pcap
```

# Kernel data plane

The original data plane handled every customer packet in Python (raw socket +
Python AES/HMAC), which capped throughput at ~170 Mbit/s. This branch adds a
kernel data plane that keeps the HIP control plane (BEX) in Python but moves
forwarding into the kernel: customer L2 frames are switched by a Linux bridge,
carried to the remote PE over a `gretap` (L2-over-GRE) tunnel, and protected by
kernel XFRM ESP using the keys HIP derived. The result is near line rate. See
[kernel.md](kernel.md) for the full design.

On native Linux, each router defaults to `kernel` in `hiplib/config/config.py`.
The `HIP_VPLS_MODE` environment variable overrides the setting on all four
routers. Use the same mode on both ends of every connection.

In Compose, switch to kernel mode with the following commands. Changing the
mode recreates the container. Run `docker compose up -d` without the override
to return to `threads` mode for packet-triggered rekeying.

```sh
HIP_VPLS_MODE=kernel docker compose up -d
docker compose attach mininet
```

Test it after starting the topology:

```
mininet> h1 ping -c 30 h2
```

The first replies are delayed: nothing forwards until the HIP base exchange
completes and the XFRM states are installed. Once you see ping replies, the
control plane has finished and the kernel ESP data plane is up. Confirm the
installed SAs on r1 (byte/packet counters climb under load):

```
mininet> r1 ip -s xfrm state list nokeys
```

