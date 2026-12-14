# Network security and OSPF failover in Kathará

I configured a 16-node network for my MSc Network Infrastructures coursework at Sapienza University of Rome. Two sites used the same private subnet. I had to keep the sites isolated, give authorized clients access through a VPN, and verify that traffic could reach the servers after a router link failed.

**Results** · 45/45 VPN connectivity probes returned after the NAT fix. All five probes sent after OSPF reconverged crossed the alternate link and received replies.

[Run the packet analysis](#run-the-packet-analysis) · [Inspect the event log](events.csv) · [Read the Python code](failover.py)

## Network design

The diagram shows physical links. The dashed link is the one I disabled for the failure test. The two client LANs both use 192.168.1.0/24 in separate broadcast domains.

```mermaid
flowchart LR
  A["PC1 · PC2"] --- R1 --- R2
  B["WS1 · WS2"] --- R4 --- R5
  R2 --- R3
  R2 --- R5
  R2 --- R6
  R5 --- R3
  R5 --- R6
  R6 --- R8 --- S1["S1 · VPN server"]
  R6 -.- R7
  R3 --- R7
  R7 --- C["S2 · SSH / S3 / S4"]
  classDef alt fill:#d1fae5,stroke:#047857,color:#064e3b
  class R3,R7 alt
```

Seven routers ran OSPF in area 0. R4 used a static default through R5. PC1, PC2 and R4 connected to S1 over OpenVPN. R4 translated traffic from both workstations to its own tunnel address, so the workstations needed no VPN software.

## Debugging a missing return path

PC1 could ping the VPN server, and the VPN server could ping S2. Yet PC1 received **zero replies to five pings** to S2. I captured packets on S1's outbound Ethernet interface and inspected them in Wireshark.

| Observation | Interpretation |
|---|---|
| Five requests left S1 with source `10.10.0.2` | VPN forwarding worked, but the tunnel address remained visible outside the VPN. |
| Core routers had a blackhole route for `10.0.0.0/8` | Replies addressed to the tunnel subnet had no usable return path through the core. |
| After source NAT, all 45 requests left S1 with source `10.50.0.100` | The existing edge translation on R8 could now handle the traffic. |

I limited masquerading on S1 to the VPN subnet leaving via Ethernet. I then repeated the test from five sources to three servers, with three probes per pair. All 15 combinations succeeded.

## Testing the access policy

- **Firewall** — Direct TCP connections to R7 port 8080 timed out from five outside hosts. All three hosts on its server LAN could connect. A control on port 8081 succeeded from PC1.
- **SSH** — WS2 authenticated to S2 with a public key. Disabling key authentication on the client produced a refusal. Password and interactive authentication were disabled on S2.
- **Forwarding** — I tested an SSH local forward through S2. A capture on S2 showed 14 SSH packets and 12 packets on the separate connection to R7. Three 12-byte messages were acknowledged. The leg between S2 and R7 carried plaintext, which illustrates where SSH encryption ends.

## Testing a link failure

Before the failure, R6 reached R7 directly. I disabled both ends of that link, waited 60 seconds and inspected the routing tables. R6 had two equal-cost next hops through R2 and R5. R7's only remaining full OSPF neighbor was R3.

I captured 102 frames on R3's interface facing R7. The trace contained 44 OSPF Hellos per router, four ARP frames and five matched ICMP request/reply pairs. The route tables establish the path change. The capture confirms traffic on the alternate link after convergence. The test did not measure the duration of the outage.

## Run the packet analysis

Use Python 3.9+ from this directory. The script uses only the standard library and runs offline.

```sh
python failover.py
```

The included CSV is a metadata export from the original capture. It preserves relative timestamps, event types, direction and echo identifiers. It omits network addresses, raw payloads and wall-clock timestamps. The checker pairs requests and replies by identifier and sequence, rejects missing or duplicate events, and checks for Hellos from both routers.

```text
PASS  Five matched echo pairs and OSPF Hellos from both routers
Mean request-to-reply interval at the link = 2.253 ms
```

This interval is measured at R3. It excludes the round trip from WS2 to the capture point.

I prepared the analysis script for this portfolio after the lab. Its optional PCAP reader targets this specific single-ping-flow experiment and assumes untagged Ethernet, IPv4 and classic little-endian microsecond PCAP. To reproduce the export with the original private trace, run `python failover.py --pcap capture_2.pcap --export new-events.csv`.

## Scope

This public case study includes the analysis and selected results. The deployable coursework, VPN keys, certificates, original captures and course materials remain private.

**Lab environment** · Kathará, Docker, Linux, Quagga, iptables, OpenVPN, Easy-RSA, OpenSSH, tcpdump and Wireshark.
