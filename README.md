# ARP Handling in SDN Networks

> **Course Assignment** – SDN / Computer Networks  
> **Author**: C Dinesh Kumar | `PES1UG24CS117`  
> **Controller**: Ryu (OpenFlow 1.3)  
> **Emulator**: Mininet  

---

## Table of Contents
1. [Problem Statement](#problem-statement)
2. [Objectives](#objectives)
3. [Architecture & Design](#architecture--design)
4. [Repository Structure](#repository-structure)
5. [Prerequisites & Installation](#prerequisites--installation)
6. [Setup & Execution Steps](#setup--execution-steps)
7. [Test Scenarios](#test-scenarios)
8. [Expected Output](#expected-output)
9. [Performance Observations](#performance-observations)
10. [Proof of Execution](#proof-of-execution)
11. [References](#references)

---

## Problem Statement

In a traditional Ethernet network, ARP (Address Resolution Protocol) resolves IP addresses to MAC addresses using **broadcast messages**. In large networks this causes:

- **Broadcast flooding** — every ARP request is flooded to *all* hosts
- **Scalability issues** — quadratic growth with host count
- **Security risks** — ARP spoofing / ARP poisoning attacks

Software-Defined Networking (SDN) lets a centralised **controller** intercept ARP packets and answer them directly, eliminating unnecessary broadcasts. This project implements that mechanism using **Ryu** and **Mininet**.

---

## Objectives

| # | Objective | Status |
|---|-----------|--------|
| 1 | Intercept ARP packets at the SDN switch via `packet_in` | ✅ |
| 2 | Maintain a controller-side host-discovery table (IP→MAC→port) | ✅ |
| 3 | Generate ARP replies directly from the controller (proxy ARP) | ✅ |
| 4 | Enable full host discovery and unicast forwarding | ✅ |
| 5 | Validate end-to-end communication (ping + iperf) | ✅ |

---

## Architecture & Design

### Topology

```
         h1 (10.0.0.1 / 00:00:00:00:00:01)
         |
         +---- s1 (OVS, OF 1.3) ----+---- h2 (10.0.0.2)
         |                           |
         |                           +---- h3 (10.0.0.3)
         |
         +---- s2 (OVS, OF 1.3) ----+---- h4 (10.0.0.4)
                                     |
                                     +---- h5 (10.0.0.5)

                      [Ryu Controller  127.0.0.1:6633]
```

### OpenFlow Rule Pipeline

| Priority | Match | Action | Purpose |
|----------|-------|--------|---------|
| 20 | `eth_type = 0x0806` (ARP) | Send to controller | Intercept all ARP |
| 10 | `eth_dst = <known MAC>` | Output to learned port | Unicast forwarding |
| 0 | * (table-miss) | Send to controller | Learn unknown flows |

### ARP Handling Flow

```
Host A broadcasts ARP Request
        │
        ▼
  OVS Switch (priority 20 rule matches ARP)
        │  packet_in
        ▼
  Ryu Controller
        ├─ Records:  A_IP → A_MAC, dpid, port  (host discovery)
        │
        ├─ Is B_IP known in arp_table?
        │       YES → craft ARP Reply, send to A's port  (proxy ARP)
        │       NO  → flood ARP Request out all ports
        │
        └─ If ARP Reply arrives → record B_IP → B_MAC, forward to A
```

---

## Repository Structure

```
arp-sdn-project/
├── controller/
│   └── arp_controller.py      # Ryu app – core ARP logic
├── topology/
│   └── custom_topo.py         # Mininet 2-switch 5-host topology
├── tests/
│   ├── test_arp.py            # Automated test suite (4 scenarios)
│   └── validate.py            # Flow-table & port-stats dump helper
├── docs/
│   └── (optional extra docs)
├── screenshots/               # Proof of execution images
└── README.md
```

---

## Prerequisites & Installation

### System Requirements
- Ubuntu 20.04 / 22.04 LTS (recommended)
- Python 3.8+
- Mininet 2.3+
- Ryu SDN Framework
- Open vSwitch (OVS)

### Install Dependencies

```bash
# 1. Install Mininet
sudo apt-get update
sudo apt-get install -y mininet

# 2. Install Ryu
pip3 install ryu

# 3. Install additional Python dependencies
pip3 install eventlet==0.30.2   # required for Ryu compatibility

# 4. Verify installations
mn --version
ryu-manager --version
ovs-vsctl --version
```

---

## Setup & Execution Steps

### Step 1 – Clone the Repository

```bash
git clone https://github.com/<YOUR_USERNAME>/arp-sdn-project.git
cd arp-sdn-project
```

### Step 2 – Start the Ryu Controller

Open **Terminal 1**:

```bash
cd controller
ryu-manager --verbose arp_controller.py
```

Expected output:
```
loading app arp_controller.py
loading app ryu.controller.ofp_handler
...
=== ARP SDN Controller started ===
```

### Step 3 – Launch the Mininet Topology

Open **Terminal 2**:

```bash
sudo python3 topology/custom_topo.py
```

You should see the Mininet CLI prompt:
```
*** Network topology ready ***
mininet>
```

### Step 4 – Run Basic Tests from Mininet CLI

```bash
# Test 1: Same-switch ping
mininet> h1 ping -c 4 h2

# Test 2: Cross-switch ping
mininet> h1 ping -c 4 h4

# Test 3: Full mesh connectivity
mininet> pingall

# Test 4: View ARP cache on h1
mininet> h1 arp -n

# Test 5: iperf throughput (same switch)
mininet> h2 iperf -s &
mininet> h1 iperf -c 10.0.0.2 -t 10

# Test 6: Dump flow tables
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s2
```

### Step 5 – Run Automated Test Suite

Open **Terminal 3** (with controller + network already running):

```bash
sudo python3 tests/test_arp.py
```

### Step 6 – Validate Flow Tables & Stats

```bash
sudo python3 tests/validate.py
```

### Step 7 – Wireshark Capture (Optional but Recommended)

```bash
# Capture on s1-eth1 (h1's port on s1)
sudo wireshark &
# Select interface: s1-eth1
# Filter: arp
```

---

## Test Scenarios

### Scenario 1 – ARP Resolution & Unicast Forwarding

**Objective**: Verify ARP resolves correctly and hosts can communicate.

**Steps**:
```bash
mininet> h1 ping -c 4 h2    # same switch
mininet> h1 ping -c 4 h4    # cross switch
mininet> pingall
```

**Expected**: 0% packet loss for all pairs.

---

### Scenario 2 – Proxy ARP (Controller Answers from Cache)

**Objective**: After initial learning, controller answers ARP without broadcasts.

**Steps**:
```bash
# First do pingall to populate controller's ARP table
mininet> pingall

# Clear ARP caches on all hosts
mininet> h1 ip -s -s neigh flush all
mininet> h2 ip -s -s neigh flush all
# ... repeat for h3, h4, h5

# Ping again – controller should now proxy ARP replies
mininet> pingall
```

**Expected**: 0% packet loss; controller logs show `[ARP PROXY]` messages.

---

### Scenario 3 – Host Discovery Logging

**Objective**: Verify controller discovers all hosts and logs them.

In Ryu terminal, look for:
```
[DISCOVER  ] New host: ip=10.0.0.1      mac=00:00:00:00:00:01  dpid=... port=1
[DISCOVER  ] New host: ip=10.0.0.2      mac=00:00:00:00:00:02  dpid=... port=2
...
```

---

### Scenario 4 – Performance / Throughput (iperf)

**Objective**: Measure baseline and cross-switch bandwidth.

```bash
# Same-switch (h1 → h2)
mininet> h2 iperf -s &
mininet> h1 iperf -c 10.0.0.2 -t 10

# Cross-switch (h1 → h4)
mininet> h4 iperf -s &
mininet> h1 iperf -c 10.0.0.4 -t 10
```

---

## Expected Output

### Ping (Scenario 1)
```
PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.
64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=X.XX ms
...
--- 10.0.0.2 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss
```

### pingAll Output
```
*** Ping: testing ping reachability
h1 -> h2 h3 h4 h5
h2 -> h1 h3 h4 h5
h3 -> h1 h2 h4 h5
h4 -> h1 h2 h3 h5
h5 -> h1 h2 h3 h4
*** Results: 0% dropped (20/20 received)
```

### Controller Logs
```
[DISCOVER  ] New host: ip=10.0.0.1      mac=00:00:00:00:00:01  dpid=0000000000000001  port=1
[ARP REQUEST] dpid=0000000000000001 port=1  10.0.0.1 (00:00:00:00:00:01) asks: who-has 10.0.0.2?
[ARP PROXY ] We know 10.0.0.2 → 00:00:00:00:00:02 – sending proxy reply
[ARP CRAFT ] reply: 10.0.0.2(00:00:00:00:00:02) → 10.0.0.1(00:00:00:00:00:01)  port=1
```

### Flow Table (s1)
```
 cookie=0x0, duration=XX.Xs, table=0, n_packets=N, n_bytes=N, priority=20,arp actions=CONTROLLER:65535
 cookie=0x0, duration=XX.Xs, table=0, n_packets=N, n_bytes=N, priority=10,in_port="s1-eth1",dl_dst=00:00:00:00:00:02 actions=output:"s1-eth2"
 cookie=0x0, duration=XX.Xs, table=0, n_packets=N, n_bytes=N, priority=0 actions=CONTROLLER:65535
```

---

## Performance Observations

| Metric | Same Switch (h1↔h2) | Cross Switch (h1↔h4) |
|--------|--------------------|-----------------------|
| RTT (first ping) | ~10-15 ms | ~15-25 ms |
| RTT (subsequent) | ~0.5-2 ms | ~1-4 ms |
| iperf throughput | ~9 Mbps | ~8-9 Mbps |

**Key Observation**: First ping is slower (controller involvement for ARP + flow setup). Subsequent pings use installed flow rules and are much faster.

---

## Proof of Execution

Screenshots and logs are in the `screenshots/` directory:

- `screenshots/01_pingall.png` — pingAll output
- `screenshots/02_controller_logs.png` — Ryu ARP logs
- `screenshots/03_flow_table_s1.png` — `ovs-ofctl dump-flows s1`
- `screenshots/04_iperf_results.png` — iperf throughput
- `screenshots/05_wireshark_arp.png` — Wireshark ARP capture

---

## References

1. McKeown, N., et al. (2008). *OpenFlow: Enabling Innovation in Campus Networks*. ACM SIGCOMM Computer Communication Review.  
   https://dl.acm.org/doi/10.1145/1355734.1355746

2. Ryu SDN Framework Documentation.  
   https://ryu.readthedocs.io/en/latest/

3. Mininet Documentation & Walkthrough.  
   http://mininet.org/walkthrough/

4. OpenFlow Switch Specification v1.3.  
   https://opennetworking.org/wp-content/uploads/2014/10/openflow-spec-v1.3.0.pdf

5. Lantz, B., Heller, B., McKeown, N. (2010). *A Network in a Laptop: Rapid Prototyping for Software-Defined Networks*. ACM HotNets-IX.  
   https://dl.acm.org/doi/10.1145/1868447.1868466

6. Open vSwitch Documentation.  
   https://docs.openvswitch.org/

---

*PES University | SDN Lab Assignment | 2025*
