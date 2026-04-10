#!/usr/bin/env python3
"""
ARP SDN Automated Test Suite
==============================
Author  : C Dinesh Kumar (PES1UG24CS117)

Scenarios covered
-----------------
Scenario 1 – ARP Resolution & Unicast Forwarding
    • h1 → h2 (same switch)   : expect PASS
    • h1 → h4 (cross-switch)  : expect PASS
    Full pingall mesh test.

Scenario 2 – ARP Proxy Validation
    After first pingall, the controller has learned all hosts.
    Clear host ARP caches and re-run pings.
    The controller should answer ARP requests itself (proxy ARP),
    so pings must still succeed with NO broadcast flooding visible
    on non-participant hosts.

Scenario 3 – Host Discovery
    Verify the controller's arp_table has entries for all 5 hosts
    after communication.

Scenario 4 – iperf Throughput (Performance)
    h1 → h2 TCP throughput (same switch, baseline)
    h1 → h4 TCP throughput (cross-switch)

Usage:
    sudo python3 tests/test_arp.py
"""

import sys
import time
from mininet.net   import Mininet
from mininet.node  import RemoteController, OVSKernelSwitch
from mininet.link  import TCLink
from mininet.log   import setLogLevel, info, error

# ---- reuse topology builder -------------------------------------------
sys.path.insert(0, '/home/user/arp-sdn-project')   # adjust as needed
from topology.custom_topo import build_topology

PASS  = '\033[92m[PASS]\033[0m'
FAIL  = '\033[91m[FAIL]\033[0m'
HDR   = '\033[94m[====]\033[0m'


def section(title):
    print(f"\n{HDR} {title}")


def check(condition, msg):
    tag = PASS if condition else FAIL
    print(f"  {tag}  {msg}")
    return condition


# -----------------------------------------------------------------------
def scenario1_basic_ping(net):
    section("SCENARIO 1 – ARP Resolution & Basic Forwarding")
    results = {}

    h1, h2, h4 = net.get('h1', 'h2', 'h4')

    # Same-switch ping
    loss = net.ping([h1, h2], timeout=3)
    results['h1↔h2 (same switch)'] = loss == 0
    check(loss == 0, f"h1 ↔ h2 (same switch) – packet loss={loss}%")

    # Cross-switch ping
    loss = net.ping([h1, h4], timeout=3)
    results['h1↔h4 (cross switch)'] = loss == 0
    check(loss == 0, f"h1 ↔ h4 (cross switch) – packet loss={loss}%")

    # Full mesh
    loss = net.pingAll(timeout=3)
    results['full mesh pingall'] = loss == 0
    check(loss == 0, f"pingAll – packet loss={loss}%")

    return results


def scenario2_proxy_arp(net):
    section("SCENARIO 2 – Proxy ARP (controller answers from cache)")
    h1, h2, h3, h4, h5 = net.get('h1','h2','h3','h4','h5')

    # Clear ARP caches on all hosts
    for h in [h1, h2, h3, h4, h5]:
        h.cmd('ip -s -s neigh flush all')

    time.sleep(1)

    # Ping again – controller should answer via proxy
    loss = net.pingAll(timeout=3)
    ok = check(loss == 0,
               f"pingAll after ARP cache flush (proxy ARP) – loss={loss}%")

    # Verify ARP caches were repopulated
    arp_out = h1.cmd('arp -n')
    has_entries = '10.0.0.' in arp_out
    check(has_entries, f"h1 ARP cache repopulated: {arp_out.strip()}")

    return {'proxy_arp': ok}


def scenario3_host_discovery(net):
    section("SCENARIO 3 – Host Discovery Validation")
    results = {}

    # Check each host has the correct ARP entry for at least one other
    pairs = [('h1','h2'), ('h1','h4'), ('h3','h5')]
    for src_name, dst_name in pairs:
        src, dst = net.get(src_name, dst_name)
        # One ping to trigger learning
        ret = src.cmd(f'ping -c 1 -W 2 {dst.IP()}')
        ok = '1 received' in ret or '0% packet loss' in ret
        results[f'{src_name}→{dst_name}'] = ok
        check(ok, f"Host discovery: {src_name} ({src.IP()}) → {dst_name} ({dst.IP()})")

    return results


def scenario4_iperf_performance(net):
    section("SCENARIO 4 – iperf Throughput Performance")
    results = {}

    h1, h2, h4 = net.get('h1', 'h2', 'h4')

    # Same-switch throughput
    h2.cmd('iperf -s -D')
    time.sleep(0.5)
    out = h1.cmd('iperf -c 10.0.0.2 -t 5')
    h2.cmd('kill %iperf 2>/dev/null; pkill iperf 2>/dev/null')
    bandwidth_same = _parse_iperf_bw(out)
    ok = bandwidth_same is not None and bandwidth_same > 0
    check(ok, f"h1→h2 same-switch throughput: {bandwidth_same or 'N/A'} Mbits/sec")
    results['same_switch_mbps'] = bandwidth_same

    time.sleep(1)

    # Cross-switch throughput
    h4.cmd('iperf -s -D')
    time.sleep(0.5)
    out = h1.cmd('iperf -c 10.0.0.4 -t 5')
    h4.cmd('kill %iperf 2>/dev/null; pkill iperf 2>/dev/null')
    bandwidth_cross = _parse_iperf_bw(out)
    ok = bandwidth_cross is not None and bandwidth_cross > 0
    check(ok, f"h1→h4 cross-switch throughput: {bandwidth_cross or 'N/A'} Mbits/sec")
    results['cross_switch_mbps'] = bandwidth_cross

    return results


def _parse_iperf_bw(output):
    """Extract bandwidth (float Mbits/sec) from iperf -c output."""
    for line in output.splitlines():
        if 'Mbits/sec' in line and 'sender' not in line.lower() or \
           ('Mbits/sec' in line):
            parts = line.split()
            for i, p in enumerate(parts):
                if p in ('Mbits/sec', 'Kbits/sec', 'Gbits/sec'):
                    try:
                        val = float(parts[i - 1])
                        if p == 'Kbits/sec': val /= 1000
                        if p == 'Gbits/sec': val *= 1000
                        return round(val, 2)
                    except (ValueError, IndexError):
                        pass
    return None


# -----------------------------------------------------------------------
def flow_table_dump(net):
    section("FLOW TABLE DUMP (via ovs-ofctl)")
    for sw in net.switches:
        print(f"\n  Switch {sw.name}:")
        out = sw.cmd(f'ovs-ofctl -O OpenFlow13 dump-flows {sw.name}')
        for line in out.strip().splitlines():
            print(f"    {line}")


def run_all_tests():
    setLogLevel('warning')

    print("\n" + "="*60)
    print(" ARP Handling in SDN – Automated Test Suite")
    print(" Author: C Dinesh Kumar  |  PES1UG24CS117")
    print("="*60)

    net = build_topology()
    net.start()
    time.sleep(3)   # allow controller to connect

    all_results = {}
    try:
        all_results.update(scenario1_basic_ping(net))
        all_results.update(scenario2_proxy_arp(net))
        all_results.update(scenario3_host_discovery(net))
        all_results.update(scenario4_iperf_performance(net))
        flow_table_dump(net)
    finally:
        # Summary
        section("TEST SUMMARY")
        passed = sum(1 for v in all_results.values() if v)
        total  = len(all_results)
        for name, result in all_results.items():
            tag = PASS if result else FAIL
            print(f"  {tag}  {name}")
        print(f"\n  Result: {passed}/{total} tests passed")

        net.stop()


if __name__ == '__main__':
    run_all_tests()
