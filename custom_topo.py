#!/usr/bin/env python3
"""
Mininet Topology for ARP Handling in SDN Networks
==================================================
Author  : C Dinesh Kumar (PES1UG24CS117)
Project : SDN Mininet ARP Handling

Topology (star / two-tier):

        h1 (10.0.0.1)
        |
        s1 ---- h2 (10.0.0.2)
        |
        h3 (10.0.0.3)
        |
        s2 ---- h4 (10.0.0.4)
             \
              h5 (10.0.0.5)

                  [Ryu Controller :6633]

Usage:
    sudo python3 topology/custom_topo.py
    (or via Mininet CLI: sudo mn --custom topology/custom_topo.py --topo arp_topo ...)
"""

from mininet.net  import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli  import CLI
from mininet.log  import setLogLevel, info
from mininet.link import TCLink


def build_topology():
    """
    Build and return a Mininet network with:
      - 2 OpenFlow 1.3 switches
      - 5 hosts spread across both switches
      - Remote Ryu controller
    """
    net = Mininet(
        controller=RemoteController,
        switch=OVSKernelSwitch,
        link=TCLink,
        autoSetMacs=True,   # deterministic MACs based on host number
    )

    info("*** Creating controller\n")
    c0 = net.addController('c0',
                            controller=RemoteController,
                            ip='127.0.0.1',
                            port=6633)

    info("*** Creating switches\n")
    s1 = net.addSwitch('s1', protocols='OpenFlow13')
    s2 = net.addSwitch('s2', protocols='OpenFlow13')

    info("*** Creating hosts\n")
    h1 = net.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
    h2 = net.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
    h3 = net.addHost('h3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')
    h4 = net.addHost('h4', ip='10.0.0.4/24', mac='00:00:00:00:00:04')
    h5 = net.addHost('h5', ip='10.0.0.5/24', mac='00:00:00:00:00:05')

    info("*** Creating links\n")
    # Switch 1 – hosts
    net.addLink(h1, s1, bw=10, delay='5ms')
    net.addLink(h2, s1, bw=10, delay='5ms')
    net.addLink(h3, s1, bw=10, delay='5ms')

    # Switch 2 – hosts
    net.addLink(h4, s2, bw=10, delay='5ms')
    net.addLink(h5, s2, bw=10, delay='5ms')

    # Inter-switch link
    net.addLink(s1, s2, bw=100, delay='2ms')

    return net


def run():
    setLogLevel('info')
    net = build_topology()

    info("*** Starting network\n")
    net.start()

    info("\n*** Network topology ready ***\n")
    info("Hosts:\n")
    for h in net.hosts:
        info(f"  {h.name}  IP={h.IP()}  MAC={h.MAC()}\n")

    info("\nRun tests:\n")
    info("  mininet> h1 ping h2       # same switch\n")
    info("  mininet> h1 ping h4       # cross switch\n")
    info("  mininet> pingall           # full mesh ping\n")
    info("  mininet> h1 arp -n         # show ARP cache\n")

    CLI(net)

    info("*** Stopping network\n")
    net.stop()


if __name__ == '__main__':
    run()
