"""
ARP Handling in SDN Networks - Ryu Controller
============================================
Author  : C Dinesh Kumar (PES1UG24CS117)
Project : SDN Mininet ARP Handling
Course  : SDN / Computer Networks Lab

Description:
    This controller intercepts ARP packets at the SDN switch,
    maintains a host-discovery table (IP → MAC → port), and
    generates ARP replies directly from the controller — preventing
    ARP broadcast flooding.  Unicast Ethernet forwarding is also
    implemented as a learning switch layer on top.

OpenFlow pipeline:
    Priority 20  →  ARP  packets  → packet_in to controller
    Priority 10  →  IPv4 packets  → forwarded via learned ports
    Priority  0  →  table-miss    → flood
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4
from ryu.lib import mac as mac_lib
import logging
import time

LOG = logging.getLogger('arp_controller')
LOG.setLevel(logging.DEBUG)


class ARPHandler(app_manager.RyuApp):
    """
    Ryu application that:
      1. Learns host locations (IP, MAC, switch dpid, port).
      2. Answers ARP requests from the controller (proxy ARP).
      3. Installs unicast flow rules to avoid future packet_in for known hosts.
      4. Logs all ARP activity for analysis / Wireshark correlation.
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(ARPHandler, self).__init__(*args, **kwargs)

        # arp_table  : { ip_str → {'mac': str, 'dpid': int, 'port': int, 'ts': float} }
        self.arp_table = {}

        # mac_to_port: { dpid → { mac_str → port_no } }
        self.mac_to_port = {}

        # counters for validation / stats
        self.stats = {
            'arp_requests_received': 0,
            'arp_replies_sent':      0,
            'arp_replies_received':  0,
            'arp_unknown':           0,
            'ipv4_flows_installed':  0,
        }

        LOG.info("=== ARP SDN Controller started ===")

    # ------------------------------------------------------------------
    # Switch feature handshake – install table-miss + ARP intercept rule
    # ------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser
        dpid     = datapath.id

        LOG.info("[DPID %016x] Switch connected – installing base rules", dpid)

        # 1. Table-miss rule (priority 0): send to controller
        self._add_flow(datapath, priority=0,
                       match=parser.OFPMatch(),
                       actions=[parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                                        ofproto.OFPCML_NO_BUFFER)])

        # 2. ARP intercept rule (priority 20): send ARP packets to controller
        arp_match = parser.OFPMatch(eth_type=0x0806)   # EtherType ARP
        self._add_flow(datapath, priority=20,
                       match=arp_match,
                       actions=[parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                                        ofproto.OFPCML_NO_BUFFER)])

        LOG.info("[DPID %016x] Base flow rules installed (table-miss + ARP intercept)", dpid)

    # ------------------------------------------------------------------
    # packet_in handler
    # ------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg      = ev.msg
        datapath = msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser
        in_port  = msg.match['in_port']
        dpid     = datapath.id

        pkt     = packet.Packet(msg.data)
        eth_pkt = pkt.get_protocol(ethernet.ethernet)

        if eth_pkt is None:
            return

        eth_type = eth_pkt.ethertype

        # ---- ARP -------------------------------------------------------
        if eth_type == 0x0806:
            self._handle_arp(datapath, in_port, pkt, eth_pkt, msg)
            return

        # ---- IPv4 (learning switch fallback) ---------------------------
        if eth_type == 0x0800:
            self._handle_ipv4(datapath, in_port, pkt, eth_pkt, msg)
            return

    # ------------------------------------------------------------------
    # ARP processing logic
    # ------------------------------------------------------------------
    def _handle_arp(self, datapath, in_port, pkt, eth_pkt, msg):
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt is None:
            return

        dpid       = datapath.id
        src_ip     = arp_pkt.src_ip
        dst_ip     = arp_pkt.dst_ip
        src_mac    = arp_pkt.src_mac
        opcode     = arp_pkt.opcode

        # ---- Learn / update host entry ---------------------------------
        self._learn_host(dpid, in_port, src_ip, src_mac)

        if opcode == arp.ARP_REQUEST:
            self.stats['arp_requests_received'] += 1
            LOG.info("[ARP REQUEST] dpid=%016x port=%d  %s (%s) asks: who-has %s?",
                     dpid, in_port, src_ip, src_mac, dst_ip)

            # Do we know the target?
            if dst_ip in self.arp_table:
                target = self.arp_table[dst_ip]
                LOG.info("[ARP PROXY ] We know %s → %s – sending proxy reply", dst_ip, target['mac'])
                self._send_arp_reply(datapath, in_port,
                                     src_ip=dst_ip,  src_mac=target['mac'],
                                     dst_ip=src_ip,  dst_mac=src_mac)
                self.stats['arp_replies_sent'] += 1
            else:
                # Flood the ARP request so the real host can answer
                LOG.info("[ARP FLOOD ] Target %s unknown – flooding ARP request", dst_ip)
                self._flood_packet(datapath, in_port, msg)

        elif opcode == arp.ARP_REPLY:
            self.stats['arp_replies_received'] += 1
            LOG.info("[ARP REPLY ] dpid=%016x port=%d  %s is at %s",
                     dpid, in_port, src_ip, src_mac)
            # Forward the reply toward the requester if known
            if dst_ip in self.arp_table:
                target_port = self.arp_table[dst_ip]['port']
                LOG.info("[ARP FWD   ] Forwarding ARP reply to %s via port %d", dst_ip, target_port)
                self._output_packet(datapath, msg, target_port)
            else:
                self._flood_packet(datapath, in_port, msg)
        else:
            self.stats['arp_unknown'] += 1

    # ------------------------------------------------------------------
    # IPv4 learning-switch forwarding
    # ------------------------------------------------------------------
    def _handle_ipv4(self, datapath, in_port, pkt, eth_pkt, msg):
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser
        dpid    = datapath.id

        src_mac = eth_pkt.src
        dst_mac = eth_pkt.dst

        # Learn source MAC
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src_mac] = in_port

        if dst_mac in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst_mac]
            # Install a unicast flow rule so future packets bypass controller
            match   = parser.OFPMatch(in_port=in_port,
                                       eth_dst=dst_mac, eth_src=src_mac)
            actions = [parser.OFPActionOutput(out_port)]
            self._add_flow(datapath, priority=10, match=match, actions=actions,
                           idle_timeout=30, hard_timeout=120)
            self.stats['ipv4_flows_installed'] += 1
            LOG.debug("[IPv4 FLOW ] dpid=%016x  %s→%s  port %d", dpid, src_mac, dst_mac, out_port)
            self._output_packet(datapath, msg, out_port)
        else:
            self._flood_packet(datapath, in_port, msg)

    # ------------------------------------------------------------------
    # Host discovery / ARP table
    # ------------------------------------------------------------------
    def _learn_host(self, dpid, port, ip, mac):
        """Record (or update) IP→MAC→port mapping."""
        entry = self.arp_table.get(ip)
        if entry is None:
            self.arp_table[ip] = {'mac': mac, 'dpid': dpid, 'port': port, 'ts': time.time()}
            LOG.info("[DISCOVER  ] New host: ip=%-15s mac=%s  dpid=%016x port=%d",
                     ip, mac, dpid, port)
        elif entry['mac'] != mac or entry['port'] != port:
            LOG.warning("[MOVE      ] Host %s moved: %s port %d → %s port %d",
                        ip, entry['mac'], entry['port'], mac, port)
            self.arp_table[ip] = {'mac': mac, 'dpid': dpid, 'port': port, 'ts': time.time()}

    # ------------------------------------------------------------------
    # Build & send a crafted ARP reply
    # ------------------------------------------------------------------
    def _send_arp_reply(self, datapath, out_port,
                        src_ip, src_mac, dst_ip, dst_mac):
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        # Build Ethernet + ARP reply packet
        e   = ethernet.ethernet(dst=dst_mac, src=src_mac,
                                 ethertype=0x0806)
        a   = arp.arp(opcode=arp.ARP_REPLY,
                      src_mac=src_mac, src_ip=src_ip,
                      dst_mac=dst_mac, dst_ip=dst_ip)
        pkt = packet.Packet()
        pkt.add_protocol(e)
        pkt.add_protocol(a)
        pkt.serialize()

        actions = [parser.OFPActionOutput(out_port)]
        out     = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=actions,
            data=pkt.data
        )
        datapath.send_msg(out)
        LOG.debug("[ARP CRAFT ] reply: %s(%s) → %s(%s)  port=%d",
                  src_ip, src_mac, dst_ip, dst_mac, out_port)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _add_flow(self, datapath, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser
        inst    = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod     = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout
        )
        datapath.send_msg(mod)

    def _output_packet(self, datapath, msg, out_port):
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser
        actions = [parser.OFPActionOutput(out_port)]
        data    = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out     = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=msg.match['in_port'],
            actions=actions,
            data=data
        )
        datapath.send_msg(out)

    def _flood_packet(self, datapath, in_port, msg):
        ofproto = datapath.ofproto
        self._output_packet(datapath, msg, ofproto.OFPP_FLOOD)

    # ------------------------------------------------------------------
    # REST-style stats dump (called externally or via logs)
    # ------------------------------------------------------------------
    def dump_stats(self):
        LOG.info("=== ARP Controller Statistics ===")
        LOG.info("ARP Table (%d entries):", len(self.arp_table))
        for ip, info in self.arp_table.items():
            LOG.info("  %-15s  mac=%-17s  dpid=%016x  port=%d",
                     ip, info['mac'], info['dpid'], info['port'])
        LOG.info("Counters: %s", self.stats)
