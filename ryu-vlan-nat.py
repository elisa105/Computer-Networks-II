#### Elisa Osmenllari, 3605 ####

# Copyright (C) 2011 Nippon Telegraph and Telephone Corporation.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied.
# See the License for the specific language governing permissions and
# limitations under the License.


"""
Two OpenFlow 1.0 L3 Static Routers and two OpenFlow 1.0 L2 learning switches.
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_0, inet
from ryu.lib.mac import haddr_to_bin
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet
from ryu.lib.packet import arp
from ryu.lib.packet import ipv4
from ryu.lib.packet import udp
from ryu.lib.packet import ether_types
from ryu.lib.packet import vlan



router_table1A = {
    '192.168.1.1': '00:00:00:00:01:01',
    '200.0.0.1': '00:00:00:00:04:01'
}

router_table1B = {
    '192.168.2.1': '00:00:00:00:02:01'
}

class SimpleSwitch(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_0.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SimpleSwitch, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.ip_to_mac = {
            '192.168.1.2': '00:00:00:00:01:02',
            '192.168.1.3': '00:00:00:00:01:03',
            '192.168.2.2': '00:00:00:00:02:02',
            '192.168.2.3': '00:00:00:00:02:03',
            '200.0.0.2': '00:00:00:00:04:02'
        }

        # NAT port starts from 1000
        self.nat_port_counter = 1000

        self.nat_flows = {}

    def new_nat_port(self):
        port = self.nat_port_counter
        self.nat_port_counter += 1
        return port

    def get_nat_port_for_flow(self, src_ip, dst_ip, src_port, dst_port):
        flow_key = (src_ip, dst_ip, src_port, dst_port)

        # If the flow does not exist in the table, create a new NAT port
        if flow_key not in self.nat_flows:
            nat_port = self.new_nat_port()  # Create new NAT port for the flow
            self.nat_flows[flow_key] = nat_port
        else:
            # Reuse the existing NAT port for the flow
            nat_port = self.nat_flows[flow_key]
        return nat_port

    def add_flow(self, datapath, match, actions):
        ofproto = datapath.ofproto

        mod = datapath.ofproto_parser.OFPFlowMod(
            datapath=datapath, match=match, cookie=0,
            command=ofproto.OFPFC_ADD, idle_timeout=0, hard_timeout=0,
            priority=ofproto.OFP_DEFAULT_PRIORITY,
            flags=ofproto.OFPFF_SEND_FLOW_REM, actions=actions)
        datapath.send_msg(mod)

    def send_arp_reply(self, datapath, src_mac, dst_mac, src_ip, dst_ip, out_port):
        self.send_arp(datapath, arp.ARP_REPLY, src_mac, src_ip, dst_mac, dst_ip, out_port)

    def send_arp(self, datapath, opcode, src_mac, src_ip, dst_mac, dst_ip, out_port):
        # create ethernet header
        eth = ethernet.ethernet(dst=dst_mac, src=src_mac, ethertype=ether_types.ETH_TYPE_ARP)
        # create ARP header
        arp_header = arp.arp(opcode=opcode, src_mac=src_mac, src_ip=src_ip,
                    dst_mac=dst_mac, dst_ip=dst_ip)
        # create packet and send it
        pkt = packet.Packet()
        pkt.add_protocol(eth)
        pkt.add_protocol(arp_header)
        pkt.serialize()

        actions = [datapath.ofproto_parser.OFPActionOutput(out_port)]

        out = datapath.ofproto_parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=datapath.ofproto.OFP_NO_BUFFER,
            in_port=datapath.ofproto.OFPP_CONTROLLER,
            actions=actions,
            data=pkt.data)
        datapath.send_msg(out)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        dst = eth.dst
        src = eth.src
        ethertype = eth.ethertype

        if dpid not in self.mac_to_port:
            self.mac_to_port[dpid] = {}
        self.mac_to_port[dpid][src] = msg.in_port

        self.logger.info("packet in %s %s %s %s in_port=%s", hex(dpid).ljust(4), hex(ethertype), src, dst, msg.in_port)

        # learn a mac address to avoid FLOOD next time.
        self.mac_to_port[dpid][src] = msg.in_port

        ######## LEFT ROUTER #########
        if dpid == 0x1A:
            if ethertype == ether_types.ETH_TYPE_ARP: # this packet is ARP packet
                arp_packet = pkt.get_protocol(arp.arp)
                if arp_packet.opcode == arp.ARP_REQUEST:
                    target_ip = arp_packet.dst_ip
                    if target_ip in router_table1A:
                        router_mac = router_table1A[target_ip]
                        self.send_arp_reply(
                            datapath,
                            router_mac,
                            arp_packet.src_mac,
                            arp_packet.dst_ip,
                            arp_packet.src_ip,
                            msg.in_port
                        )
                    # ARP handling for network "200.0.0."
                    elif target_ip.startswith('200.0.0.'):
                        self.send_arp_reply(
                            datapath,
                            router_table1A['200.0.0.1'],
                            arp_packet.src_mac,
                            '200.0.0.1',
                            arp_packet.src_ip,
                            msg.in_port
                        )
                return
            elif ethertype == ether_types.ETH_TYPE_IP: # this packet is IP packet
                ip_packet = pkt.get_protocol(ipv4.ipv4)
                dst_ip = ip_packet.dst
                src_ip = ip_packet.src
                protocol = ip_packet.proto

                if msg.in_port in (2,3):
                    self.ip_to_mac[src_ip] = src

                # Forward to right router (192.168.2.0/24)
                if dst_ip.startswith("192.168.2."):
                    new_src_mac = "00:00:00:00:03:01"
                    dst_mac = "00:00:00:00:03:02"
                    out_port = 1


                    actions = [
                        parser.OFPActionSetDlDst(dst_mac),
                        parser.OFPActionSetDlSrc(new_src_mac),
                        parser.OFPActionOutput(out_port)
                    ]

                    match = parser.OFPMatch(
                        dl_type=ether_types.ETH_TYPE_IP,
                        nw_dst="192.168.2.0",
                        nw_dst_mask=24
                    )

                    self.add_flow(datapath, match, actions)

                # Forward to local subnet (192.168.1.0/24)
                elif dst_ip.startswith("192.168.1."):
                    out_port = 2  
                    new_src_mac = router_table1A['192.168.1.1']

                    dst_mac = self.ip_to_mac.get(dst_ip)

                    # Drop if MAC or port unknown
                    if not dst_mac or not new_src_mac or not out_port:
                        return

                    actions = [
                        parser.OFPActionSetDlDst(dst_mac),
                        parser.OFPActionSetDlSrc(new_src_mac),
                        parser.OFPActionOutput(out_port)
                    ]

                    match = parser.OFPMatch(
                        dl_type=ether_types.ETH_TYPE_IP,
                        nw_dst=dst_ip
                    )

                    self.add_flow(datapath, match, actions)

                # NAT for UDP to 200.0.0.0/24
                elif protocol == inet.IPPROTO_UDP:
                    udp_pkt = pkt.get_protocol(udp.udp)

                    if msg.in_port in (1,2) and dst_ip.startswith("200.0.0."):
                        udp_pkt = pkt.get_protocol(udp.udp)
                        # Get a new NAT port for this flow
                        nat_port = self.get_nat_port_for_flow(src_ip, '200.0.0.1', udp_pkt.src_port, udp_pkt.dst_port)

                        actions = [
                            parser.OFPActionSetDlSrc(router_table1A['200.0.0.1']),
                            parser.OFPActionSetDlDst(self.ip_to_mac['200.0.0.2']),
                            parser.OFPActionSetNwSrc('200.0.0.1'),
                            parser.OFPActionSetTpSrc(nat_port),
                            parser.OFPActionOutput(3)
                        ]

                        # install two flow rules
                        for port in (1, 2):
                            match = parser.OFPMatch(
                                in_port=port,
                                dl_type=ether_types.ETH_TYPE_IP,
                                nw_proto=inet.IPPROTO_UDP,
                                nw_src=src_ip,
                                tp_src=udp_pkt.src_port,
                                nw_dst=('200.0.0.0'),
                                nw_dst_mask=24
                            )
                            self.add_flow(datapath, match, actions)

                        out = parser.OFPPacketOut(
                            datapath=datapath,
                            buffer_id=ofproto.OFP_NO_BUFFER,
                            in_port=msg.in_port,
                            actions=actions,
                            data=msg.data)
                        datapath.send_msg(out)
                else:
                    return

                if msg.buffer_id == ofproto.OFP_NO_BUFFER:
                    data = msg.data

                out = parser.OFPPacketOut(
                    datapath=datapath,
                    buffer_id=msg.buffer_id,
                    in_port=msg.in_port,
                    actions=actions,
                    data=data
                )
                datapath.send_msg(out)
                return
        ####### RIGHT ROUTER ########
        if dpid == 0x1B:
            if ethertype == ether_types.ETH_TYPE_ARP: # this packet is ARP packet
                arp_packet = pkt.get_protocol(arp.arp)
                if arp_packet.opcode == arp.ARP_REQUEST:
                    target_ip = arp_packet.dst_ip
                    if target_ip in router_table1B:
                        router_mac = router_table1B[target_ip]
                        self.send_arp_reply(
                            datapath,
                            router_mac,
                            arp_packet.src_mac,
                            arp_packet.dst_ip,
                            arp_packet.src_ip,
                            msg.in_port
                        )
                return
            elif ethertype == ether_types.ETH_TYPE_IP: # this packet is IP packet
                ip_packet = pkt.get_protocol(ipv4.ipv4)
                dst_ip = ip_packet.dst
                src_ip = ip_packet.src
                protocol = ip_packet.proto

                if msg.in_port == 2:
                    self.ip_to_mac[src_ip] = src

                # Forward to left router (192.168.1.0/24)
                if dst_ip.startswith("192.168.1."):
                    new_src_mac = "00:00:00:00:03:02"
                    dst_mac = "00:00:00:00:03:01"
                    out_port = 1

                    actions = [
                        parser.OFPActionSetDlDst(dst_mac),
                        parser.OFPActionSetDlSrc(new_src_mac),
                        parser.OFPActionOutput(out_port)
                    ]

                    match = parser.OFPMatch(
                        dl_type=ether_types.ETH_TYPE_IP,
                        nw_dst="192.168.1.0",
                        nw_dst_mask=24
                    )

                    self.add_flow(datapath, match, actions)

                # Forward to local subnet (192.168.2.0/24)
                elif dst_ip.startswith("192.168.2."):
                    out_port = 2
                    new_src_mac = router_table1B['192.168.2.1']
                    dst_mac = self.ip_to_mac.get(dst_ip)

                    if not dst_mac or not new_src_mac or not out_port:
                        return

                    actions = [
                        parser.OFPActionSetDlDst(dst_mac),
                        parser.OFPActionSetDlSrc(new_src_mac),
                        parser.OFPActionOutput(out_port)
                    ]

                    match = parser.OFPMatch(
                        dl_type=ether_types.ETH_TYPE_IP,
                        nw_dst=dst_ip
                    )

                    self.add_flow(datapath, match, actions)
                
                ##### Forward UDP packets to left router #######
                elif protocol == inet.IPPROTO_UDP and dst_ip.startswith("200.0.0."):
                    actions = [
                        parser.OFPActionSetDlSrc("00:00:00:00:03:02"),
                        parser.OFPActionSetDlDst("00:00:00:00:03:01"),
                        parser.OFPActionOutput(1)
                    ]
                    match = parser.OFPMatch(
                        dl_type=ether_types.ETH_TYPE_IP,
                        nw_proto=inet.IPPROTO_UDP,
                        nw_dst=('200.0.0.0'),
                        nw_dst_mask=24
                    )
                    self.add_flow(datapath, match, actions)

                    out = parser.OFPPacketOut(
                        datapath=datapath,
                        buffer_id=ofproto.OFP_NO_BUFFER,
                        in_port=msg.in_port,
                        actions=actions,
                        data=msg.data)
                    datapath.send_msg(out)
                else:
                    return

                if msg.buffer_id == ofproto.OFP_NO_BUFFER:
                    data = msg.data
                else:
                    data = None

                out = parser.OFPPacketOut(
                    datapath=datapath,
                    buffer_id=msg.buffer_id,
                    in_port=msg.in_port,
                    actions=actions,
                    data=data
                )
                datapath.send_msg(out)
                return

        ################ VLAN HANDLING ################
        if dpid in (0x2, 0x3):
            vlan_hdr = pkt.get_protocol(vlan.vlan)
            in_port = msg.in_port

            if dpid == 0x2:
                if in_port == 3:
                    vlan_id = 100   # h1
                elif in_port == 4:
                    vlan_id = 200   # h2
                elif in_port == 2:
                    vlan_id = 100  # router s1a
                elif in_port == 1:
                    if vlan_hdr is None:
                        return
                    vlan_id = vlan_hdr.vid
                else:
                    return
            elif dpid == 0x3: 
                if in_port == 3:
                    vlan_id = 200  # h3
                elif in_port == 4:
                    vlan_id = 100  # h4
                elif in_port == 2:
                    vlan_id = 200  # router s1b
                elif in_port == 1:
                    if vlan_hdr is None:
                        return
                    vlan_id = vlan_hdr.vid
                else:
                    return

            # Store mac to port per (dpid, vlan_id)
            key = (dpid, vlan_id)
            if key not in self.mac_to_port:
                self.mac_to_port[key] = {}
            self.mac_to_port[key][src] = msg.in_port

            # Check if destination MAC is known in this VLAN
            out_port = self.mac_to_port[key].get(dst)
            actions = []

            # Direct forwarding if known
            if out_port is not None:
                is_from_trunk = (in_port == 1)

                # Define trunk and access/router ports per switch
                if dpid == 0x2:
                    trunk_ports = [1]
                    access_ports = {3:100, 4:200, 2:100}
                else:
                    trunk_ports = [1]
                    access_ports = {3:200, 4:100, 2:200}

                # If destination is trunk -> tag before sending
                if out_port in trunk_ports:
                    if not is_from_trunk:
                        actions = [
                            parser.OFPActionVlanVid(vlan_id),
                            parser.OFPActionOutput(out_port)
                        ]
                    else:
                        actions = [parser.OFPActionOutput(out_port)]
                    if is_from_trunk:
                        match = parser.OFPMatch(
                            in_port=in_port,
                            dl_vlan=vlan_id,
                            dl_dst=dst
                        )
                    else:
                        match = parser.OFPMatch(
                            in_port=in_port,
                            dl_dst=dst
                        )
                # Forward to access port -> untag before sending
                else:
                    if is_from_trunk:
                        actions = [
                            parser.OFPActionStripVlan(),
                            parser.OFPActionOutput(out_port)
                        ]
                        match = parser.OFPMatch(
                            in_port=in_port,
                            dl_vlan=vlan_id,
                            dl_dst=dst
                        )
                    else:
                        actions = [parser.OFPActionOutput(out_port)]
                        match = parser.OFPMatch(
                            in_port=in_port,
                            dl_dst=dst
                        )
                

                self.add_flow(datapath, match, actions)

                    
                data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
                out = parser.OFPPacketOut(
                    datapath=datapath,
                    buffer_id=msg.buffer_id,
                    in_port=in_port,
                    actions=actions,
                    data=data
                )
                datapath.send_msg(out)

            # Flood if destination unknown
            else:
                # If arrived on trunk, untag first
                if in_port == 1:
                    actions += [parser.OFPActionStripVlan()]

                # Flood to access ports in same VLAN
                if dpid == 0x2:
                    for port, vid in {3:100, 4:200, 2:100}.items():
                        if vid == vlan_id and port != in_port:
                            actions += [parser.OFPActionOutput(port)]
                else:
                    for port, vid in {3:200, 4:100, 2:200}.items():
                        if vid == vlan_id and port != in_port:
                            actions += [parser.OFPActionOutput(port)]

                # Also send to router port if it matches VLAN
                if dpid == 0x2:
                    router_port = 2
                    router_vlan = 100
                else:
                    router_port = 2
                    router_vlan = 200
                if vlan_id == router_vlan and router_port != in_port:
                    actions += [parser.OFPActionOutput(router_port)]

                # Send to trunk port (tagged)
                if in_port != 1:
                    actions += [parser.OFPActionVlanVid(vlan_id)]
                    actions += [parser.OFPActionOutput(1)]

                data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
                out = parser.OFPPacketOut(
                    datapath=datapath,
                    buffer_id=msg.buffer_id,
                    in_port=in_port,
                    actions=actions,
                    data=data
                )
                datapath.send_msg(out)
                return
            return

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def _port_status_handler(self, ev):
        msg = ev.msg
        reason = msg.reason
        port_no = msg.desc.port_no

        ofproto = msg.datapath.ofproto
        if reason == ofproto.OFPPR_ADD:
            self.logger.info("port added %s", port_no)
        elif reason == ofproto.OFPPR_DELETE:
            self.logger.info("port deleted %s", port_no)
        elif reason == ofproto.OFPPR_MODIFY:
            self.logger.info("port modified %s", port_no)
        else:
            self.logger.info("Illeagal port state %s %s", port_no, reason)


