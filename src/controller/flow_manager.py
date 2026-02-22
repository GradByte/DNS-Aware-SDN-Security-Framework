"""
OpenFlow flow rule management
"""

from ryu.ofproto import ofproto_v1_3
from typing import Dict, Any, Optional


class FlowManager:
    """
    Manages OpenFlow flow rules for DNS security
    """
    
    def __init__(self, datapath, config: dict):
        """
        Initialize flow manager
        
        Args:
            datapath: OVS datapath object
            config: Configuration dictionary
        """
        self.datapath = datapath
        self.ofproto = datapath.ofproto
        self.parser = datapath.ofproto_parser
        self.config = config
        
        # Flow table settings
        self.idle_timeout = config.get('idle_timeout', 60)
        self.hard_timeout = config.get('hard_timeout', 300)
        self.priority_normal = config.get('priority_normal', 100)
        self.priority_high = config.get('priority_high', 1000)
        self.priority_drop = config.get('priority_drop', 2000)
    
    def add_drop_flow(
        self,
        src_ip: str = None,
        dst_ip: str = None,
        src_port: int = None,
        dst_port: int = None,
        ip_proto: int = None,
        priority: int = None,
        hard_timeout: int = None
    ):
        """
        Add flow rule to drop traffic
        
        Args:
            src_ip: Source IP address
            dst_ip: Destination IP address
            src_port: Source port
            dst_port: Destination port
            ip_proto: IP protocol (6=TCP, 17=UDP)
            priority: Rule priority
            hard_timeout: Hard timeout in seconds
        """
        match_fields = {'eth_type': 0x0800}  # IPv4
        
        if src_ip:
            match_fields['ipv4_src'] = src_ip
        if dst_ip:
            match_fields['ipv4_dst'] = dst_ip
        if ip_proto:
            match_fields['ip_proto'] = ip_proto
        
        # Add TCP/UDP ports if specified
        if src_port and ip_proto == 6:
            match_fields['tcp_src'] = src_port
        elif src_port and ip_proto == 17:
            match_fields['udp_src'] = src_port
        
        if dst_port and ip_proto == 6:
            match_fields['tcp_dst'] = dst_port
        elif dst_port and ip_proto == 17:
            match_fields['udp_dst'] = dst_port
        
        match = self.parser.OFPMatch(**match_fields)
        
        # Empty actions = drop
        actions = []
        
        if priority is None:
            priority = self.priority_drop
        
        if hard_timeout is None:
            hard_timeout = self.hard_timeout
        
        self._add_flow(
            priority=priority,
            match=match,
            actions=actions,
            idle_timeout=0,  # No idle timeout for drop rules
            hard_timeout=hard_timeout
        )
    
    def add_rate_limit_flow(
        self,
        src_ip: str = None,
        dst_ip: str = None,
        dst_port: int = None,
        rate_bps: int = 1000000,  # 1 Mbps default
        priority: int = None,
        hard_timeout: int = None
    ):
        """
        Add flow rule with rate limiting (using meter)
        
        Note: Simplified implementation. Full rate limiting requires meter tables.
        For now, we just forward with high priority.
        
        Args:
            src_ip: Source IP
            dst_ip: Destination IP
            dst_port: Destination port
            rate_bps: Rate limit in bits per second
            priority: Rule priority
            hard_timeout: Hard timeout
        """
        match_fields = {'eth_type': 0x0800}
        
        if src_ip:
            match_fields['ipv4_src'] = src_ip
        if dst_ip:
            match_fields['ipv4_dst'] = dst_ip
        if dst_port:
            # Assume UDP for DNS
            match_fields['ip_proto'] = 17
            match_fields['udp_dst'] = dst_port
        
        match = self.parser.OFPMatch(**match_fields)
        
        # In a full implementation, we would use OpenFlow meters
        # For simplicity, we just forward with controlled priority
        actions = [self.parser.OFPActionOutput(self.ofproto.OFPP_NORMAL)]
        
        if priority is None:
            priority = self.priority_high
        
        if hard_timeout is None:
            hard_timeout = self.hard_timeout
        
        self._add_flow(
            priority=priority,
            match=match,
            actions=actions,
            idle_timeout=self.idle_timeout,
            hard_timeout=hard_timeout
        )
    
    def add_forward_flow(
        self,
        src_ip: str = None,
        dst_ip: str = None,
        dst_port: int = None,
        out_port: int = None,
        priority: int = None
    ):
        """
        Add flow rule to forward traffic
        
        Args:
            src_ip: Source IP
            dst_ip: Destination IP
            dst_port: Destination port
            out_port: Output port (OFPP_NORMAL for normal forwarding)
            priority: Rule priority
        """
        match_fields = {'eth_type': 0x0800}
        
        if src_ip:
            match_fields['ipv4_src'] = src_ip
        if dst_ip:
            match_fields['ipv4_dst'] = dst_ip
        if dst_port:
            match_fields['ip_proto'] = 17  # UDP
            match_fields['udp_dst'] = dst_port
        
        match = self.parser.OFPMatch(**match_fields)
        
        if out_port is None:
            out_port = self.ofproto.OFPP_NORMAL
        
        actions = [self.parser.OFPActionOutput(out_port)]
        
        if priority is None:
            priority = self.priority_normal
        
        self._add_flow(
            priority=priority,
            match=match,
            actions=actions,
            idle_timeout=self.idle_timeout,
            hard_timeout=self.hard_timeout
        )
    
    def delete_flow(
        self,
        src_ip: str = None,
        dst_ip: str = None,
        dst_port: int = None,
        priority: int = None
    ):
        """
        Delete flow rule
        
        Args:
            src_ip: Source IP
            dst_ip: Destination IP
            dst_port: Destination port
            priority: Rule priority
        """
        match_fields = {'eth_type': 0x0800}
        
        if src_ip:
            match_fields['ipv4_src'] = src_ip
        if dst_ip:
            match_fields['ipv4_dst'] = dst_ip
        if dst_port:
            match_fields['ip_proto'] = 17
            match_fields['udp_dst'] = dst_port
        
        match = self.parser.OFPMatch(**match_fields)
        
        if priority is None:
            priority = self.ofproto.OFP_DEFAULT_PRIORITY
        
        self._delete_flow(priority=priority, match=match)
    
    def _add_flow(
        self,
        priority: int,
        match,
        actions,
        idle_timeout: int = 0,
        hard_timeout: int = 0,
        buffer_id: int = None
    ):
        """
        Internal method to add flow rule
        
        Args:
            priority: Flow priority
            match: OFPMatch object
            actions: List of actions
            idle_timeout: Idle timeout
            hard_timeout: Hard timeout
            buffer_id: Buffer ID
        """
        inst = [self.parser.OFPInstructionActions(
            self.ofproto.OFPIT_APPLY_ACTIONS,
            actions
        )]
        
        if buffer_id:
            mod = self.parser.OFPFlowMod(
                datapath=self.datapath,
                buffer_id=buffer_id,
                priority=priority,
                match=match,
                instructions=inst,
                idle_timeout=idle_timeout,
                hard_timeout=hard_timeout
            )
        else:
            mod = self.parser.OFPFlowMod(
                datapath=self.datapath,
                priority=priority,
                match=match,
                instructions=inst,
                idle_timeout=idle_timeout,
                hard_timeout=hard_timeout
            )
        
        self.datapath.send_msg(mod)
    
    def _delete_flow(self, priority: int, match):
        """
        Internal method to delete flow rule
        
        Args:
            priority: Flow priority
            match: OFPMatch object
        """
        mod = self.parser.OFPFlowMod(
            datapath=self.datapath,
            command=self.ofproto.OFPFC_DELETE,
            out_port=self.ofproto.OFPP_ANY,
            out_group=self.ofproto.OFPG_ANY,
            priority=priority,
            match=match
        )
        
        self.datapath.send_msg(mod)
    
    def clear_all_flows(self):
        """Clear all flows from the switch"""
        match = self.parser.OFPMatch()
        
        mod = self.parser.OFPFlowMod(
            datapath=self.datapath,
            command=self.ofproto.OFPFC_DELETE,
            out_port=self.ofproto.OFPP_ANY,
            out_group=self.ofproto.OFPG_ANY,
            match=match
        )
        
        self.datapath.send_msg(mod)

