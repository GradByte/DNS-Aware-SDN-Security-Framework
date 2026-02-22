"""
Feature extraction from network packets for real-time detection
"""

import time
from typing import Dict, List, Any, Optional
from collections import defaultdict, deque
from scapy.all import DNS, DNSQR, IP, TCP, UDP
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.ml_service.feature_engineering import DNSFeatureExtractor, FlowFeatureExtractor


class ControllerFeatureExtractor:
    """
    Extract features from packets in real-time for SDN controller
    """
    
    def __init__(self, window_size: float = 10.0):
        """
        Initialize feature extractor
        
        Args:
            window_size: Time window for behavioral features (seconds)
        """
        self.window_size = window_size
        
        # Feature extractors
        self.dns_extractor = DNSFeatureExtractor()
        self.flow_extractor = FlowFeatureExtractor()
        
        # Tracking structures
        self.host_queries = defaultdict(lambda: deque(maxlen=1000))
        self.flows = defaultdict(list)
        
        # Flow identification
        self.flow_timeouts = {}
    
    def extract_dns_features(
        self,
        domain: str,
        src_ip: str,
        timestamp: float = None
    ) -> Dict[str, float]:
        """
        Extract features from DNS query
        
        Args:
            domain: Domain name
            src_ip: Source IP address
            timestamp: Query timestamp
            
        Returns:
            Feature dictionary for ML model
        """
        if timestamp is None:
            timestamp = time.time()
        
        # Extract domain-level features
        domain_features = self.dns_extractor.extract_domain_features(domain)
        
        # Record query for behavioral features
        query_record = {
            'domain': domain,
            'timestamp': timestamp
        }
        self.host_queries[src_ip].append(query_record)
        
        # Extract behavioral features from recent queries
        recent_queries = self._get_recent_queries(src_ip, timestamp)
        behavioral_features = self.dns_extractor.extract_behavioral_features(
            recent_queries,
            time_window=self.window_size
        )
        
        # Combine features
        features = {**domain_features, **behavioral_features}
        
        return features
    
    def extract_flow_features(
        self,
        flow_key: str,
        packet_info: Dict[str, Any]
    ) -> Optional[Dict[str, float]]:
        """
        Extract features from network flow
        
        Args:
            flow_key: Flow identifier (src_ip:dst_ip:dst_port)
            packet_info: Packet information dictionary
            
        Returns:
            Flow features if flow is complete, None otherwise
        """
        # Add packet to flow
        self.flows[flow_key].append(packet_info)
        
        # Check if flow should be analyzed
        if self._should_analyze_flow(flow_key):
            packets = self.flows[flow_key]
            features = self.flow_extractor.extract_flow_features(packets)
            
            # Clear old packets (keep recent for context)
            if len(packets) > 100:
                self.flows[flow_key] = packets[-50:]
            
            return features
        
        return None
    
    def _get_recent_queries(
        self,
        src_ip: str,
        current_time: float
    ) -> List[Dict[str, Any]]:
        """
        Get recent queries from source IP within time window
        
        Args:
            src_ip: Source IP address
            current_time: Current timestamp
            
        Returns:
            List of recent query records
        """
        queries = self.host_queries[src_ip]
        
        recent = [
            q for q in queries
            if current_time - q['timestamp'] <= self.window_size
        ]
        
        return recent
    
    def _should_analyze_flow(self, flow_key: str) -> bool:
        """
        Determine if flow should be analyzed
        
        Args:
            flow_key: Flow identifier
            
        Returns:
            True if flow should be analyzed
        
        Note: Uses 10 packet threshold to match training data characteristics.
        The model was trained on complete flows (avg 5-500 packets), so we need
        enough packets for stable statistical features (mean, std, etc.)
        """
        packets = self.flows[flow_key]
        
        # Analyze after 10 packets for feature stability
        # This matches the training data distribution better
        if len(packets) >= 10:
            return True
        
        # Timeout for flows that don't reach 10 packets
        # (e.g., short legitimate queries or stealthy C2)
        if flow_key in self.flow_timeouts:
            if time.time() - self.flow_timeouts[flow_key] > 3.0:  # 3 second timeout
                return True
        else:
            self.flow_timeouts[flow_key] = time.time()
        
        return False
    
    def parse_packet(self, packet_data: bytes) -> Dict[str, Any]:
        """
        Parse packet data and extract relevant information
        
        Args:
            packet_data: Raw packet bytes
            
        Returns:
            Packet information dictionary
        """
        from scapy.all import Ether
        
        try:
            pkt = Ether(packet_data)
            
            info = {
                'timestamp': time.time(),
                'packet_len': len(packet_data)
            }
            
            # IP layer
            if pkt.haslayer(IP):
                ip = pkt[IP]
                info['src_ip'] = ip.src
                info['dst_ip'] = ip.dst
                info['protocol'] = ip.proto
                info['ttl'] = ip.ttl
            
            # TCP layer
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                info['src_port'] = tcp.sport
                info['dst_port'] = tcp.dport
                info['tcp_flags'] = int(tcp.flags)
            
            # UDP layer
            if pkt.haslayer(UDP):
                udp = pkt[UDP]
                info['src_port'] = udp.sport
                info['dst_port'] = udp.dport
            
            # DNS layer
            if pkt.haslayer(DNS):
                dns = pkt[DNS]
                info['is_dns'] = True
                info['dns_qr'] = dns.qr
                
                if dns.haslayer(DNSQR):
                    qd = dns[DNSQR]
                    info['query_name'] = qd.qname.decode('utf-8', errors='ignore').rstrip('.')
                    info['query_type'] = qd.qtype
            else:
                info['is_dns'] = False
            
            return info
            
        except Exception as e:
            return {'error': str(e), 'timestamp': time.time()}
    
    def clear_old_data(self):
        """Clear old data to prevent memory buildup"""
        current_time = time.time()
        
        # Clear old queries
        for src_ip in list(self.host_queries.keys()):
            queries = self.host_queries[src_ip]
            recent = [
                q for q in queries
                if current_time - q['timestamp'] <= self.window_size * 2
            ]
            if recent:
                self.host_queries[src_ip] = deque(recent, maxlen=1000)
            else:
                del self.host_queries[src_ip]
        
        # Clear old flows
        for flow_key in list(self.flows.keys()):
            packets = self.flows[flow_key]
            if packets and current_time - packets[-1]['timestamp'] > 60:
                del self.flows[flow_key]
                if flow_key in self.flow_timeouts:
                    del self.flow_timeouts[flow_key]
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get extractor statistics"""
        return {
            'monitored_hosts': len(self.host_queries),
            'active_flows': len(self.flows),
            'total_queries': sum(len(q) for q in self.host_queries.values()),
            'total_flow_packets': sum(len(f) for f in self.flows.values())
        }

