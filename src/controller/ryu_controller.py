"""
Main Ryu SDN Controller for DNS Security
Integrates all detection modules and flow management
"""

import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, ether_types
from ryu.lib import hub

import time
import yaml
import requests
from collections import defaultdict

from src.controller.flow_manager import FlowManager
from src.controller.feature_extractor import ControllerFeatureExtractor
from src.controller.bloom_filter import BloomFilter
from src.detection.amplification_detector import AmplificationDetector
from src.utils.logger import setup_logger
from src.utils.metrics import MetricsCollector


class DNSSecurityController(app_manager.RyuApp):
    """
    DNS-Aware SDN Security Controller
    """
    
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    
    def __init__(self, *args, **kwargs):
        super(DNSSecurityController, self).__init__(*args, **kwargs)
        
        # Load configuration
        self.config = self._load_config()
        
        # Setup logger
        self.logger = setup_logger(
            "dns_security_controller",
            log_file=self.config.get('logging', {}).get('file', 'results/logs/controller.log'),
            level=self.config.get('logging', {}).get('level', 'INFO'),
            console=True
        )
        
        self.logger.info("Initializing DNS Security Controller...")
        
        # Metrics collector
        self.metrics = MetricsCollector(
            output_dir=self.config.get('metrics', {}).get('output_dir', 'results/metrics')
        )
        
        # MAC address table for learning switch
        self.mac_to_port = {}
        
        # Flow managers per datapath
        self.flow_managers = {}
        
        # Feature extractor
        self.feature_extractor = ControllerFeatureExtractor(
            window_size=self.config.get('feature_window', {}).get('duration', 10)
        )
        
        # Bloom filter for DNS query tracking (amplification detection)
        bloom_config = self.config.get('amplification', {}).get('bloom_filter', {})
        if bloom_config.get('enabled', True):
            self.bloom_filter = BloomFilter(
                size=bloom_config.get('size', 1000000),
                hash_count=bloom_config.get('hash_count', 7),
                timeout=bloom_config.get('timeout', 30)
            )
        else:
            self.bloom_filter = None
        
        # Amplification detector
        amp_config = self.config.get('amplification', {})
        if amp_config.get('enabled', True):
            self.amp_detector = AmplificationDetector(amp_config.get('detection', {}))
        else:
            self.amp_detector = None
        
        # ML service configuration
        self.ml_service_config = self.config.get('ml_service', {})
        self.ml_service_enabled = self.ml_service_config.get('enabled', True)
        self.ml_service_url = self.ml_service_config.get('url', 'http://localhost:8000')
        self.ml_timeout = self.ml_service_config.get('timeout', 2.0)
        self.confidence_threshold = self.ml_service_config.get('confidence_threshold', 0.7)
        
        # Detection counters
        self.detection_stats = defaultdict(int)
        
        # Start background tasks
        self.monitor_thread = hub.spawn(self._monitor_loop)
        
        self.logger.info("DNS Security Controller initialized successfully")
    
    def _load_config(self) -> dict:
        """Load configuration from YAML file"""
        try:
            config_path = Path(__file__).parent.parent.parent / "config" / "controller_config.yaml"
            with open(config_path, 'r') as f:
                config = yaml.safe_load(f)
            return config.get('controller', {}) if 'controller' in config else config
        except Exception as e:
            print(f"Warning: Could not load config: {e}")
            return {}
    
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Handle switch connection"""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        self.logger.info(f"Switch connected: {datapath.id}")
        
        # Initialize flow manager for this datapath
        flow_config = self.config.get('flow_table', {})
        self.flow_managers[datapath.id] = FlowManager(datapath, flow_config)
        
        # Install table-miss flow entry (send to controller)
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                         ofproto.OFPCML_NO_BUFFER)]
        
        self._add_flow(datapath, 0, match, actions)
        
        self.metrics.increment('switches_connected')
        
        self.logger.info(f"Table-miss flow entry installed for switch {datapath.id}")
    
    def _add_flow(self, datapath, priority, match, actions, buffer_id=None):
        """Helper to add flow rule"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                   priority=priority, match=match,
                                   instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                   match=match, instructions=inst)
        
        datapath.send_msg(mod)
    
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """Handle packet-in events"""
        self.metrics.start_timer('packet_in_processing')
        self.metrics.increment('packets_in')
        
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']
        
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        
        # Ignore LLDP packets
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        
        dst = eth.dst
        src = eth.src
        dpid = datapath.id
        
        self.mac_to_port.setdefault(dpid, {})
        
        # Learn MAC address
        self.mac_to_port[dpid][src] = in_port
        
        # Determine output port
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD
        
        actions = [parser.OFPActionOutput(out_port)]
        
        # Process IP packets
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt:
            self._process_ip_packet(pkt, ip_pkt, datapath, msg, actions, out_port)
        else:
            # Non-IP packet - just forward
            self._send_packet_out(datapath, msg, actions, in_port)
        
        self.metrics.stop_timer('packet_in_processing')
    
    def _process_ip_packet(self, pkt, ip_pkt, datapath, msg, actions, out_port):
        """Process IP packet for DNS analysis"""
        # Check for UDP (DNS typically uses UDP port 53)
        udp_pkt = pkt.get_protocol(udp.udp)
        
        if udp_pkt:
            self._process_udp_packet(pkt, ip_pkt, udp_pkt, datapath, msg, actions, out_port)
        else:
            # Check for TCP (DoH uses TCP port 443, DoT uses TCP port 853)
            tcp_pkt = pkt.get_protocol(tcp.tcp)
            
            if tcp_pkt:
                self._process_tcp_packet(pkt, ip_pkt, tcp_pkt, datapath, msg, actions, out_port)
            else:
                # Non-TCP/UDP packet - just forward
                self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
    
    def _process_udp_packet(self, pkt, ip_pkt, udp_pkt, datapath, msg, actions, out_port):
        """Process UDP packet (check for DNS)"""
        # Check if it's DNS (port 53)
        if udp_pkt.src_port == 53 or udp_pkt.dst_port == 53:
            self.metrics.increment('dns_packets')
            
            # Try to parse DNS
            try:
                from scapy.all import DNS, DNSQR
                from scapy.layers.dns import DNS as ScapyDNS
                
                dns_data = bytes(pkt.data)[54:]  # Skip Ethernet + IP + UDP headers (approximate)
                
                # For DNS queries (to port 53)
                if udp_pkt.dst_port == 53:
                    self._handle_dns_query(ip_pkt.src, ip_pkt.dst, len(msg.data), datapath, msg, actions, out_port)
                
                # For DNS responses (from port 53)
                elif udp_pkt.src_port == 53:
                    self._handle_dns_response(ip_pkt.src, ip_pkt.dst, len(msg.data), datapath, msg, actions, out_port)
                
            except Exception as e:
                self.logger.debug(f"Error parsing DNS packet: {e}")
                self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
        else:
            # Non-DNS UDP packet
            self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
    
    def _process_tcp_packet(self, pkt, ip_pkt, tcp_pkt, datapath, msg, actions, out_port):
        """Process TCP packet (check for DoH/DoT)"""
        # Check for DoH (port 443) or DoT (port 853)
        if tcp_pkt.dst_port == 443 or tcp_pkt.dst_port == 853:
            self.metrics.increment('encrypted_dns_packets')
            self._handle_encrypted_dns(pkt, ip_pkt, tcp_pkt, datapath, msg, actions, out_port)
        else:
            # Non-encrypted DNS TCP packet
            self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
    
    def _handle_dns_query(self, src_ip, dst_ip, packet_size, datapath, msg, actions, out_port):
        """Handle DNS query packet"""
        try:
            # Parse packet for domain name
            packet_info = self.feature_extractor.parse_packet(msg.data)
            
            if packet_info.get('is_dns') and packet_info.get('dns_qr') == 0:
                domain = packet_info.get('query_name', '')
                
                if domain:
                    # Add query to bloom filter (for amplification detection)
                    if self.bloom_filter:
                        query_key = f"{src_ip}:{domain}"
                        self.bloom_filter.add(query_key)
                    
                    # Extract features and check with ML service
                    features = self.feature_extractor.extract_dns_features(domain, src_ip)
                    
                    # Debug: Log feature extraction
                    self.logger.debug(f"Extracted features for {domain}: {len(features)} features")
                    self.logger.debug(f"Sample features: domain_length={features.get('domain_length')}, "
                                    f"entropy={features.get('shannon_entropy'):.3f}, "
                                    f"query_rate={features.get('query_rate'):.3f}")
                    
                    # Check for malicious plain DNS
                    if self.ml_service_enabled:
                        detection = self._check_plain_dns_ml(features)
                        
                        if detection and detection.get('should_mitigate'):
                            self.logger.warning(f"Malicious DNS detected: {domain} from {src_ip}")
                            self.metrics.increment('plain_dns_blocked')
                            self._apply_mitigation(datapath, src_ip, dst_ip, detection)
                            return  # Drop packet
            
            # Forward packet
            self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
            
        except Exception as e:
            self.logger.error(f"Error handling DNS query: {e}")
            self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
    
    def _handle_dns_response(self, src_ip, dst_ip, packet_size, datapath, msg, actions, out_port):
        """Handle DNS response packet (check for amplification)"""
        try:
            packet_info = self.feature_extractor.parse_packet(msg.data)
            
            if packet_info.get('is_dns') and packet_info.get('dns_qr') == 1:
                domain = packet_info.get('query_name', '')
                
                # Check if response matches a query (amplification detection)
                has_matching_query = False
                if self.bloom_filter and domain:
                    query_key = f"{dst_ip}:{domain}"
                    has_matching_query = self.bloom_filter.contains(query_key)
                
                # Check for amplification attack
                if self.amp_detector:
                    result = self.amp_detector.analyze_dns_response(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        response_size=packet_size,
                        has_matching_query=has_matching_query
                    )
                    
                    if result['is_suspicious'] and result['confidence'] > 0.7:
                        self.logger.warning(f"DNS amplification attack detected: {src_ip} -> {dst_ip}")
                        self.metrics.increment('amplification_blocked')
                        
                        mitigation = self.amp_detector.get_mitigation_action(src_ip, dst_ip, result)
                        self._apply_mitigation(datapath, src_ip, dst_ip, mitigation)
                        return  # Drop packet
            
            # Forward packet
            self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
            
        except Exception as e:
            self.logger.error(f"Error handling DNS response: {e}")
            self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
    
    def _handle_encrypted_dns(self, pkt, ip_pkt, tcp_pkt, datapath, msg, actions, out_port):
        """Handle encrypted DNS traffic (DoH/DoT)"""
        try:
            # Extract flow features
            flow_key = f"{ip_pkt.src}:{ip_pkt.dst}:{tcp_pkt.dst_port}"
            packet_info = {
                'timestamp': time.time(),
                'src_ip': ip_pkt.src,
                'dst_ip': ip_pkt.dst,
                'src_port': tcp_pkt.src_port,
                'dst_port': tcp_pkt.dst_port,
                'packet_len': len(msg.data)
            }
            
            flow_features = self.feature_extractor.extract_flow_features(flow_key, packet_info)
            
            if flow_features:
                self.logger.debug(f"Encrypted DNS flow analysis: {flow_key}, {len(flow_features)} features")
                
                if self.ml_service_enabled:
                    # Check with ML service
                    self.logger.debug(f"Calling encrypted DNS ML service for {flow_key}")
                    detection = self._check_encrypted_dns_ml(flow_features)
                    
                    if detection:
                        self.logger.info(f"Encrypted DNS detection: {detection.get('label')} (confidence: {detection.get('confidence', 0):.3f})")
                        
                        if detection.get('should_mitigate'):
                            self.logger.warning(f"Malicious encrypted DNS detected: {ip_pkt.src} -> {ip_pkt.dst}")
                            self.metrics.increment('encrypted_dns_blocked')
                            self._apply_mitigation(datapath, ip_pkt.src, ip_pkt.dst, detection)
                            return  # Drop packet
            
            # Forward packet
            self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
            
        except Exception as e:
            self.logger.error(f"Error handling encrypted DNS: {e}")
            self._send_packet_out(datapath, msg, actions, msg.match['in_port'])
    
    def _check_plain_dns_ml(self, features: dict) -> dict:
        """Check plain DNS features with ML service"""
        try:
            self.metrics.start_timer('ml_plain_dns_request')
            
            url = f"{self.ml_service_url}{self.ml_service_config.get('endpoints', {}).get('plain_dns', '/detect/plain_dns')}"
            
            self.logger.debug(f"Calling Plain DNS ML endpoint: {url}")
            
            response = requests.post(
                url,
                json=features,
                timeout=self.ml_timeout
            )
            
            self.metrics.stop_timer('ml_plain_dns_request')
            self.metrics.increment('ml_plain_dns_requests')
            
            if response.status_code == 200:
                result = response.json()
                self.logger.debug(f"Plain DNS result: {result.get('label')} (conf: {result.get('confidence', 0):.3f})")
                return result
            else:
                self.logger.warning(f"ML service returned status {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            self.logger.warning("ML service timeout (plain DNS)")
            self.metrics.increment('ml_timeouts')
            return None
        except Exception as e:
            self.logger.error(f"Error contacting ML service (plain DNS): {e}")
            return None
    
    def _check_encrypted_dns_ml(self, features: dict) -> dict:
        """Check encrypted DNS features with ML service"""
        try:
            self.metrics.start_timer('ml_encrypted_dns_request')
            
            url = f"{self.ml_service_url}{self.ml_service_config.get('endpoints', {}).get('encrypted_dns', '/detect/encrypted_dns')}"
            
            self.logger.debug(f"Calling Encrypted DNS ML endpoint: {url}")
            
            response = requests.post(
                url,
                json=features,
                timeout=self.ml_timeout
            )
            
            self.metrics.stop_timer('ml_encrypted_dns_request')
            self.metrics.increment('ml_encrypted_dns_requests')
            
            if response.status_code == 200:
                result = response.json()
                self.logger.debug(f"Encrypted DNS result: {result.get('label')} (conf: {result.get('confidence', 0):.3f})")
                return result
            else:
                self.logger.warning(f"ML service returned status {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            self.logger.warning("ML service timeout (encrypted DNS)")
            self.metrics.increment('ml_timeouts')
            return None
        except Exception as e:
            self.logger.error(f"Error contacting ML service (encrypted DNS): {e}")
            return None
    
    def _apply_mitigation(self, datapath, src_ip, dst_ip, mitigation_action: dict):
        """Apply mitigation action"""
        action = mitigation_action.get('action', 'allow')
        
        if action == 'allow':
            return
        
        flow_manager = self.flow_managers.get(datapath.id)
        if not flow_manager:
            return
        
        if action == 'drop':
            # Install drop rule
            flow_manager.add_drop_flow(
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=mitigation_action.get('dst_port'),
                ip_proto=17,  # UDP for DNS
                priority=mitigation_action.get('priority', 2000),
                hard_timeout=mitigation_action.get('duration', 300)
            )
            self.logger.info(f"Drop rule installed: {src_ip} -> {dst_ip}")
            
        elif action == 'rate_limit':
            # Install rate limit rule
            flow_manager.add_rate_limit_flow(
                src_ip=src_ip,
                dst_ip=dst_ip,
                rate_bps=mitigation_action.get('rate_bps', 1000000),
                priority=mitigation_action.get('priority', 1500),
                hard_timeout=mitigation_action.get('duration', 180)
            )
            self.logger.info(f"Rate limit rule installed: {src_ip} -> {dst_ip}")
            
        elif action == 'block_ip':
            # Block destination IP
            flow_manager.add_drop_flow(
                dst_ip=mitigation_action.get('dst_ip', dst_ip),
                ip_proto=6,  # TCP for DoH/DoT
                priority=mitigation_action.get('priority', 2000),
                hard_timeout=mitigation_action.get('duration', 600)
            )
            self.logger.info(f"IP block rule installed: {mitigation_action.get('dst_ip', dst_ip)}")
        
        self.metrics.increment('mitigation_actions_applied')
    
    def _send_packet_out(self, datapath, msg, actions, in_port):
        """Send packet out"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )
        
        datapath.send_msg(out)
    
    def _monitor_loop(self):
        """Background monitoring loop"""
        while True:
            hub.sleep(10)  # Run every 10 seconds
            
            try:
                # Clear old data
                self.feature_extractor.clear_old_data()
                
                if self.bloom_filter:
                    self.bloom_filter.clear_expired()
                
                # Log statistics
                stats = self.feature_extractor.get_statistics()
                self.logger.debug(f"Extractor stats: {stats}")
                
                # Save metrics periodically
                self.metrics.save_metrics()
                
            except Exception as e:
                self.logger.error(f"Error in monitor loop: {e}")

