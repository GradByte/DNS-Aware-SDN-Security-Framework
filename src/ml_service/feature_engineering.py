"""
Feature engineering for DNS traffic analysis
"""

import math
import numpy as np
import pandas as pd
from typing import Dict, List, Any, Optional
from collections import Counter
import re


class DNSFeatureExtractor:
    """
    Extract features from DNS domain names and traffic patterns
    """
    
    def __init__(self):
        # Common n-grams in legitimate domains (can be loaded from file)
        self.common_bigrams = self._load_common_ngrams(2)
        self.common_trigrams = self._load_common_ngrams(3)
    
    def _load_common_ngrams(self, n: int) -> set:
        """Load common n-grams (simplified - would be loaded from corpus)"""
        # Top English n-grams for domain names
        if n == 2:
            return {
                'th', 'he', 'in', 'er', 'an', 're', 'on', 'at', 'en', 'nd',
                'ti', 'es', 'or', 'te', 'of', 'ed', 'is', 'it', 'al', 'ar',
                'st', 'to', 'nt', 'ng', 'se', 'ha', 'as', 'ou', 'io', 'le',
                'co', 'om', 'de', 'ma', 'ne', 'ca', 'ta', 'la', 'me', 'el'
            }
        elif n == 3:
            return {
                'the', 'and', 'ing', 'ion', 'tio', 'ent', 'ati', 'for', 'her',
                'ter', 'hat', 'tha', 'ere', 'ate', 'his', 'con', 'res', 'ver',
                'com', 'all', 'ons', 'nce', 'men', 'wit', 'are', 'ess', 'pro'
            }
        return set()
    
    def extract_domain_features(self, domain: str) -> Dict[str, float]:
        """
        Extract features from a domain name
        
        Args:
            domain: Domain name (e.g., "example.com")
            
        Returns:
            Dictionary of features
        """
        if not domain or domain == '.':
            domain = 'null'
        
        # Remove trailing dot
        domain = domain.rstrip('.')
        
        # Split into labels
        labels = domain.split('.')
        
        features = {}
        
        # Basic length features
        features['domain_length'] = len(domain)
        features['num_labels'] = len(labels)
        features['max_label_length'] = max(len(label) for label in labels) if labels else 0
        features['avg_label_length'] = np.mean([len(label) for label in labels]) if labels else 0
        features['subdomain_depth'] = len(labels) - 2 if len(labels) > 2 else 0
        
        # Character distribution
        features['vowel_ratio'] = self._vowel_ratio(domain)
        features['digit_ratio'] = self._digit_ratio(domain)
        features['consonant_ratio'] = self._consonant_ratio(domain)
        features['hex_ratio'] = self._hex_ratio(domain)
        features['hyphen_count'] = domain.count('-')
        features['underscore_count'] = domain.count('_')
        features['dot_count'] = domain.count('.')
        
        # Entropy
        features['shannon_entropy'] = self._shannon_entropy(domain)
        
        # N-gram scores
        features['ngram_score_2'] = self._ngram_score(domain, 2)
        features['ngram_score_3'] = self._ngram_score(domain, 3)
        
        # Character sequence features
        features['longest_consonant_sequence'] = self._longest_consonant_sequence(domain)
        features['longest_digit_sequence'] = self._longest_digit_sequence(domain)
        
        # Special patterns
        features['has_consecutive_digits'] = int(bool(re.search(r'\d{3,}', domain)))
        features['has_consecutive_consonants'] = int(bool(re.search(r'[bcdfghjklmnpqrstvwxyz]{4,}', domain, re.I)))
        
        return features
    
    def _shannon_entropy(self, string: str) -> float:
        """Calculate Shannon entropy"""
        if not string:
            return 0.0
        
        # Calculate frequency of each character
        counter = Counter(string)
        length = len(string)
        
        # Calculate entropy
        entropy = 0.0
        for count in counter.values():
            p = count / length
            entropy -= p * math.log2(p)
        
        return entropy
    
    def _vowel_ratio(self, string: str) -> float:
        """Calculate ratio of vowels"""
        if not string:
            return 0.0
        
        vowels = 'aeiouAEIOU'
        vowel_count = sum(1 for char in string if char in vowels)
        return vowel_count / len(string)
    
    def _consonant_ratio(self, string: str) -> float:
        """Calculate ratio of consonants"""
        if not string:
            return 0.0
        
        consonants = 'bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ'
        consonant_count = sum(1 for char in string if char in consonants)
        return consonant_count / len(string)
    
    def _digit_ratio(self, string: str) -> float:
        """Calculate ratio of digits"""
        if not string:
            return 0.0
        
        digit_count = sum(1 for char in string if char.isdigit())
        return digit_count / len(string)
    
    def _hex_ratio(self, string: str) -> float:
        """Calculate ratio of hexadecimal characters"""
        if not string:
            return 0.0
        
        hex_chars = '0123456789abcdefABCDEF'
        hex_count = sum(1 for char in string if char in hex_chars)
        return hex_count / len(string)
    
    def _ngram_score(self, string: str, n: int) -> float:
        """
        Calculate n-gram score (how many common n-grams present)
        Higher score = more legitimate-looking
        """
        if len(string) < n:
            return 0.0
        
        common_ngrams = self.common_bigrams if n == 2 else self.common_trigrams
        
        # Extract n-grams
        ngrams = [string[i:i+n].lower() for i in range(len(string) - n + 1)]
        
        if not ngrams:
            return 0.0
        
        # Count how many are common
        common_count = sum(1 for ng in ngrams if ng in common_ngrams)
        
        return common_count / len(ngrams)
    
    def _longest_consonant_sequence(self, string: str) -> int:
        """Find longest sequence of consecutive consonants"""
        consonants = 'bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ'
        max_len = 0
        current_len = 0
        
        for char in string:
            if char in consonants:
                current_len += 1
                max_len = max(max_len, current_len)
            else:
                current_len = 0
        
        return max_len
    
    def _longest_digit_sequence(self, string: str) -> int:
        """Find longest sequence of consecutive digits"""
        max_len = 0
        current_len = 0
        
        for char in string:
            if char.isdigit():
                current_len += 1
                max_len = max(max_len, current_len)
            else:
                current_len = 0
        
        return max_len
    
    def extract_behavioral_features(
        self,
        queries: List[Dict[str, Any]],
        time_window: float = 10.0
    ) -> Dict[str, float]:
        """
        Extract behavioral features from DNS queries
        
        Args:
            queries: List of DNS query records
            time_window: Time window in seconds
            
        Returns:
            Dictionary of behavioral features
        """
        if not queries:
            return {
                'query_rate': 0.0,
                'nxdomain_ratio': 0.0,
                'unique_domain_ratio': 0.0,
                'txt_record_ratio': 0.0,
                'query_response_size_ratio': 0.0,
                'inter_arrival_time_mean': 0.0,
                'inter_arrival_time_std': 0.0,
                'query_diversity': 0.0,
                'failed_query_ratio': 0.0
            }
        
        features = {}
        
        # Query rate
        if time_window > 0:
            features['query_rate'] = len(queries) / time_window
        else:
            features['query_rate'] = 0.0
        
        # Domain uniqueness
        domains = [q.get('domain', '') for q in queries]
        unique_domains = len(set(domains))
        features['unique_domain_ratio'] = unique_domains / len(domains) if domains else 0.0
        
        # Query diversity (entropy of domain distribution)
        if domains:
            domain_counts = Counter(domains)
            total = len(domains)
            entropy = 0.0
            for count in domain_counts.values():
                p = count / total
                entropy -= p * math.log2(p)
            features['query_diversity'] = entropy
        else:
            features['query_diversity'] = 0.0
        
        # NXDOMAIN ratio (requires response codes)
        nxdomain_count = sum(1 for q in queries if q.get('rcode') == 3)
        features['nxdomain_ratio'] = nxdomain_count / len(queries) if queries else 0.0
        
        # Failed query ratio (NXDOMAIN + SERVFAIL + REFUSED)
        failed_count = sum(1 for q in queries if q.get('rcode', 0) in [2, 3, 5])
        features['failed_query_ratio'] = failed_count / len(queries) if queries else 0.0
        
        # TXT record ratio
        txt_count = sum(1 for q in queries if q.get('query_type') == 16)  # TXT = 16
        features['txt_record_ratio'] = txt_count / len(queries) if queries else 0.0
        
        # Query/response size ratio
        query_sizes = [q.get('query_size', 0) for q in queries if 'query_size' in q]
        response_sizes = [q.get('response_size', 0) for q in queries if 'response_size' in q]
        
        if query_sizes and response_sizes:
            avg_query_size = np.mean(query_sizes)
            avg_response_size = np.mean(response_sizes)
            features['query_response_size_ratio'] = (
                avg_response_size / avg_query_size if avg_query_size > 0 else 0.0
            )
        else:
            features['query_response_size_ratio'] = 0.0
        
        # Inter-arrival time
        timestamps = sorted([q.get('timestamp', 0) for q in queries if 'timestamp' in q])
        if len(timestamps) > 1:
            iats = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            features['inter_arrival_time_mean'] = np.mean(iats)
            features['inter_arrival_time_std'] = np.std(iats)
        else:
            features['inter_arrival_time_mean'] = 0.0
            features['inter_arrival_time_std'] = 0.0
        
        return features


class FlowFeatureExtractor:
    """
    Extract features from network flows (for encrypted DNS)
    """
    
    def __init__(self):
        # Known DoH/DoT provider IPs
        self.known_doh_providers = {
            '1.1.1.1', '1.0.0.1',  # Cloudflare
            '8.8.8.8', '8.8.4.4',  # Google
            '9.9.9.9', '149.112.112.112',  # Quad9
            '208.67.222.222', '208.67.220.220'  # OpenDNS
        }
        
        self.known_dot_providers = self.known_doh_providers.copy()
    
    def extract_flow_features(
        self,
        packets: List[Dict[str, Any]]
    ) -> Dict[str, float]:
        """
        Extract flow-level features (NO payload inspection)
        
        Args:
            packets: List of packet records in the flow
            
        Returns:
            Dictionary of flow features
        """
        if not packets:
            return self._empty_features()
        
        features = {}
        
        # Sort by timestamp
        packets = sorted(packets, key=lambda x: x.get('timestamp', 0))
        
        # Temporal features
        timestamps = [p.get('timestamp', 0) for p in packets]
        features['flow_duration'] = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 0.0
        features['packet_count'] = len(packets)
        
        # Packet sizes
        packet_sizes = [p.get('packet_len', 0) for p in packets]
        features['byte_count'] = sum(packet_sizes)
        features['mean_packet_size'] = np.mean(packet_sizes) if packet_sizes else 0.0
        features['std_packet_size'] = np.std(packet_sizes) if packet_sizes else 0.0
        features['min_packet_size'] = min(packet_sizes) if packet_sizes else 0.0
        features['max_packet_size'] = max(packet_sizes) if packet_sizes else 0.0
        
        # Rates
        if features['flow_duration'] > 0:
            features['packet_rate'] = features['packet_count'] / features['flow_duration']
            features['byte_rate'] = features['byte_count'] / features['flow_duration']
        else:
            features['packet_rate'] = 0.0
            features['byte_rate'] = 0.0
        
        # Inter-arrival times
        if len(timestamps) > 1:
            iats = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            features['mean_iat'] = np.mean(iats)
            features['std_iat'] = np.std(iats)
            features['min_iat'] = min(iats)
            features['max_iat'] = max(iats)
        else:
            features['mean_iat'] = 0.0
            features['std_iat'] = 0.0
            features['min_iat'] = 0.0
            features['max_iat'] = 0.0
        
        # Directional features (assuming first packet direction is upstream)
        src_ip = packets[0].get('src_ip')
        upstream_packets = [p for p in packets if p.get('src_ip') == src_ip]
        downstream_packets = [p for p in packets if p.get('src_ip') != src_ip]
        
        features['upstream_packets'] = len(upstream_packets)
        features['downstream_packets'] = len(downstream_packets)
        features['upstream_bytes'] = sum(p.get('packet_len', 0) for p in upstream_packets)
        features['downstream_bytes'] = sum(p.get('packet_len', 0) for p in downstream_packets)
        
        # Ratios
        if features['downstream_bytes'] > 0:
            features['byte_ratio'] = features['upstream_bytes'] / features['downstream_bytes']
        else:
            features['byte_ratio'] = 0.0
        
        if features['downstream_packets'] > 0:
            features['packet_ratio'] = features['upstream_packets'] / features['downstream_packets']
        else:
            features['packet_ratio'] = 0.0
        
        # Burstiness (coefficient of variation of IAT)
        if features['mean_iat'] > 0 and len(timestamps) > 1:
            features['burstiness'] = features['std_iat'] / features['mean_iat']
        else:
            features['burstiness'] = 0.0
        
        # Idle time features
        if len(timestamps) > 1:
            iats = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            idle_threshold = 1.0  # 1 second
            idle_time = sum(iat for iat in iats if iat > idle_threshold)
            features['flow_idle_time'] = idle_time
            features['active_time_ratio'] = (
                (features['flow_duration'] - idle_time) / features['flow_duration']
                if features['flow_duration'] > 0 else 0.0
            )
        else:
            features['flow_idle_time'] = 0.0
            features['active_time_ratio'] = 1.0
        
        # TLS handshake size (if visible in first packets)
        tls_handshake_size = 0
        for i, pkt in enumerate(packets[:5]):  # Check first 5 packets
            if pkt.get('packet_len', 0) > 100:  # Likely TLS handshake
                tls_handshake_size = pkt['packet_len']
                break
        features['tls_handshake_size'] = tls_handshake_size
        
        # Known provider detection
        dst_ips = set(p.get('dst_ip', '') for p in packets)
        features['is_known_doh_provider'] = int(bool(dst_ips & self.known_doh_providers))
        features['is_known_dot_provider'] = int(bool(dst_ips & self.known_dot_providers))
        
        # Port information
        dst_ports = [p.get('dst_port', 0) for p in packets if 'dst_port' in p]
        if dst_ports:
            most_common_port = Counter(dst_ports).most_common(1)[0][0]
            features['is_port_443'] = int(most_common_port == 443)  # DoH
            features['is_port_853'] = int(most_common_port == 853)  # DoT
        else:
            features['is_port_443'] = 0
            features['is_port_853'] = 0
        
        return features
    
    def _empty_features(self) -> Dict[str, float]:
        """Return empty feature dict"""
        return {
            'flow_duration': 0.0,
            'packet_count': 0,
            'byte_count': 0,
            'mean_packet_size': 0.0,
            'std_packet_size': 0.0,
            'min_packet_size': 0.0,
            'max_packet_size': 0.0,
            'packet_rate': 0.0,
            'byte_rate': 0.0,
            'mean_iat': 0.0,
            'std_iat': 0.0,
            'min_iat': 0.0,
            'max_iat': 0.0,
            'upstream_packets': 0,
            'downstream_packets': 0,
            'upstream_bytes': 0,
            'downstream_bytes': 0,
            'byte_ratio': 0.0,
            'packet_ratio': 0.0,
            'burstiness': 0.0,
            'flow_idle_time': 0.0,
            'active_time_ratio': 0.0,
            'tls_handshake_size': 0,
            'is_known_doh_provider': 0,
            'is_known_dot_provider': 0,
            'is_port_443': 0,
            'is_port_853': 0
        }

