"""
Module A: DNS Amplification Attack Detection
Statistical-based detection without heavy ML
"""

import time
from typing import Dict, List, Tuple, Optional
from collections import defaultdict, deque
import numpy as np


class AmplificationDetector:
    """
    Detects DNS amplification attacks using statistical methods
    """
    
    def __init__(self, config: dict):
        """
        Initialize amplification detector
        
        Args:
            config: Configuration dictionary
        """
        self.config = config
        
        # Detection thresholds
        self.response_spike_threshold = config.get('response_spike_threshold', 10.0)
        self.response_size_ratio = config.get('response_size_ratio', 10.0)
        self.unsolicited_rate_threshold = config.get('unsolicited_rate_threshold', 50)
        self.window_size = config.get('window_size', 5)  # seconds
        
        # Tracking structures
        self.response_rates = defaultdict(lambda: deque(maxlen=100))
        self.baseline_rates = defaultdict(float)
        self.query_response_sizes = defaultdict(list)
        self.unsolicited_responses = defaultdict(int)
        
        # Time windows
        self.time_windows = defaultdict(lambda: deque(maxlen=1000))
        
        # Detection results
        self.detected_attacks = []
        self.alerts = []
    
    def analyze_dns_response(
        self,
        src_ip: str,
        dst_ip: str,
        response_size: int,
        query_size: int = None,
        has_matching_query: bool = True,
        timestamp: float = None
    ) -> Dict[str, any]:
        """
        Analyze DNS response for amplification patterns
        
        Args:
            src_ip: Source IP (DNS server)
            dst_ip: Destination IP (potential victim)
            response_size: Size of DNS response
            query_size: Size of DNS query (if known)
            has_matching_query: Whether there's a matching query in bloom filter
            timestamp: Timestamp of response
            
        Returns:
            Detection result dictionary
        """
        if timestamp is None:
            timestamp = time.time()
        
        result = {
            'is_suspicious': False,
            'confidence': 0.0,
            'reasons': [],
            'metrics': {}
        }
        
        # Track response rate per destination
        self.time_windows[dst_ip].append({
            'timestamp': timestamp,
            'size': response_size
        })
        
        # Calculate response rate
        response_rate = self._calculate_response_rate(dst_ip, timestamp)
        result['metrics']['response_rate'] = response_rate
        
        # Check 1: Response rate spike
        baseline = self._get_baseline_rate(dst_ip)
        if baseline > 0 and response_rate > baseline * self.response_spike_threshold:
            result['is_suspicious'] = True
            result['reasons'].append('response_rate_spike')
            result['confidence'] += 0.4
        
        result['metrics']['baseline_rate'] = baseline
        result['metrics']['rate_multiplier'] = response_rate / baseline if baseline > 0 else 0
        
        # Check 2: Response/Query size ratio
        if query_size and query_size > 0:
            size_ratio = response_size / query_size
            result['metrics']['size_ratio'] = size_ratio
            
            if size_ratio > self.response_size_ratio:
                result['is_suspicious'] = True
                result['reasons'].append('high_amplification_ratio')
                result['confidence'] += 0.3
        
        # Check 3: Unsolicited response
        if not has_matching_query:
            self.unsolicited_responses[dst_ip] += 1
            result['is_suspicious'] = True
            result['reasons'].append('unsolicited_response')
            result['confidence'] += 0.4
            
            # Check unsolicited rate
            unsolicited_rate = self._calculate_unsolicited_rate(dst_ip, timestamp)
            result['metrics']['unsolicited_rate'] = unsolicited_rate
            
            if unsolicited_rate > self.unsolicited_rate_threshold:
                result['confidence'] += 0.3
        
        # Check 4: Large response size
        if response_size > 512:  # Typical UDP DNS response size limit
            result['metrics']['is_large_response'] = True
            if response_size > 4096:
                result['is_suspicious'] = True
                result['reasons'].append('very_large_response')
                result['confidence'] += 0.2
        
        # Cap confidence at 1.0
        result['confidence'] = min(result['confidence'], 1.0)
        
        # Record attack if confidence is high
        if result['is_suspicious'] and result['confidence'] > 0.7:
            self._record_attack(src_ip, dst_ip, result, timestamp)
        
        return result
    
    def _calculate_response_rate(self, dst_ip: str, current_time: float) -> float:
        """
        Calculate DNS response rate for destination IP
        
        Returns:
            Responses per second
        """
        window = self.time_windows[dst_ip]
        
        if len(window) < 2:
            return 0.0
        
        # Count responses in window
        recent = [
            entry for entry in window
            if current_time - entry['timestamp'] <= self.window_size
        ]
        
        if len(recent) < 2:
            return 0.0
        
        time_span = recent[-1]['timestamp'] - recent[0]['timestamp']
        if time_span == 0:
            return 0.0
        
        return len(recent) / time_span
    
    def _get_baseline_rate(self, dst_ip: str) -> float:
        """Get baseline response rate for IP"""
        if dst_ip not in self.baseline_rates:
            # Calculate baseline from historical data
            window = self.time_windows[dst_ip]
            if len(window) > 20:
                # Use median of historical rates
                rates = []
                for i in range(len(window) - 10):
                    subset = list(window)[i:i+10]
                    if len(subset) >= 2:
                        time_span = subset[-1]['timestamp'] - subset[0]['timestamp']
                        if time_span > 0:
                            rates.append(len(subset) / time_span)
                
                if rates:
                    self.baseline_rates[dst_ip] = np.median(rates)
                else:
                    self.baseline_rates[dst_ip] = 1.0
            else:
                self.baseline_rates[dst_ip] = 1.0
        
        return self.baseline_rates[dst_ip]
    
    def _calculate_unsolicited_rate(self, dst_ip: str, current_time: float) -> float:
        """Calculate rate of unsolicited responses"""
        count = self.unsolicited_responses.get(dst_ip, 0)
        
        # Get time span
        window = self.time_windows[dst_ip]
        if len(window) < 2:
            return 0.0
        
        time_span = current_time - window[0]['timestamp']
        if time_span == 0:
            return 0.0
        
        return count / time_span
    
    def _record_attack(
        self,
        src_ip: str,
        dst_ip: str,
        detection_result: dict,
        timestamp: float
    ):
        """Record detected attack"""
        attack_record = {
            'timestamp': timestamp,
            'attack_type': 'dns_amplification',
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'confidence': detection_result['confidence'],
            'reasons': detection_result['reasons'],
            'metrics': detection_result['metrics']
        }
        
        self.detected_attacks.append(attack_record)
        
        # Create alert
        alert = {
            'timestamp': timestamp,
            'severity': 'high' if detection_result['confidence'] > 0.85 else 'medium',
            'message': f"DNS amplification attack detected: {src_ip} -> {dst_ip}",
            'details': detection_result
        }
        
        self.alerts.append(alert)
    
    def get_mitigation_action(
        self,
        src_ip: str,
        dst_ip: str,
        detection_result: dict
    ) -> Dict[str, any]:
        """
        Determine mitigation action
        
        Returns:
            Dictionary with mitigation instructions
        """
        if not detection_result['is_suspicious']:
            return {'action': 'allow'}
        
        confidence = detection_result['confidence']
        
        if confidence > 0.85:
            # High confidence - block
            return {
                'action': 'drop',
                'target': 'flow',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'duration': 300,  # seconds
                'priority': 2000
            }
        elif confidence > 0.7:
            # Medium confidence - rate limit
            return {
                'action': 'rate_limit',
                'target': 'flow',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'rate_pps': 100,
                'rate_bps': 1000000,  # 1 Mbps
                'duration': 180,
                'priority': 1500
            }
        else:
            # Low confidence - allow but monitor
            return {
                'action': 'allow',
                'monitor': True
            }
    
    def reset_statistics(self):
        """Reset all statistics"""
        self.response_rates.clear()
        self.baseline_rates.clear()
        self.query_response_sizes.clear()
        self.unsolicited_responses.clear()
        self.time_windows.clear()
    
    def get_statistics(self) -> Dict[str, any]:
        """Get detection statistics"""
        return {
            'total_attacks_detected': len(self.detected_attacks),
            'total_alerts': len(self.alerts),
            'monitored_ips': len(self.time_windows),
            'baseline_rates': dict(self.baseline_rates),
            'recent_attacks': self.detected_attacks[-10:] if self.detected_attacks else []
        }

