"""
Module C: Encrypted DNS Malicious Detection
Binary ML classifier for DoH/DoT malicious usage
Flow-based features only (NO payload inspection)
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Any, Optional
import joblib
from pathlib import Path


class EncryptedDNSDetector:
    """
    ML-based detector for encrypted DNS malicious activity (DoH/DoT)
    Uses flow-level features only - no payload inspection
    """
    
    def __init__(self, model_path: str = None, config: dict = None):
        """
        Initialize encrypted DNS detector
        
        Args:
            model_path: Path to trained model file
            config: Configuration dictionary
        """
        self.config = config or {}
        self.model = None
        self.scaler = None
        self.feature_names = None
        self.confidence_threshold = self.config.get('confidence_threshold', 0.7)
    
        if model_path:
            self.load_model(model_path)
    
    def load_model(self, model_path: str):
        """
        Load trained model from file
        
        Args:
            model_path: Path to model directory or pickle file
        """
        model_path = Path(model_path)
        
        if model_path.is_dir():
            # Load from directory
            self.model = joblib.load(model_path / 'encrypted_dns_classifier.pkl')
            self.scaler = joblib.load(model_path / 'encrypted_dns_scaler.pkl')
            self.feature_names = joblib.load(model_path / 'encrypted_dns_features.pkl')
        else:
            # Load single file
            data = joblib.load(model_path)
            self.model = data['model']
            self.scaler = data['scaler']
            self.feature_names = data['feature_names']
    
    def detect(self, features: Dict[str, float]) -> Dict[str, Any]:
        """
        Detect malicious encrypted DNS activity
        
        Args:
            features: Flow-level feature dictionary
            
        Returns:
            Detection result
        """
        if self.model is None:
            raise RuntimeError("Model not loaded. Call load_model() first.")
        
        # Prepare features
        feature_vector = self._prepare_features(features)
        
        # Scale features
        if self.scaler:
            feature_vector_scaled = self.scaler.transform([feature_vector])
            # Convert back to DataFrame to preserve feature names
            feature_vector = pd.DataFrame(feature_vector_scaled, columns=self.feature_names)
        else:
            feature_vector = np.array([feature_vector])
        
        # Predict
        prediction = self.model.predict(feature_vector)[0]
        
        # Get confidence
        if hasattr(self.model, 'predict_proba'):
            probabilities = self.model.predict_proba(feature_vector)[0]
            confidence = probabilities[1]  # Probability of malicious class
        else:
            if hasattr(self.model, 'decision_function'):
                decision = self.model.decision_function(feature_vector)[0]
                confidence = 1 / (1 + np.exp(-decision))
            else:
                confidence = 1.0 if prediction == 1 else 0.0
        
        is_malicious = bool(prediction == 1)
        
        result = {
            'is_malicious': is_malicious,
            'label': 'MALICIOUS_ENCRYPTED' if is_malicious else 'BENIGN_ENCRYPTED',
            'confidence': float(confidence),
            'threshold': self.confidence_threshold,
            'should_mitigate': is_malicious and confidence >= self.confidence_threshold,
            'protocol': self._identify_protocol(features)
        }
        
        return result
    
    def _prepare_features(self, features: Dict[str, float]) -> List[float]:
        """
        Prepare features in correct order for model
        
        Args:
            features: Feature dictionary
            
        Returns:
            Feature vector
        """
        if self.feature_names is None:
            return list(features.values())
        
        feature_vector = []
        for name in self.feature_names:
            if name in features:
                feature_vector.append(features[name])
            else:
                feature_vector.append(0.0)
        
        return feature_vector
    
    def _identify_protocol(self, features: Dict[str, float]) -> str:
        """
        Identify encrypted DNS protocol (DoH or DoT)
        
        Args:
            features: Feature dictionary
            
        Returns:
            Protocol string: 'doh', 'dot', or 'unknown'
        """
        # Check port indicators
        if features.get('is_port_443', 0) == 1:
            return 'doh'  # DNS over HTTPS (port 443)
        elif features.get('is_port_853', 0) == 1:
            return 'dot'  # DNS over TLS (port 853)
        else:
            return 'unknown'
    
    def get_mitigation_action(
        self,
        detection_result: Dict[str, Any],
        dst_ip: str = None
    ) -> Dict[str, Any]:
        """
        Determine mitigation action
        
        Args:
            detection_result: Result from detect()
            dst_ip: Destination IP address
            
        Returns:
            Mitigation action dictionary
        """
        if not detection_result['should_mitigate']:
            return {'action': 'allow'}
        
        confidence = detection_result['confidence']
        protocol = detection_result['protocol']
        
        if confidence >= 0.9:
            # High confidence - block destination IP
            action = {
                'action': 'block_ip',
                'target': 'dst_ip',
                'dst_ip': dst_ip,
                'duration': 600,   # 10 minutes
                'priority': 2000,
                'reason': f"High confidence malicious {protocol.upper()}"
            }
        elif confidence >= 0.8:
            # Medium-high confidence - block IP with shorter duration
            action = {
                'action': 'block_ip',
                'target': 'dst_ip',
                'dst_ip': dst_ip,
                'duration': 300,   # 5 minutes
                'priority': 1800,
                'reason': f"Malicious {protocol.upper()} detected"
            }
        elif confidence >= self.confidence_threshold:
            # Medium confidence - rate limit
            action = {
                'action': 'rate_limit',
                'target': 'flow',
                'dst_ip': dst_ip,
                'rate_bps': 500000,  # 500 Kbps
                'duration': 180,     # 3 minutes
                'priority': 1500,
                'reason': f"Suspicious {protocol.upper()}"
            }
        else:
            action = {'action': 'allow', 'monitor': True}
        
        return action
    
    def batch_detect(self, feature_list: List[Dict[str, float]]) -> List[Dict[str, Any]]:
        """
        Detect on batch of feature dictionaries
        
        Args:
            feature_list: List of flow feature dictionaries
            
        Returns:
            List of detection results
        """
        results = []
        
        for features in feature_list:
            result = self.detect(features)
            results.append(result)
        
        return results
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get detector statistics"""
        stats = {
            'model_loaded': self.model is not None,
            'confidence_threshold': self.confidence_threshold
        }
        
        if self.model is not None:
            stats['model_type'] = type(self.model).__name__
            if self.feature_names:
                stats['num_features'] = len(self.feature_names)
        
        return stats

