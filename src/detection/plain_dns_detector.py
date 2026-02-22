"""
Module B: Plain DNS Malicious Detection
Binary ML classifier for DNS exfiltration and infiltration (DGA)
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Any, Optional
import joblib
from pathlib import Path


class PlainDNSDetector:
    """
    ML-based detector for plain DNS malicious activity
    Combines exfiltration and infiltration (DGA) detection
    """
    
    def __init__(self, model_path: str = None, config: dict = None):
        """
        Initialize plain DNS detector
        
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
            self.model = joblib.load(model_path / 'plain_dns_classifier.pkl')
            self.scaler = joblib.load(model_path / 'plain_dns_scaler.pkl')
            self.feature_names = joblib.load(model_path / 'plain_dns_features.pkl')
        else:
            # Load single file (contains all components)
            data = joblib.load(model_path)
            self.model = data['model']
            self.scaler = data['scaler']
            self.feature_names = data['feature_names']
    
    def detect(self, features: Dict[str, float]) -> Dict[str, Any]:
        """
        Detect malicious DNS activity
        
        Args:
            features: Feature dictionary
            
        Returns:
            Detection result
        """
        if self.model is None:
            raise RuntimeError("Model not loaded. Call load_model() first.")
        
        # Ensure features are in correct order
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
        
        # Get probability/confidence
        if hasattr(self.model, 'predict_proba'):
            probabilities = self.model.predict_proba(feature_vector)[0]
            confidence = probabilities[1]  # Probability of malicious class
        else:
            # For models without predict_proba, use decision function
            if hasattr(self.model, 'decision_function'):
                decision = self.model.decision_function(feature_vector)[0]
                # Convert to probability-like score [0, 1]
                confidence = 1 / (1 + np.exp(-decision))
            else:
                confidence = 1.0 if prediction == 1 else 0.0
        
        # Determine label
        is_malicious = bool(prediction == 1)
        
        # Classify type of malicious activity
        malicious_type = None
        if is_malicious:
            malicious_type = self._classify_malicious_type(features)
        
        result = {
            'is_malicious': is_malicious,
            'label': 'MALICIOUS_DNS_USAGE' if is_malicious else 'BENIGN',
            'confidence': float(confidence),
            'malicious_type': malicious_type,
            'threshold': self.confidence_threshold,
            'should_mitigate': is_malicious and confidence >= self.confidence_threshold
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
            # Use features as-is if no feature names stored
            return list(features.values())
        
        # Ensure correct order
        feature_vector = []
        for name in self.feature_names:
            if name in features:
                feature_vector.append(features[name])
            else:
                # Missing feature - use default value
                feature_vector.append(0.0)
        
        return feature_vector
    
    def _classify_malicious_type(self, features: Dict[str, float]) -> str:
        """
        Classify type of malicious DNS activity (heuristic-based)
        
        Args:
            features: Feature dictionary
            
        Returns:
            Type string: 'exfiltration', 'dga', or 'unknown'
        """
        # Exfiltration indicators
        exfiltration_score = 0
        
        # Very long domains suggest data encoding
        if features.get('domain_length', 0) > 40:
            exfiltration_score += 2
        
        # High entropy suggests data encoding
        if features.get('shannon_entropy', 0) > 4.0:
            exfiltration_score += 2
        
        # Many subdomains (labels) suggest exfiltration
        if features.get('num_labels', 0) > 4:
            exfiltration_score += 1
        
        # Low n-gram score (unusual character sequences)
        if features.get('ngram_score_2', 1.0) < 0.1:
            exfiltration_score += 1
        
        # TXT records often used for exfiltration
        if features.get('txt_record_ratio', 0) > 0.1:
            exfiltration_score += 2
        
        # DGA indicators
        dga_score = 0
        
        # High NXDOMAIN ratio
        if features.get('nxdomain_ratio', 0) > 0.7:
            dga_score += 3
        
        # High query rate
        if features.get('query_rate', 0) > 20:
            dga_score += 2
        
        # High unique domain ratio
        if features.get('unique_domain_ratio', 0) > 0.9:
            dga_score += 2
        
        # Moderate entropy (DGA domains are random but not as high as encoded data)
        entropy = features.get('shannon_entropy', 0)
        if 3.5 < entropy < 4.5:
            dga_score += 1
        
        # Long consonant sequences (DGA characteristic)
        if features.get('longest_consonant_sequence', 0) > 5:
            dga_score += 1
        
        # Determine type
        if exfiltration_score > dga_score and exfiltration_score >= 3:
            return 'exfiltration'
        elif dga_score > exfiltration_score and dga_score >= 3:
            return 'dga'
        else:
            return 'unknown'
    
    def get_mitigation_action(self, detection_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Determine mitigation action based on detection result
        
        Args:
            detection_result: Result from detect()
            
        Returns:
            Mitigation action dictionary
        """
        if not detection_result['should_mitigate']:
            return {'action': 'allow'}
        
        confidence = detection_result['confidence']
        malicious_type = detection_result['malicious_type']
        
        if confidence >= 0.9:
            # High confidence - block
            action = {
                'action': 'drop',
                'target': 'host',  # Block entire host
                'duration': 600,   # 10 minutes
                'priority': 2000,
                'reason': f"High confidence malicious DNS ({malicious_type})"
            }
        elif confidence >= self.confidence_threshold:
            # Medium confidence - drop specific flows
            action = {
                'action': 'drop',
                'target': 'domain',  # Block specific domain
                'duration': 300,     # 5 minutes
                'priority': 1500,
                'reason': f"Malicious DNS detected ({malicious_type})"
            }
        else:
            action = {'action': 'allow', 'monitor': True}
        
        return action
    
    def batch_detect(self, feature_list: List[Dict[str, float]]) -> List[Dict[str, Any]]:
        """
        Detect on batch of feature dictionaries
        
        Args:
            feature_list: List of feature dictionaries
            
        Returns:
            List of detection results
        """
        results = []
        
        for features in feature_list:
            result = self.detect(features)
            results.append(result)
        
        return results

