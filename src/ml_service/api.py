"""
FastAPI REST service for ML-based DNS detection
Exposes endpoints for plain DNS and encrypted DNS detection
"""

import sys
from pathlib import Path
import warnings

# Suppress sklearn warnings about feature names
warnings.filterwarnings('ignore', message='X does not have valid feature names')
warnings.filterwarnings('ignore', category=UserWarning, module='sklearn')

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import Dict, List, Any, Optional
import uvicorn
import yaml
import logging
from datetime import datetime

from src.detection.plain_dns_detector import PlainDNSDetector
from src.detection.encrypted_dns_detector import EncryptedDNSDetector
from src.utils.logger import setup_logger
from src.utils.metrics import MetricsCollector


# API Models
class PlainDNSFeatures(BaseModel):
    """Feature schema for plain DNS detection"""
    # Domain features
    domain_length: float
    shannon_entropy: float
    num_labels: float
    max_label_length: float
    avg_label_length: float = 0.0
    subdomain_depth: float = 0.0
    vowel_ratio: float
    digit_ratio: float
    consonant_ratio: float
    hex_ratio: float
    hyphen_count: float = 0.0
    underscore_count: float = 0.0
    dot_count: float = 0.0
    ngram_score_2: float
    ngram_score_3: float
    longest_consonant_sequence: float
    longest_digit_sequence: float = 0.0
    has_consecutive_digits: float = 0.0
    has_consecutive_consonants: float = 0.0
    
    # Behavioral features (optional)
    query_rate: float = 0.0
    nxdomain_ratio: float = 0.0
    unique_domain_ratio: float = 0.0
    txt_record_ratio: float = 0.0
    query_response_size_ratio: float = 0.0
    inter_arrival_time_mean: float = 0.0
    inter_arrival_time_std: float = 0.0
    query_diversity: float = 0.0
    failed_query_ratio: float = 0.0


class EncryptedDNSFeatures(BaseModel):
    """Feature schema for encrypted DNS detection"""
    # Temporal features
    flow_duration: float
    packet_count: float
    byte_count: float
    packet_rate: float = 0.0
    byte_rate: float = 0.0
    
    # Statistical features
    mean_packet_size: float
    std_packet_size: float
    min_packet_size: float
    max_packet_size: float
    mean_iat: float
    std_iat: float
    min_iat: float = 0.0
    max_iat: float = 0.0
    
    # Directional features
    upstream_bytes: float
    downstream_bytes: float
    upstream_packets: float
    downstream_packets: float
    byte_ratio: float
    packet_ratio: float
    
    # Behavioral features
    burstiness: float
    flow_idle_time: float = 0.0
    active_time_ratio: float = 1.0
    tls_handshake_size: float = 0.0
    is_known_doh_provider: float = 0.0
    is_known_dot_provider: float = 0.0
    is_port_443: float = 0.0
    is_port_853: float = 0.0


class DetectionResponse(BaseModel):
    """Response schema for detection"""
    is_malicious: bool
    label: str
    confidence: float
    should_mitigate: bool
    details: Dict[str, Any]


class HealthResponse(BaseModel):
    """Health check response"""
    status: str
    timestamp: str
    version: str
    models_loaded: Dict[str, bool]


# Initialize FastAPI app
app = FastAPI(
    title="DNS Security ML Service",
    description="ML inference service for DNS threat detection",
    version="1.0.0"
)

# Global variables
plain_dns_detector = None
encrypted_dns_detector = None
metrics_collector = None
logger = None
config = None


@app.on_event("startup")
async def startup_event():
    """Initialize service on startup"""
    global plain_dns_detector, encrypted_dns_detector, metrics_collector, logger, config
    
    # Setup logger
    logger = setup_logger(
        "ml_service",
        log_file="results/logs/ml_service.log",
        level="INFO",
        console=True
    )
    
    logger.info("Starting DNS Security ML Service...")
    
    # Load configuration
    try:
        config_path = Path(__file__).parent.parent.parent / "config" / "ml_config.yaml"
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        logger.info("Configuration loaded")
    except Exception as e:
        logger.warning(f"Could not load config: {e}. Using defaults.")
        config = {}
    
    # Initialize metrics collector
    metrics_collector = MetricsCollector(output_dir="results/metrics")
    logger.info("Metrics collector initialized")
    
    # Load Plain DNS detector
    try:
        model_path = Path("models/plain_dns_classifier.pkl")
        if model_path.exists():
            plain_dns_detector = PlainDNSDetector(
                model_path=str(model_path),
                config=config.get('plain_dns', {})
            )
            logger.info("Plain DNS detector loaded")
        else:
            logger.warning(f"Plain DNS model not found at {model_path}")
            plain_dns_detector = PlainDNSDetector(config=config.get('plain_dns', {}))
    except Exception as e:
        logger.error(f"Error loading Plain DNS detector: {e}")
        plain_dns_detector = PlainDNSDetector(config=config.get('plain_dns', {}))
    
    # Load Encrypted DNS detector
    try:
        model_path = Path("models/encrypted_dns_classifier.pkl")
        if model_path.exists():
            encrypted_dns_detector = EncryptedDNSDetector(
                model_path=str(model_path),
                config=config.get('encrypted_dns', {})
            )
            logger.info("Encrypted DNS detector loaded")
        else:
            logger.warning(f"Encrypted DNS model not found at {model_path}")
            encrypted_dns_detector = EncryptedDNSDetector(config=config.get('encrypted_dns', {}))
    except Exception as e:
        logger.error(f"Error loading Encrypted DNS detector: {e}")
        encrypted_dns_detector = EncryptedDNSDetector(config=config.get('encrypted_dns', {}))
    
    logger.info("ML Service startup complete")


@app.get("/", response_model=dict)
async def root():
    """Root endpoint"""
    return {
        "service": "DNS Security ML Service",
        "version": "1.0.0",
        "status": "running",
        "endpoints": {
            "health": "/health",
            "plain_dns": "/detect/plain_dns",
            "encrypted_dns": "/detect/encrypted_dns",
            "metrics": "/metrics"
        }
    }


@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint"""
    return HealthResponse(
        status="healthy",
        timestamp=datetime.now().isoformat(),
        version="1.0.0",
        models_loaded={
            "plain_dns": plain_dns_detector is not None and plain_dns_detector.model is not None,
            "encrypted_dns": encrypted_dns_detector is not None and encrypted_dns_detector.model is not None
        }
    )


@app.post("/detect/plain_dns", response_model=DetectionResponse)
async def detect_plain_dns(features: PlainDNSFeatures):
    """
    Detect malicious plain DNS activity
    
    Args:
        features: DNS features
        
    Returns:
        Detection result
    """
    if plain_dns_detector is None or plain_dns_detector.model is None:
        raise HTTPException(
            status_code=503,
            detail="Plain DNS detector not loaded. Model may need training."
        )
    
    try:
        # Start timing
        metrics_collector.start_timer("plain_dns_detection")
        
        # Convert to dict
        feature_dict = features.dict()
        
        # Detect
        result = plain_dns_detector.detect(feature_dict)
        
        # Get mitigation action
        mitigation = plain_dns_detector.get_mitigation_action(result)
        
        # Stop timing
        latency = metrics_collector.stop_timer("plain_dns_detection")
        
        # Record metrics
        metrics_collector.increment("plain_dns_requests")
        if result['is_malicious']:
            metrics_collector.increment("plain_dns_malicious_detected")
        
        # Prepare response
        response = DetectionResponse(
            is_malicious=result['is_malicious'],
            label=result['label'],
            confidence=result['confidence'],
            should_mitigate=result['should_mitigate'],
            details={
                'malicious_type': result.get('malicious_type'),
                'mitigation': mitigation,
                'latency_ms': latency * 1000
            }
        )
        
        logger.info(f"Plain DNS detection: {result['label']} (confidence: {result['confidence']:.3f})")
        
        return response
        
    except Exception as e:
        logger.error(f"Error in plain DNS detection: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/detect/encrypted_dns", response_model=DetectionResponse)
async def detect_encrypted_dns(features: EncryptedDNSFeatures):
    """
    Detect malicious encrypted DNS activity
    
    Args:
        features: Flow features
        
    Returns:
        Detection result
    """
    if encrypted_dns_detector is None or encrypted_dns_detector.model is None:
        raise HTTPException(
            status_code=503,
            detail="Encrypted DNS detector not loaded. Model may need training."
        )
    
    try:
        # Start timing
        metrics_collector.start_timer("encrypted_dns_detection")
        
        # Convert to dict
        feature_dict = features.dict()
        
        # Detect
        result = encrypted_dns_detector.detect(feature_dict)
        
        # Get mitigation action
        mitigation = encrypted_dns_detector.get_mitigation_action(result)
        
        # Stop timing
        latency = metrics_collector.stop_timer("encrypted_dns_detection")
        
        # Record metrics
        metrics_collector.increment("encrypted_dns_requests")
        if result['is_malicious']:
            metrics_collector.increment("encrypted_dns_malicious_detected")
        
        # Prepare response
        response = DetectionResponse(
            is_malicious=result['is_malicious'],
            label=result['label'],
            confidence=result['confidence'],
            should_mitigate=result['should_mitigate'],
            details={
                'protocol': result.get('protocol'),
                'mitigation': mitigation,
                'latency_ms': latency * 1000
            }
        )
        
        logger.info(f"Encrypted DNS detection: {result['label']} (confidence: {result['confidence']:.3f})")
        
        return response
        
    except Exception as e:
        logger.error(f"Error in encrypted DNS detection: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/metrics")
async def get_metrics():
    """Get service metrics"""
    if metrics_collector is None:
        return {"error": "Metrics collector not initialized"}
    
    try:
        summary = metrics_collector.get_summary()
        return JSONResponse(content=summary)
    except Exception as e:
        logger.error(f"Error getting metrics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/metrics/reset")
async def reset_metrics():
    """Reset metrics"""
    if metrics_collector is None:
        return {"error": "Metrics collector not initialized"}
    
    try:
        metrics_collector.reset()
        return {"status": "metrics reset"}
    except Exception as e:
        logger.error(f"Error resetting metrics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


def main():
    """Run the API service"""
    import argparse
    
    parser = argparse.ArgumentParser(description="DNS Security ML Service")
    parser.add_argument('--host', type=str, default='0.0.0.0', help='Host to bind to')
    parser.add_argument('--port', type=int, default=8000, help='Port to bind to')
    parser.add_argument('--reload', action='store_true', help='Enable auto-reload')
    
    args = parser.parse_args()
    
    uvicorn.run(
        "src.ml_service.api:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="info"
    )


if __name__ == "__main__":
    main()

