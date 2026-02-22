"""
Detection modules for DNS security threats
"""

from .amplification_detector import AmplificationDetector
from .plain_dns_detector import PlainDNSDetector
from .encrypted_dns_detector import EncryptedDNSDetector

__all__ = [
    'AmplificationDetector',
    'PlainDNSDetector',
    'EncryptedDNSDetector',
]

