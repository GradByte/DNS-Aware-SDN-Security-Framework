"""
Bloom filter implementation for tracking DNS queries
Used for DNS amplification attack detection
"""

import hashlib
import time
from typing import Tuple
import math


class BloomFilter:
    """
    Time-aware Bloom filter for tracking DNS queries
    """
    
    def __init__(self, size: int = 1000000, hash_count: int = 7, timeout: float = 30.0):
        """
        Initialize Bloom filter
        
        Args:
            size: Size of bit array
            hash_count: Number of hash functions
            timeout: Entry expiration time in seconds
        """
        self.size = size
        self.hash_count = hash_count
        self.timeout = timeout
        
        # Bit array
        self.bits = [0] * size
        
        # Timestamps for expiration (approximate)
        # We store timestamps at hash positions to enable expiration
        self.timestamps = {}
        
        self.insert_count = 0
        self.query_count = 0
    
    def _hash(self, item: str, seed: int) -> int:
        """
        Generate hash value for item
        
        Args:
            item: Item to hash
            seed: Seed for hash function
            
        Returns:
            Hash value modulo size
        """
        hash_input = f"{item}{seed}".encode('utf-8')
        hash_value = int(hashlib.md5(hash_input).hexdigest(), 16)
        return hash_value % self.size
    
    def add(self, item: str):
        """
        Add item to Bloom filter
        
        Args:
            item: Item to add (e.g., "src_ip:txid:domain")
        """
        current_time = time.time()
        
        for i in range(self.hash_count):
            index = self._hash(item, i)
            self.bits[index] = 1
            self.timestamps[index] = current_time
        
        self.insert_count += 1
    
    def contains(self, item: str) -> bool:
        """
        Check if item might be in the set
        
        Args:
            item: Item to check
            
        Returns:
            True if item might be in set, False if definitely not
        """
        current_time = time.time()
        self.query_count += 1
        
        for i in range(self.hash_count):
            index = self._hash(item, i)
            
            # Check if bit is set
            if self.bits[index] == 0:
                return False
            
            # Check if entry has expired
            if index in self.timestamps:
                if current_time - self.timestamps[index] > self.timeout:
                    # Entry expired
                    self.bits[index] = 0
                    del self.timestamps[index]
                    return False
        
        return True
    
    def clear_expired(self):
        """Clear expired entries"""
        current_time = time.time()
        expired_indices = []
        
        for index, timestamp in self.timestamps.items():
            if current_time - timestamp > self.timeout:
                expired_indices.append(index)
        
        for index in expired_indices:
            self.bits[index] = 0
            del self.timestamps[index]
    
    def reset(self):
        """Reset the Bloom filter"""
        self.bits = [0] * self.size
        self.timestamps.clear()
        self.insert_count = 0
        self.query_count = 0
    
    def get_stats(self) -> dict:
        """Get Bloom filter statistics"""
        set_bits = sum(self.bits)
        fill_ratio = set_bits / self.size
        
        # Estimate false positive probability
        # FPR ≈ (1 - e^(-k*n/m))^k
        # where k=hash_count, n=insert_count, m=size
        if self.insert_count > 0:
            fpr = (1 - math.exp(-self.hash_count * self.insert_count / self.size)) ** self.hash_count
        else:
            fpr = 0.0
        
        return {
            'size': self.size,
            'hash_count': self.hash_count,
            'set_bits': set_bits,
            'fill_ratio': fill_ratio,
            'insert_count': self.insert_count,
            'query_count': self.query_count,
            'active_entries': len(self.timestamps),
            'estimated_fpr': fpr
        }

