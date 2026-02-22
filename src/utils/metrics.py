"""
Metrics collection and monitoring utilities
"""

import time
import psutil
import json
from pathlib import Path
from typing import Dict, List, Any
from collections import defaultdict, deque
from datetime import datetime
import threading


class MetricsCollector:
    """
    Collects and stores performance metrics
    """
    
    def __init__(self, output_dir: str = "results/metrics", window_size: int = 100):
        """
        Initialize metrics collector
        
        Args:
            output_dir: Directory to save metrics
            window_size: Size of sliding window for rate calculations
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self.window_size = window_size
        self.metrics = defaultdict(list)
        self.counters = defaultdict(int)
        self.timers = {}
        self.rates = defaultdict(lambda: deque(maxlen=window_size))
        
        self.process = psutil.Process()
        self.start_time = time.time()
        
        # Initialize CPU monitoring (first call returns 0, so call it here)
        self.process.cpu_percent(interval=None)
        
        self.lock = threading.Lock()
    
    def record(self, metric_name: str, value: float):
        """Record a metric value"""
        with self.lock:
            timestamp = time.time()
            self.metrics[metric_name].append({
                'timestamp': timestamp,
                'value': value
            })
    
    def increment(self, counter_name: str, amount: int = 1):
        """Increment a counter"""
        with self.lock:
            self.counters[counter_name] += amount
    
    def start_timer(self, timer_name: str):
        """Start a timer"""
        self.timers[timer_name] = time.time()
    
    def stop_timer(self, timer_name: str) -> float:
        """
        Stop a timer and return elapsed time
        
        Returns:
            Elapsed time in seconds
        """
        if timer_name not in self.timers:
            return 0.0
        
        elapsed = time.time() - self.timers[timer_name]
        self.record(f"{timer_name}_duration", elapsed)
        del self.timers[timer_name]
        return elapsed
    
    def record_rate(self, rate_name: str, value: float):
        """Record a value for rate calculation"""
        with self.lock:
            self.rates[rate_name].append({
                'timestamp': time.time(),
                'value': value
            })
    
    def get_rate(self, rate_name: str, time_window: float = 1.0) -> float:
        """
        Calculate rate over time window
        
        Args:
            rate_name: Name of rate metric
            time_window: Time window in seconds
            
        Returns:
            Rate per second
        """
        with self.lock:
            if rate_name not in self.rates or len(self.rates[rate_name]) < 2:
                return 0.0
            
            now = time.time()
            recent_values = [
                v for v in self.rates[rate_name]
                if now - v['timestamp'] <= time_window
            ]
            
            if len(recent_values) < 2:
                return 0.0
            
            total_value = sum(v['value'] for v in recent_values)
            time_span = recent_values[-1]['timestamp'] - recent_values[0]['timestamp']
            
            if time_span == 0:
                return 0.0
            
            return total_value / time_span
    
    def get_cpu_usage(self) -> float:
        """
        Get current CPU usage percentage
        
        Note: First call returns 0.0, subsequent calls return actual usage
        """
        # Use interval=None to get value since last call
        # This avoids blocking and gives more accurate results
        cpu = self.process.cpu_percent(interval=None)
        
        # If 0, try with short interval
        if cpu == 0.0:
            cpu = self.process.cpu_percent(interval=0.5)
        
        return cpu
    
    def get_memory_usage(self) -> Dict[str, float]:
        """Get current memory usage"""
        mem_info = self.process.memory_info()
        return {
            'rss_mb': mem_info.rss / 1024 / 1024,  # Resident Set Size
            'vms_mb': mem_info.vms / 1024 / 1024,  # Virtual Memory Size
            'percent': self.process.memory_percent()
        }
    
    def get_system_metrics(self) -> Dict[str, Any]:
        """Get current system metrics"""
        return {
            'cpu_usage': self.get_cpu_usage(),
            'memory': self.get_memory_usage(),
            'uptime': time.time() - self.start_time,
            'timestamp': time.time()
        }
    
    def get_counter(self, counter_name: str) -> int:
        """Get counter value"""
        with self.lock:
            return self.counters[counter_name]
    
    def get_all_metrics(self) -> Dict[str, Any]:
        """Get all collected metrics"""
        with self.lock:
            return {
                'metrics': dict(self.metrics),
                'counters': dict(self.counters),
                'system': self.get_system_metrics()
            }
    
    def save_metrics(self, filename: str = None):
        """
        Save metrics to JSON file
        
        Args:
            filename: Output filename (default: timestamp-based)
        """
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"metrics_{timestamp}.json"
        
        filepath = self.output_dir / filename
        
        with self.lock:
            data = {
                'collection_time': datetime.now().isoformat(),
                'uptime': time.time() - self.start_time,
                'metrics': {k: list(v) for k, v in self.metrics.items()},
                'counters': dict(self.counters),
                'system': self.get_system_metrics()
            }
        
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)
        
        return filepath
    
    def reset(self):
        """Reset all metrics"""
        with self.lock:
            self.metrics.clear()
            self.counters.clear()
            self.timers.clear()
            self.rates.clear()
            self.start_time = time.time()
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary statistics"""
        summary = {}
        
        with self.lock:
            for metric_name, values in self.metrics.items():
                if not values:
                    continue
                
                data = [v['value'] for v in values]
                summary[metric_name] = {
                    'count': len(data),
                    'mean': sum(data) / len(data),
                    'min': min(data),
                    'max': max(data),
                    'latest': data[-1]
                }
            
            summary['counters'] = dict(self.counters)
            summary['system'] = self.get_system_metrics()
        
        return summary
    
    def print_summary(self):
        """Print summary to console"""
        summary = self.get_summary()
        
        print("\n" + "="*70)
        print(" "*25 + "METRICS SUMMARY")
        print("="*70)
        
        if 'counters' in summary and summary['counters']:
            counters = summary['counters']
            
            # Group counters by category
            packet_counters = {k: v for k, v in counters.items() if any(x in k.lower() for x in ['packet', 'dns']) and v > 0}
            security_counters = {k: v for k, v in counters.items() if any(x in k.lower() for x in ['block', 'malicious', 'attack', 'detect']) and v > 0}
            ml_counters = {k: v for k, v in counters.items() if 'ml' in k.lower() and v > 0}
            other_counters = {k: v for k, v in counters.items() if k not in packet_counters and k not in security_counters and k not in ml_counters and v > 0}
            
            if packet_counters:
                print("\n📊 PACKET COUNTERS:")
                for name, value in sorted(packet_counters.items()):
                    print(f"  {name:.<50} {value:>10,}")
            
            if security_counters:
                print("\n🛡️  SECURITY EVENTS:")
                for name, value in sorted(security_counters.items()):
                    print(f"  {name:.<50} {value:>10,}")
            
            if ml_counters:
                print("\n🔬 ML SERVICE REQUESTS:")
                for name, value in sorted(ml_counters.items()):
                    print(f"  {name:.<50} {value:>10,}")
            
            if other_counters:
                print("\n📋 OTHER COUNTERS:")
                for name, value in sorted(other_counters.items()):
                    print(f"  {name:.<50} {value:>10,}")
        
        # Print timing metrics
        has_timing = False
        for name, stats in summary.items():
            if name in ['counters', 'system']:
                continue
            if stats.get('count', 0) > 0:
                if not has_timing:
                    print("\n⏱️  TIMING METRICS:")
                    has_timing = True
                avg = stats.get('avg', 0) * 1000  # Convert to ms
                min_val = stats.get('min', 0) * 1000
                max_val = stats.get('max', 0) * 1000
                count = stats.get('count', 0)
                print(f"  {name:.<40} avg={avg:>6.2f}ms | min={min_val:>6.2f}ms | max={max_val:>6.2f}ms | calls={count}")
        
        if 'system' in summary:
            print("\n💻 SYSTEM RESOURCES:")
            sys_metrics = summary['system']
            print(f"  CPU Usage:......................................... {sys_metrics['cpu_usage']:>6.1f}%")
            print(f"  Memory (RSS):..................................... {sys_metrics['memory']['rss_mb']:>6.1f} MB")
            print(f"  Memory (%):........................................ {sys_metrics['memory']['percent']:>6.1f}%")
            print(f"  Uptime:............................................ {sys_metrics['uptime']:>6.1f}s")
        
        print("\n" + "="*70 + "\n")

