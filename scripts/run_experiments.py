#!/usr/bin/env python3
"""
Run experimental scenarios for DNS security evaluation
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import time
import argparse
import yaml
from datetime import datetime

from mininet.net import Mininet
from mininet.log import setLogLevel, info

from src.mininet.topology import DNSSecurityTopology
from src.mininet.attack_scenarios import (
    DNSAmplificationAttack,
    DNSExfiltrationAttack,
    DGAAttack,
    EncryptedMaliciousTraffic,
    BenignTraffic,
    stop_all_traffic
)
from src.utils.logger import setup_logger


class ExperimentRunner:
    """
    Run DNS security experiments
    """
    
    def __init__(self, config_file: str = None):
        """
        Initialize experiment runner
        
        Args:
            config_file: Path to configuration file
        """
        self.logger = setup_logger(
            "experiment_runner",
            log_file=f"results/logs/experiment_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log",
            level="INFO"
        )
        
        if config_file:
            with open(config_file, 'r') as f:
                self.config = yaml.safe_load(f)
        else:
            config_path = Path(__file__).parent.parent / "config" / "mininet_config.yaml"
            with open(config_path, 'r') as f:
                self.config = yaml.safe_load(f)
        
        self.topology = None
        self.results = {}
    
    def setup(self):
        """Setup network topology"""
        self.logger.info("Setting up network topology...")
        self.topology = DNSSecurityTopology(
            config_file=str(Path(__file__).parent.parent / "config" / "mininet_config.yaml")
        )
        self.topology.build()
        self.topology.start()
        self.topology.configure_dns()
        
        # Wait for controller to stabilize
        self.logger.info("Waiting for controller to stabilize...")
        time.sleep(5)
        
        self.logger.info("Topology setup complete")
    
    def run_baseline(self):
        """Run baseline scenario (no attacks)"""
        self.logger.info("=" * 60)
        self.logger.info("Running Baseline Scenario")
        self.logger.info("=" * 60)
        
        duration = self.config.get('experiments', {}).get('baseline', {}).get('duration', 60)
        
        # Start benign traffic on multiple hosts
        dns_ip = self.topology.dns_servers[0].IP() if self.topology.dns_servers else "8.8.8.8"
        
        for i, host in enumerate(self.topology.hosts[:5]):
            benign = BenignTraffic(host, dns_ip)
            benign.run(duration=duration, rate=5)
        
        self.logger.info(f"Running baseline for {duration} seconds...")
        time.sleep(duration)
        
        # Stop traffic
        stop_all_traffic(self.topology.hosts)
        
        self.logger.info("Baseline scenario complete")
        time.sleep(5)
    
    def run_amplification_scenario(self):
        """Run DNS amplification attack scenario"""
        self.logger.info("=" * 60)
        self.logger.info("Running DNS Amplification Attack Scenario")
        self.logger.info("=" * 60)
        
        attack_config = self.config.get('attacks', {}).get('amplification', {})
        duration = attack_config.get('duration', 60)
        
        # Setup benign traffic
        dns_ip = self.topology.dns_servers[0].IP() if self.topology.dns_servers else "8.8.8.8"
        
        for host in self.topology.hosts[:3]:
            benign = BenignTraffic(host, dns_ip)
            benign.run(duration=duration + 10, rate=3)
        
        time.sleep(5)
        
        # Launch amplification attack
        attacker = self.topology.hosts[5]
        dns_server = self.topology.dns_servers[0] if self.topology.dns_servers else None
        victim_ip = self.topology.hosts[4].IP()
        
        if dns_server:
            attack = DNSAmplificationAttack(attacker, dns_server, victim_ip)
            attack.run(duration=duration, rate=attack_config.get('attack_params', {}).get('rate', 100))
        
        self.logger.info(f"Running attack for {duration} seconds...")
        time.sleep(duration + 10)
        
        # Stop traffic
        stop_all_traffic(self.topology.hosts)
        
        self.logger.info("Amplification scenario complete")
        time.sleep(5)
    
    def run_exfiltration_scenario(self):
        """Run DNS exfiltration attack scenario"""
        self.logger.info("=" * 60)
        self.logger.info("Running DNS Exfiltration Attack Scenario")
        self.logger.info("=" * 60)
        
        attack_config = self.config.get('attacks', {}).get('exfiltration', {})
        duration = attack_config.get('duration', 60)
        
        # Setup benign traffic
        dns_ip = self.topology.dns_servers[0].IP() if self.topology.dns_servers else "8.8.8.8"
        
        for host in self.topology.hosts[:3]:
            benign = BenignTraffic(host, dns_ip)
            benign.run(duration=duration + 10, rate=3)
        
        time.sleep(5)
        
        # Launch exfiltration attack
        attacker = self.topology.hosts[6]
        domain = attack_config.get('attack_params', {}).get('domain', 'attacker-c2.com')
        
        attack = DNSExfiltrationAttack(attacker, dns_ip, domain)
        attack.run(duration=duration, rate=attack_config.get('attack_params', {}).get('rate', 20))
        
        self.logger.info(f"Running attack for {duration} seconds...")
        time.sleep(duration + 10)
        
        # Stop traffic
        stop_all_traffic(self.topology.hosts)
        
        self.logger.info("Exfiltration scenario complete")
        time.sleep(5)
    
    def run_dga_scenario(self):
        """Run DGA attack scenario"""
        self.logger.info("=" * 60)
        self.logger.info("Running DGA Attack Scenario")
        self.logger.info("=" * 60)
        
        attack_config = self.config.get('attacks', {}).get('dga', {})
        duration = attack_config.get('duration', 60)
        
        # Setup benign traffic
        dns_ip = self.topology.dns_servers[0].IP() if self.topology.dns_servers else "8.8.8.8"
        
        for host in self.topology.hosts[:3]:
            benign = BenignTraffic(host, dns_ip)
            benign.run(duration=duration + 10, rate=3)
        
        time.sleep(5)
        
        # Launch DGA attack
        attacker = self.topology.hosts[7]
        
        attack = DGAAttack(attacker, dns_ip)
        attack.run(duration=duration, rate=attack_config.get('attack_params', {}).get('rate', 50))
        
        self.logger.info(f"Running attack for {duration} seconds...")
        time.sleep(duration + 10)
        
        # Stop traffic
        stop_all_traffic(self.topology.hosts)
        
        self.logger.info("DGA scenario complete")
        time.sleep(5)
    
    def run_encrypted_malicious_scenario(self):
        """Run encrypted malicious traffic scenario"""
        self.logger.info("=" * 60)
        self.logger.info("Running Encrypted Malicious Traffic Scenario")
        self.logger.info("=" * 60)
        
        attack_config = self.config.get('attacks', {}).get('encrypted_malicious', {})
        duration = attack_config.get('duration', 60)
        
        # Setup benign traffic
        dns_ip = self.topology.dns_servers[0].IP() if self.topology.dns_servers else "8.8.8.8"
        
        for host in self.topology.hosts[:3]:
            benign = BenignTraffic(host, dns_ip)
            benign.run(duration=duration + 10, rate=3)
        
        time.sleep(5)
        
        # Launch encrypted malicious traffic
        attacker = self.topology.hosts[8]
        # Use DNS server IP as target (simulating DoH to port 443)
        dns_ip = self.topology.dns_servers[0].IP() if self.topology.dns_servers else "10.0.0.100"
        doh_server = attack_config.get('attack_params', {}).get('c2_server', dns_ip)
        
        attack = EncryptedMaliciousTraffic(attacker, doh_server)
        attack.run(duration=duration, rate=attack_config.get('attack_params', {}).get('rate', 30))
        
        self.logger.info(f"Running attack for {duration} seconds...")
        time.sleep(duration + 10)
        
        # Stop traffic
        stop_all_traffic(self.topology.hosts)
        
        self.logger.info("Encrypted malicious scenario complete")
        time.sleep(5)
    
    def run_mixed_scenario(self):
        """Run mixed attack scenario"""
        self.logger.info("=" * 60)
        self.logger.info("Running Mixed Attack Scenario")
        self.logger.info("=" * 60)
        
        attack_config = self.config.get('attacks', {}).get('mixed', {})
        duration = attack_config.get('duration', 120)
        
        # Setup benign traffic
        dns_ip = self.topology.dns_servers[0].IP() if self.topology.dns_servers else "8.8.8.8"
        
        for host in self.topology.hosts[:2]:
            benign = BenignTraffic(host, dns_ip)
            benign.run(duration=duration + 10, rate=3)
        
        time.sleep(5)
        
        # Launch multiple attacks simultaneously
        # DGA
        dga_attacker = self.topology.hosts[7]
        dga_attack = DGAAttack(dga_attacker, dns_ip)
        dga_attack.run(duration=duration, rate=50)
        
        # Encrypted malicious
        enc_attacker = self.topology.hosts[8]
        dns_ip = self.topology.dns_servers[0].IP() if self.topology.dns_servers else "10.0.0.100"
        enc_attack = EncryptedMaliciousTraffic(enc_attacker, dns_ip)
        enc_attack.run(duration=duration, rate=30)
        
        self.logger.info(f"Running mixed attacks for {duration} seconds...")
        time.sleep(duration + 10)
        
        # Stop traffic
        stop_all_traffic(self.topology.hosts)
        
        self.logger.info("Mixed scenario complete")
        time.sleep(5)
    
    def cleanup(self):
        """Cleanup and stop network"""
        self.logger.info("Cleaning up...")
        
        if self.topology:
            stop_all_traffic(self.topology.hosts)
            self.topology.stop()
        
        self.logger.info("Cleanup complete")


def main():
    parser = argparse.ArgumentParser(description="Run DNS security experiments")
    parser.add_argument('--scenario', type=str, 
                       choices=['baseline', 'amplification', 'exfiltration', 'dga', 
                               'encrypted_malicious', 'mixed', 'all'],
                       default='all',
                       help='Which scenario to run')
    parser.add_argument('--config', type=str, help='Configuration file')
    
    args = parser.parse_args()
    
    setLogLevel('info')
    
    runner = ExperimentRunner(config_file=args.config)
    
    try:
        runner.setup()
        
        if args.scenario in ['baseline', 'all']:
            runner.run_baseline()
        
        if args.scenario in ['amplification', 'all']:
            runner.run_amplification_scenario()
        
        if args.scenario in ['exfiltration', 'all']:
            runner.run_exfiltration_scenario()
        
        if args.scenario in ['dga', 'all']:
            runner.run_dga_scenario()
        
        if args.scenario in ['encrypted_malicious', 'all']:
            runner.run_encrypted_malicious_scenario()
        
        if args.scenario in ['mixed', 'all']:
            runner.run_mixed_scenario()
        
        print("\n" + "=" * 60)
        print("All experiments complete!")
        print("=" * 60)
        print("\nResults saved in: results/")
        print("  - Logs: results/logs/")
        print("  - Metrics: results/metrics/")
        
    finally:
        runner.cleanup()


if __name__ == "__main__":
    main()

