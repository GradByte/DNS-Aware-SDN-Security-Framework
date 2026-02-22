#!/usr/bin/env python3
"""
Mininet network topology for DNS security testing
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from mininet.net import Mininet
from mininet.node import Controller, RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info
from mininet.link import TCLink
import yaml


class DNSSecurityTopology:
    """
    DNS Security testbed topology
    """
    
    def __init__(self, config_file: str = None):
        """
        Initialize topology
        
        Args:
            config_file: Path to configuration file
        """
        if config_file:
            with open(config_file, 'r') as f:
                self.config = yaml.safe_load(f)
        else:
            # Load default config
            config_path = Path(__file__).parent.parent.parent / "config" / "mininet_config.yaml"
            if config_path.exists():
                with open(config_path, 'r') as f:
                    self.config = yaml.safe_load(f)
            else:
                self.config = self._default_config()
        
        self.net = None
        self.hosts = []
        self.switches = []
        self.dns_servers = []
    
    def _default_config(self) -> dict:
        """Default configuration"""
        return {
            'topology': {
                'hosts': {'count': 10},
                'switches': {'count': 3},
                'controller': {
                    'type': 'remote',
                    'ip': '127.0.0.1',
                    'port': 6653
                },
                'links': {
                    'bandwidth': 100,
                    'delay': '5ms',
                    'loss': 0
                }
            }
        }
    
    def build(self):
        """Build the network topology"""
        info("*** Building DNS Security Topology\n")
        
        topo_config = self.config.get('topology', {})
        controller_config = topo_config.get('controller', {})
        link_config = topo_config.get('links', {})
        
        # Create network
        self.net = Mininet(
            controller=None,
            switch=OVSSwitch,
            link=TCLink,
            autoSetMacs=True,
            autoStaticArp=True
        )
        
        # Add controller
        info("*** Adding controller\n")
        c0 = self.net.addController(
            'c0',
            controller=RemoteController,
            ip=controller_config.get('ip', '127.0.0.1'),
            port=controller_config.get('port', 6653)
        )
        
        # Add switches
        info("*** Adding switches\n")
        switch_count = topo_config.get('switches', {}).get('count', 3)
        for i in range(1, switch_count + 1):
            switch = self.net.addSwitch(
                f's{i}',
                protocols='OpenFlow13'
            )
            self.switches.append(switch)
        
        # Add DNS servers
        info("*** Adding DNS servers\n")
        dns_config = self.config.get('dns_servers', {})
        
        for dns_info in dns_config.get('legitimate', []):
            dns_host = self.net.addHost(
                dns_info['name'],
                ip=dns_info['ip']
            )
            self.dns_servers.append(dns_host)
        
        # Add regular hosts
        info("*** Adding hosts\n")
        host_count = topo_config.get('hosts', {}).get('count', 10)
        for i in range(1, host_count + 1):
            host = self.net.addHost(f'h{i}')
            self.hosts.append(host)
        
        # Create links
        info("*** Creating links\n")
        link_params = {
            'bw': link_config.get('bandwidth', 100),
            'delay': link_config.get('delay', '5ms'),
            'loss': link_config.get('loss', 0)
        }
        
        # Connect DNS servers to first switch
        for dns in self.dns_servers:
            self.net.addLink(dns, self.switches[0], **link_params)
        
        # Connect hosts to switches (distribute evenly)
        hosts_per_switch = len(self.hosts) // len(self.switches)
        for i, host in enumerate(self.hosts):
            switch_idx = min(i // hosts_per_switch, len(self.switches) - 1)
            self.net.addLink(host, self.switches[switch_idx], **link_params)
        
        # Connect switches in a line
        for i in range(len(self.switches) - 1):
            self.net.addLink(self.switches[i], self.switches[i+1], **link_params)
        
        info("*** Topology built successfully\n")
    
    def start(self):
        """Start the network"""
        info("*** Starting network\n")
        self.net.start()
        
        # Wait for controller connection
        info("*** Waiting for controller connection\n")
        for switch in self.switches:
            switch.start([self.net.controllers[0]])
        
        info("*** Network started\n")
    
    def configure_dns(self):
        """Configure DNS settings on hosts"""
        info("*** Configuring DNS\n")
        
        if self.dns_servers:
            dns_ip = self.dns_servers[0].IP()
            
            for host in self.hosts:
                # Set DNS server
                host.cmd(f'echo "nameserver {dns_ip}" > /etc/resolv.conf')
        
        info("*** DNS configured\n")
    
    def test_connectivity(self):
        """Test network connectivity"""
        info("*** Testing connectivity\n")
        self.net.pingAll()
    
    def cli(self):
        """Start CLI"""
        info("*** Running CLI\n")
        CLI(self.net)
    
    def stop(self):
        """Stop the network"""
        info("*** Stopping network\n")
        if self.net:
            self.net.stop()


def main():
    """Main function"""
    import argparse
    
    parser = argparse.ArgumentParser(description="DNS Security Mininet Topology")
    parser.add_argument('--config', type=str, help='Configuration file')
    parser.add_argument('--test', action='store_true', help='Run connectivity test')
    
    args = parser.parse_args()
    
    setLogLevel('info')
    
    # Create and build topology
    topo = DNSSecurityTopology(config_file=args.config)
    topo.build()
    topo.start()
    topo.configure_dns()
    
    if args.test:
        topo.test_connectivity()
    
    # Start CLI
    topo.cli()
    
    # Cleanup
    topo.stop()


if __name__ == '__main__':
    main()

