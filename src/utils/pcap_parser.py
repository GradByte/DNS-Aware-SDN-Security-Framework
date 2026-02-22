"""
PCAP parsing utilities for DNS traffic analysis
"""

import subprocess
import json
from pathlib import Path
from typing import List, Dict, Any, Optional
import pandas as pd
from scapy.all import rdpcap, DNS, DNSQR, DNSRR, IP, UDP, TCP
from scapy.layers.dns import DNSQR, DNSRR


class PCAPParser:
    """
    Parse PCAP files and extract DNS-related information
    """
    
    def __init__(self):
        self.dns_queries = []
        self.dns_responses = []
        self.flows = []
    
    @staticmethod
    def check_tshark() -> bool:
        """Check if tshark is available"""
        try:
            subprocess.run(
                ['tshark', '--version'],
                capture_output=True,
                check=True
            )
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
    
    def parse_with_tshark(
        self,
        pcap_file: str,
        filter_expr: str = "dns",
        output_file: str = None
    ) -> pd.DataFrame:
        """
        Parse PCAP file using tshark
        
        Args:
            pcap_file: Path to PCAP file
            filter_expr: Display filter expression
            output_file: Optional output CSV file
            
        Returns:
            DataFrame with DNS records
        """
        if not self.check_tshark():
            raise RuntimeError("tshark is not installed")
        
        # Define fields to extract
        fields = [
            'frame.time_epoch',
            'ip.src',
            'ip.dst',
            'udp.srcport',
            'udp.dstport',
            'dns.qry.name',
            'dns.qry.type',
            'dns.flags.response',
            'dns.a',
            'dns.aaaa',
            'dns.txt',
            'frame.len',
            'dns.resp.len'
        ]
        
        field_args = []
        for field in fields:
            field_args.extend(['-e', field])
        
        # Run tshark
        cmd = [
            'tshark',
            '-r', pcap_file,
            '-Y', filter_expr,
            '-T', 'fields',
            '-E', 'header=y',
            '-E', 'separator=,',
            '-E', 'quote=d',
            '-E', 'occurrence=f'
        ] + field_args
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=True
            )
            
            # Parse output
            lines = result.stdout.strip().split('\n')
            if len(lines) < 2:
                return pd.DataFrame()
            
            # Create DataFrame
            import io
            df = pd.read_csv(io.StringIO(result.stdout))
            
            if output_file:
                df.to_csv(output_file, index=False)
            
            return df
            
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"tshark error: {e.stderr}")
    
    def parse_with_scapy(
        self,
        pcap_file: str,
        dns_only: bool = True
    ) -> Dict[str, List[Dict]]:
        """
        Parse PCAP file using Scapy
        
        Args:
            pcap_file: Path to PCAP file
            dns_only: Only extract DNS packets
            
        Returns:
            Dictionary with queries and responses
        """
        packets = rdpcap(pcap_file)
        
        queries = []
        responses = []
        
        for pkt in packets:
            if not pkt.haslayer(DNS):
                if dns_only:
                    continue
                else:
                    # Extract flow-level info for encrypted DNS
                    flow_info = self._extract_flow_info(pkt)
                    if flow_info:
                        self.flows.append(flow_info)
                    continue
            
            dns_layer = pkt[DNS]
            
            # DNS Query
            if dns_layer.qr == 0:  # Query
                query_info = self._extract_dns_query(pkt)
                if query_info:
                    queries.append(query_info)
            
            # DNS Response
            elif dns_layer.qr == 1:  # Response
                response_info = self._extract_dns_response(pkt)
                if response_info:
                    responses.append(response_info)
        
        self.dns_queries = queries
        self.dns_responses = responses
        
        return {
            'queries': queries,
            'responses': responses,
            'flows': self.flows
        }
    
    def _extract_dns_query(self, pkt) -> Optional[Dict[str, Any]]:
        """Extract DNS query information"""
        try:
            dns = pkt[DNS]
            ip = pkt[IP] if pkt.haslayer(IP) else None
            
            if not dns.haslayer(DNSQR):
                return None
            
            qd = dns[DNSQR]
            
            query_info = {
                'timestamp': float(pkt.time),
                'src_ip': ip.src if ip else None,
                'dst_ip': ip.dst if ip else None,
                'query_name': qd.qname.decode('utf-8', errors='ignore').rstrip('.'),
                'query_type': qd.qtype,
                'query_class': qd.qclass,
                'packet_len': len(pkt),
                'transaction_id': dns.id
            }
            
            return query_info
            
        except Exception as e:
            return None
    
    def _extract_dns_response(self, pkt) -> Optional[Dict[str, Any]]:
        """Extract DNS response information"""
        try:
            dns = pkt[DNS]
            ip = pkt[IP] if pkt.haslayer(IP) else None
            
            response_info = {
                'timestamp': float(pkt.time),
                'src_ip': ip.src if ip else None,
                'dst_ip': ip.dst if ip else None,
                'packet_len': len(pkt),
                'transaction_id': dns.id,
                'rcode': dns.rcode,
                'answer_count': dns.ancount,
                'authority_count': dns.nscount,
                'additional_count': dns.arcount
            }
            
            # Extract answers
            answers = []
            if dns.haslayer(DNSRR):
                for i in range(dns.ancount):
                    try:
                        rr = dns.an[i] if dns.ancount > 1 else dns.an
                        answers.append({
                            'name': rr.rrname.decode('utf-8', errors='ignore').rstrip('.'),
                            'type': rr.type,
                            'rdata': str(rr.rdata)
                        })
                    except:
                        pass
            
            response_info['answers'] = answers
            
            return response_info
            
        except Exception as e:
            return None
    
    def _extract_flow_info(self, pkt) -> Optional[Dict[str, Any]]:
        """Extract flow-level information for encrypted DNS"""
        try:
            if not pkt.haslayer(IP):
                return None
            
            ip = pkt[IP]
            
            flow_info = {
                'timestamp': float(pkt.time),
                'src_ip': ip.src,
                'dst_ip': ip.dst,
                'protocol': ip.proto,
                'packet_len': len(pkt),
                'ttl': ip.ttl
            }
            
            # TCP/UDP ports
            if pkt.haslayer(TCP):
                flow_info['src_port'] = pkt[TCP].sport
                flow_info['dst_port'] = pkt[TCP].dport
                flow_info['tcp_flags'] = pkt[TCP].flags
            elif pkt.haslayer(UDP):
                flow_info['src_port'] = pkt[UDP].sport
                flow_info['dst_port'] = pkt[UDP].dport
            
            return flow_info
            
        except Exception as e:
            return None
    
    def export_to_csv(self, output_file: str):
        """Export parsed DNS data to CSV"""
        # Combine queries and responses
        all_records = []
        
        for q in self.dns_queries:
            record = q.copy()
            record['type'] = 'query'
            all_records.append(record)
        
        for r in self.dns_responses:
            record = r.copy()
            record['type'] = 'response'
            # Flatten answers
            if 'answers' in record:
                record['answer_count'] = len(record['answers'])
                del record['answers']
            all_records.append(record)
        
        df = pd.DataFrame(all_records)
        df.to_csv(output_file, index=False)
        
        return df
    
    def get_dns_statistics(self) -> Dict[str, Any]:
        """Calculate DNS traffic statistics"""
        stats = {
            'total_queries': len(self.dns_queries),
            'total_responses': len(self.dns_responses),
            'unique_domains': len(set(q['query_name'] for q in self.dns_queries)),
            'unique_src_ips': len(set(q['src_ip'] for q in self.dns_queries if q['src_ip'])),
            'unique_dst_ips': len(set(q['dst_ip'] for q in self.dns_queries if q['dst_ip']))
        }
        
        # Query type distribution
        query_types = {}
        for q in self.dns_queries:
            qtype = q.get('query_type', 'unknown')
            query_types[qtype] = query_types.get(qtype, 0) + 1
        stats['query_type_distribution'] = query_types
        
        # Response code distribution
        rcodes = {}
        for r in self.dns_responses:
            rcode = r.get('rcode', 'unknown')
            rcodes[rcode] = rcodes.get(rcode, 0) + 1
        stats['rcode_distribution'] = rcodes
        
        return stats

