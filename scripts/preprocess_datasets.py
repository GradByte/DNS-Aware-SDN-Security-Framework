#!/usr/bin/env python3
"""
Dataset preprocessing pipeline for DNS security
Extracts and processes DNS flows from various datasets
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import numpy as np
from typing import List, Dict
import argparse
from tqdm import tqdm
import warnings
warnings.filterwarnings('ignore')

from src.ml_service.feature_engineering import DNSFeatureExtractor, FlowFeatureExtractor
from src.utils.pcap_parser import PCAPParser
from src.utils.logger import setup_logger

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from imblearn.over_sampling import SMOTE
import joblib


class DatasetPreprocessor:
    """
    Preprocess DNS datasets for ML training
    """
    
    def __init__(self, raw_dir: str = "datasets/raw", processed_dir: str = "datasets/processed"):
        self.raw_dir = Path(raw_dir)
        self.processed_dir = Path(processed_dir)
        self.processed_dir.mkdir(parents=True, exist_ok=True)
        
        self.logger = setup_logger(
            "dataset_preprocessor",
            log_file="results/logs/preprocessing.log",
            level="INFO"
        )
        
        self.dns_extractor = DNSFeatureExtractor()
        self.flow_extractor = FlowFeatureExtractor()
        self.pcap_parser = PCAPParser()
    
    def preprocess_plain_dns(self):
        """Preprocess plain DNS datasets"""
        self.logger.info("=" * 60)
        self.logger.info("Processing Plain DNS Datasets")
        self.logger.info("=" * 60)
        
        all_samples = []
        
        # Process benign domains from Alexa
        self.logger.info("\n1. Processing Alexa Top 1M (Benign domains)...")
        alexa_samples = self._process_alexa_domains()
        if alexa_samples:
            all_samples.extend(alexa_samples)
            self.logger.info(f"   Added {len(alexa_samples)} benign samples")
        
        benign_count = sum(1 for s in all_samples if s['label'] == 0)
        
        # Process DGA domains (malicious) - match benign count
        self.logger.info("\n2. Processing DGA domains (Malicious)...")
        # Only generate as many malicious as we have benign (for balance)
        target_malicious = benign_count
        dga_samples = self._process_dga_domains_limited(target_malicious // 2)
        if dga_samples:
            all_samples.extend(dga_samples)
            self.logger.info(f"   Added {len(dga_samples)} DGA samples")
        
        # Process CTU-13 dataset
        self.logger.info("\n3. Processing CTU-13 (Botnet DNS)...")
        ctu_samples = self._process_ctu13_dataset()
        if ctu_samples:
            all_samples.extend(ctu_samples)
            self.logger.info(f"   Added {len(ctu_samples)} samples from CTU-13")
        
        # Generate synthetic exfiltration samples to match benign count
        malicious_count = sum(1 for s in all_samples if s['label'] == 1)
        exfil_needed = benign_count - malicious_count
        
        if exfil_needed > 0:
            self.logger.info(f"\n4. Generating {exfil_needed} exfiltration samples for balance...")
            exfil_samples = self._generate_exfiltration_samples(exfil_needed)
            all_samples.extend(exfil_samples)
            self.logger.info(f"   Generated {len(exfil_samples)} exfiltration samples")
        
        # Convert to DataFrame
        benign_count = sum(1 for s in all_samples if s['label'] == 0)
        malicious_count = sum(1 for s in all_samples if s['label'] == 1)
        
        self.logger.info(f"\n5. Dataset Summary:")
        self.logger.info(f"   Total samples: {len(all_samples)}")
        self.logger.info(f"   Benign: {benign_count} ({benign_count/len(all_samples)*100:.1f}%)")
        self.logger.info(f"   Malicious: {malicious_count} ({malicious_count/len(all_samples)*100:.1f}%)")
        
        df = pd.DataFrame(all_samples)
        
        # Balance and split
        self.logger.info("6. Balancing and splitting dataset...")
        train_df, test_df = self._balance_and_split(df, 'plain_dns')
        
        # Save
        train_path = self.processed_dir / "plain_dns_train.csv"
        test_path = self.processed_dir / "plain_dns_test.csv"
        
        train_df.to_csv(train_path, index=False)
        test_df.to_csv(test_path, index=False)
        
        self.logger.info(f"\n✓ Plain DNS datasets saved:")
        self.logger.info(f"  Train: {train_path} ({len(train_df)} samples)")
        self.logger.info(f"  Test: {test_path} ({len(test_df)} samples)")
        
        return train_df, test_df
    
    def preprocess_encrypted_dns(self):
        """Preprocess encrypted DNS datasets"""
        self.logger.info("\n" + "=" * 60)
        self.logger.info("Processing Encrypted DNS Datasets")
        self.logger.info("=" * 60)
        
        all_samples = []
        
        # Process CIRA-CIC-DoHBrw-2020 dataset
        self.logger.info("\n1. Processing CIRA-CIC-DoHBrw-2020 (DoH traffic)...")
        doh_samples = self._process_dohbrw_dataset()
        if doh_samples:
            all_samples.extend(doh_samples)
            self.logger.info(f"   Added {len(doh_samples)} DoH samples")
        
        # If no real data, generate synthetic
        if len(all_samples) == 0:
            self.logger.warning("   No real DoH data found, generating synthetic samples...")
            synthetic_samples = self._generate_synthetic_encrypted_dns(50000)
            all_samples.extend(synthetic_samples)
            self.logger.info(f"   Generated {len(synthetic_samples)} synthetic samples")
        
        # Convert to DataFrame
        df = pd.DataFrame(all_samples)
        
        # Balance and split
        self.logger.info("2. Balancing and splitting dataset...")
        train_df, test_df = self._balance_and_split(df, 'encrypted_dns')
        
        # Save
        train_path = self.processed_dir / "encrypted_dns_train.csv"
        test_path = self.processed_dir / "encrypted_dns_test.csv"
        
        train_df.to_csv(train_path, index=False)
        test_df.to_csv(test_path, index=False)
        
        self.logger.info(f"\n✓ Encrypted DNS datasets saved:")
        self.logger.info(f"  Train: {train_path} ({len(train_df)} samples)")
        self.logger.info(f"  Test: {test_path} ({len(test_df)} samples)")
        
        return train_df, test_df
    
    def _process_alexa_domains(self) -> List[Dict]:
        """
        Process Alexa/Umbrella Top 1M domains
        """
        alexa_file = self.raw_dir / "alexa" / "top-1m.csv"
        
        if not alexa_file.exists():
            self.logger.warning(f"   Alexa file not found: {alexa_file}")
            self.logger.info("   Generating synthetic benign domains instead...")
            return self._generate_synthetic_benign(50000)
        
        samples = []
        
        try:
            # Check file size (should be ~20-25 MB)
            file_size = alexa_file.stat().st_size
            
            if file_size < 1000000:  # Less than 1 MB indicates corrupted file
                self.logger.error(f"   Alexa file appears corrupted (size: {file_size} bytes)")
                self.logger.error(f"   Please redownload: wget https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip")
                self.logger.info("   Generating synthetic benign domains instead...")
                return self._generate_synthetic_benign(50000)
            
            # Read Alexa/Umbrella domains
            df = pd.read_csv(alexa_file, names=['rank', 'domain'], header=None)
            
            self.logger.info(f"      Loaded {len(df)} domains")
            
            # Sample 50k domains
            sampled = df.sample(min(50000, len(df)), random_state=42)
            
            for _, row in tqdm(sampled.iterrows(), total=len(sampled), desc="   Processing Alexa/Umbrella"):
                domain = str(row['domain']).strip()
                
                # Skip if not a valid domain
                if not domain or '.' not in domain:
                    continue
                
                # Extract features
                features = self.dns_extractor.extract_domain_features(domain)
                features['label'] = 0  # Benign
                features['domain'] = domain
                features['source'] = 'alexa'
                
                samples.append(features)
        
        except Exception as e:
            self.logger.error(f"   Error processing Alexa: {e}")
            self.logger.info("   Generating synthetic benign domains instead...")
            return self._generate_synthetic_benign(50000)
        
        return samples
    
    def _process_dga_domains_limited(self, max_samples: int) -> List[Dict]:
        """Process DGA domains with sample limit"""
        return self._process_dga_domains(max_samples=max_samples)
    
    def _process_dga_domains(self, max_samples: int = 30000) -> List[Dict]:
        """
        Process DGA/C2 domain lists
        
        Supports:
        - C2IntelFeeds CSV format (#domain,ioc)
        - Plain text files (one domain per line)
        """
        dga_dir = self.raw_dir / "dga"
        
        if not dga_dir.exists():
            self.logger.warning(f"   DGA directory not found: {dga_dir}")
            return self._generate_synthetic_dga(30000)
        
        samples = []
        
        try:
            # Process CSV files (C2IntelFeeds format)
            csv_files = list(dga_dir.glob("*.csv"))
            
            for csv_file in csv_files:
                if 'domainC2s' not in csv_file.name:
                    continue
                
                self.logger.info(f"   Processing {csv_file.name}...")
                
                try:
                    # C2IntelFeeds CSV format: #domain,ioc
                    df = pd.read_csv(csv_file, comment='#')
                    
                    # If header is commented, read without header
                    if len(df.columns) < 2 or df.empty:
                        df = pd.read_csv(csv_file, names=['domain', 'ioc'], skiprows=1)
                    
                    # Get domain column (first column usually)
                    domain_col = df.columns[0]
                    
                    for _, row in df.iterrows():
                        domain = str(row[domain_col]).strip()
                        
                        # Skip invalid domains
                        if not domain or domain == 'nan':
                            continue
                        
                        # Basic validation
                        if '.' in domain and 3 < len(domain) < 255:
                            features = self.dns_extractor.extract_domain_features(domain)
                            features['label'] = 1  # Malicious
                            features['domain'] = domain
                            features['source'] = 'c2intel'
                            
                            samples.append(features)
                    
                except Exception as e:
                    self.logger.warning(f"   Error processing {csv_file.name}: {e}")
            
            # Process text files
            txt_files = list(dga_dir.glob("*.txt"))
            
            for txt_file in txt_files:
                if len(samples) >= 30000:
                    break
                
                self.logger.info(f"   Processing {txt_file.name}...")
                
                with open(txt_file, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f:
                        domain = line.strip()
                        
                        # Skip empty, comments, IPs
                        if not domain or domain.startswith('#'):
                            continue
                        
                        if domain.replace('.', '').replace(':', '').isdigit():
                            continue
                        
                        # Clean domain
                        domain = domain.split('/')[0].split(':')[0]
                        
                        if '.' in domain and 3 < len(domain) < 255:
                            features = self.dns_extractor.extract_domain_features(domain)
                            features['label'] = 1
                            features['domain'] = domain
                            features['source'] = 'dga'
                            
                            samples.append(features)
                
                if len(samples) >= 30000:
                    break
        
        except Exception as e:
            self.logger.error(f"   Error processing DGA: {e}")
        
        # If not enough, generate synthetic (up to max_samples)
        if len(samples) < max_samples:
            needed = max_samples - len(samples)
            self.logger.info(f"   Found {len(samples)} samples, generating {needed} synthetic...")
            synthetic = self._generate_synthetic_dga(needed)
            samples.extend(synthetic)
        
        # Limit to max_samples
        if len(samples) > max_samples:
            samples = samples[:max_samples]
        
        return samples
    
    def _process_ctu13_dataset(self) -> List[Dict]:
        """Process CTU-13 botnet dataset"""
        ctu_dir = self.raw_dir / "ctu13"
        
        if not ctu_dir.exists():
            self.logger.warning(f"   CTU-13 directory not found: {ctu_dir}")
            return []
        
        # This would require parsing PCAP files with tshark
        # For now, return empty (can be implemented if datasets are available)
        self.logger.info("   CTU-13 processing requires PCAP parsing (skipped for now)")
        return []
    
    def _process_dohbrw_dataset(self) -> List[Dict]:
        """
        Process CIRA-CIC-DoHBrw-2020 dataset
        
        NOTE: Uses CSV files from Total_CSVs/ directory
        - l2-benign.csv: Benign encrypted DNS flows
        - l2-malicious.csv: Malicious encrypted DNS flows
        """
        dohbrw_dir = self.raw_dir / "cira-cic-dohbrw-2020"
        
        if not dohbrw_dir.exists():
            self.logger.warning(f"   DoHBrw directory not found: {dohbrw_dir}")
            return []
        
        samples = []
        
        try:
            # Look for Total_CSVs directory with l2-*.csv files
            total_csv_dir = dohbrw_dir / "Total_CSVs"
            
            if total_csv_dir.exists():
                csv_files = [
                    (total_csv_dir / "l2-benign.csv", 0),    # (file, label)
                    (total_csv_dir / "l2-malicious.csv", 1)
                ]
            else:
                # Fallback: look for any CSV files in root directory
                self.logger.warning("   Total_CSVs not found, searching for CSV files...")
                csv_files = [(f, 1 if 'malicious' in f.name.lower() else 0) 
                            for f in dohbrw_dir.rglob("*.csv")]
            
            for csv_file, label in csv_files:
                if not csv_file.exists():
                    self.logger.warning(f"   File not found: {csv_file}")
                    continue
                
                self.logger.info(f"   Processing {csv_file.name}...")
                
                try:
                    # Read CSV
                    df = pd.read_csv(csv_file)
                    
                    self.logger.info(f"      Loaded {len(df)} flows")
                    
                    # Sample if too large (to prevent memory issues)
                    if len(df) > 25000:
                        df = df.sample(n=25000, random_state=42)
                        self.logger.info(f"      Sampled down to {len(df)} flows")
                    
                    # Map DoHBrw CSV columns to our features
                    # DoHBrw has: SourceIP, DestinationIP, SourcePort, DestinationPort,
                    # Duration, FlowBytesSent, FlowSentRate, FlowBytesReceived, etc.
                    
                    for _, row in tqdm(df.iterrows(), total=len(df), desc=f"      {csv_file.name}"):
                        try:
                            # Calculate derived features
                            duration = row.get('Duration', 0)
                            bytes_sent = row.get('FlowBytesSent', 0)
                            bytes_received = row.get('FlowBytesReceived', 0)
                            total_bytes = bytes_sent + bytes_received
                            
                            # Estimate packet count from mean packet size
                            mean_pkt_size = row.get('PacketLengthMean', 500)
                            packet_count = int(total_bytes / mean_pkt_size) if mean_pkt_size > 0 else 10
                            
                            features = {
                                'flow_duration': duration,
                                'packet_count': packet_count,
                                'byte_count': total_bytes,
                                'mean_packet_size': mean_pkt_size,
                                'std_packet_size': row.get('PacketLengthStandardDeviation', 0),
                                'min_packet_size': row.get('PacketLengthMin', 0) if 'PacketLengthMin' in row else mean_pkt_size * 0.5,
                                'max_packet_size': row.get('PacketLengthMax', 0) if 'PacketLengthMax' in row else mean_pkt_size * 2,
                                'packet_rate': packet_count / duration if duration > 0 else 0,
                                'byte_rate': total_bytes / duration if duration > 0 else 0,
                                'mean_iat': duration / packet_count if packet_count > 0 else 0,
                                'std_iat': row.get('PacketTimeMean', 0) if 'PacketTimeMean' in row else 0,
                                'min_iat': 0.001,
                                'max_iat': duration * 0.5,
                                'upstream_packets': packet_count * 0.4,
                                'downstream_packets': packet_count * 0.6,
                                'upstream_bytes': bytes_sent,
                                'downstream_bytes': bytes_received,
                                'byte_ratio': bytes_sent / max(bytes_received, 1),
                                'packet_ratio': 0.4 / 0.6,
                                'burstiness': row.get('PacketLengthVariance', 0) / max(mean_pkt_size, 1) if mean_pkt_size > 0 else 0,
                                'flow_idle_time': 0,
                                'active_time_ratio': 1.0,
                                'tls_handshake_size': 0,
                                'is_known_doh_provider': 0,
                                'is_known_dot_provider': 0,
                                'is_port_443': 1,  # DoH uses port 443
                                'is_port_853': 0,
                                'label': label
                            }
                            
                            samples.append(features)
                        
                        except Exception as e:
                            continue  # Skip problematic rows
                    
                except Exception as e:
                    self.logger.error(f"   Error reading {csv_file.name}: {e}")
                    continue
            
            self.logger.info(f"   Extracted {len(samples)} flows from DoHBrw CSVs")
        
        except Exception as e:
            self.logger.error(f"   Error processing DoHBrw: {e}")
        
        return samples
    
    def _generate_synthetic_benign(self, count: int) -> List[Dict]:
        """Generate synthetic benign domains"""
        samples = []
        
        # Common benign domain patterns
        common_words = [
            'google', 'mail', 'news', 'shop', 'store', 'blog', 'tech', 'data',
            'cloud', 'app', 'web', 'site', 'portal', 'service', 'media', 'online'
        ]
        
        tlds = ['com', 'net', 'org', 'edu', 'gov', 'io', 'co']
        
        for i in tqdm(range(count), desc="   Generating benign domains"):
            # Generate legitimate-looking domain
            if np.random.random() < 0.5:
                # Pattern 1: word + number + tld
                word = np.random.choice(common_words)
                num = np.random.randint(1, 1000) if np.random.random() < 0.3 else ''
                domain = f"{word}{num}.{np.random.choice(tlds)}"
            else:
                # Pattern 2: two words + tld
                word1 = np.random.choice(common_words)
                word2 = np.random.choice(common_words)
                domain = f"{word1}{word2}.{np.random.choice(tlds)}"
            
            features = self.dns_extractor.extract_domain_features(domain)
            features['label'] = 0  # Benign
            features['domain'] = domain
            features['source'] = 'synthetic_benign'
            
            samples.append(features)
        
        return samples
    
    def _generate_synthetic_dga(self, count: int) -> List[Dict]:
        """Generate synthetic DGA domains"""
        samples = []
        
        dga_algorithms = ['random', 'cryptolocker', 'conficker']
        
        for i in tqdm(range(count), desc="   Generating DGA"):
            # Generate random DGA-like domain
            length = np.random.randint(8, 20)
            domain = ''.join(np.random.choice(list('abcdefghijklmnopqrstuvwxyz0123456789'), length))
            domain += '.com'
            
            features = self.dns_extractor.extract_domain_features(domain)
            features['label'] = 1  # Malicious
            features['domain'] = domain
            features['source'] = 'synthetic_dga'
            
            samples.append(features)
        
        return samples
    
    def _generate_exfiltration_samples(self, count: int) -> List[Dict]:
        """Generate synthetic DNS exfiltration samples"""
        samples = []
        
        for i in tqdm(range(count), desc="   Generating exfiltration"):
            # Generate exfiltration-like domain (long, high entropy subdomain)
            data = ''.join(np.random.choice(list('0123456789abcdef'), 32))
            subdomain = f"{data}.data.attacker.com"
            
            features = self.dns_extractor.extract_domain_features(subdomain)
            features['label'] = 1  # Malicious
            features['domain'] = subdomain
            features['source'] = 'synthetic_exfil'
            
            samples.append(features)
        
        return samples
    
    def _generate_synthetic_encrypted_dns(self, count: int) -> List[Dict]:
        """Generate synthetic encrypted DNS flow features"""
        samples = []
        
        for i in tqdm(range(count), desc="   Generating encrypted DNS"):
            # 50% benign, 50% malicious
            is_malicious = i >= count // 2
            
            if is_malicious:
                # Malicious encrypted DNS - suspicious patterns
                flow_duration = np.random.uniform(10, 120)
                packet_count = np.random.randint(50, 500)
                mean_packet_size = np.random.uniform(100, 400)
                burstiness = np.random.uniform(2, 10)  # High burstiness
            else:
                # Benign encrypted DNS
                flow_duration = np.random.uniform(0.1, 5)
                packet_count = np.random.randint(5, 50)
                mean_packet_size = np.random.uniform(200, 800)
                burstiness = np.random.uniform(0.1, 1.5)  # Low burstiness
            
            features = {
                'flow_duration': flow_duration,
                'packet_count': packet_count,
                'byte_count': packet_count * mean_packet_size,
                'mean_packet_size': mean_packet_size,
                'std_packet_size': mean_packet_size * 0.3,
                'min_packet_size': mean_packet_size * 0.5,
                'max_packet_size': mean_packet_size * 1.5,
                'packet_rate': packet_count / flow_duration if flow_duration > 0 else 0,
                'byte_rate': (packet_count * mean_packet_size) / flow_duration if flow_duration > 0 else 0,
                'mean_iat': flow_duration / packet_count if packet_count > 0 else 0,
                'std_iat': (flow_duration / packet_count) * 0.5 if packet_count > 0 else 0,
                'min_iat': 0.001,
                'max_iat': flow_duration * 0.3,
                'upstream_packets': packet_count * 0.4,
                'downstream_packets': packet_count * 0.6,
                'upstream_bytes': packet_count * mean_packet_size * 0.3,
                'downstream_bytes': packet_count * mean_packet_size * 0.7,
                'byte_ratio': 0.3 / 0.7,
                'packet_ratio': 0.4 / 0.6,
                'burstiness': burstiness,
                'flow_idle_time': flow_duration * 0.1,
                'active_time_ratio': 0.9,
                'tls_handshake_size': np.random.randint(200, 500),
                'is_known_doh_provider': 1 if not is_malicious and np.random.random() > 0.5 else 0,
                'is_known_dot_provider': 0,
                'is_port_443': 1,
                'is_port_853': 0,
                'label': 1 if is_malicious else 0
            }
            
            samples.append(features)
        
        return samples
    
    def _balance_and_split(self, df: pd.DataFrame, dataset_name: str) -> tuple:
        """Balance classes and split into train/test"""
        # Separate features and labels
        feature_cols = [col for col in df.columns if col not in ['label', 'domain', 'source']]
        X = df[feature_cols]
        y = df['label']
        
        # Handle missing values
        X = X.fillna(0)
        
        # Log original distribution
        self.logger.info(f"   Original dataset: {len(df)} samples")
        self.logger.info(f"   Class distribution: {dict(y.value_counts())}")
        
        # Check if already balanced (within 10%)
        class_counts = y.value_counts()
        if len(class_counts) == 2:
            ratio = class_counts.min() / class_counts.max()
            
            if ratio < 0.9:
                # Undersample majority class to balance BEFORE split
                self.logger.info(f"   Balancing dataset (ratio: {ratio:.2f})...")
                
                min_count = class_counts.min()
                
                # Get indices for each class
                benign_idx = df[df['label'] == 0].index
                malicious_idx = df[df['label'] == 1].index
                
                # Sample equally from each class
                benign_sampled = np.random.choice(benign_idx, size=min(len(benign_idx), min_count), replace=False)
                malicious_sampled = np.random.choice(malicious_idx, size=min(len(malicious_idx), min_count), replace=False)
                
                # Combine
                balanced_idx = np.concatenate([benign_sampled, malicious_sampled])
                df = df.loc[balanced_idx]
                
                X = df[feature_cols]
                y = df['label']
                
                self.logger.info(f"   Balanced dataset: {len(df)} samples")
                self.logger.info(f"   New distribution: {dict(y.value_counts())}")
        
        # Split (80/20) - now both train and test will be balanced
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        self.logger.info(f"   Train set: {len(X_train)} samples")
        self.logger.info(f"   Train distribution: {dict(y_train.value_counts())}")
        self.logger.info(f"   Test set: {len(X_test)} samples")
        self.logger.info(f"   Test distribution: {dict(y_test.value_counts())}")
        
        # Combine back into DataFrames
        train_df = X_train.copy()
        train_df['label'] = y_train
        
        test_df = X_test.copy()
        test_df['label'] = y_test
        
        return train_df, test_df


def main():
    parser = argparse.ArgumentParser(description="Preprocess DNS security datasets")
    parser.add_argument('--raw-dir', type=str, default='datasets/raw', help='Raw datasets directory')
    parser.add_argument('--processed-dir', type=str, default='datasets/processed', help='Processed datasets directory')
    parser.add_argument('--dataset', type=str, choices=['plain_dns', 'encrypted_dns', 'all'], default='all',
                       help='Which dataset to process')
    
    args = parser.parse_args()
    
    preprocessor = DatasetPreprocessor(args.raw_dir, args.processed_dir)
    
    if args.dataset in ['plain_dns', 'all']:
        preprocessor.preprocess_plain_dns()
    
    if args.dataset in ['encrypted_dns', 'all']:
        preprocessor.preprocess_encrypted_dns()
    
    print("\n" + "=" * 60)
    print("Dataset preprocessing complete!")
    print("=" * 60)
    print(f"\nProcessed datasets saved in: {args.processed_dir}")
    print("\nNext steps:")
    print("1. Train models: python scripts/train_models.py")
    print("2. Start ML service: python src/ml_service/api.py")
    print("3. Start Ryu controller: sudo ryu-manager src/controller/ryu_controller.py")


if __name__ == "__main__":
    main()

