# DNS-Aware SDN Security Framework - Complete Setup Guide

## Table of Contents
1. [System Requirements](#system-requirements)
2. [Installation](#installation)
3. [Dataset Preparation](#dataset-preparation)
4. [Training Models](#training-models)
5. [Running the System](#running-the-system)
6. [Running Experiments](#running-experiments)
7. [Troubleshooting](#troubleshooting)

---

## System Requirements

### Hardware
- **CPU**: 4+ cores (8+ recommended for faster training)
- **RAM**: 8 GB minimum (16 GB recommended)
- **Storage**: 60+ GB free space
- **Network**: Internet connection for dataset downloads

### Software
- **OS**: Ubuntu 20.04+ or Fedora 35+
- **Python**: 3.10 or higher
- **Mininet**: 2.3.0+
- **Open vSwitch**: 2.13+
- **Wireshark/tshark**: Latest version

---

## Installation

### 1. Install System Dependencies

#### Ubuntu/Debian
```bash
# Update package list
sudo apt-get update

# Install Mininet and Open vSwitch
sudo apt-get install -y mininet openvswitch-switch openvswitch-testcontroller

# Install Wireshark/tshark
sudo apt-get install -y wireshark tshark

# Install additional tools
sudo apt-get install -y python3-pip python3-venv git curl

# Add user to wireshark group
sudo usermod -a -G wireshark $USER

# Install hping3 for attack simulation
sudo apt-get install -y hping3
```

#### Fedora
```bash
# Install Mininet and Open vSwitch
sudo dnf install -y mininet openvswitch

# Install Wireshark/tshark
sudo dnf install -y wireshark-cli

# Install additional tools
sudo dnf install -y python3-pip git curl

# Install hping3
sudo dnf install -y hping3
```

### 2. Setup Python Environment

```bash
# Navigate to project directory
cd "/home/vigi/Documents/DNS-Aware SDN Security Framework"

# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate

# Upgrade pip
pip install --upgrade pip

# Install Python dependencies
pip install -r requirements.txt
```

### 3. Verify Installation

```bash
# Check Mininet
sudo mn --version

# Check Open vSwitch
sudo ovs-vsctl --version

# Check tshark
tshark --version

# Check Ryu
ryu-manager --version

# Check Python packages
python -c "import sklearn, xgboost, lightgbm, fastapi, ryu; print('All packages installed')"
```

---

## Dataset Preparation

### 1. Create Dataset Directories

```bash
mkdir -p datasets/raw/{alexa,dga,ctu13,cicids2017,cse-cic-ids2018,cira-cic-dohbrw-2020}
mkdir -p datasets/processed
```

### 2. Download Required Datasets

#### Alexa Top 1M (Benign Domains)
```bash
cd datasets/raw/alexa
wget http://s3.amazonaws.com/alexa-static/top-1m.csv.zip
unzip top-1m.csv.zip
cd ../../..
```

#### DGA & C2 Domains (C2IntelFeeds - Recommended!)

**Quick Download (Recommended)**:
```bash
# Use the convenience script (uses git clone)
./scripts/download_c2intel.sh

# This will clone the repository and copy feed files
# Files may not have extensions - that's normal!
```

**Manual Download**:
```bash
cd datasets/raw/dga
git clone --depth 1 https://github.com/drb-ra/C2IntelFeeds.git
cp C2IntelFeeds/feeds/* .
# Browse available feeds: ls -lh C2IntelFeeds/feeds/
```

**Alternative - Direct wget** (if specific filenames are known):
```bash
cd datasets/raw/dga

# Option 1: Download from Bambenek
wget http://osint.bambenekconsulting.com/feeds/c2-dommasterlist.txt

# Option 2: Will be synthetically generated during preprocessing
cd ../../..
```

#### CTU-13 Dataset (Optional - requires manual download)
- Visit: https://www.stratosphereips.org/datasets-ctu13
- Download Scenario 1, 6, 9, or 13
- Extract to `datasets/raw/ctu13/`

#### CICIDS2017 (Optional - requires manual download)
- Visit: https://www.unb.ca/cic/datasets/ids-2017.html
- Download CSV files
- Place in `datasets/raw/cicids2017/`

#### CIRA-CIC-DoHBrw-2020 (Optional - requires manual download)
- Visit: https://www.unb.ca/cic/datasets/dohbrw-2020.html
- **For Training**: Download **CSV files** (~700 MB) - contains pre-extracted flow features
- **For Simulation** (optional): Download PCAP files (~75 GB) - only if you need to replay real traffic
- Place CSV files in `datasets/raw/cira-cic-dohbrw-2020/`

**Note**: CSV files are sufficient for model training. PCAPs are only needed for live traffic replay experiments.

### 3. Preprocess Datasets

```bash
# Activate virtual environment
source venv/bin/activate

# Preprocess all datasets (generates synthetic data if real datasets not available)
python scripts/preprocess_datasets.py

# Or preprocess specific dataset
python scripts/preprocess_datasets.py --dataset plain_dns
python scripts/preprocess_datasets.py --dataset encrypted_dns
```

**Expected Output:**
- `datasets/processed/plain_dns_train.csv`
- `datasets/processed/plain_dns_test.csv`
- `datasets/processed/encrypted_dns_train.csv`
- `datasets/processed/encrypted_dns_test.csv`

---

## Training Models

### 1. Train All Models

```bash
# Activate virtual environment
source venv/bin/activate

# Train all models
python scripts/train_models.py

# This will train:
# - Plain DNS malicious detector (Random Forest, XGBoost, LightGBM)
# - Encrypted DNS malicious detector (Random Forest, XGBoost, LightGBM)
# - Best model for each is selected and saved
```

### 2. Train Specific Model

```bash
# Train only plain DNS model
python scripts/train_models.py --module plain_dns

# Train only encrypted DNS model
python scripts/train_models.py --module encrypted_dns
```

**Expected Output:**
- `models/plain_dns_classifier.pkl`
- `models/encrypted_dns_classifier.pkl`

### 3. Evaluate Models

```bash
# Evaluate all models
python scripts/evaluate_models.py

# Evaluate specific model
python scripts/evaluate_models.py --module plain_dns
python scripts/evaluate_models.py --module encrypted_dns
```

**Expected Output:**
- Metrics CSV files in `results/evaluation/`
- Performance plots (ROC curve, confusion matrix, etc.)

---

## Running the System

The system consists of three main components that must run simultaneously:

### Component 1: ML Inference Service (REST API)

**Terminal 1:**
```bash
# Activate virtual environment
source venv/bin/activate

# Start ML service
python src/ml_service/api.py --host 0.0.0.0 --port 8000

# Or with auto-reload for development
python src/ml_service/api.py --reload
```

**Verify Service:**
- Open browser: http://localhost:8000/docs
- Check health: http://localhost:8000/health

### Component 2: Ryu SDN Controller

**Terminal 2:**
```bash
# Activate virtual environment
source venv/bin/activate

# Start Ryu controller
sudo ryu-manager src/controller/ryu_controller.py --verbose

# Or with specific log file
sudo ryu-manager src/controller/ryu_controller.py --log-file results/logs/ryu.log
```

### Component 3: Mininet Network

**Terminal 3:**
```bash

sudo systemctl start openvswitch
sudo systemctl enable openvswitch

# Start Mininet topology
sudo python src/mininet/topology.py

# Inside Mininet CLI, test connectivity:
mininet> pingall
mininet> h1 ping -c 3 h2

# To exit:
mininet> exit
```

---

## Running Experiments

### 1. Run All Experimental Scenarios

```bash
# Make sure ML service and Ryu controller are running first!

# Run all scenarios
sudo python scripts/run_experiments.py --scenario all

# This will run:
# - Baseline (benign traffic only)
# - DNS Amplification attack
# - DNS Exfiltration attack
# - DGA attack
# - Encrypted malicious traffic
# - Mixed attack scenario
```

### 2. Run Specific Scenario

```bash
# Baseline
sudo python scripts/run_experiments.py --scenario baseline

# DNS Amplification
sudo python scripts/run_experiments.py --scenario amplification

# DNS Exfiltration
sudo python scripts/run_experiments.py --scenario exfiltration

# DGA
sudo python scripts/run_experiments.py --scenario dga

# Encrypted Malicious
sudo python scripts/run_experiments.py --scenario encrypted_malicious

# Mixed Attack
sudo python scripts/run_experiments.py --scenario mixed
```

### 3. Monitor Results

```bash
# View controller logs-
tail -f results/logs/controller.log

# View ML service logs
tail -f results/logs/ml_service.log

# View experiment logs
tail -f results/logs/experiment_*.log

# View metrics
cat results/metrics/metrics_*.json
```

---

## System Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    Mininet Hosts                        │
│  [h1] [h2] [h3] ... [h10]  [DNS Servers]              │
└─────────────────┬───────────────────────────────────────┘
                  │
                  ├─── Benign Traffic (Normal DNS)
                  ├─── Attack Traffic (DGA, Exfil, Amp)
                  │
┌─────────────────▼───────────────────────────────────────┐
│          Open vSwitch (OpenFlow 1.3)                    │
│  s1 ◄─────► s2 ◄─────► s3                              │
└─────────────────┬───────────────────────────────────────┘
                  │ Packet-In Events
                  │ Flow Statistics
                  ▼
┌─────────────────────────────────────────────────────────┐
│              Ryu SDN Controller                         │
│  ┌─────────────────────────────────────────────────┐   │
│  │  Feature Extractor                              │   │
│  │  - Domain features                              │   │
│  │  - Behavioral features                          │   │
│  │  - Flow features                                │   │
│  └────────────────┬────────────────────────────────┘   │
│                   │                                     │
│  ┌────────────────▼────────────────────────────────┐   │
│  │  Detection Modules                              │   │
│  │  - Amplification Detector (Statistical)         │   │
│  │  - Bloom Filter (Query Tracking)                │   │
│  └────────────────┬────────────────────────────────┘   │
│                   │ HTTP REST API                       │
└───────────────────┼─────────────────────────────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────────────────┐
│           ML Inference Service (FastAPI)                │
│  ┌─────────────────────────────────────────────────┐   │
│  │  Plain DNS Detector                             │   │
│  │  - Random Forest / XGBoost / LightGBM           │   │
│  │  - Features: domain, behavioral                 │   │
│  │  - Output: BENIGN / MALICIOUS_DNS_USAGE         │   │
│  └─────────────────────────────────────────────────┘   │
│  ┌─────────────────────────────────────────────────┐   │
│  │  Encrypted DNS Detector                         │   │
│  │  - Random Forest / XGBoost / LightGBM           │   │
│  │  - Features: flow-level only (no payload)       │   │
│  │  - Output: BENIGN_ENCRYPTED / MALICIOUS_ENCRYPTED│   │
│  └─────────────────────────────────────────────────┘   │
└───────────────────┬─────────────────────────────────────┘
                    │ Detection Result + Confidence
                    ▼
┌─────────────────────────────────────────────────────────┐
│              Mitigation Actions                         │
│  - Drop malicious flows                                 │
│  - Rate limit suspicious traffic                        │
│  - Block malicious IPs                                  │
│  - Install OpenFlow rules dynamically                   │
└─────────────────────────────────────────────────────────┘
```

---

## Troubleshooting

### Issue 1: ML Service Not Starting

**Symptom:** FastAPI fails to start or models not found

**Solution:**
```bash
# Check if models exist
ls -lh models/

# If models don't exist, train them:
python scripts/train_models.py

# Check Python dependencies
pip install -r requirements.txt

# Try starting with explicit Python path
python3 src/ml_service/api.py
```

### Issue 2: Ryu Controller Connection Failed

**Symptom:** Mininet can't connect to controller

**Solution:**
```bash
# Check if controller is running
ps aux | grep ryu

# Check if port 6653 is in use
sudo netstat -tulpn | grep 6653

# Kill existing controller if needed
sudo killall ryu-manager

# Restart controller
sudo ryu-manager src/controller/ryu_controller.py --verbose
```

### Issue 3: Mininet Cleanup Issues

**Symptom:** "Cannot create switch" or "port already in use"

**Solution:**
```bash
# Clean up Mininet
sudo mn -c

# Kill remaining processes
sudo killall python3
sudo killall controller
sudo killall ovs-testcontroller

# Restart Open vSwitch
sudo service openvswitch-switch restart
```

### Issue 4: Dataset Preprocessing Fails

**Symptom:** Error during dataset preprocessing

**Solution:**
```bash
# Check if directories exist
ls -lh datasets/raw/

# Synthetic data will be generated if real data not available
# This is normal and expected

# Check logs
cat results/logs/preprocessing.log

# Try preprocessing individual datasets
python scripts/preprocess_datasets.py --dataset plain_dns
```

### Issue 5: Permission Denied Errors

**Symptom:** Permission errors when running Mininet or controller

**Solution:**
```bash
# Add user to necessary groups
sudo usermod -a -G wireshark $USER
sudo usermod -a -G openvswitch $USER

# Logout and login again, or:
newgrp wireshark
newgrp openvswitch

# Run with sudo for Mininet commands
sudo python src/mininet/topology.py
```

---

## Performance Tips

### 1. Faster Model Training
```bash
# Use all CPU cores (default in code)
# Reduce dataset size in config if needed
# Use GPU if available (requires GPU-enabled XGBoost/LightGBM)
```

### 2. Reduce Memory Usage
```bash
# Reduce Bloom filter size in config/controller_config.yaml
# Reduce feature window duration
# Process datasets in chunks
```

### 3. Improve Detection Latency
```bash
# Reduce ML service timeout in config
# Use simpler models (Random Forest instead of XGBoost)
# Reduce feature extraction window
```

---

## Next Steps

After successful setup:

1. **Analyze Results**: Check `results/` directory for metrics and logs
2. **Visualize Performance**: View plots in `results/evaluation/`
3. **Tune Configuration**: Adjust parameters in `config/` files
4. **Extend System**: Add new attack scenarios or detection modules
5. **Write Paper**: Use results for conference submission

---

## Support

For issues or questions:
1. Check logs in `results/logs/`
2. Review configuration in `config/`
3. Check this guide's troubleshooting section
4. Review code comments and docstrings

---

**Last Updated:** 2026-02-21

