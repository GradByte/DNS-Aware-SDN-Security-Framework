# DNS-Aware SDN Security Framework

An operational SDN-based security framework for detecting and mitigating DNS-based threats including amplification attacks, malicious DNS usage, and encrypted DNS threats. The system uses machine learning models integrated with a Ryu SDN controller to provide real-time threat detection and automated mitigation.

## System Architecture

The framework implements a multi-switch SDN architecture with integrated machine learning for DNS threat detection:

```mermaid
graph TB
    subgraph mininetTopology[Mininet Network Topology]
        h1[Host h1]
        h2[Host h2]
        h3[Host h3]
        h4[Host h4-h10]
        dns1[DNS Server 1]
        dns2[DNS Server 2]
        
        s1[Switch s1]
        s2[Switch s2]
        s3[Switch s3]
        
        h1 --> s1
        h2 --> s1
        dns1 --> s1
        dns2 --> s1
        
        h3 --> s2
        h4 --> s3
        
        s1 <--> s2
        s2 <--> s3
    end
    
    subgraph sdnController[Ryu SDN Controller]
        fm1[FlowManager s1]
        fm2[FlowManager s2]
        fm3[FlowManager s3]
        fe[Feature Extractor]
        bf[Bloom Filter]
        amp[Amplification Detector]
    end
    
    subgraph mlService[ML Inference Service]
        pdns[Plain DNS Detector]
        edns[Encrypted DNS Detector]
    end
    
    s1 -->|"Packet-In Events"| fm1
    s2 -->|"Packet-In Events"| fm2
    s3 -->|"Packet-In Events"| fm3
    
    fm1 --> fe
    fm2 --> fe
    fm3 --> fe
    
    fe --> amp
    fe --> pdns
    fe --> edns
    
    pdns -->|"Detection Result"| fm1
    edns -->|"Detection Result"| fm2
    amp -->|"Mitigation Action"| fm3
    
    fm1 -.->|"Flow Rules"| s1
    fm2 -.->|"Flow Rules"| s2
    fm3 -.->|"Flow Rules"| s3
```

### Key Components

**Network Topology:**
- **3 OpenFlow Switches** (s1, s2, s3) connected in line topology
- **10 Client Hosts** distributed across switches (3-4 hosts per switch)
- **DNS Servers** connected exclusively to s1 (central aggregation point)
- **OpenFlow 1.3** protocol with Open vSwitch

**Flow Rule Management:**
- **Reactive Installation**: Rules installed on the switch that detects malicious traffic
- **Per-Switch Management**: Each switch has independent flow table with dedicated FlowManager
- **Idle Timeout**: 60 seconds (rule removed if no matching packets)
- **Hard Timeout**: 300 seconds (5 minutes for normal rules)
- **Mitigation Timeouts**:
  - Drop rules: 300 seconds
  - Rate limit rules: 180 seconds
  - IP block rules: 600 seconds
- **Eviction**: Timeout-based only (no proactive LRU/LFU eviction)

**Detection Pipeline:**
1. Switches forward unknown packets to controller (Packet-In)
2. Feature extraction from packet headers and flow statistics
3. Statistical analysis (amplification detection with Bloom filter)
4. ML inference via REST API (plain DNS and encrypted DNS detectors)
5. Mitigation action determined based on confidence threshold (>0.7)
6. Flow rules dynamically installed to blocking switch

## Features

### Detection Modules

- **Module A: DNS Amplification Detection & Mitigation**
  - Pure statistical analysis (no ML required for fast detection)
  - **Statistical Methods:**
    - **Response Rate Spike Detection**: Compares current rate vs median baseline (10x threshold)
    - **Amplification Ratio Analysis**: Response/query size ratio (flags if > 10:1)
    - **Unsolicited Response Tracking**: Bloom filter matches queries to responses
    - **Response Size Anomaly**: Flags responses > 512 bytes (large), > 4096 bytes (very large)
    - **Confidence Scoring**: Additive scoring (0.7+ threshold triggers mitigation)
  - Sliding window approach (5-second windows) with efficient deque-based tracking
  - Real-time mitigation with dynamic flow rules

- **Module B: Plain DNS Malicious Detection**
  - Binary classification (BENIGN / MALICIOUS_DNS_USAGE)
  - ML-based detection for DGA, exfiltration, and malicious queries
  - Features: domain characteristics, entropy, query patterns, behavioral metrics

- **Module C: Encrypted DNS Malicious Detection**
  - Binary classification (BENIGN_ENCRYPTED / MALICIOUS_ENCRYPTED)
  - Flow-based analysis (no payload inspection)
  - Detects malicious DoH (DNS over HTTPS) and DoT (DNS over TLS)
  - Features: packet timing, sizes, inter-arrival times, flow statistics

### Machine Learning Algorithms

The system trains and evaluates multiple algorithms for each detection module, then selects the best performing model based on F1-score:

**Algorithms Trained:**
1. **Random Forest**
   - 200 estimators, max depth 20
   - Class-balanced training
   - Feature importance analysis

2. **XGBoost** (Extreme Gradient Boosting)
   - 200 estimators, max depth 10
   - Learning rate 0.1, subsample 0.8
   - Gradient boosting with regularization

3. **LightGBM** (Light Gradient Boosting Machine)
   - 200 estimators, max depth 15
   - Leaf-wise tree growth
   - Fast training with histogram-based learning

**Model Selection:**
- All three algorithms are trained on the same dataset
- Best model selected based on F1-score on test set
- Final model saved for deployment in ML inference service
- Typical performance: 95-99% accuracy, F1-score > 0.95

## Prerequisites

### System Requirements
- Ubuntu 20.04+ or Fedora 35+
- Python 3.10+
- Mininet
- Open vSwitch
- Wireshark/tshark

### Install Mininet and Open vSwitch

```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install mininet openvswitch-switch wireshark tshark

# Fedora
sudo dnf install mininet openvswitch wireshark tshark
```

### Python Environment Setup

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

## Dataset Preparation

### Required Datasets

Download the following datasets and place them in the `datasets/raw/` directory:

#### 1. CTU-13 Dataset (Botnet DNS Behavior)
```bash
# Download from: https://www.stratosphereips.org/datasets-ctu13
mkdir -p datasets/raw/ctu13
# Place extracted PCAP/Netflow files in datasets/raw/ctu13/
```

#### 2. CICIDS2017
```bash
# Download from: https://www.unb.ca/cic/datasets/ids-2017.html
mkdir -p datasets/raw/cicids2017
# Place CSV files in datasets/raw/cicids2017/
```

#### 3. CSE-CIC-IDS2018
```bash
# Download from: https://www.unb.ca/cic/datasets/ids-2018.html
mkdir -p datasets/raw/cse-cic-ids2018
# Place CSV files in datasets/raw/cse-cic-ids2018/
```

#### 4. CIRA-CIC-DoHBrw-2020 (Encrypted DNS)
```bash
# Download from: https://www.unb.ca/cic/datasets/dohbrw-2020.html
mkdir -p datasets/raw/cira-cic-dohbrw-2020
# Place PCAP files in datasets/raw/cira-cic-dohbrw-2020/
```

#### 5. Alexa Top 1M (Benign Domains)
```bash
mkdir -p datasets/raw/alexa
cd datasets/raw/alexa
wget http://s3.amazonaws.com/alexa-static/top-1m.csv.zip
unzip top-1m.csv.zip
```

#### 6. DGA Domains
```bash
# DGArchive: https://dgarchive.caad.fkie.fraunhofer.de/
# Or Bambenek: http://osint.bambenekconsulting.com/feeds/
mkdir -p datasets/raw/dga
# Download and place DGA domain lists in datasets/raw/dga/
```

### Dataset Preprocessing

After downloading datasets, run the preprocessing pipeline:

```bash
python scripts/preprocess_datasets.py
```

This will:
- Extract DNS flows from PCAPs
- Parse CSV datasets
- Normalize features
- Balance classes
- Create train/test splits (80/20)
- Save processed datasets in `datasets/processed/`

## Project Structure

```
.
├── README.md
├── requirements.txt
├── config/
│   ├── controller_config.yaml
│   ├── ml_config.yaml
│   └── mininet_config.yaml
├── datasets/
│   ├── raw/                    # Downloaded datasets (git-ignored)
│   ├── processed/              # Preprocessed datasets
│   └── README_DATASETS.md
├── src/
│   ├── controller/
│   │   ├── ryu_controller.py   # Main Ryu controller
│   │   ├── flow_manager.py     # OpenFlow rule management
│   │   ├── feature_extractor.py
│   │   └── bloom_filter.py     # For amplification detection
│   ├── ml_service/
│   │   ├── api.py              # FastAPI REST service
│   │   ├── models/
│   │   │   ├── plain_dns_detector.py
│   │   │   ├── encrypted_dns_detector.py
│   │   │   └── model_loader.py
│   │   └── feature_engineering.py
│   ├── detection/
│   │   ├── amplification_detector.py
│   │   ├── plain_dns_detector.py
│   │   └── encrypted_dns_detector.py
│   ├── mininet/
│   │   ├── topology.py         # Network topology
│   │   ├── traffic_generator.py
│   │   └── attack_scenarios.py
│   └── utils/
│       ├── logger.py
│       ├── metrics.py
│       └── pcap_parser.py
├── scripts/
│   ├── preprocess_datasets.py
│   ├── train_models.py
│   ├── evaluate_models.py
│   └── run_experiments.py
├── models/                      # Trained ML models
├── results/                     # Experimental results
│   ├── figures/
│   ├── logs/
│   └── metrics/
└── tests/
```

## Usage

The system requires three components running simultaneously. Follow these steps in order:

### Step 1: Train ML Models

First, ensure datasets are preprocessed (see Dataset Preparation section above), then train the detection models:

```bash
# Activate virtual environment
source venv/bin/activate

# Train all models (Plain DNS + Encrypted DNS detectors)
python scripts/train_models.py

# Or train specific models:
python scripts/train_models.py --module plain_dns
python scripts/train_models.py --module encrypted_dns
```

**Expected Output:**
- `models/plain_dns_classifier.pkl`
- `models/encrypted_dns_classifier.pkl`
- Training metrics in `results/evaluation/`

### Step 2: Start ML Inference Service (Terminal 1)

Start the FastAPI REST service that provides ML inference:

```bash
# Activate virtual environment
source venv/bin/activate

# Start ML service
python src/ml_service/api.py --host 0.0.0.0 --port 8000

# For development with auto-reload:
python src/ml_service/api.py --reload
```

**Verify Service is Running:**
- API Documentation: http://localhost:8000/docs
- Health Check: http://localhost:8000/health
- Plain DNS Endpoint: http://localhost:8000/detect/plain_dns
- Encrypted DNS Endpoint: http://localhost:8000/detect/encrypted_dns

### Step 3: Start Ryu SDN Controller (Terminal 2)

Start the Ryu controller that will manage OpenFlow switches:

```bash
# Activate virtual environment
source venv/bin/activate

# Start Ryu controller with verbose logging
sudo ryu-manager src/controller/ryu_controller.py --verbose

# Or with specific log file:
sudo ryu-manager src/controller/ryu_controller.py --log-file results/logs/ryu.log
```

**Verify Controller is Running:**
- Check for "DNS Security Controller initialized successfully" in logs
- Controller listens on port 6653 (OpenFlow)

### Step 4: Start Open vSwitch Service

Ensure Open vSwitch is running:

```bash
# Start and enable OVS service
sudo systemctl start openvswitch
sudo systemctl enable openvswitch

# Verify OVS is running
sudo systemctl status openvswitch
```

### Step 5: Run Mininet Topology (Terminal 3)

Start the Mininet network topology:

```bash
# Start Mininet topology (connects to controller automatically)
sudo python src/mininet/topology.py

# Inside Mininet CLI, test connectivity:
mininet> pingall
mininet> h1 ping -c 3 dns1
mininet> h1 ping -c 3 h5

# To exit:
mininet> exit
```

**Topology Created:**
- 10 hosts (h1-h10)
- 3 switches (s1, s2, s3) connected in line
- 2 DNS servers (dns1, dns2) on s1

### Step 6: Run Experimental Scenarios

With all components running, execute attack scenarios:

```bash
# In a new terminal, activate venv
source venv/bin/activate

# Run all scenarios
sudo python scripts/run_experiments.py --scenario all

# Or run specific scenarios:
sudo python scripts/run_experiments.py --scenario baseline           # Benign traffic only
sudo python scripts/run_experiments.py --scenario amplification      # DNS amplification attack
sudo python scripts/run_experiments.py --scenario exfiltration       # DNS exfiltration
sudo python scripts/run_experiments.py --scenario dga                # DGA-based attack
sudo python scripts/run_experiments.py --scenario encrypted_malicious # Malicious DoH/DoT
sudo python scripts/run_experiments.py --scenario mixed              # Multiple attacks
```

**What Happens:**
- Traffic generation from hosts
- Attack simulation from specific hosts
- Controller detects threats via ML service
- Flow rules installed dynamically on switches
- Metrics collected in real-time

### Step 7: Monitor Results

Monitor system behavior in real-time:

```bash
# View controller logs
tail -f results/logs/controller.log

# View ML service logs
tail -f results/logs/ml_service.log

# View experiment logs
tail -f results/logs/experiment_*.log

# View metrics
cat results/metrics/metrics_*.json

# Check flow rules on switches (from Mininet CLI)
mininet> sh ovs-ofctl dump-flows s1
```

### Cleanup

After experiments, clean up Mininet:

```bash
# Clean up Mininet network
sudo mn -c

# Stop controller (Ctrl+C in Terminal 2)
# Stop ML service (Ctrl+C in Terminal 1)
```

## Evaluation Metrics

The framework measures:

### Detection Metrics
- Accuracy
- Precision
- Recall
- F1-score
- False Positive Rate
- ROC-AUC

### Network Performance
- Mitigation latency (ms)
- Flow rule installation delay
- Controller CPU usage
- Memory usage
- Throughput impact

### Security Impact
- Bandwidth saved during amplification
- Attack duration reduction
- Host isolation effectiveness

## Configuration

Edit configuration files in `config/`:
- `controller_config.yaml`: Ryu controller settings
- `ml_config.yaml`: ML model parameters
- `mininet_config.yaml`: Network topology settings

## Results

Results are saved in `results/`:
- Performance metrics: `results/metrics/`
- Visualization plots: `results/figures/`
- Experiment logs: `results/logs/`

## Acknowledgments

This project uses threat intelligence data from:

- **[C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds)** by drb-ra
  - Real C2 infrastructure indicators from Censys scans
  - License: CC BY-NC-SA 4.0
  - Used for malicious domain datasets

When using C2IntelFeeds data, please acknowledge:
- Data Source: drb-ra/C2IntelFeeds (GitHub)
- Original Data: Censys (https://censys.io/)

## License

MIT License

## Contact

For questions or issues, please open an issue on GitHub.

