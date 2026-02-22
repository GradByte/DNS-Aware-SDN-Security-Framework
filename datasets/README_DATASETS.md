# Dataset Preparation Guide

This document provides detailed instructions for downloading and preparing the datasets required for training the DNS security detection models.

## 🎯 Quick Start - Dataset Strategy

**You have 3 options** (in order of recommendation):

1. **✅ RECOMMENDED: Use Synthetic Data** (No downloads needed!)
   - The preprocessing script generates realistic synthetic data automatically
   - Sufficient for training, evaluation, and paper submission
   - Just run: `python scripts/preprocess_datasets.py`

2. **✅ GOOD: Download CSV Files** (~1-2 GB total)
   - Smaller, pre-extracted features from real datasets
   - Use for Plain DNS: Alexa (~5 MB), DGA lists (~10 MB)
   - Use for Encrypted DNS: CIRA-CIC-DoHBrw CSV (~700 MB)
   - Training ready without PCAP processing

3. **⚠️ OPTIONAL: Download PCAPs** (50+ GB total)
   - Only if you need live traffic replay in Mininet
   - Only if you want to validate PCAP parsing code
   - NOT required for model training or evaluation
   - Can download later if needed

**For Conference Paper**: Options 1 or 2 are perfectly acceptable!

### Workflow Diagram

```
Training Phase (Now):
├─ Option 1: Synthetic Data ✅ EASIEST
│  └─ No downloads → Run script → Models trained
│
├─ Option 2: CSV Files (~1-2 GB) ✅ RECOMMENDED
│  └─ Download CSVs → Run script → Models trained
│
└─ Option 3: PCAP Files (50+ GB) ⚠️ COMPLEX
   └─ Download PCAPs → Parse with tshark → Extract features → Train

Simulation Phase (Later - Optional):
└─ PCAPs needed only if:
   ├─ Replaying real attack traffic in Mininet
   ├─ Validating PCAP parsing accuracy
   └─ Live packet-level experiments
   
   Otherwise: Synthetic traffic generators work fine! ✅
```

## Directory Structure

```
datasets/
├── raw/                          # Downloaded datasets (git-ignored)
│   ├── ctu13/
│   ├── cicids2017/
│   ├── cse-cic-ids2018/
│   ├── cira-cic-dohbrw-2020/
│   ├── alexa/
│   └── dga/
└── processed/                    # Preprocessed datasets
    ├── plain_dns_train.csv
    ├── plain_dns_test.csv
    ├── encrypted_dns_train.csv
    └── encrypted_dns_test.csv
```

## Required Datasets

### 1. CTU-13 (Botnet DNS Behavior)

**Purpose**: Malicious DNS patterns from botnet activity

**Download**:
```bash
mkdir -p datasets/raw/ctu13
cd datasets/raw/ctu13

# Download from Stratosphere IPS
wget https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/CTU-13-Dataset.tar.bz2

# Extract
tar -xjf CTU-13-Dataset.tar.bz2
```

**Files needed**: Scenario 1, 6, 9, 13 (contain significant DNS traffic)

### 2. CICIDS2017

**Purpose**: Various attack patterns including DNS-based attacks

**Download**:
1. Visit: https://www.unb.ca/cic/datasets/ids-2017.html
2. Download the CSV files (not PCAP - too large)
3. Place in `datasets/raw/cicids2017/`

**Files needed**:
- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
- `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`
- `Wednesday-workingHours.pcap_ISCX.csv` (contains normal traffic)

### 3. CSE-CIC-IDS2018

**Purpose**: Modern attack scenarios including DNS attacks

**Download**:
1. Visit: https://www.unb.ca/cic/datasets/ids-2018.html
2. Download CSV files
3. Place in `datasets/raw/cse-cic-ids2018/`

**Files needed**:
- Files from Friday 02-03-2018 (DDoS attacks)
- Files from Thursday 22-02-2018 (Normal traffic)

### 4. CIRA-CIC-DoHBrw-2020 (Encrypted DNS)

**Purpose**: DNS over HTTPS traffic (benign and malicious)

**IMPORTANT**: For model training, use **CSV files** (~700 MB), not PCAPs (~75 GB)!

**Download CSV Files (Recommended for Training)**:
```bash
mkdir -p datasets/raw/cira-cic-dohbrw-2020
cd datasets/raw/cira-cic-dohbrw-2020

# Visit: https://www.unb.ca/cic/datasets/dohbrw-2020.html
# Download the CSV files with pre-extracted features
# Look for files like:
# - Benign-DoH.csv
# - Malicious-DoH.csv
# Total size: ~700 MB (much smaller than PCAPs!)
```

**CSV Files Contain**:
- Flow-level features (duration, packet counts, byte counts)
- Statistical features (mean/std packet sizes, IAT)
- All features needed for training Module C

**PCAP Files (Optional - Only for Live Simulation)**:
- **Size**: ~75 GB (very large!)
- **When needed**: If you want to replay real traffic in Mininet
- **Not required for**: Model training, evaluation, or synthetic experiments
- Download later if needed for validation experiments

**Files needed for training**: CSV files with benign and malicious DoH flows

### 5. Alexa Top 1M (Benign Domains)

**Purpose**: Baseline of legitimate domain names

**Download**:
```bash
mkdir -p datasets/raw/alexa
cd datasets/raw/alexa

# Alexa Top 1M list
wget http://s3.amazonaws.com/alexa-static/top-1m.csv.zip
unzip top-1m.csv.zip

# Or use Cisco Umbrella (alternative)
# wget https://umbrella-static.s3-us-west-1.amazonaws.com/top-1m.csv.zip
```

### 6. DGA Domains (Malicious)

**Purpose**: Domain Generation Algorithm domains for C2 detection

**✅ Option A - C2IntelFeeds (RECOMMENDED - No authentication!)**:
```bash
mkdir -p datasets/raw/dga
cd datasets/raw/dga

# Source: https://github.com/drb-ra/C2IntelFeeds
# License: CC BY-NC-SA 4.0 (attribution required, non-commercial use)
# Contains real C2 infrastructure from Censys scans

# Method 1: Clone the repository (RECOMMENDED)
git clone https://github.com/drb-ra/C2IntelFeeds.git
cp C2IntelFeeds/feeds/* .
rm -rf C2IntelFeeds/.git  # Remove git data to save space

# Method 2: Direct download (check repository for current filenames)
# Visit: https://github.com/drb-ra/C2IntelFeeds/tree/master/feeds
# Download the files you need (may be without extensions)
# Example files (verify names in repository):
# - C2_Domains_Filtered
# - C2_Domains_Filtered_30day
# - C2_Domains_Unverified
# - C2_IPs
# - C2_IPs_30day

cd ../../..
```

**Note**: The feed files may not have extensions. Check the [feeds directory](https://github.com/drb-ra/C2IntelFeeds/tree/master/feeds) for exact filenames.

**Why C2IntelFeeds?**
- ✅ No authentication required
- ✅ Real C2 infrastructure (Cobalt Strike, Sliver, Mythic, Covenant, etc.)
- ✅ Automatically updated (daily)
- ✅ Multiple time windows (7-day, 30-day, 90-day)
- ✅ Free for academic/research use
- 📝 **Attribution required** - cite in your paper

**⚠️ Option B - DGArchive (requires registration)**:
```bash
# Visit and download: https://dgarchive.caad.fkie.fraunhofer.de/
# Requires account registration
# Select multiple DGA families: cryptolocker, conficker, necurs, locky, gozi
```

**⚠️ Option C - Bambenek Consulting (requires account)**:
```bash
# Requires paid/registered account
wget https://faf.bambenekconsulting.com/feeds/c2-dommasterlist.txt
wget https://faf.bambenekconsulting.com/feeds/dga-feed.txt
```

**✅ Option D - Generate synthetic DGA domains (automatic fallback)**:
```bash
# The preprocessing script includes DGA generators
# No manual download needed - works out of the box
```

## Dataset Statistics (Target)

### Plain DNS Detection

| Class | Samples | Source |
|-------|---------|--------|
| Benign | ~100,000 | Alexa domains + CICIDS2017 normal |
| Malicious | ~100,000 | CTU-13 + DGA + Exfiltration patterns |

### Encrypted DNS Detection

| Class | Samples | Source |
|-------|---------|--------|
| Benign | ~50,000 | CIRA-CIC-DoHBrw-2020 benign |
| Malicious | ~50,000 | CIRA-CIC-DoHBrw-2020 malicious |

## Preprocessing Pipeline

After downloading all datasets, run:

```bash
python scripts/preprocess_datasets.py
```

This script will:

1. **Extract DNS flows** from PCAPs using tshark
2. **Parse CSV datasets** and filter DNS-related records
3. **Generate features**:
   - Domain-level features (length, entropy, n-grams)
   - Behavioral features (query rate, NXDOMAIN ratio)
   - Flow-level features (packet sizes, timing)
4. **Balance classes** using SMOTE
5. **Normalize features** (StandardScaler)
6. **Split data** (80% train, 20% test)
7. **Save processed datasets** as CSV files

## Data Format

### Plain DNS Dataset (processed)

Columns:
- `domain`: Domain name (string)
- `domain_length`: Length of domain (int)
- `shannon_entropy`: Shannon entropy (float)
- `num_labels`: Number of labels (int)
- `max_label_length`: Maximum label length (int)
- ... (other features)
- `label`: 0=benign, 1=malicious (int)

### Encrypted DNS Dataset (processed)

Columns:
- `flow_id`: Flow identifier (string)
- `flow_duration`: Duration in seconds (float)
- `packet_count`: Total packets (int)
- `byte_count`: Total bytes (int)
- `mean_packet_size`: Average packet size (float)
- ... (other features)
- `label`: 0=benign, 1=malicious (int)

## Troubleshooting

### Dataset Download Issues

If direct downloads fail:
1. Use a web browser to manually download
2. Check university VPN/proxy requirements
3. Use mirror sites or archives

### PCAP Processing Issues

Ensure tshark is installed:
```bash
# Ubuntu/Debian
sudo apt-get install tshark

# Fedora
sudo dnf install wireshark-cli

# Add user to wireshark group
sudo usermod -a -G wireshark $USER
```

### Memory Issues

If preprocessing fails due to memory:
1. Process datasets individually
2. Reduce sample sizes in config
3. Use chunked processing (implemented in script)

## Dataset Size Estimates

| Dataset | Raw Size | Processed Size |
|---------|----------|----------------|
| CTU-13 | ~30 GB | ~500 MB |
| CICIDS2017 | ~5 GB | ~200 MB |
| CSE-CIC-IDS2018 | ~7 GB | ~300 MB |
| CIRA-CIC-DoHBrw-2020 | ~10 GB | ~400 MB |
| Alexa | ~5 MB | ~5 MB |
| DGA | ~10 MB | ~10 MB |
| **Total** | ~52 GB | ~1.5 GB |

## License and Citation

Please respect the licenses and citation requirements of each dataset:

- **CTU-13**: Garcia, S. et al. "An empirical comparison of botnet detection methods" (2014)
- **CICIDS2017**: Sharafaldin, I. et al. "Toward generating a new intrusion detection dataset" (2018)
- **CSE-CIC-IDS2018**: Similar citation as CICIDS2017
- **CIRA-CIC-DoHBrw-2020**: MontazeriShatoori, M. et al. "Detection of DoH tunnels" (2020)

## Support

If you encounter issues with dataset preparation:
1. Check the preprocessing logs in `results/logs/preprocessing.log`
2. Verify tshark installation: `tshark --version`
3. Ensure sufficient disk space (60+ GB recommended)
4. Check Python packages: `pip install -r requirements.txt`

