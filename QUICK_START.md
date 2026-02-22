# Quick Start Guide - DNS Security Framework

## 🚀 TL;DR - Run the Complete System

```bash
cd "/home/vigi/Documents/DNS-Aware SDN Security Framework"
source ~/Documents/venvs/ryu-venv/bin/activate

# Terminal 1: ML Service (no sudo needed)
python src/ml_service/api.py

# Terminal 2: Ryu Controller (needs sudo)
sudo python -m ryu.cmd.manager src/controller/ryu_controller.py --verbose

# Terminal 3: Run Experiments (needs sudo)
sudo python scripts/run_experiments.py --scenario all
```

---

## 🔧 Why Use `sudo python` Instead of `sudo ryu-manager`?

### **The Problem**:
- `sudo` uses **system Python** (not your venv)
- Your packages (ryu, colorlog, etc.) are in **venv**
- Mininet **requires sudo** to create network namespaces

### **The Solution**:
```bash
# ✅ Correct: Use venv Python with sudo
sudo python scripts/run_experiments.py

# ❌ Wrong: This uses system Python
sudo ryu-manager ...  # Can't find ryu-manager
```

---

## 📝 Common Commands Reference

### **Start ML Service** (Terminal 1 - no sudo)
```bash
source ~/Documents/venvs/ryu-venv/bin/activate
python src/ml_service/api.py

# Or with auto-reload for development
python src/ml_service/api.py --reload

# Check if running: http://localhost:8000/docs
```

### **Start Ryu Controller** (Terminal 2 - needs sudo)
```bash
source ~/Documents/venvs/ryu-venv/bin/activate

# Option A: Using Python module
sudo python -m ryu.cmd.manager src/controller/ryu_controller.py --verbose

# Option B: Using wrapper script
sudo ./run_with_sudo.sh src/controller/ryu_controller.py --verbose

# Option C: Full path to venv Python
sudo ~/Documents/venvs/ryu-venv/bin/python -m ryu.cmd.manager src/controller/ryu_controller.py --verbose
```

### **Start Mininet** (Terminal 3 - needs sudo)
```bash
source ~/Documents/venvs/ryu-venv/bin/activate
sudo python src/mininet/topology.py

# Inside Mininet CLI:
mininet> pingall
mininet> h1 ping h2
mininet> exit
```

### **Run Experiments** (needs sudo)
```bash
source ~/Documents/venvs/ryu-venv/bin/activate

# All scenarios
sudo python scripts/run_experiments.py --scenario all

# Individual scenarios
sudo python scripts/run_experiments.py --scenario baseline
sudo python scripts/run_experiments.py --scenario amplification
sudo python scripts/run_experiments.py --scenario exfiltration
sudo python scripts/run_experiments.py --scenario dga
sudo python scripts/run_experiments.py --scenario encrypted_malicious
sudo python scripts/run_experiments.py --scenario mixed
```

---

## 🔍 Monitoring & Debugging

### **Check ML Service**
```bash
# Health check
curl http://localhost:8000/health

# View API docs
# Browser: http://localhost:8000/docs

# Test plain DNS detection
curl -X POST http://localhost:8000/detect/plain_dns \
  -H "Content-Type: application/json" \
  -d '{"domain_length": 15, "shannon_entropy": 4.5, ...}'
```

### **Monitor Logs**
```bash
# Controller logs
tail -f results/logs/controller.log

# ML service logs
tail -f results/logs/ml_service.log

# Experiment logs
tail -f results/logs/experiment_*.log
```

### **Check Metrics**
```bash
# View latest metrics
ls -lht results/metrics/ | head

# View metrics file
cat results/metrics/metrics_*.json | jq .
```

---

## 🧹 Cleanup & Troubleshooting

### **Clean Mininet**
```bash
sudo mn -c
```

### **Kill Running Processes**
```bash
# Kill Python processes
sudo killall python python3

# Kill Ryu controller
ps aux | grep ryu
sudo kill <PID>

# Kill Mininet
sudo killall mn
```

### **Restart Open vSwitch**
```bash
sudo systemctl restart openvswitch-switch  # Ubuntu
sudo systemctl restart openvswitch         # Fedora
```

---

## ⚡ Quick Training Pipeline

### **From Scratch**
```bash
# 1. Preprocess datasets (10-30 min)
python scripts/preprocess_datasets.py

# 2. Train models (5-10 min)
python scripts/train_models.py

# 3. Evaluate models (1-2 min)
python scripts/evaluate_models.py

# 4. View results
ls results/evaluation/
```

### **Retrain Only**
```bash
# Clear old models
rm models/*.pkl

# Retrain
python scripts/train_models.py
```

---

## 🎯 Running Your First Experiment

### **Step-by-Step**

#### **1. Ensure Models Are Trained**
```bash
ls models/
# Should show:
# - plain_dns_classifier.pkl
# - encrypted_dns_classifier.pkl
```

#### **2. Start ML Service** (Terminal 1)
```bash
source ~/Documents/venvs/ryu-venv/bin/activate
python src/ml_service/api.py
# Wait for: "Application startup complete"
```

#### **3. Start Ryu Controller** (Terminal 2)
```bash
source ~/Documents/venvs/ryu-venv/bin/activate
sudo python -m ryu.cmd.manager src/controller/ryu_controller.py --verbose
# Wait for: "DNS Security Controller initialized successfully"
```

#### **4. Run Baseline Scenario** (Terminal 3)
```bash
source ~/Documents/venvs/ryu-venv/bin/activate
sudo python scripts/run_experiments.py --scenario baseline
```

---

## 🐛 Common Issues

### Issue: `ModuleNotFoundError: No module named 'colorlog'` with sudo

**Solution**:
```bash
# Don't use: sudo python
# Instead use: sudo <full-path-to-venv-python>
sudo ~/Documents/venvs/ryu-venv/bin/python scripts/...
```

### Issue: `ModuleNotFoundError: No module named 'mininet'`

**Solution**: Mininet is system-wide, must use sudo:
```bash
sudo python scripts/run_experiments.py --scenario all
```

### Issue: Both colorlog AND mininet errors

**Root cause**: sudo vs venv conflict

**Solution**: Use full venv path with sudo:
```bash
sudo ~/Documents/venvs/ryu-venv/bin/python scripts/run_experiments.py --scenario all
```

---

## ✅ The Working Command for You

```bash
cd "/home/vigi/Documents/DNS-Aware SDN Security Framework"

# Run experiments with venv Python + sudo
sudo ~/Documents/venvs/ryu-venv/bin/python scripts/run_experiments.py --scenario all
```

**This will**:
1. Use your venv Python (has colorlog, all packages)
2. Run with sudo (can access Mininet)
3. Execute all experimental scenarios

---

## 📋 Complete 3-Terminal Setup

### **Terminal 1: ML Service**
```bash
source ~/Documents/venvs/ryu-venv/bin/activate
python src/ml_service/api.py
```

### **Terminal 2: Controller**  
```bash
source ~/Documents/venvs/ryu-venv/bin/activate
sudo ~/Documents/venvs/ryu-venv/bin/python -m ryu.cmd.manager src/controller/ryu_controller.py --verbose
```

### **Terminal 3: Experiments**
```bash
source ~/Documents/venvs/ryu-venv/bin/activate
sudo ~/Documents/venvs/ryu-venv/bin/python scripts/run_experiments.py --scenario all
```

---

**Try this now**:
```bash
sudo ~/Documents/venvs/ryu-venv/bin/python scripts/run_experiments.py --scenario baseline
```

This should work! 🎉
