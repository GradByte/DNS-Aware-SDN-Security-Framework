#!/bin/bash
# Check if system is ready for DNS Security Framework

echo "=========================================="
echo "DNS Security Framework - Setup Checker"
echo "=========================================="
echo ""

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

check_command() {
    if command -v $1 &> /dev/null; then
        echo -e "${GREEN}✓${NC} $1 is installed"
        return 0
    else
        echo -e "${RED}✗${NC} $1 is NOT installed"
        return 1
    fi
}

check_python_package() {
    python3 -c "import $1" 2>/dev/null
    if [ $? -eq 0 ]; then
        echo -e "${GREEN}✓${NC} Python package '$1' is installed"
        return 0
    else
        echo -e "${RED}✗${NC} Python package '$1' is NOT installed"
        return 1
    fi
}

echo "1. Checking System Commands..."
echo "--------------------------------"
check_command python3
check_command pip3
check_command sudo
check_command mn
check_command ovs-vsctl
check_command tshark
echo ""

echo "2. Checking Python Version..."
echo "--------------------------------"
PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
echo "Python version: $PYTHON_VERSION"
PYTHON_MAJOR=$(echo $PYTHON_VERSION | cut -d. -f1)
PYTHON_MINOR=$(echo $PYTHON_VERSION | cut -d. -f2)
if [ $PYTHON_MAJOR -ge 3 ] && [ $PYTHON_MINOR -ge 10 ]; then
    echo -e "${GREEN}✓${NC} Python version is 3.10+"
else
    echo -e "${YELLOW}⚠${NC} Python version should be 3.10+ (current: $PYTHON_VERSION)"
fi
echo ""

echo "3. Checking Virtual Environment..."
echo "--------------------------------"
if [ -d "venv" ]; then
    echo -e "${GREEN}✓${NC} Virtual environment exists"
    if [ -f "venv/bin/activate" ]; then
        echo -e "${GREEN}✓${NC} Virtual environment is properly configured"
    fi
else
    echo -e "${YELLOW}⚠${NC} Virtual environment not found. Run: python3 -m venv venv"
fi
echo ""

echo "4. Checking Python Packages (if venv activated)..."
echo "--------------------------------"
if [[ "$VIRTUAL_ENV" != "" ]]; then
    echo "Virtual environment is active: $VIRTUAL_ENV"
    check_python_package sklearn
    check_python_package xgboost
    check_python_package lightgbm
    check_python_package fastapi
    check_python_package ryu
    check_python_package pandas
else
    echo -e "${YELLOW}⚠${NC} Virtual environment not activated"
    echo "   Run: source venv/bin/activate"
fi
echo ""

echo "5. Checking Directory Structure..."
echo "--------------------------------"
check_dir() {
    if [ -d "$1" ]; then
        echo -e "${GREEN}✓${NC} $1 exists"
        return 0
    else
        echo -e "${YELLOW}⚠${NC} $1 not found (will be created on first run)"
        return 1
    fi
}

check_dir "datasets/raw"
check_dir "datasets/processed"
check_dir "models"
check_dir "results/logs"
check_dir "config"
check_dir "src"
check_dir "scripts"
echo ""

echo "6. Checking Configuration Files..."
echo "--------------------------------"
check_file() {
    if [ -f "$1" ]; then
        echo -e "${GREEN}✓${NC} $1 exists"
        return 0
    else
        echo -e "${RED}✗${NC} $1 not found"
        return 1
    fi
}

check_file "config/controller_config.yaml"
check_file "config/ml_config.yaml"
check_file "config/mininet_config.yaml"
check_file "requirements.txt"
echo ""

echo "=========================================="
echo "Setup Check Complete!"
echo "=========================================="
echo ""
echo "Next steps:"
echo "1. If any system commands are missing, install them:"
echo "   sudo apt-get install mininet openvswitch-switch tshark"
echo ""
echo "2. If virtual environment doesn't exist:"
echo "   python3 -m venv venv"
echo "   source venv/bin/activate"
echo "   pip install -r requirements.txt"
echo ""
echo "3. Prepare datasets and train models:"
echo "   python scripts/preprocess_datasets.py"
echo "   python scripts/train_models.py"
echo ""
echo "4. Start the system (3 terminals):"
echo "   Terminal 1: python src/ml_service/api.py"
echo "   Terminal 2: sudo ryu-manager src/controller/ryu_controller.py --verbose"
echo "   Terminal 3: sudo python src/mininet/topology.py"
echo ""
echo "For detailed instructions, see SETUP_GUIDE.md"
echo "=========================================="

