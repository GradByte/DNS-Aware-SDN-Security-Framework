#!/bin/bash
# Wrapper to run Python scripts with sudo using venv

# Get the directory where this script is located
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

# Path to venv Python
VENV_PYTHON="$HOME/Documents/venvs/ryu-venv/bin/python"

# Check if venv Python exists
if [ ! -f "$VENV_PYTHON" ]; then
    echo "Error: Virtual environment Python not found at $VENV_PYTHON"
    echo "Please update VENV_PYTHON variable in this script to point to your venv"
    exit 1
fi

# Check if any arguments provided
if [ $# -eq 0 ]; then
    echo "Usage: sudo ./run_with_sudo.sh <script.py> [arguments]"
    echo ""
    echo "Examples:"
    echo "  sudo ./run_with_sudo.sh scripts/run_experiments.py --scenario all"
    echo "  sudo ./run_with_sudo.sh src/controller/ryu_controller.py --verbose"
    echo "  sudo ./run_with_sudo.sh src/mininet/topology.py"
    exit 1
fi

# Run the Python script with sudo using venv Python
cd "$SCRIPT_DIR"
exec sudo "$VENV_PYTHON" "$@"
