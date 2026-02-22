#!/bin/bash
# Quick download script for C2IntelFeeds
# Source: https://github.com/drb-ra/C2IntelFeeds
# License: CC BY-NC-SA 4.0 (attribution required, non-commercial use)

echo "=========================================="
echo "Downloading C2IntelFeeds"
echo "=========================================="
echo ""
echo "Source: https://github.com/drb-ra/C2IntelFeeds"
echo "License: CC BY-NC-SA 4.0"
echo "Data from: Censys (https://censys.io/)"
echo ""

# Create directory
mkdir -p datasets/raw/dga
cd datasets/raw/dga

# Check if git is installed
if ! command -v git &> /dev/null; then
    echo "❌ Error: git is not installed"
    echo "   Install with: sudo apt-get install git"
    exit 1
fi

echo "Cloning C2IntelFeeds repository..."
if [ -d "C2IntelFeeds" ]; then
    echo "Directory exists, updating..."
    cd C2IntelFeeds
    git pull
    cd ..
else
    git clone --depth 1 https://github.com/drb-ra/C2IntelFeeds.git
fi

echo ""
echo "Copying feed files..."
cp C2IntelFeeds/feeds/* . 2>/dev/null || echo "Note: Some files may not exist"

echo ""
echo "✓ Downloads complete!"
echo ""
echo "Files in datasets/raw/dga/:"
ls -lh | grep -v "^d" | head -20
echo ""
echo "Feed directory structure:"
ls -1 C2IntelFeeds/feeds/ | head -20
echo ""
echo "Next steps:"
echo "  1. Run: python scripts/preprocess_datasets.py"
echo "  2. Run: python scripts/train_models.py"
echo ""
echo "⚠️  REMEMBER: If using this data in your paper:"
echo "  - Cite: drb-ra/C2IntelFeeds (https://github.com/drb-ra/C2IntelFeeds)"
echo "  - Original data source: Censys"
echo "  - License: CC BY-NC-SA 4.0 (non-commercial, attribution required)"
echo ""
echo "To browse available feeds:"
echo "  ls -lh datasets/raw/dga/C2IntelFeeds/feeds/"
echo "=========================================="

