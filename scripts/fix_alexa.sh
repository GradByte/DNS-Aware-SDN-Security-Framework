#!/bin/bash
# Fix corrupted Alexa/Umbrella Top 1M file

echo "=========================================="
echo "Fixing Alexa/Umbrella Top 1M Dataset"
echo "=========================================="
echo ""

cd "$(dirname "$0")/../datasets/raw/alexa" || exit 1

# Check current file
if [ -f "top-1m.csv" ]; then
    FILE_SIZE=$(stat -f%z "top-1m.csv" 2>/dev/null || stat -c%s "top-1m.csv" 2>/dev/null)
    echo "Current file size: $FILE_SIZE bytes"
    
    if [ "$FILE_SIZE" -lt 1000000 ]; then
        echo "❌ File appears corrupted (should be ~23 MB)"
        echo "Removing corrupted file..."
        rm top-1m.csv
    else
        echo "✅ File looks good (>1 MB)"
        echo "Nothing to fix!"
        exit 0
    fi
fi

echo ""
echo "Downloading Cisco Umbrella Top 1M..."
echo "(Alternative to Alexa, same format)"
echo ""

# Download
wget -q --show-progress https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip

if [ $? -ne 0 ]; then
    echo "❌ Download failed!"
    echo ""
    echo "Alternative: Try Tranco list"
    wget -q --show-progress https://tranco-list.eu/top-1m.csv.zip
fi

# Unzip
if [ -f "top-1m.csv.zip" ]; then
    echo ""
    echo "Extracting..."
    unzip -q top-1m.csv.zip
    rm top-1m.csv.zip
fi

# Verify
echo ""
if [ -f "top-1m.csv" ]; then
    FILE_SIZE=$(stat -f%z "top-1m.csv" 2>/dev/null || stat -c%s "top-1m.csv" 2>/dev/null)
    echo "✅ Download complete!"
    echo "   File size: $FILE_SIZE bytes (~$(echo "scale=1; $FILE_SIZE/1024/1024" | bc) MB)"
    echo ""
    echo "First 5 domains:"
    head -5 top-1m.csv
    echo ""
    echo "Total domains:"
    wc -l top-1m.csv
else
    echo "❌ Download failed!"
    echo ""
    echo "Don't worry - preprocessing will generate synthetic benign domains"
fi

echo ""
echo "=========================================="
echo "Next step: Run preprocessing"
echo "  cd ../../.."
echo "  python scripts/preprocess_datasets.py"
echo "=========================================="
