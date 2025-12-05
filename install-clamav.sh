#!/bin/bash

echo "================================================"
echo "   Installing ClamAV on WSL Ubuntu"
echo "================================================"
echo ""

# Update package list
echo "[1/4] Updating package list..."
sudo apt-get update -qq

# Install ClamAV
echo "[2/4] Installing ClamAV and freshclam..."
sudo apt-get install -y clamav clamav-daemon

# Stop the service to update
echo "[3/4] Stopping ClamAV daemon..."
sudo systemctl stop clamav-freshclam 2>/dev/null || true

# Update virus definitions
echo "[4/4] Updating virus definitions (this may take a few minutes)..."
sudo freshclam

echo ""
echo "================================================"
echo "   ClamAV Installation Complete!"
echo "================================================"
echo ""
echo "Testing ClamAV:"
clamscan --version

echo ""
echo "Creating EICAR test virus file..."
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/eicar.txt

echo ""
echo "Scanning test file:"
clamscan /tmp/eicar.txt

echo ""
echo "ClamAV is ready! The race condition demo will now use REAL antivirus scanning."
echo ""
