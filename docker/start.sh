#!/bin/bash
set -e

echo "================================================"
echo "   Starting Insecure File Upload Demo Server"
echo "================================================"
echo ""

# Update ClamAV database in background (optional, don't fail if it errors)
echo "[1/3] Updating ClamAV virus definitions..."
freshclam --daemon 2>/dev/null || echo "  ⚠ freshclam skipped (may already be updated)"

# Test custom signatures
echo "[2/3] Verifying custom ClamAV signatures..."
if [ -f /var/lib/clamav/webshell.ndb ]; then
    echo "  ✓ webshell.ndb loaded"
fi
if [ -f /var/lib/clamav/webshell.yar ]; then
    echo "  ✓ webshell.yar loaded"
fi

echo "[3/3] Starting ClamAV Daemon..."
service clamav-daemon start || echo "  ⚠ Failed to start clamav-daemon"

echo ""
echo "================================================"
echo "   Server Ready!"
echo "================================================"
echo ""
echo "Access the demo at:"
echo "  http://localhost:8080"
echo ""
echo "API Endpoints:"
echo "  POST /api/upload.php - Unrestricted upload"
echo "  POST /api/upload-with-av.php - Upload with ClamAV + Race Condition"
echo ""
echo "Features:"
echo "  ✓ No file type validation (upload.php)"
echo "  ✓ Weak Content-Type check (easily bypassed)"
echo "  ✓ Real ClamAV antivirus scanning"
echo "  ✓ Race condition vulnerability"
echo "  ✓ Custom malware signatures"
echo ""

# Start Apache in foreground
echo "Starting Apache..."
exec apache2-foreground
