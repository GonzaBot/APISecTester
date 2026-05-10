#!/bin/bash
# APISecTester v1.0 - Setup Script (Linux / Kali)
# 50 Cybersecurity Apps in 100 Days - Gonzabot

set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
VENV="$SCRIPT_DIR/venv"

echo ""
echo "  +-----------------------------------------------+"
echo "  |   APISecTester v1.0 - Setup                  |"
echo "  |   OWASP API Security Top 10 2023 Tester      |"
echo "  +-----------------------------------------------+"
echo ""

# Check Python 3.10+
if ! command -v python3 &>/dev/null; then
    echo "[ERROR] Python 3 is not installed. Install it with: sudo apt install python3"
    exit 1
fi

PY_VERSION=$(python3 -c "import sys; print(sys.version_info[:2])")
echo "[*] Python version: $(python3 --version)"

# Check minimum version
python3 -c "
import sys
if sys.version_info < (3, 10):
    print('[ERROR] Python 3.10+ required. Got:', sys.version)
    sys.exit(1)
print('[OK] Python version is compatible.')
"

# Create venv if not exists
if [ ! -d "$VENV" ]; then
    echo "[*] Creating virtual environment..."
    python3 -m venv "$VENV"
    echo "[*] Installing dependencies..."
    "$VENV/bin/pip" install --quiet requests rich urllib3
    echo "[OK] Dependencies installed: requests, rich, urllib3"
else
    echo "[OK] Virtual environment already exists."
    echo "[*] Updating dependencies..."
    "$VENV/bin/pip" install --quiet --upgrade requests rich urllib3
fi

# Create reports directory
mkdir -p "$SCRIPT_DIR/reports"
echo "[OK] reports/ directory ready."

echo ""
echo "==========================================================="
echo " Setup complete! Quick start examples:"
echo "==========================================================="
echo ""
echo "  # Bearer token scan"
echo "  $VENV/bin/python $SCRIPT_DIR/apisectester.py \\"
echo "    --url https://api.target.com \\"
echo "    --auth bearer --token YOUR_JWT_TOKEN \\"
echo "    --endpoint 'GET /api/users/{id}' \\"
echo "    --user-id 1001 --alt-user-id 1002 \\"
echo "    --export html"
echo ""
echo "  # From config file"
echo "  $VENV/bin/python $SCRIPT_DIR/apisectester.py --config target.json"
echo ""
echo "  # CI/CD (no prompts, exit code 1 = vulnerabilities found)"
echo "  $VENV/bin/python $SCRIPT_DIR/apisectester.py --config ci.json --no-disclaimer --quiet"
echo ""
echo "WARNING: For authorized security testing only."
echo ""
