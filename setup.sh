#!/usr/bin/env bash
# Installs dependencies and builds the sandbox image. Asks no questions.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"

if ! python3 -c "import yaml" 2>/dev/null; then
  $SUDO apt-get update
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-yaml
fi

DOCKER="docker"; docker info >/dev/null 2>&1 || DOCKER="$SUDO docker"
$DOCKER build -t agentbox-sandbox sandbox/
chmod +x agentbox
echo "Setup complete."
