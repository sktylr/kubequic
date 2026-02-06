#! /usr/bin/env bash

set -euo pipefail

if [ -z "${CLUSTER_NAME:-}" ]; then
  echo "ERROR: CLUSTER_NAME is not set"
  exit 1
fi

if [ $# -ne 1 ]; then
  echo "Usage: $0 <project-root>"
  exit 1
fi

PROJECT_ROOT="$1"
ASSETS_DIR="$PROJECT_ROOT/assets"
KEYLOG_DIR="$PROJECT_ROOT/keylog"

if [ ! -d "$ASSETS_DIR" ]; then
  echo "ERROR: Assets directory does not exist: $ASSETS_DIR"
  exit 1
fi

if [ ! -d "$KEYLOG_DIR" ]; then
  echo "ERROR: Keylog directory does not exist: $KEYLOG_DIR"
  exit 1
fi

echo "Creating kind cluster: $CLUSTER_NAME"
echo "Mounting assets directory: $ASSETS_DIR"
echo "Mounting keylog directory: $KEYLOG_DIR"

cat <<EOF | kind create cluster --name "$CLUSTER_NAME" --config=-
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
  extraMounts:
  - hostPath: $ASSETS_DIR
    containerPath: /data/assets
  - hostPath: $KEYLOG_DIR
    containerPath: /keylogs-host
- role: worker
  extraMounts:
  - hostPath: $ASSETS_DIR
    containerPath: /data/assets
  - hostPath: $KEYLOG_DIR
    containerPath: /keylogs-host
EOF
