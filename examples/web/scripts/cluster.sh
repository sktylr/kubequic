#! /usr/bin/env bash

set -euo pipefail

if [ -z "${CLUSTER_NAME:-}" ]; then
  echo "ERROR: CLUSTER_NAME is not set"
  exit 1
fi

if [ $# -ne 1 ]; then
  echo "Usage: $0 <assets-directory>"
  exit 1
fi

ASSETS_DIR="$1"

if [ ! -d "$ASSETS_DIR" ]; then
  echo "ERROR: Assets directory does not exist: $ASSETS_DIR"
  exit 1
fi

echo "Creating kind cluster: $CLUSTER_NAME"
echo "Mounting assets directory: $ASSETS_DIR"

cat <<EOF | kind create cluster --name "$CLUSTER_NAME" --config=-
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
  extraMounts:
  - hostPath: $ASSETS_DIR
    containerPath: /data/assets
- role: worker
  extraMounts:
  - hostPath: $ASSETS_DIR
    containerPath: /data/assets
EOF
