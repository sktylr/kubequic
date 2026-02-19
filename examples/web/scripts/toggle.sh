#!/usr/bin/env bash

set -uo pipefail

SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do
  DIR="$(cd -P "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"
  SOURCE="$(readlink "$SOURCE")"
  [[ $SOURCE != /* ]] && SOURCE="$DIR/$SOURCE"
done
SCRIPT_DIR="$(cd -P "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"

REPO_ROOT="$(dirname "$SCRIPT_DIR")"
K8S_DIR="$REPO_ROOT/k8s"
NAMESPACE="default"

if [[ ! -d "$K8S_DIR" ]]; then
  echo "ERROR: Could not find k8s directory at expected location: $K8S_DIR"
  exit 1
fi

failures=()
total=0

while IFS= read -r -d '' TLS_FILE; do
  SERVICE_DIR="$(dirname "$TLS_FILE")"
  SERVICE_NAME="$(basename "$SERVICE_DIR")"
  POLICY_NAME="${SERVICE_NAME}-tls"

  total=$((total + 1))
  echo "Processing service: $SERVICE_NAME"

  CURRENT_COUNT=$(kubectl get backendtlspolicy "$POLICY_NAME" \
    -n "$NAMESPACE" \
    -o jsonpath='{.spec.validation.subjectAltNames[*].hostname}' \
    2>/dev/null | wc -w)

  if [[ $? -ne 0 ]]; then
    echo "  ERROR: Could not fetch BackendTLSPolicy $POLICY_NAME"
    failures+=("$SERVICE_NAME")
    continue
  fi

  if [[ "$CURRENT_COUNT" -eq 4 ]]; then
    echo "  4 SANs detected. Applying trimmed manifest..."
    if ! kubectl patch backendtlspolicy "$POLICY_NAME" \
      -n "$NAMESPACE" \
      --type=json \
      -p='[{"op":"remove","path":"/spec/validation/subjectAltNames/3"}]'; then
      echo "  ERROR: Apply failed"
      failures+=("$SERVICE_NAME")
      continue
    fi
  else
    echo "  3 SANs detected. Applying full manifest..."
    if ! kubectl apply -f "$TLS_FILE"; then
      echo "  ERROR: Apply failed"
      failures+=("$SERVICE_NAME")
      continue
    fi
  fi

  echo "  Success"

done < <(find "$K8S_DIR" -mindepth 2 -maxdepth 2 -type f -name "tls.yaml" -print0)

echo

if [[ ${#failures[@]} -ne 0 ]]; then
  echo "Completed with failures:"
  for svc in "${failures[@]}"; do
    echo "  - $svc"
  done
  exit 1
else
  echo "All $total services toggled successfully"
  exit 0
fi
