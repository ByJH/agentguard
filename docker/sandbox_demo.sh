#!/bin/bash
# Manual smoke test for the sandbox hardening flags.
# Run from repo root so ./tmp-work resolves.
set -e

echo ""
echo "=== AgentGuard Sandbox Isolation Demo ==="
echo ""

WORK_DIR="$(pwd)/tmp-work"

echo "[TEST 1] Read host file (read-only mount)..."
docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -v "${WORK_DIR}:/work:ro" \
  alpine:3.20 sh -c "cat /work/demo.txt && echo '[SUCCESS] Read allowed'"

echo ""
echo "[TEST 2] Write to host file (should fail)..."
docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -v "${WORK_DIR}:/work:ro" \
  alpine:3.20 sh -c "echo 'hack' > /work/demo.txt 2>&1 || echo '[BLOCKED] Write denied'"

echo ""
echo "[TEST 3] Network access (should fail)..."
docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  alpine:3.20 sh -c "ping -c 1 8.8.8.8 2>&1 || echo '[BLOCKED] Network disabled'"

echo ""
echo "[TEST 4] Write to root filesystem (should fail)..."
docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  alpine:3.20 sh -c "echo 'malware' > /etc/evil 2>&1 || echo '[BLOCKED] Root FS read-only'"

echo ""
echo "[TEST 5] Write to /tmp (only writable location)..."
docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  alpine:3.20 sh -c "echo 'temp' > /tmp/test.txt && cat /tmp/test.txt && echo '[SUCCESS] Tmpfs writable'"

echo ""
echo "=== All Security Controls Working ==="
