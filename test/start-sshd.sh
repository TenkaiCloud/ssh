#!/usr/bin/env bash
# Starts the test Server from `test/sshd` on BASE (default debian:12) at 127.0.0.1:PORT (default 2222), and its
# classical-only sshd at PORT + 1, with fresh
# keys in test/.tmp, and prints the environment `npm test` reads. Run `eval "$(test/start-sshd.sh)"`.
set -euo pipefail
base="${BASE:-debian:12}"
port="${PORT:-2222}"
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$here/.tmp"
name="tenkai-ssh-test-$port"
docker="${DOCKER:-docker}"
mkdir -p "$tmp"
[ -f "$tmp/client_key" ] || ssh-keygen -q -t ed25519 -N '' -f "$tmp/client_key"
[ -f "$tmp/client_ecdsa_p384_key" ] || ssh-keygen -q -t ecdsa -b 384 -N '' -f "$tmp/client_ecdsa_p384_key"
[ -f "$tmp/ecdsa_p256_key" ] || ssh-keygen -q -t ecdsa -b 256 -N '' -f "$tmp/ecdsa_p256_key"
[ -f "$tmp/ecdsa_p521_key" ] || ssh-keygen -q -t ecdsa -b 521 -N '' -f "$tmp/ecdsa_p521_key"
[ -f "$tmp/encrypted_ecdsa_p384_key" ] || ssh-keygen -q -t ecdsa -b 384 -N 'secret' -f "$tmp/encrypted_ecdsa_p384_key"
[ -f "$tmp/rsa_key" ] || ssh-keygen -q -t rsa -b 2048 -N "" -f "$tmp/rsa_key"
[ -f "$tmp/unknown_key" ] || ssh-keygen -q -t ed25519 -N "" -f "$tmp/unknown_key"
[ -f "$tmp/unknown_ecdsa_p384_key" ] || ssh-keygen -q -t ecdsa -b 384 -N "" -f "$tmp/unknown_ecdsa_p384_key"
cat "$tmp/client_key.pub" "$tmp/client_ecdsa_p384_key.pub" > "$here/sshd/authorized_keys"
$docker build -q --build-arg "BASE=$base" -t "$name" "$here/sshd" >&2
$docker rm -f "$name" >/dev/null 2>&1 || true
$docker run -d --name "$name" -p "127.0.0.1:$port:22" -p "127.0.0.1:$((port + 1)):2223" "$name" >/dev/null
for _ in $(seq 50); do
	if ssh-keyscan -T 1 -p "$port" 127.0.0.1 >/dev/null 2>&1; then break; fi
	sleep 0.2
done
$docker exec "$name" cat /server.crt > "$tmp/server.crt"
fingerprint="$($docker exec "$name" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')"
ecdsa_p384_fingerprint="$($docker exec "$name" ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub | awk '{print $2}')"
rsa_fingerprint="$($docker exec "$name" ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub | awk '{print $2}')"
echo "export SSH_TEST_PORT=$port SSH_TEST_FINGERPRINT=$fingerprint SSH_TEST_ECDSA_P384_FINGERPRINT=$ecdsa_p384_fingerprint SSH_TEST_RSA_FINGERPRINT=$rsa_fingerprint SSH_TEST_CONTAINER=$name SSH_TEST_KEYS=$tmp"
