#!/usr/bin/env bash
set -euo pipefail

# Pastikan rage-keygen dan ssh-keygen tersedia
command -v rage-keygen >/dev/null 2>&1 || { echo "rage-keygen tidak ditemukan, install rage"; exit 1; }
command -v ssh-keygen >/dev/null 2>&1 || { echo "ssh-keygen tidak ditemukan"; exit 1; }

OUTDIR="tests/common"
mkdir -p "$OUTDIR"

# --- X25519 (age native) ---
rage-keygen -o "$OUTDIR/test_x25519.txt" 2>/dev/null

# --- RSA SSH (tanpa passphrase) ---
ssh-keygen -t rsa -b 3072 -f "$OUTDIR/test_rsa" -N "" -C "librage-test" >/dev/null 2>&1
# Bersihkan public key: ambil hanya dua kolom pertama (tanpa komentar)
awk '{print $1, $2}' "$OUTDIR/test_rsa.pub" > "$OUTDIR/test_rsa_pub.asc"
mv "$OUTDIR/test_rsa" "$OUTDIR/test_rsa.asc"
rm -f "$OUTDIR/test_rsa.pub"

# --- Ed25519 SSH (tanpa passphrase) ---
ssh-keygen -t ed25519 -f "$OUTDIR/test_ed25519" -N "" -C "librage-test" >/dev/null 2>&1
awk '{print $1, $2}' "$OUTDIR/test_ed25519.pub" > "$OUTDIR/test_ed25519_pub.asc"
mv "$OUTDIR/test_ed25519" "$OUTDIR/test_ed25519.asc"
rm -f "$OUTDIR/test_ed25519.pub"

# --- Ed25519 SSH (dengan passphrase "passphrase") ---
ssh-keygen -t ed25519 -f "$OUTDIR/test_ed25519_pass" -N "passphrase" -C "librage-test-enc" >/dev/null 2>&1
awk '{print $1, $2}' "$OUTDIR/test_ed25519_pass.pub" > "$OUTDIR/test_ed25519_pass_pub.asc"
mv "$OUTDIR/test_ed25519_pass" "$OUTDIR/test_ed25519_pass.asc"
rm -f "$OUTDIR/test_ed25519_pass.pub"

echo "✅ Semua kunci uji telah dibuat di $OUTDIR"
echo "  test_x25519.txt        : age identity (private key)"
echo "  test_rsa.asc           : RSA private key"
echo "  test_rsa_pub.asc       : RSA public key (clean)"
echo "  test_ed25519.asc       : Ed25519 private key"
echo "  test_ed25519_pub.asc   : Ed25519 public key (clean)"
echo "  test_ed25519_pass.asc  : Ed25519 encrypted private key (passphrase: passphrase)"
echo "  test_ed25519_pass_pub.asc : Ed25519 public key (clean)"