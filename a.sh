#!/usr/bin/env bash
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

BRANCH="librage/feat/$(date -u +%Y%m%d%H%M%S)"
echo "➡️  Membuat branch $BRANCH"
git checkout -b "$BRANCH"

# Mapping file -> pesan commit
declare -A MSG_MAP=(
  [".github/workflows/rust.yml"]="ci(librage): update workflow formatting"
  ["README.md"]="docs(librage): add comprehensive documentation"
  ["Cargo.lock"]="chore(librage): update dependencies"
  ["Cargo.toml"]="build(librage): add hex and update deps"
  ["a.sh"]="chore(librage): remove test key generation script"
  ["Makefile"]="build(librage): add Makefile"
  ["src/core/armor.rs"]="refactor(librage): remove armor module merged into encrypt/decrypt"
  ["src/core/decrypt.rs"]="feat(librage): add armored decryption and identity support"
  ["src/core/encrypt.rs"]="feat(librage): add armored encryption and multiple recipients"
  ["src/core/helpers.rs"]="refactor(librage): simplify helpers"
  ["src/core/keygen.rs"]="refactor(librage): return LibrageResponse"
  ["src/core/mod.rs"]="refactor(librage): re-export all modules"
  ["src/core/passphrase.rs"]="feat(librage): add passphrase encryption/decryption"
  ["src/core/ssh.rs"]="feat(librage): add SSH key support"
  ["src/core/utils.rs"]="feat(librage): add file utilities"
  ["src/core/parsers.rs"]="feat(librage): add parser utilities"
  ["src/handler/error.rs"]="refactor(librage): implement From<LibrageError> for ErrorBody"
  ["src/handler/types.rs"]="feat(librage): add EncryptOutput and DecryptOutput"
  ["src/lib.rs"]="refactor(librage): re-export all types"
  ["tests/armor_tests.rs"]="chore(librage): remove armor tests"
  ["tests/decrypt_tests.rs"]="test(librage): update decrypt tests"
  ["tests/encrypt_tests.rs"]="test(librage): update encrypt tests"
  ["tests/error_tests.rs"]="test(librage): update error tests"
  ["tests/passphrase_tests.rs"]="test(librage): update passphrase tests"
  ["tests/ssh_tests.rs"]="test(librage): update ssh tests"
  ["tests/types_tests.rs"]="test(librage): update types tests"
  ["tests/utils_tests.rs"]="test(librage): add utils tests"
)

# Ambil daftar file yang berubah (modified, deleted, untracked)
CHANGED_FILES=$(git status --porcelain | sed 's/^...//' | sort -u)

if [ -z "$CHANGED_FILES" ]; then
  echo "⚠️  Tidak ada file yang berubah."
  exit 0
fi

echo "📂 File yang akan di-commit:"
echo "$CHANGED_FILES"

for FILE in $CHANGED_FILES; do
  # Hanya proses file yang ada di mapping
  if [[ ! -v MSG_MAP[$FILE] ]]; then
    echo "⚠️  $FILE tidak ada dalam mapping, lewati."
    continue
  fi

  MSG="${MSG_MAP[$FILE]}"
  git add "$FILE"
  git commit -m "$MSG" || echo "⚠️  Gagal commit $FILE, mungkin tidak ada perubahan."
  echo "✅ Committed: $MSG"
done

echo "🚀 Push branch $BRANCH"
git push origin "$BRANCH"

# Buat body PR dari ringkasan commit
PR_BODY=$(git log --oneline --no-decorate origin/master..HEAD)

gh pr create \
  --title "feat(librage): add armored, passphrase, SSH support and refactor API" \
  --body "$PR_BODY" \
  --base master

gh pr merge --auto --squash

echo "✅ PR dibuat dan akan otomatis di-merge setelah CI selesai."
echo "Setelah merge, jangan lupa:"
echo "  git checkout master && git pull origin master"
echo "  git tag v1.0.0 && git push origin v1.0.0"
