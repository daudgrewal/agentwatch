#!/bin/sh
# agentwatch installer — downloads the single-file, zero-dependency CLI.
#
#   curl -fsSL https://agentwatch.run/install.sh | sh
#
# No PyPI, no API key to paste: after install, `agentwatch login` opens your
# browser to authorize and writes the key for you.
set -eu

SRC="https://agentwatch.run/agentwatch.py"
SHA_SRC="https://agentwatch.run/agentwatch.py.sha256"
BIN_DIR="${AGENTWATCH_BIN:-$HOME/.local/bin}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: agentwatch needs python3 (>= 3.9) on your PATH." >&2
  exit 1
fi

mkdir -p "$BIN_DIR"
echo "Downloading agentwatch -> $BIN_DIR/agentwatch"
TMP="$(mktemp)"
curl -fsSL "$SRC" -o "$TMP"

# Verify the published checksum so a tampered/MITM'd client never runs. The
# expected digest is served at agentwatch.run/agentwatch.py.sha256 and is also
# printed in the docs so you can pin it yourself.
echo "Verifying checksum…"
EXPECTED="$(curl -fsSL "$SHA_SRC" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
  echo "error: could not fetch the expected checksum from $SHA_SRC" >&2
  rm -f "$TMP"
  exit 1
fi
if command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "$TMP" | awk '{print $1}')"
elif command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$TMP" | awk '{print $1}')"
else
  echo "error: need shasum or sha256sum to verify the download." >&2
  rm -f "$TMP"
  exit 1
fi
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "error: checksum mismatch — refusing to install." >&2
  echo "  expected: $EXPECTED" >&2
  echo "  actual:   $ACTUAL" >&2
  rm -f "$TMP"
  exit 1
fi
echo "  ✓ checksum verified ($ACTUAL)"

mv "$TMP" "$BIN_DIR/agentwatch"
chmod +x "$BIN_DIR/agentwatch"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) printf '\nAdd this to your ~/.zshrc or ~/.bashrc, then reopen your shell:\n  export PATH="%s:$PATH"\n' "$BIN_DIR" ;;
esac

cat <<'EOF'

✓ agentwatch installed.

Next (no API key to copy — login opens your browser):
  agentwatch login              # authorize in the browser, pick your org
  agentwatch install            # wire your Claude Code hooks
                                #   (Cursor:  agentwatch install --tool cursor)
                                #   (Codex:   agentwatch install --tool codex)
  # restart your agent, use it normally — catches show up on your dashboard.

Whole team on one repo?  agentwatch install --repo --org <your-org>
EOF
