#!/usr/bin/env bash
set -euo pipefail
PKG="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$PKG/.venv/bin/python"

if [ ! -x "$PY" ]; then
  python3 -m venv "$PKG/.venv"
fi
"$PKG/.venv/bin/pip" -q install -r "$PKG/requirements.txt"

mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/noxint" <<LAUNCH
#!/usr/bin/env bash
PYTHONPATH="$(dirname "$PKG")" exec "$PY" -m noxint "\$@"
LAUNCH
chmod +x "$HOME/.local/bin/noxint"
echo "installed: $HOME/.local/bin/noxint -> $PKG"
