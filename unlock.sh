#!/bin/bash
# macOS/Linux wrapper for unlock.py. On Windows run: python unlock.py <command>
set -e
here="$(cd "$(dirname "$0")" && pwd)"
if command -v python3 >/dev/null 2>&1; then
  exec python3 "$here/unlock.py" "$@"
fi
exec python "$here/unlock.py" "$@"
