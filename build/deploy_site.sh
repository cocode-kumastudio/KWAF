#!/usr/bin/env bash
# Deploy the static KWAF website into an explicitly supplied document root.
# Usage: bash build/deploy_site.sh /absolute/path/to/site-root
set -euo pipefail

if [[ $# -ne 1 || -z "$1" ]]; then
  echo "usage: $0 /absolute/path/to/site-root" >&2
  exit 2
fi
root="$1"
if [[ "$root" != /* || "$root" == / || "$root" == /www || "$root" == /www/server ]]; then
  echo "refusing unsafe document root: $root" >&2
  exit 2
fi
if [[ ! -d "$root" ]]; then
  echo "document root does not exist: $root" >&2
  exit 2
fi
src="$(cd "$(dirname "$0")/../site" && pwd)"
for item in index.html assets; do
  [[ -e "$src/$item" ]] || { echo "missing source: $src/$item" >&2; exit 1; }
done
command -v rsync >/dev/null || { echo "rsync is required" >&2; exit 127; }
rsync -a "$src/" "$root/"
printf 'deployed %s to %s\n' "$src" "$root"
