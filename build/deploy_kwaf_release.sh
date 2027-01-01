#!/usr/bin/env bash
# Deploy an existing KWAF GitHub Release to a named Linux server.
# Usage: bash build/deploy_kwaf_release.sh root@host v26.4.1
set -euo pipefail
if [[ $# -ne 2 || -z "$1" || ! "$2" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "usage: $0 root@host vX.Y.Z" >&2
  exit 2
fi
host="$1"
version="$2"
ssh -o BatchMode=yes -o ConnectTimeout=15 "$host" "set -e; curl -fsSL -o /tmp/install_kwaf.sh 'https://github.com/cocode-kumastudio/KWAF/releases/download/${version}/install.sh'; touch /run/kwaf_manual_restart; trap 'rm -f /run/kwaf_manual_restart' EXIT; bash /tmp/install_kwaf.sh --version '${version}'; curl -fsS --max-time 3 --unix-socket /run/kwaf/kwafd.sock http://localhost/api/health"
