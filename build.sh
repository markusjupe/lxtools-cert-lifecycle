#!/usr/bin/env bash
# Builds the iApps LX RPM into ./dist
set -euo pipefail
MAIN="$(cd "$(dirname "$0")" && pwd)"
TOP="$MAIN/build"
rm -rf "$TOP" && mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$MAIN/dist"
rpmbuild -bb \
  --define "main $MAIN" \
  --define "_topdir $TOP" \
  "$MAIN/lxtools-cert-lifecycle.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} "$MAIN/dist/" \;
( cd "$MAIN/dist" && sha256sum *.rpm > SHA256SUMS )
ls -l "$MAIN/dist"
