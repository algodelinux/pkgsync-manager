#!/bin/sh
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-"$repo/../pkgsync-manager-packages"}
mkdir -p "$out"
out=$(CDPATH='' cd -- "$out" && pwd)
upstream=$(dpkg-parsechangelog -l"$repo/debian/changelog" -SVersion | sed 's/~.*$//')
work=
trap 'if [ -n "${work:-}" ]; then rm -rf "$work"; fi' 0 1 2 15

for dist in jammy noble; do
    work=$(mktemp -d)
    mkdir "$work/source"
    tar -C "$repo" \
        --exclude=.git \
        --exclude='*/__pycache__' \
        --exclude='*.pyc' \
        --exclude='*.deb' \
        --exclude='*.dsc' \
        --exclude='*.changes' \
        --exclude='*.build' \
        --exclude='*.buildinfo' \
        -cf - . | tar -C "$work/source" -xf -
    if [ "$dist" = jammy ]; then
        sed -i 's/gunicorn (>= 20\.1\.0-6ubuntu0\.1)/gunicorn/' "$work/source/debian/control"
    fi
    version="${upstream}~${dist}1"
    cat > "$work/source/debian/changelog" <<EOF
pkgsync-manager ($version) $dist; urgency=high

  * Preserve the PkgSync 2.23 actions and layout published in the PPA.
  * Fix arbitrary file read, write and delete path traversal
    vulnerabilities.
  * Replace fixed secrets and default credentials with random persistent
    values.
  * Migrate installations still using the legacy default administrator
    password.
  * Harden log access, backups, session cookies and streamed command
    cleanup.
  * Fix AppIndicator compatibility and notification callbacks in the source
    tree.
  * Add regression tests and complete debhelper packaging with TLS
    initialization.
  * Require the official Gunicorn SSL fix on noble and keep jammy compatible.

 -- Esteban M. Navas Martín <algodelinux@gmail.com>  $(date -R)
EOF
    (cd "$work/source" && dpkg-buildpackage -us -uc)
    find "$work" -maxdepth 1 -type f -name 'pkgsync-manager_*' -exec mv -t "$out" {} +
    rm -rf "$work"
    work=
done

trap - 0 1 2 15
printf 'Paquetes creados en %s\n' "$out"
