#!/bin/sh
# Set up a fresh, non-root, per-device directory. Never activate or start services.
set -eu
umask 077
if [ "$#" -ne 5 ]; then
  echo "usage: install.sh NEW_DIR device.json ca.pem release.pub iota-linux-agent" >&2
  exit 2
fi
if [ "$(id -u)" = 0 ]; then
  echo "Use a dedicated non-root Linux service account." >&2
  exit 1
fi
base=$(CDPATH= cd "$(dirname "$0")" && pwd)
destination=$1
python3 -c 'import sys; assert sys.version_info >= (3, 9)'
openssl x509 -in "$3" -noout -checkend 0 >/dev/null
openssl pkey -pubin -in "$4" -noout >/dev/null
test -x "$5"
mkdir -m 0700 "$destination"
install -m 0700 "$base/fleet.py" "$destination/fleet.py"
install -m 0600 "$2" "$destination/device.json"
install -m 0600 "$3" "$destination/ca.pem"
install -m 0600 "$4" "$destination/release.pub"
install -m 0700 "$5" "$destination/initial"
ln -s initial "$destination/current"
echo "Installed. No service started or update scheduled."
