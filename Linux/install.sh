#!/bin/bash
# Installs the GlassOTP agent service for the user who runs sudo. Enroll an account afterwards (README.md).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
uid="${SUDO_UID:?run with sudo, as the user whose agents may ask for codes}"
[ "$uid" != 0 ] || { echo "run as a normal user with sudo, not as root" >&2; exit 2; }
command -v systemd-creds >/dev/null || { echo "systemd-creds is missing" >&2; exit 1; }
systemd-creds has-tpm2 --quiet || { echo "no usable TPM 2.0" >&2; exit 1; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install -d -m 0755 /usr/local/lib/glassotp-agent
install -m 0755 "$here/glassotp_agent.py" /usr/local/lib/glassotp-agent/glassotp_agent.py
ln -sfn ../lib/glassotp-agent/glassotp_agent.py /usr/local/bin/glassotp-mcp
sed "s/@UID@/$uid/" "$here/glassotp-agent.service" >/etc/systemd/system/glassotp-agent.service
chmod 0644 /etc/systemd/system/glassotp-agent.service
install -d -m 0700 /etc/glassotp-agent
systemctl daemon-reload
systemctl enable glassotp-agent.service
if [ -e /etc/glassotp-agent/accounts.cred ]; then systemctl restart glassotp-agent.service; fi
echo "Installed for uid $uid. Next: sudo glassotp-mcp enroll"
