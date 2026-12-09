#!/bin/sh
# gen-env.sh TEMPLATE OUT -- create OUT from TEMPLATE with every secret filled in.
#
# A secret line is one of the names below with nothing after the "=". Each gets 32
# random bytes as hex (URL-safe, so POSTGRES_PASSWORD can sit inside the database
# URL). Everything else is copied as written.
#
# Only ever creates a NEW file. Re-generating a secret an install already uses
# would lock it out of its own data -- the CA key, the audit chain, every backup --
# so an existing OUT is left exactly as it is.
set -eu

template=${1:-.env.example}
out=${2:-.env}

if [ -e "$out" ]; then
	echo "$out already exists; leaving it as it is"
	exit 0
fi

secrets="POSTGRES_PASSWORD PROV_JWT_SECRET PROV_CSRF_SECRET PROV_CA_PASSPHRASE
PROV_AUDIT_HMAC_KEY PROV_RECORDING_KEY PROV_VAULT_PASSPHRASE PROV_BACKUP_PASSPHRASE
PROV_ANSIBLE_RUNNER_TOKEN PROV_NETSCAN_TOKEN PROV_UPDATER_TOKEN PROV_BUILDER_RUNNER_TOKEN"

random_hex() {
	if command -v openssl >/dev/null 2>&1; then
		openssl rand -hex 32
	else
		od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
		echo
	fi
}

umask 077
tmp="$out.tmp.$$"
trap 'rm -f "$tmp"' EXIT
while IFS= read -r line || [ -n "$line" ]; do
	name=${line%%=*}
	filled=
	if [ "$line" = "$name=" ]; then
		for s in $secrets; do
			if [ "$s" = "$name" ]; then
				printf '%s=%s\n' "$name" "$(random_hex)"
				filled=1
				break
			fi
		done
	fi
	[ -n "$filled" ] || printf '%s\n' "$line"
done <"$template" >"$tmp"
mv "$tmp" "$out"
trap - EXIT
chmod 600 "$out"
echo "created $out (mode 0600) with generated secrets."
echo "Next: set PROV_PUBLIC_URL in $out. Keep a copy of PROV_BACKUP_PASSPHRASE somewhere other than this machine: backups cannot be restored without it."
