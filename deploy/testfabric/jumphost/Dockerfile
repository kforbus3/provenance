# Provenance test fabric — jump host.
#
# Debian/Ubuntu base running OpenSSH plus userspace WireGuard (wireguard-go).
# The jump host is the hub of the WireGuard overlay; the backend reaches it
# at jumphost:22 and ProxyJumps onward to the managed hosts over wg0.

# Build wireguard-go from source so we do not depend on distro packaging.
FROM golang:1.23-alpine AS wgbuild
RUN apk add --no-cache git make
RUN git clone --depth=1 https://git.zx2c4.com/wireguard-go /src \
 && make -C /src
# Produces /src/wireguard-go

# Debian 13 (trixie): OpenSSH 10.0, OpenSSL 3.5, OpenVPN 2.6.14.
#
# This was Ubuntu 22.04 (OpenSSH 8.9, OpenSSL 3.0), which ruled out post-quantum
# key exchange on the one hop every connection takes: Go's SSH client speaks only
# the ML-KEM hybrid (mlkem768x25519-sha256, OpenSSH 9.9+), not 8.9's sntrup761, so
# backend -> jump host was classical whatever the managed host could do; and an
# OpenVPN server on OpenSSL 3.0 cannot even parse the hybrid TLS group names --
# openvpn exits at start. Debian 13 also matches the managed hosts most deployments
# run, and carries OpenVPN 2.6 in the main archive (Ubuntu 22.04 needed backports
# for the TLS-exporter key derivation a FIPS client requires).
FROM debian:13-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server \
      openssh-client \
      wireguard-tools \
      openvpn \
      openssl \
      iproute2 \
      iptables \
      procps \
      sudo \
      ca-certificates \
      curl \
 && rm -rf /var/lib/apt/lists/*

# Asserted rather than assumed: the build FAILS if the base image ever stops
# providing what this jump host is for. An image that quietly shipped without them
# is how the OpenVPN 2.5 / FIPS breakage below went unnoticed.
#
#   * OpenVPN 2.6 or newer. Up to 2.5 OpenVPN derives data-channel keys with the TLS
#     1.0 PRF, which a FIPS-mode managed host is forbidden from using; 2.6's TLS
#     Exporter has to be supported by BOTH ends, so a FIPS host against a 2.5 server
#     completes the handshake, receives its address, and then carries nothing:
#       TLS Error: PRF calculation failed ... the policy does not allow it
#   * OpenSSH with mlkem768x25519-sha256 (post-quantum key exchange for every
#     connection through here).
#   * OpenSSL 3.5 or newer (the ML-KEM hybrid TLS groups for the OpenVPN overlay).
RUN openvpn --version | head -1 \
 && openvpn --version | head -1 \
      | awk '{split($2,v,"."); exit !(v[1]>2 || (v[1]==2 && v[2]>=6))}' \
 && ssh -Q kex | grep -qx 'mlkem768x25519-sha256' \
 && openssl version \
 && openssl version | awk '{split($2,v,"."); exit !(v[1]>3 || (v[1]==3 && v[2]>=5))}'

COPY --from=wgbuild /src/wireguard-go /usr/local/bin/wireguard-go

# Login user that the Provenance CA-signed certificates map to. Passwordless sudo
# so the enrollment flow can add WireGuard peers (wg set) on the jump host.
RUN useradd -m -s /bin/bash prov \
 && echo 'prov ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/prov \
 && chmod 0440 /etc/sudoers.d/prov

# sshd privilege-separation dir, principals mapping, and the fleet CA
# placeholder that the enrollment flow replaces with the real CA pubkey.
# The file name must match the ACCOUNT name: sshd resolves
# AuthorizedPrincipalsFile through %u. Both principal spellings are listed because
# certificates carry both while any host is still on the pre-rename names.
RUN mkdir -p /run/sshd /etc/ssh/auth_principals \
 && printf 'prov\nfleet\n' > /etc/ssh/auth_principals/prov \
 && printf '# Placeholder for the Provenance user CA public key.\n# The enrollment flow overwrites this file with the real CA key.\n' \
      > /etc/ssh/prov_ca.pub

COPY sshd_prov.conf /etc/ssh/sshd_config.d/00-prov.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# 51820/udp = WireGuard overlay; 1194/udp = OpenVPN overlay (FIPS, selectable per host).
EXPOSE 22 51820/udp 1194/udp
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
