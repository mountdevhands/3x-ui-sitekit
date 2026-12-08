# 3x-ui SiteKit 0.3.1 — unpublished candidate

## Ingress and egress selection

On a VPS with multiple usable public IPv4 addresses, the English/Russian
wizard offers separate ingress and egress menus. Ingress receives the
website, optional HTTPS panel and VLESS connections. Egress selects the
source of Xray client TCP/UDP connections. The two addresses may match.
Only one ingress is configured; this is not simultaneous multi-IP listening.

The domain's single A record must match ingress. The installer revalidates
local address ownership and the egress route before changing files,
packages or services. A source route lookup does not prove that the
provider permits traffic from that address.

The new optional `--egress-ip` flag is supported by the bootstrap and the
standalone `check` and `install` commands. The choice is stored in state
and displayed by `status` and in `/root/https-node-access.txt`.

One-IP wizard installations and old state without egress selection retain
system routing. An explicitly selected egress binds the Xray `direct`
outbound and restricts client destinations to IPv4. System DNS, SSH,
ACME and APT keep their existing routing. Existing private-destination
blocking remains in place. No interface, default-route or firewall changes
are introduced.

## TLS runtime

Each private copy of OpenSSL for nginx and Certbot is built from the signed
3.5.10 LTS release archive. The runtime keeps Certbot/ACME 5.10.0,
cryptography 50.0.2, pyOpenSSL 26.4.0, 3x-ui 3.11.0 and Xray 26.10.21.
See `dependencies/REBUILD.txt` for the recipe and `dependencies/verified/runtime.cdx.json`
for the file and wheel inventory.

The two clean builds produced identical distribution libraries. Compared
with v0.3.0, four library files and their two checksum manifests changed.
The other 23 regular files are byte-identical. Both copies use libcrypto
`6045869d82a6179a1339bc990dbfcf51db0af180910e7dc67f29892a1f995f8b`
and libssl `b63cc2ca62130ab9364ddeb7db2f3cafd0a92437646e8360a8de6a0a5a698435`.

Separate SQLite copy tests passed migration, panel save/restart, TCP/UDP and
rollback for 3x-ui 3.12.0 with Xray 26.11.9. The upstream Xray binary uses
Go 1.27.3. This release keeps the previous pair built with Go 1.27.4.

In an isolated Ubuntu 26.04.1 amd64 stage, nginx 1.28.3-2ubuntu1.14 and
Certbot loaded their respective libraries. Process mappings matched each
expected path, device and inode. TLS 1.3 with certificate validation returned
HTTP 200. CPython 3.14.4 and cryptography reported the release dated
1 December 2026. All 5,873 previous libcrypto and 603 libssl versioned
exports were present. The offline wheel installation, pip check and Certbot
plugins passed. An empty renewal inventory exercised the CLI only.

## Prior acceptance with the v0.3.0 runtime

On Ubuntu 26.04.1 amd64, all 161 offline tests passed. Real whiptail 0.52.25
completed the English and Russian two-address flows at 72×22 with text,
arrows and Enter. Each fixture called the installer once. The stable wizard
also handles Ctrl+C at a text prompt. Nine loopback checks with the packaged
Xray covered TCP and UDP with distinct, identical and system-selected
addresses, plus ordinary rejection of unsupported settings and destinations.

One real installation used a dedicated two-address VPS. The literal README
command loaded the four candidate release files from private staging and
verified their SHA-256 chain. Public DNS, signed Ubuntu packages and
production ACME ran normally. HTTPS returned 200 with a trusted certificate.
nginx listened on the selected ingress. Saving the existing template through
the panel API and restarting the test panel retained the egress binding.
An external macOS Xray client fetched the correct site file over VLESS/XHTTP.
The phone QR decoded to the exact client connection URI. After connecting
from a phone, the operator reported seeing the selected public egress IPv4.

The phone check did not identify its transport protocol. Separate observations
of the TCP and UDP source addresses at a controlled external receiver remain open. Renewal and reboot were not exercised in this acceptance. These results apply to the first-phase installation.
