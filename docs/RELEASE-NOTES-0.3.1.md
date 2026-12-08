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

## Checks on the stable-versioned installer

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
of the TCP and UDP source addresses at a controlled external receiver remain open. Renewal and reboot were not exercised in this acceptance. Runtime bytes
match v0.3.0. Qualification of proposed dependency updates is separate.
