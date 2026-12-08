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

## Validation scope

The imported 0.3.1-rc1 handoff records the offline results below.
The stable build uses new versioned URLs and SHA-256 pins. Its public
two-address acceptance and dependency qualification are pending.

This candidate is prepared for local and isolated testing. Its GitHub
download links require publication of matching release assets before use.
Do not substitute the published 0.3.0 bootstrap: it lacks `--egress-ip`.

- Local unit and wizard regression checks cover distinct/same IPs, DNS
  mismatch, invalid or inactive addresses, missing routes, legacy state,
  maintenance preservation and refusal before installation changes.
- Native whiptail 0.52.25 at 72×22 passed English and Russian two-IP flows
  with text, arrows and Enter; the synthetic installer ran once per flow.
- Nine bounded loopback checks with the exact pinned Xray passed: observed
  TCP/UDP source addresses for distinct, same and legacy routing, preserved
  private blocking, and no fallback for an unassigned source or IPv6 target.
  These checks also passed against the generated standalone. Loopback
  checks do not establish public routing at the VPS provider.
- Public VPS installation with two assigned IPv4 addresses: **NOT RUN**.
- Observed public source IP through VLESS: **NOT RUN**.
- Production ACME, certificate renewal and reboot for this candidate: **NOT RUN**.
- Runtime dependencies remain byte-for-byte identical to v0.3.0; this is
  not a dependency update or a new CVE assessment.

For acceptance, use a fresh supported VPS with two provider-assigned
addresses. Point the domain's single A record at ingress, select a different
egress, complete one install, and observe the source at a controlled remote
TCP and UDP receiver through a VLESS client. Confirm that client credentials
use ingress and that SSH retains its previous route. Check the same-IP and
one-IP scenarios in isolated tests rather than requesting extra certificates.
