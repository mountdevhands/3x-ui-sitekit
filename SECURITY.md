# Security checks

English · [Русский](SECURITY.ru.md)

## Scope

`security-check` reads selected package information and node state. It does
not update APT, install software or stop services. Its result applies to
the rules in `src/security_policy.py`, full distribution package versions
and the exact pinned runtime SHA-256.

Policy `https-node-curated-2026-12-21` runs from 21 December 2026 until
**2027-01-20 00:00 UTC**. At that instant it becomes STALE. New `install`,
`update-nginx`, `update-runtime` and manual `rollback-runtime` operations
are blocked. Running services continue. A clock
before the review date yields UNKNOWN.

[USN-9796-1](https://ubuntu.com/security/notices/USN-9796-1) of 14 December
and the signed Canonical indexes confirm these versions.

| Ubuntu | Exact nginx source and binary version |
| --- | --- |
| 26.04 LTS (resolute) | `1.28.3-2ubuntu1.16` |
| 24.04 LTS (noble) | `1.24.0-2ubuntu7.23` |

New installs require Ubuntu 26.04 amd64. APT installs `nginx` and its
exact-version dependency `nginx-common`. Maintenance also checks the other
installed binaries from source `nginx`, including `libnginx-mod-stream`
when present. Older revisions in the branch are blocked. Future revisions,
foreign branches and unconfirmed rebuilds yield UNKNOWN.
[Debian](https://security-tracker.debian.org/tracker/source-package/nginx)
still lists open issues in `1.22.1-9+deb12u12` and `1.26.3-3+deb13u12`.
This policy has no confirmed fixed version for Debian 12 or 13.

Canonical still lists [CVE-2026-141135](https://ubuntu.com/security/CVE-2026-141135)
for 26.04. The managed template uses TCP without QUIC, OCSP stapling or
client certificate OCSP validation. This policy does not mark that CVE fixed.
On this release `security-check` and `update-nginx` compare the on-disk
configuration with the template. A mismatch requires review and leaves
the file intact. PASS requires both packages and a running master using
the installed nginx executable. Use `update-nginx` to replace an old master.

RC2, RC4 and the 0.3.1 runtime also shipped with v0.3.2 contain Go 1.27.4.
The [December Go fixes](https://go.dev/doc/devel/release#go1.27.minor)
include [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038).
These archives are BLOCKED. On such nodes `update-nginx` remains available,
but the overall `security-check` still exits 2 after nginx maintenance.
[USN-9809-1](https://ubuntu.com/security/notices/USN-9809-1) changes the
system Certbot curve default. It does not confirm the webroot fix in
`4.0.0-4ubuntu0.1`. The Certbot backport allowlist stays empty.

`security-check` exit codes:

| Code | Meaning |
| --- | --- |
| `0` | The checked data satisfies this policy |
| `2` | BLOCKED, UNKNOWN or STALE |
| `1` | An execution error |

PASS does not mean that the entire OS or every execution path has been
checked for every known CVE.

The signed resolute-security indexes were checked again on 23 December.
Policy expiry is unchanged. For fresh installs use
`3x-ui-sitekit-0.4.0-linux-amd64.tar.gz` with SHA-256
`798224d7b717e9638e6dc4d378cd4d7cc120183537c8fc92c6ef805ccd13310c`. Two Go 1.27.5 executables were built from
3x-ui v3.13.0 and Xray v26.12.22. The vendor amd64 archive is blocked.
Its Xray contains Pion DTLS v3.1.5 in the affected range of
[GO-2026-7069](https://pkg.go.dev/vuln/GO-2026-7069). Both binaries in
the [reviewed build](dependencies/REBUILD.txt) use v3.1.16. Replacing
the standalone or using `update-nginx` leaves the installed runtime unchanged.

Use [`update-runtime`](docs/UPDATE.md) to migrate v0.3.2. Both executable digests are checked. An unfinished migration blocks a passing result. Rolling back restores the Go 1.27.4 finding.

## OpenSSL used by nginx and Certbot

For new 0.3.1, 0.3.2 and 0.4.0 installations, nginx and Certbot each use the final OpenSSL
3.5.10 LTS libraries from the signed upstream archive. The archive verification
recipe, signer fingerprint and source checksum are in [REBUILD.txt](dependencies/REBUILD.txt).
Certbot/ACME 5.10.0, cryptography 50.0.2 and pyOpenSSL 26.4.0 use the existing
pinned wheels. Previously installed runtimes are audited against their own manifest.

RC4 includes the eight CVE fixes from the OpenSSL advisories of 10 and
17 November 2026 at pinned commit `20d13b0` on the `openssl-3.5` branch.
Exact fix commits and source hashes are recorded in `dependencies/`.
In November 2026 the Ubuntu 26.04 system packages `openssl` and `libssl3t64`
were reviewed at `3.5.5-1ubuntu3.7`. The 20 December resolute-security
amd64 index lists `3.5.5-1ubuntu3.8`. These versions are separate from
the private libraries below.

Managed nginx loads its own two libraries from
`/opt/https-node/nginx-openssl/lib`. The installer verifies a separate
manifest before writing state. The launcher verifies both libraries before
invoking nginx, and `security-check` compares the path, device, inode and
SHA-256 of the objects mapped into the master process. Certbot and its
Python modules use their own library copy in a separate directory.
Ubuntu continues to maintain the OpenSSL packages used by the rest of
the operating system.

## Updates

Dependency changes receive a new version with pinned sources, lockfiles,
manifests, build information and focused checks of affected behavior.
Do not replace the approved archive hash with an arbitrary value to bypass
installation checks. A hash downloaded from the same unverified source
does not independently establish authorship.

`update-nginx` updates only the approved nginx package set. APT does not
provide atomic rollback; retained diagnostics help investigate failures.
3x-ui, Xray and Certbot fixes are released separately.

## Private data and reports

Do not publish `state.json`, `https-node-access.txt`, the panel database,
private keys, ACME accounts, real VLESS links or diagnostic checkpoints.
A saved QR code contains the same connection secret as its VLESS link.
Use documentation domains, example IPs and synthetic credentials when
reproducing an issue.

Keep secrets out of public issues. Reports should include the version,
a sanitized reproduction, the observed result and the relevant log excerpts.
If a private reporting channel is needed, confirm its availability before
sending sensitive details.

## Primary references

- [nginx security advisories](https://nginx.org/en/security_advisories.html)
- [Ubuntu nginx notice](https://ubuntu.com/security/notices/USN-9796-1)
- [Ubuntu OpenSSL notice](https://ubuntu.com/security/notices/USN-9466-1)
- [Certbot advisory](https://github.com/certbot/certbot/security/advisories/GHSA-9qv6-9g6h-3x7x)
- [OpenSSL advisory, 10 November](https://openssl-library.org/news/secadv/20261110.txt)
- [OpenSSL advisory, 17 November](https://openssl-library.org/news/secadv/20261117.txt)
- [Pinned OpenSSL commit](https://github.com/openssl/openssl/commit/20d13b0afd31c8ce269dd16465fb2d9c7fb07db7)
- [nginx access module](https://nginx.org/en/docs/http/ngx_http_access_module.html)
- Exact dependency sources and hashes: [dependencies/REBUILD.txt](dependencies/REBUILD.txt).
