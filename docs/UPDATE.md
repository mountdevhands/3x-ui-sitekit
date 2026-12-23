# Updates

English · [Русский](UPDATE.ru.md)

## Upgrade standalone v0.3.2 to 0.4.0

Use a managed Ubuntu 26.04 amd64 installation with CPython 3.14, managed
OpenSSL and Certbot, original binaries and `ready/complete` state.
The directory `/var/lib/https-node` must support rename. Both commands
reject mounts on or under this directory, including bind mounts.
Schedule downtime for panel and Xray connections. Take a separate
[backup](BACKUP.md) first. Use `install` only on a [clean host](RELEASE-NOTES-0.4.0.md).

### 1. Verify the inputs

Open Bash in the directory containing both local 0.4.0 files. Compare
against a trusted copy of this guide. Stop on any mismatch. Substitute
the exact installed domain in the same shell session.

<!-- sitekit-release-sha256: installer -->
```bash
tool=./3x-ui-sitekit-0.4.0.py
archive=./3x-ui-sitekit-0.4.0-linux-amd64.tar.gz
printf '%s  %s\n' '7ab1e198012b14e578ee1bcb9af4334211587c594b6a90b01514b3e366017145' "$tool" | sha256sum --strict -c -
```
<!-- /sitekit-release-sha256 -->

```bash
printf '%s  %s\n' '798224d7b717e9638e6dc4d378cd4d7cc120183537c8fc92c6ef805ccd13310c' "$archive" | sha256sum --strict -c -
```

```bash
domain=node.example.test
sudo python3 -B "$tool" status
sudo python3 -B "$tool" security-check
```

SiteKit v0.3.2 shipped the 0.3.1 runtime. The old policy expired at
00:00 UTC on 23 December 2026. Use the new standalone for all commands.
The 0.4.0 policy expires at 00:00 UTC on 20 January 2027.

### 2. Only if nginx needs updating

For `1.28.3-2ubuntu1.14`, update nginx first. Ubuntu 26.04 requires
exactly `1.28.3-2ubuntu1.16`, including `nginx-common` and any installed
`libnginx-mod-stream`. Use signed Ubuntu sources. Skip this step if
already verified. Review the saved plan and dpkg separately on APT failure.

```bash
sudo python3 -B "$tool" update-nginx --confirm-domain "$domain"
sudo python3 -B "$tool" status
sudo python3 -B "$tool" security-check
```

Once nginx passes, expect exit 2 **only** for `bundle_go_stdlib`
(Go 1.27.4) before migration. Stop on any other blocker, UNKNOWN or STALE.

### 3. Migrate

```bash
sudo python3 -B "$tool" update-runtime --confirm-domain "$domain" --release-archive "$archive"
sudo python3 -B "$tool" status
sudo python3 -B "$tool" security-check
```

Keep the `runtime-…` identifier printed after `Runtime checkpoint`.
The command stops the panel, copies data including SQLite and its
journals to `/root/https-node-checkpoints/<ID>` and runs `x-ui migrate`
as the service account. Outbound settings are rewritten once.
Check `status`, a zero `security-check` exit, HTTPS, panel access and
a test client connection. Repeating the command verifies the installed
runtime. The new runtime record is separate from the original node state.
Check that the original access file, panel access mode, allowlist, ingress
and egress settings, website and certificate are unchanged. Keep access
files private. Do not refresh credentials as part of this check.

### 4. Roll back if needed

Manual `rollback-runtime` requires a current policy, verified nginx,
OpenSSL and Certbot, and an inactive renewal job. At 00:00 UTC on 20 January
2027 this standalone also blocks manual rollback. Preserve the checkpoint
and resolve any failed checks. After expiry you will need a reviewed tool
compatible with the checkpoint or a [separate backup](BACKUP.md).

A failed migration attempts automatic recovery. For interrupted recovery
or an explicit rollback, enter the ID from that operation. This replaces
the active database and both executables. Changes to credentials, traffic
counters and other writes since the snapshot are excluded from the restored
DB. Protect the displaced files in `/var/lib/.sitekit-restore-*/displaced`
as private backup data. Checkpoints and displaced files remain after `uninstall`.

```bash
read -r -p 'Runtime checkpoint: ' checkpoint
sudo python3 -B "$tool" rollback-runtime --confirm-domain "$domain" --checkpoint "$checkpoint"
sudo python3 -B "$tool" status
sudo python3 -B "$tool" security-check
```

Check HTTPS and a client connection. Expect the 0.3.1 runtime and exit 2
for Go 1.27.4 again. Rollback leaves nginx packages, certificates and site
configuration in place. Never run old binaries against the migrated database.

## Refresh the access file with a QR code

This option is included in **0.4.0**. Obtain the
[verified maintenance installer](PANEL-ACCESS.md#get-a-maintenance-installer),
or run `python3 -B build.py` from the matching source root. The 0.4.0
standalone SHA-256 is:

<!-- sitekit-release-sha256: installer -->
```text
7ab1e198012b14e578ee1bcb9af4334211587c594b6a90b01514b3e366017145
```
<!-- /sitekit-release-sha256 -->

Verify the file against that digest before using it as `/root/https-node.py`.
Then run:

```bash
sudo python3 /root/https-node.py credentials --refresh-file
```

Use the file's actual path if different. This regenerates only
`/root/https-node-access.txt` from saved state, adding its plain UTF-8 VLESS
QR code. It does not reinstall anything, reload a service, or change the
panel URL, username, password, UUID, database, site or certificate. It
prints only the saved path. A QR generation failure leaves the previous
access file unchanged. Use `credentials --qr` for a read-only display.

New 0.4.0 installations use private OpenSSL 3.5.10 LTS for nginx and Certbot.
Refreshing credentials on an existing node keeps its installed libraries.
The [security policy](../SECURITY.md) records the scope and expiry of the package checks.
