# Updates

English · [Русский](UPDATE.ru.md)

On a running node, check `status`, save a [backup](BACKUP.md), and obtain
the matching standalone with a trusted SHA-256. If the bootstrap's temporary
installer is gone, follow [Get a maintenance installer](PANEL-ACCESS.md#get-a-maintenance-installer)
to download, verify and save the 0.3.1 standalone before running maintenance
commands. It includes the QR refresh option below.

```bash
sudo python3 https-node.py security-check
sudo python3 https-node.py update-nginx --confirm-domain node.example.com
sudo python3 https-node.py status
```

`update-nginx` checks candidates from signed Ubuntu pockets and builds a
plan containing only binaries from the `nginx` source package. It then
checks the running process and TLS. If the executable already satisfies
the policy, it may finish without restarting. The private checkpoint
contains the package plan and diagnostic information. On failure, inspect
that checkpoint and dpkg state first; an APT transaction may need separate
recovery.

The panel, Xray, Certbot and pinned OpenSSL are updated by a separate
candidate with a verified migration procedure. `install` is for a clean
host. Use [`panel-access`](PANEL-ACCESS.md) to change panel access on an
existing node.

## Refresh the access file with a QR code

This option is included in **0.3.1**. Obtain the
[verified maintenance installer](PANEL-ACCESS.md#get-a-maintenance-installer),
or run `python3 -B build.py` from the matching source root. The 0.3.1
standalone SHA-256 is:

<!-- sitekit-release-sha256: installer -->
```text
ab566a59c273200f8fef23bf57807b703dd931077afa2cdf95a7ab7d62bb2ff1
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

New 0.3.1 installations use private OpenSSL 3.5.10 LTS for nginx and Certbot.
Refreshing credentials on an existing node keeps its installed libraries.
The [security policy](../SECURITY.md) records the scope and expiry of the package checks.
