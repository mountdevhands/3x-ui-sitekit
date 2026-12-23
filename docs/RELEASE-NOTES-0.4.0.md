# 3x-ui SiteKit 0.4.0 · Ubuntu 26.04 amd64

## Русский

Для установки и обновления возьмите standalone и runtime из выпуска
`v0.4.0`. В архиве `3x-ui-sitekit-0.4.0-source.zip` откройте
`3x-ui-sitekit-0.4.0/docs/UPDATE.ru.md` для обновления v0.3.2 и отката
или `3x-ui-sitekit-0.4.0/docs/INSTALL.ru.md` для чистой установки.
Смена формата outbound требует снимка БД и старого runtime.
Политика действует до 20 января 2027, 00:00 UTC, в том числе для ручного отката.

Для чистой установки нужны CPython 3.14, systemd, штатные
репозитории, свободные TCP 80/443 и одна A-запись входного IP без AAAA.
В Bash проверьте обе суммы по доверенной копии. При несовпадении остановитесь.
Замените домен, адреса и почту. Для одного адреса опустите `--egress-ip "$egress"`
в обеих командах. `--agree-tos` означает согласие с условиями ACME.
Если единственное замечание `check` касается `resolute-backports`, можно
добавить к `install` параметр `--disable-apt-backports`. Он сохраняет копию
источников и отключает только этот раздел. При других ошибках остановитесь.

### Что проверено 23 декабря 2026 года

- На выделенном VPS проверены чистая установка, публичный сертификат,
  HTTPS, локальное чтение QR и режим панели только для SSH. На том же узле
  после штатного удаления тестового экземпляра выполнена чистая установка
  с двумя публичными IPv4 и `--reuse-stock-nginx`. До и после перезагрузки
  внешний приёмник видел выбранный второй IP для TCP и UDP через VLESS/XHTTP.
  Тестовое продление Certbot с запуском deploy hook прошло успешно.
- На изолированном стенде проверены обновление v0.3.2, повторный запуск,
  автоматическое восстановление и ручной откат. Доступы, HTTPS и настройки
  маршрутизации сохранились. Активная база после отката содержит данные
  на момент снимка. Более поздние записи остаются отдельно. После возврата
  Go 1.27.4 проверка снова выдаёт код 2.

## English

Use the standalone and runtime from release `v0.4.0` for both installation
and upgrade. In `3x-ui-sitekit-0.4.0-source.zip`, open
`3x-ui-sitekit-0.4.0/docs/UPDATE.md` for v0.3.2 upgrades and rollback
or `3x-ui-sitekit-0.4.0/docs/INSTALL.md` for a clean installation.
The outbound format change requires the original DB and runtime snapshot.
The policy expires on 20 January 2027 at 00:00 UTC, including for manual rollback.

For a clean installation use CPython 3.14, systemd, official
repositories, free TCP 80/443 and one A record for the ingress IP with no AAAA.
In Bash, verify both files against a trusted copy. Stop on any mismatch.
Replace the domain, IPs and email. With one IP, omit `--egress-ip "$egress"`
in both commands. Use `--agree-tos` only if you accept the ACME terms.
If `check` reports only `resolute-backports`, you can add
`--disable-apt-backports` to `install`. It backs up the source files and
disables only that pocket. Stop on any other error.

### Verified on 23 December 2026

- A dedicated VPS passed a fresh install, public certificate issuance,
  HTTPS, local QR decoding and SSH-only panel checks. After removing the
  test instance with the CLI, a fresh install used two public IPv4 addresses
  and `--reuse-stock-nginx`. A separate receiver saw the chosen second IPv4
  for both TCP and UDP over VLESS/XHTTP before and after reboot.
  Certbot simulated renewal with the deploy hook succeeded.
- An isolated lab covered the v0.3.2 upgrade, a repeat run, automatic recovery
  and manual rollback. Access settings, HTTPS and routing were preserved.
  Rollback restores the database as of the snapshot. Later writes remain
  separate. Restoring Go 1.27.4 brings back security-check exit code 2.

## SHA-256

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

## Чистая установка · Clean installation

```bash
domain=node.example.test
ingress=93.184.216.34
egress=93.184.216.35
sudo python3 -B "$tool" check --domain "$domain" --bind-ip "$ingress" --egress-ip "$egress"
sudo python3 -B "$tool" install --domain "$domain" --bind-ip "$ingress" --egress-ip "$egress" \
  --release-archive "$archive" --email admin@example.test --agree-tos
sudo python3 -B "$tool" status
sudo python3 -B "$tool" security-check
```

## Inputs

- [3x-ui v3.13.0](https://github.com/MHSanaei/3x-ui/releases/tag/v3.13.0) · `522ad1e4b1da642e3acb3c22af0e920b585ca5ce`
- [Xray v26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) · `cb0b20ee851d7fd68a903756b0c6ae3cd6486349`
- Go 1.27.5 · Pion DTLS v3.1.16 · nginx 1.28.3-2ubuntu1.16 (Ubuntu 26.04)
