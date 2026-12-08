# 3x-ui SiteKit 0.3.2

## English

The ingress and egress IPv4 menus display each address once. With multiple addresses, ingress defaults to the domain’s A record and egress defaults to ingress. A single-address VPS skips both menus. The approved dependency runtime is byte-for-byte identical to v0.3.1.

Use a clean Ubuntu 26.04 amd64 VPS. Connect over SSH as root and paste the complete block into that interactive session. It checks the SHA-256 of the wizard before running it.

<!-- sitekit-release-sha256: setup -->
```bash
(
  set -eu
  sitekit_download=$(mktemp -d)
  trap 'rm -rf -- "$sitekit_download"' EXIT
  curl -q --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 60 --retry 2 --retry-max-time 90 \
    --output "$sitekit_download/setup.sh" \
    'https://github.com/mountdevhands/3x-ui-sitekit/releases/download/v0.3.2/setup.sh'
  printf '%s  %s\n' \
    '374e92ae764521e01b8235a6f28783d9ea0b247754975b40d5dff7c32f3e3fd1' "$sitekit_download/setup.sh" |
    sha256sum --check --strict
  bash "$sitekit_download/setup.sh"
)
```
<!-- /sitekit-release-sha256 -->

## Русский

В меню входного и выходного IPv4 каждый адрес отображается один раз. При нескольких адресах мастер предлагает входной адрес из A-записи домена, а выходной по умолчанию совпадает с входным. Если публичный IPv4 один, мастер пропускает оба меню. Комплект зависимостей побайтно совпадает с v0.3.1.

Подключитесь по SSH под root к чистому VPS с Ubuntu 26.04 amd64. Вставьте в интерактивный сеанс весь блок целиком. Команда проверит SHA-256 мастера перед его запуском.

<!-- sitekit-release-sha256: setup -->
```bash
(
  set -eu
  sitekit_download=$(mktemp -d)
  trap 'rm -rf -- "$sitekit_download"' EXIT
  curl -q --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 60 --retry 2 --retry-max-time 90 \
    --output "$sitekit_download/setup.sh" \
    'https://github.com/mountdevhands/3x-ui-sitekit/releases/download/v0.3.2/setup.sh'
  printf '%s  %s\n' \
    '374e92ae764521e01b8235a6f28783d9ea0b247754975b40d5dff7c32f3e3fd1' "$sitekit_download/setup.sh" |
    sha256sum --check --strict
  bash "$sitekit_download/setup.sh"
)
```
<!-- /sitekit-release-sha256 -->

[English installation guide](https://github.com/mountdevhands/3x-ui-sitekit/blob/v0.3.2/docs/INSTALL.md) · [Инструкция на русском](https://github.com/mountdevhands/3x-ui-sitekit/blob/v0.3.2/docs/INSTALL.ru.md)
