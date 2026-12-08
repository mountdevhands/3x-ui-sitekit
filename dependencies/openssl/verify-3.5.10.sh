#!/bin/sh
# Usage: verify-3.5.10.sh /path/to/openssl-3.5.10.tar.gz /path/to/OpenSSL-pubkeys.asc
set -eu
test "$#" -eq 2
archive=$1
keys=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
canonical=B146647E45A7B33947AB226B2A2C87D161692D40
prior=BA5473A2B0587B07FB27CF2D216094DFD0CB81EF
keydir=$(mktemp -d)
trap 'rm -rf -- "$keydir"' EXIT
export GNUPGHOME=$keydir
gpg --batch --import "$keys" >/dev/null
gpg --batch --with-colons --check-sigs "$canonical" > "$keydir/certifications"
awk -F: -v id="$prior" '$1=="sig" && $2=="!" && $13==id {ok=1} END{exit !ok}' "$keydir/certifications"
gpg --batch --status-fd 1 --verify "$here/openssl-3.5.10.tar.gz.asc" "$archive" > "$keydir/signature"
awk -v signer="$canonical" -v subkey=C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2 '$2=="VALIDSIG" && $3==subkey && $NF==signer {ok=1;print} END{exit !ok}' "$keydir/signature"
expected=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
test "$(awk '{print $1}' "$here/openssl-3.5.10.tar.gz.sha256")" = "$expected"
printf '%s  %s\n' "$expected" "$archive" | sha256sum --strict -c -
