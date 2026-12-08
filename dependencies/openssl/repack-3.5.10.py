"""Reproduce the 0.3.1 TLS payload from the pinned 0.3.0 archive and two built libraries."""
import argparse
import copy
import gzip
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile

BASE_SHA256 = "cb2abb5a45b8eee5d30ad0d4e8de6003b088a943ae8f0c2d32af6fec799e787f"
LIBRARIES = ("libcrypto.so.3", "libssl.so.3")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("libdir", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with args.baseline.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != BASE_SHA256:
            parser.error("Unexpected baseline runtime")
    data = {n: (args.libdir / n).read_bytes() for n in LIBRARIES}
    digests = {n: hashlib.sha256(b).hexdigest() for n, b in data.items()}
    with tarfile.open(args.baseline) as src:
        replacements = {}
        for folder in ("x-ui/certbot", "x-ui/nginx-openssl"):
            for name in LIBRARIES:
                replacements[f"{folder}/{name}"] = data[name]
            manifest = f"{folder}/SHA256SUMS"
            with src.extractfile(manifest) as stream:
                lines = [line.split("  ", 1) for line in stream.read().decode().splitlines()]
            replacements[manifest] = "".join(f"{digests.get(name, old)}  {name}\n" for old, name in lines).encode()
        # Publish only a complete archive. A failed or concurrent run leaves the destination intact.
        with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".openssl-runtime-") as directory:
            staged = Path(directory) / "runtime.tar.gz"
            with staged.open("xb") as file, gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0) as zipped:
                with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.PAX_FORMAT) as dest:
                    for original in src:
                        member = copy.copy(original)
                        if member.name in replacements:
                            content = replacements.pop(member.name)
                            member.size = len(content)
                            dest.addfile(member, io.BytesIO(content))
                        elif member.isfile():
                            with src.extractfile(original) as stream:
                                dest.addfile(member, stream)
                        else:
                            dest.addfile(member)
            if replacements:
                raise ValueError("Missing files in the baseline")
            os.link(staged, args.output)


if __name__ == "__main__":
    main()
