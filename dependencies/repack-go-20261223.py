"""Reproduce the two Go replacements in the standalone policy candidate."""
import argparse
import copy
import gzip
import hashlib
import io
import tarfile
from pathlib import Path


BASELINE = "412fd80c36f6547017fee6e63f0197150a30425c162f75bd1c0228c993e6e288"
BINARIES = {
    "x-ui/x-ui": "c086de1251ac1adc42468a8cb479014183b27f526e7c0da9dd2c455ff1c35b3b",
    "x-ui/bin/xray-linux-amd64": "876922059bdc6fe72e29319607dcc00a9cfd0644ac1b1c5b00b96a562efaa516",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("bindir", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with args.baseline.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != BASELINE:
            parser.error("Unexpected v0.3.2 runtime")
    replacements = {}
    for name, digest in BINARIES.items():
        data = (args.bindir / Path(name).name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            parser.error("Unexpected executable " + name)
        replacements[name] = data
    with tarfile.open(args.baseline) as src, args.output.open("xb") as file:
        with gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0, compresslevel=9) as zipped:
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
        raise ValueError("Missing baseline executables")
    with args.output.open("rb") as stream:
        print(hashlib.file_digest(stream, "sha256").hexdigest(), args.output)


if __name__ == "__main__":
    main()
