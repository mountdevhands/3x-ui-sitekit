"""Generate the CycloneDX 1.6 inventory from a SiteKit Linux runtime archive."""
import argparse
import hashlib
import io
import json
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path


def component(kind, name, reference, digest, version=None):
    item = {"type": kind, "name": name, "bom-ref": reference,
            "hashes": [{"alg": "SHA-256", "content": digest}]}
    if version:
        item["version"] = version
    return item


def build_info(name, local):
    dependencies = Path(__file__).resolve().parents[1]
    inventories = {"3x-ui": ["verified/panel-buildinfo.txt", "panel/package-lock.json"],
                   "Xray": ["verified/xray-buildinfo.txt"],
                   "cryptography": ["cryptography/Cargo.lock"]}
    result = {}
    references = []
    for relative in inventories.get(name, []):
        data = (dependencies / relative).read_bytes()
        references.append({"type": "build-meta",
                           "url": ("urn:sha256:" + hashlib.sha256(data).hexdigest() if local else
                                   "https://raw.githubusercontent.com/mountdevhands/3x-ui-sitekit/v0.3.1/dependencies/" + relative),
                           "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}]})
        if relative.endswith("buildinfo.txt"):
            modules = []
            for line in data.decode().splitlines():
                fields = line.split()
                if fields[:1] == ["dep"]:
                    _, module, version, checksum = fields
                    modules.append({"type": "library", "name": module, "version": version,
                                    "properties": [{"name": "sitekit:go:moduleSum", "value": checksum}]})
            result["components"] = modules
    if references:
        result["externalReferences"] = references
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--policy-candidate", action="store_true", help="Identify the local 20261223 Go build")
    args = parser.parse_args()
    version = "0.4.0" if args.policy_candidate else "0.3.1"
    with args.runtime.open("rb") as stream:
        root = component("application", "3x-ui SiteKit runtime", "sitekit:runtime",
                         hashlib.file_digest(stream, "sha256").hexdigest(), version)
    binaries = {"x-ui/x-ui": ("3x-ui", "3.13.0" if args.policy_candidate else "3.11.0"), "x-ui/bin/xray-linux-amd64": ("Xray", "26.12.22" if args.policy_candidate else "26.10.21")}
    components = []
    with tarfile.open(args.runtime) as archive:
        for member in sorted(archive.getmembers(), key=lambda entry: entry.name):
            if not member.isfile():
                continue
            with archive.extractfile(member) as stream:
                raw = stream.read()
            kind, name, version = "file", member.name, None
            if name.endswith(".whl"):
                with zipfile.ZipFile(io.BytesIO(raw)) as wheel:
                    metadata, = [path for path in wheel.namelist() if path.endswith(".dist-info/METADATA")]
                    info = BytesParser().parsebytes(wheel.read(metadata))
                kind, name, version = "library", info["Name"], info["Version"]
            elif name in binaries:
                name, version = binaries[name]
                kind = "application"
            elif name.endswith(("/libcrypto.so.3", "/libssl.so.3")):
                kind, name, version = "library", "OpenSSL " + Path(name).name, "3.5.10"
            item = component(kind, name, member.name, hashlib.sha256(raw).hexdigest(), version)
            item.update(build_info(name, args.policy_candidate))
            components.append(item)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": root}, "components": components,
           "dependencies": [{"ref": root["bom-ref"], "dependsOn": [c["bom-ref"] for c in components]}]}
    args.output.write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
