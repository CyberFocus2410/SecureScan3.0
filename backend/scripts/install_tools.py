#!/usr/bin/env python3
"""Install pinned standalone Linux scanner binaries after archive verification."""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import yaml


def validate_release_url(url, allowed_hosts):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc.lower() not in allowed_hosts
            or "\\" in url or any(ord(char) < 32 for char in url)):
        raise ValueError("Binary download requires a trusted HTTPS GitHub release host.")


class ReleaseRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_release_url(newurl, {"github.com", "release-assets.githubusercontent.com",
                                     "objects.githubusercontent.com"})
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def install_binary(name, spec, destination):
    """Verify the downloaded artifact before extracting or publishing an executable."""
    digest = spec.get("sha256", "")
    url = spec.get("release_url", "")
    if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        raise ValueError("Missing or invalid SHA-256 in tools.lock.")
    if spec.get("type") != "binary" or not isinstance(url, str):
        raise ValueError("Missing binary metadata in tools.lock.")
    validate_release_url(url, {"github.com"})
    if not re.fullmatch(r"[a-z0-9-]+", name):
        raise ValueError("Invalid executable name.")

    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination) as scratch:
        artifact = Path(scratch) / "download"
        binary = Path(scratch) / name
        checksum = hashlib.sha256()
        total = 0
        opener = urllib.request.build_opener(ReleaseRedirectHandler())
        with opener.open(url, timeout=45) as response, artifact.open("wb") as output:
            while chunk := response.read(1024 * 1024):
                total += len(chunk)
                if total > 512 * 1024 * 1024:
                    raise ValueError("Binary download exceeded the size limit.")
                checksum.update(chunk)
                output.write(chunk)
        if checksum.hexdigest() != digest.lower():
            raise ValueError("Downloaded artifact failed SHA-256 verification.")

        if urlsplit(url).path.endswith(".tar.gz"):
            with tarfile.open(artifact, "r:gz") as archive:
                members = [member for member in archive if member.isfile() and Path(member.name).name == name]
                if len(members) != 1 or not 0 < members[0].size <= 512 * 1024 * 1024:
                    raise ValueError("Archive did not contain exactly one bounded regular executable.")
                source = archive.extractfile(members[0])
                if source is None:
                    raise ValueError("Executable could not be read from verified archive.")
                with source, binary.open("wb") as output:
                    shutil.copyfileobj(source, output)
        else:
            artifact.rename(binary)
        receipt = Path(scratch) / "receipt"
        with binary.open("rb") as binary_stream:
            receipt.write_text(json.dumps({
                "artifact_sha256": checksum.hexdigest(),
                "executable_sha256": hashlib.file_digest(binary_stream, "sha256").hexdigest(),
            }), encoding="utf-8")
        binary.chmod(0o755)
        os.replace(binary, destination / name)
        os.replace(receipt, destination / f".{name}.verified.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path(__file__).resolve().parents[2] / "tools.lock")
    parser.add_argument("--destination", type=Path, default=Path(__file__).resolve().parents[1] / ".bin")
    parser.add_argument("tools", nargs="*", default=["gitleaks", "trufflehog"])
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        parser.exit(1, "Pinned standalone artifacts require Linux x86-64. Install platform packages separately.\n")

    try:
        tools = yaml.safe_load(args.lock.read_text(encoding="utf-8"))["tools"]
        for name in args.tools:
            install_binary(name, tools[name], args.destination)
            print(f"Installed {name} from a SHA-256-verified artifact.")
    except (OSError, KeyError, TypeError, ValueError, tarfile.TarError, yaml.YAMLError) as exc:
        parser.exit(1, f"Tool installation failed: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
