"""Download the pinned Trivy release for this OS into tools/trivy (gitignored).

Usage:  python scripts/get_trivy.py

The archive's SHA-256 must match the hash pinned in config.py, or nothing is
extracted. Pinning the hash in the repo means a later tampered release can't
silently replace the version we vetted.
"""

import hashlib
import platform
import sys
import tarfile
import zipfile

import requests

from patchfirst import config, paths


def main() -> int:
    key = (platform.system(), platform.machine())
    if key not in config.TRIVY_ASSETS:
        print(f"No pinned Trivy build for {key}. Supported: {sorted(config.TRIVY_ASSETS)}")
        return 1
    asset, expected = config.TRIVY_ASSETS[key]
    url = config.TRIVY_RELEASE_URL.format(version=config.TRIVY_VERSION, asset=asset)

    dest_dir = paths.TOOLS / "trivy"
    dest_dir.mkdir(parents=True, exist_ok=True)
    archive = dest_dir / asset

    print(f"get   {url}")
    resp = requests.get(url, timeout=config.HTTP_TIMEOUT_SECONDS,
                        headers={"User-Agent": config.USER_AGENT})
    resp.raise_for_status()
    actual = hashlib.sha256(resp.content).hexdigest()
    if actual != expected:
        print(f"CHECKSUM MISMATCH: expected {expected}, got {actual}. Not extracting.")
        return 1
    archive.write_bytes(resp.content)
    print("      checksum OK")

    # Extract only the trivy binary, never arbitrary paths from the archive.
    binary = "trivy.exe" if key[0] == "Windows" else "trivy"
    if asset.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            (dest_dir / binary).write_bytes(zf.read(binary))
    else:
        with tarfile.open(archive) as tf:
            tf.extract(tf.getmember(binary), dest_dir, filter="data")
        (dest_dir / binary).chmod(0o755)
    archive.unlink()

    print(f"done. binary: {(dest_dir / binary).relative_to(paths.ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
