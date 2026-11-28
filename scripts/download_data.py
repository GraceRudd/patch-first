"""Download NVD, CISA KEV and EPSS data into data/raw (gitignored).

Usage:  python scripts/download_data.py [--force]

Existing files are skipped unless --force is given. NVD files are verified
against the SHA-256 published in NVD's .meta files. Every file's hash and
download time are written to data/raw/manifest.json.
"""

import argparse
import gzip
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

from patchfirst import config, paths

CHUNK = 1 << 20


def get(session: requests.Session, url: str, stream: bool = False) -> requests.Response:
    """GET with retries and backoff; raises on final failure."""
    for attempt in range(1, config.HTTP_RETRIES + 1):
        try:
            resp = session.get(url, stream=stream, timeout=config.HTTP_TIMEOUT_SECONDS)
            resp.raise_for_status()
            return resp
        except requests.RequestException as exc:
            if attempt == config.HTTP_RETRIES:
                raise
            print(f"  retry {attempt}/{config.HTTP_RETRIES - 1} after error: {exc}")
            time.sleep(config.HTTP_BACKOFF_SECONDS * attempt)
    raise AssertionError("unreachable")


def download(session: requests.Session, url: str, dest: Path) -> str:
    """Stream url to dest atomically (via .part file); return SHA-256 of the bytes."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    digest = hashlib.sha256()
    with get(session, url, stream=True) as resp, tmp.open("wb") as fh:
        for chunk in resp.iter_content(CHUNK):
            fh.write(chunk)
            digest.update(chunk)
    tmp.replace(dest)
    return digest.hexdigest()


def sha256_file(path: Path, gunzip: bool = False) -> str:
    digest = hashlib.sha256()
    opener = gzip.open if gunzip else open
    with opener(path, "rb") as fh:
        while chunk := fh.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def nvd_expected_sha(session: requests.Session, year: int) -> str:
    """NVD .meta files list the SHA-256 of the *uncompressed* JSON."""
    meta = get(session, config.NVD_META_URL.format(year=year)).text
    for line in meta.splitlines():
        if line.startswith("sha256:"):
            return line.split(":", 1)[1].strip().lower()
    raise ValueError(f"no sha256 in NVD meta for {year}")


def fetch(session, manifest, key, url, dest, force, expected_uncompressed_sha=None):
    if dest.exists() and not force:
        print(f"skip  {key} (exists)")
        return
    print(f"get   {key}")
    sha = download(session, url, dest)
    if expected_uncompressed_sha is not None:
        actual = sha256_file(dest, gunzip=True)
        if actual != expected_uncompressed_sha:
            dest.unlink()
            raise ValueError(f"{key}: checksum mismatch (expected {expected_uncompressed_sha}, got {actual})")
        print("      checksum OK")
    manifest[key] = {
        "url": url,
        "file": dest.relative_to(paths.ROOT).as_posix(),
        "sha256": sha,
        "bytes": dest.stat().st_size,
        "downloaded_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    paths.MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--force", action="store_true", help="re-download existing files")
    args = parser.parse_args()

    paths.RAW.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(paths.MANIFEST.read_text(encoding="utf-8")) if paths.MANIFEST.exists() else {}

    with requests.Session() as session:
        session.headers["User-Agent"] = config.USER_AGENT

        fetch(session, manifest, "kev", config.KEV_URL, paths.KEV_FILE, args.force)

        for date in config.epss_snapshot_dates():
            fetch(session, manifest, f"epss-{date}", config.EPSS_URL.format(date=date),
                  paths.EPSS_DIR / f"epss_scores-{date}.csv.gz", args.force)

        fetch(session, manifest, "epss-current", config.EPSS_CURRENT_URL,
              paths.EPSS_DIR / "epss_scores-current.csv.gz", args.force)

        for year in config.NVD_YEARS:
            dest = paths.NVD_DIR / f"nvdcve-2.0-{year}.json.gz"
            if dest.exists() and not args.force:
                print(f"skip  nvd-{year} (exists)")
                continue
            fetch(session, manifest, f"nvd-{year}", config.NVD_FEED_URL.format(year=year), dest,
                  force=True, expected_uncompressed_sha=nvd_expected_sha(session, year))

    print(f"done. manifest: {paths.MANIFEST.relative_to(paths.ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
