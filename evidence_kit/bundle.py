"""Pack evidence files into a signed bundle, and verify one.

A bundle is a zip file holding:
  manifest.json   what is in the bundle: file hashes, location, subject, time
  manifest.sig    Ed25519 signature over the exact bytes of manifest.json
  signer.pem      the signer's public key
  files/...       the evidence itself (photos, permit scans, delivery notes)

Anyone can check that nothing was changed after signing. Who signed it is a
separate question: compare the key fingerprint with one you got from the signer
some other way (in person, on their letterhead, on a public register).
"""

from __future__ import annotations

import base64
import hashlib
import json
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import FORMAT, __version__
from .geo import check_location
from .keys import fingerprint, load_public, public_pem

MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
SIGNER = "signer.pem"
FILES_DIR = "files"
RESERVED = {MANIFEST, SIGNATURE, SIGNER}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_name(name: str) -> str:
    """Reject names that could escape the bundle or clash once unpacked."""
    p = PurePosixPath(name)
    if not name or p.is_absolute() or ".." in p.parts or "\\" in name or ":" in name:
        raise ValueError(f"unsafe file name in bundle: {name!r}")
    return str(p)


def canonical(manifest: dict) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def pack(
    out_path: Path,
    files: list[Path],
    key: Ed25519PrivateKey,
    *,
    subject: dict | None = None,
    location: dict | None = None,
    declared_area_ha: float | None = None,
    signer_name: str | None = None,
    notes: str | None = None,
    created_at: datetime | None = None,
) -> dict:
    """Write a signed bundle to out_path and return its manifest."""
    if not files:
        raise ValueError("a bundle needs at least one evidence file")
    names: set[str] = set()
    entries = []
    contents: list[tuple[str, bytes]] = []
    for f in files:
        name = _safe_name(f"{FILES_DIR}/{f.name}")
        if name in names:
            raise ValueError(f"two files are both called {f.name!r}; rename one")
        names.add(name)
        data = f.read_bytes()
        entries.append({"path": name, "sha256": _sha256(data), "bytes": len(data)})
        contents.append((name, data))

    errors, _ = check_location(location, declared_area_ha) if location else ([], [])
    if errors:
        raise ValueError("; ".join(errors))

    pub = key.public_key()
    manifest = {
        "format": FORMAT,
        "tool": f"evidence-kit {__version__}",
        "created_at": (created_at or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        "signer": {"name": signer_name, "key_fingerprint": fingerprint(pub)},
        "subject": subject or {},
        "location": location,
        "declared_area_ha": declared_area_ha,
        "files": sorted(entries, key=lambda e: e["path"]),
        "notes": notes,
    }
    body = canonical(manifest)
    signature = key.sign(body)

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr(MANIFEST, body)
        z.writestr(SIGNATURE, base64.b64encode(signature))
        z.writestr(SIGNER, public_pem(pub))
        for name, data in contents:
            z.writestr(name, data)
    return manifest


@dataclass
class Report:
    ok: bool = True
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    manifest: dict | None = None
    fingerprint: str | None = None

    def fail(self, message: str) -> None:
        self.ok = False
        self.errors.append(message)


def verify(path: Path, expected_fingerprint: str | None = None) -> Report:
    """Check a bundle: signature, every file hash, nothing missing or added, location sanity."""
    report = Report()
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        report.fail(f"cannot open bundle: {exc}")
        return report

    with z:
        names = z.namelist()
        if len(names) != len(set(names)):
            report.fail("bundle contains duplicate entries")
            return report
        for name in names:
            try:
                _safe_name(name)
            except ValueError as exc:
                report.fail(str(exc))
                return report
        for required in (MANIFEST, SIGNATURE, SIGNER):
            if required not in names:
                report.fail(f"bundle is missing {required}")
        if not report.ok:
            return report

        body = z.read(MANIFEST)
        try:
            signature = base64.b64decode(z.read(SIGNATURE), validate=True)
            pub = load_public(z.read(SIGNER))
        except ValueError as exc:
            report.fail(f"signature or key is malformed: {exc}")
            return report

        report.fingerprint = fingerprint(pub)
        try:
            pub.verify(signature, body)
        except InvalidSignature:
            report.fail("signature does not match the manifest: the manifest was changed after signing")
            return report

        try:
            manifest = json.loads(body)
        except json.JSONDecodeError:
            report.fail("manifest is not valid JSON")
            return report
        report.manifest = manifest

        if manifest.get("format") != FORMAT:
            report.fail(f"unknown bundle format {manifest.get('format')!r}")
            return report
        if manifest.get("signer", {}).get("key_fingerprint") != report.fingerprint:
            report.fail("manifest names a different key from the one that signed it")

        listed = {e["path"]: e for e in manifest.get("files", [])}
        present = {n for n in names if n not in RESERVED and not n.endswith("/")}
        for missing in sorted(set(listed) - present):
            report.fail(f"file listed in manifest is missing: {missing}")
        for extra in sorted(present - set(listed)):
            report.fail(f"file in bundle is not in the manifest (added after signing?): {extra}")
        for name in sorted(set(listed) & present):
            data = z.read(name)
            entry = listed[name]
            if _sha256(data) != entry.get("sha256") or len(data) != entry.get("bytes"):
                report.fail(f"file was changed after signing: {name}")

        loc_errors, loc_warnings = check_location(
            manifest.get("location"), manifest.get("declared_area_ha")
        )
        for e in loc_errors:
            report.fail(e)
        report.warnings += loc_warnings

    if expected_fingerprint is not None:
        if expected_fingerprint.replace(":", "").lower() != report.fingerprint.replace(":", ""):
            report.fail(
                f"signed by key {report.fingerprint}, not the expected {expected_fingerprint}"
            )
    else:
        report.warnings.append(
            "signer not confirmed: compare the key fingerprint with one you got from the signer directly"
        )
    return report
