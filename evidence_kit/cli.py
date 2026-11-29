"""Command line: evidence-kit keygen | pack | verify | inspect."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import zipfile
from pathlib import Path

from . import __version__
from .bundle import MANIFEST, pack, verify
from .keys import fingerprint, generate, load_private, public_pem, save_private


def _passphrase(confirm: bool = False) -> str | None:
    pw = getpass.getpass("Passphrase (leave empty for none): ")
    if confirm and pw and getpass.getpass("Again: ") != pw:
        sys.exit("Passphrases do not match.")
    return pw or None


def cmd_keygen(args) -> int:
    out = Path(args.out)
    if out.exists():
        sys.exit(f"{out} already exists; refusing to overwrite a key.")
    key = generate()
    save_private(key, out, None if args.no_passphrase else _passphrase(confirm=True))
    pub_path = out.with_suffix(".pub.pem")
    pub_path.write_bytes(public_pem(key.public_key()))
    print(f"Private key: {out}  (keep this safe, never share it)")
    print(f"Public key:  {pub_path}")
    print(f"Fingerprint: {fingerprint(key.public_key())}")
    return 0


def cmd_pack(args) -> int:
    key = load_private(Path(args.key), None if args.no_passphrase else _passphrase())
    location = json.loads(Path(args.location).read_text()) if args.location else None
    if location and location.get("type") == "Feature":
        location = location.get("geometry")
    subject = {k: v for k, v in {"kind": args.kind, "reference": args.reference}.items() if v}
    manifest = pack(
        Path(args.out),
        [Path(f) for f in args.files],
        key,
        subject=subject,
        location=location,
        declared_area_ha=args.area_ha,
        signer_name=args.signer,
        notes=args.notes,
    )
    print(f"Wrote {args.out}: {len(manifest['files'])} file(s), signed by {manifest['signer']['key_fingerprint']}")
    return 0


def cmd_verify(args) -> int:
    report = verify(Path(args.bundle), args.expect)
    if args.json:
        print(json.dumps({"ok": report.ok, "errors": report.errors, "warnings": report.warnings,
                          "fingerprint": report.fingerprint}, indent=2))
    else:
        print("OK: nothing was changed after signing." if report.ok else "FAILED")
        if report.fingerprint:
            print(f"Signed by key {report.fingerprint}")
        for e in report.errors:
            print(f"  error:   {e}")
        for w in report.warnings:
            print(f"  warning: {w}")
    return 0 if report.ok else 1


def cmd_inspect(args) -> int:
    with zipfile.ZipFile(args.bundle) as z:
        print(json.dumps(json.loads(z.read(MANIFEST)), indent=2, ensure_ascii=False))
    print("(Not verified. Run 'evidence-kit verify' before trusting any of this.)", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="evidence-kit", description="Signed, checkable evidence bundles.")
    p.add_argument("--version", action="version", version=f"evidence-kit {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    k = sub.add_parser("keygen", help="create a signing key")
    k.add_argument("--out", default="signer.key.pem")
    k.add_argument("--no-passphrase", action="store_true")
    k.set_defaults(func=cmd_keygen)

    pk = sub.add_parser("pack", help="sign evidence files into a bundle")
    pk.add_argument("files", nargs="+")
    pk.add_argument("--out", required=True)
    pk.add_argument("--key", required=True)
    pk.add_argument("--no-passphrase", action="store_true")
    pk.add_argument("--location", help="GeoJSON file with a Point or Polygon (WGS84)")
    pk.add_argument("--area-ha", type=float, help="declared plot area in hectares")
    pk.add_argument("--kind", help="what this is about, e.g. shipment, vehicle, permit")
    pk.add_argument("--reference", help="lot number, permit number, registration")
    pk.add_argument("--signer", help="name to show as the signer")
    pk.add_argument("--notes")
    pk.set_defaults(func=cmd_pack)

    v = sub.add_parser("verify", help="check a bundle")
    v.add_argument("bundle")
    v.add_argument("--expect", help="fingerprint you expect the signer to have")
    v.add_argument("--json", action="store_true")
    v.set_defaults(func=cmd_verify)

    i = sub.add_parser("inspect", help="show a bundle's manifest (without checking it)")
    i.add_argument("bundle")
    i.set_defaults(func=cmd_inspect)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
