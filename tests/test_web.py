"""The browser verifier (web/verify.js) must agree with the Python one on every case."""

import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from evidence_kit.bundle import MANIFEST, pack, verify
from evidence_kit.keys import fingerprint, generate

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")
HERE = Path(__file__).parent

POLY = {"type": "Polygon", "coordinates": [[[10.0, 50.0], [10.0027947, 50.0], [10.0027947, 49.9982],
                                            [10.0, 49.9982], [10.0, 50.0]]]}


def rewrite(src, dst, change):
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = change(item.filename, zin.read(item.filename))
            if data is not None:
                zout.writestr(item.filename, data)
    return dst


@pytest.fixture
def cases(tmp_path):
    key = generate()
    files = []
    for name, data in [("photo.jpg", b"\xff\xd8 jpeg"), ("permit.pdf", b"%PDF permit")]:
        f = tmp_path / name
        f.write_bytes(data)
        files.append(f)
    good = tmp_path / "good.zip"
    pack(good, files, key, subject={"kind": "shipment", "reference": "REF-1"},
         location=POLY, declared_area_ha=4.0, signer_name="Tester")

    point = tmp_path / "point_big_plot.zip"
    pack(point, files, key, location={"type": "Point", "coordinates": [10.0, 50.0]}, declared_area_ha=12)

    def edit_manifest(n, d):
        if n == MANIFEST:
            m = json.loads(d)
            m["subject"]["reference"] = "REF-2"
            return json.dumps(m).encode()
        return d

    c = {
        "good": good,
        "point_big_plot": point,
        "changed_photo": rewrite(good, tmp_path / "c1.zip", lambda n, d: b"x" if n == "files/photo.jpg" else d),
        "changed_manifest": rewrite(good, tmp_path / "c2.zip", edit_manifest),
        "removed_file": rewrite(good, tmp_path / "c3.zip", lambda n, d: None if n == "files/permit.pdf" else d),
        "no_signature": rewrite(good, tmp_path / "c4.zip", lambda n, d: None if n == "manifest.sig" else d),
    }
    added = tmp_path / "c5.zip"
    shutil.copy(good, added)
    with zipfile.ZipFile(added, "a") as z:
        z.writestr("files/extra.jpg", b"late")
    c["added_file"] = added
    unsafe = tmp_path / "c6.zip"
    shutil.copy(good, unsafe)
    with zipfile.ZipFile(unsafe, "a") as z:
        z.writestr("../evil.sh", b"x")
    c["unsafe_name"] = unsafe
    junk = tmp_path / "c7.zip"
    junk.write_bytes(b"not a zip")
    c["not_zip"] = junk
    return key, c


def run_js(expected, paths):
    out = subprocess.run([NODE, str(HERE / "web_check.mjs"), expected or "-", *map(str, paths)],
                         capture_output=True, text=True, check=True, cwd=HERE)
    return json.loads(out.stdout)


@pytest.mark.parametrize("with_expected", [False, True])
def test_js_matches_python(cases, with_expected):
    key, c = cases
    fp = fingerprint(key.public_key()) if with_expected else None
    js = run_js(fp, c.values())
    for name, path in c.items():
        py = verify(path, fp)
        got = js[str(path)]
        assert got["ok"] == py.ok, (name, got, py.errors)
        if py.errors:
            # Python's first error text should appear in the JS output (wording kept in step).
            first = py.errors[0].split(":")[0]
            assert any(e.startswith(first) for e in got["errors"]), (name, got["errors"], py.errors)
        assert got["fingerprint"] == py.fingerprint, name
        assert sorted(got["warnings"]) == sorted(py.warnings), (name, got["warnings"], py.warnings)


def test_js_rejects_wrong_signer(cases):
    _, c = cases
    js = run_js(fingerprint(generate().public_key()), [c["good"]])
    assert js[str(c["good"])]["ok"] is False
