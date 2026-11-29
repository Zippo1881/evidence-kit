import json
import zipfile
from datetime import datetime, timezone

import pytest

from evidence_kit.bundle import MANIFEST, pack, verify
from evidence_kit.geo import check_location, polygon_area_ha
from evidence_kit.keys import fingerprint, generate

# A square of roughly 200 m x 200 m (about 4 ha).
SQUARE = {
    "type": "Polygon",
    "coordinates": [[
        [10.0000000, 50.0000],
        [10.0027947, 50.0000],
        [10.0027947, 49.9982],
        [10.0000000, 49.9982],
        [10.0000000, 50.0000],
    ]],
}


@pytest.fixture
def evidence(tmp_path):
    photo = tmp_path / "truck.jpg"
    photo.write_bytes(b"\xff\xd8 pretend jpeg bytes")
    permit = tmp_path / "permit.pdf"
    permit.write_bytes(b"%PDF pretend permit")
    return [photo, permit]


@pytest.fixture
def key():
    return generate()


def make(tmp_path, evidence, key, **kw):
    out = tmp_path / "lot.evb.zip"
    pack(out, evidence, key, subject={"kind": "shipment", "reference": "REF-0001"},
         location=SQUARE, declared_area_ha=4.0, signer_name="Test Producer",
         created_at=datetime(2026, 11, 29, tzinfo=timezone.utc), **kw)
    return out


def rewrite(src, dst, change):
    """Copy a zip, letting `change(name, data)` return new data (or None to drop the entry)."""
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for item in zin.infolist():
            data = change(item.filename, zin.read(item.filename))
            if data is not None:
                zout.writestr(item.filename, data)
    return dst


def test_round_trip(tmp_path, evidence, key):
    out = make(tmp_path, evidence, key)
    r = verify(out, fingerprint(key.public_key()))
    assert r.ok, r.errors
    assert r.manifest["subject"]["reference"] == "REF-0001"
    assert len(r.manifest["files"]) == 2


def test_unconfirmed_signer_is_a_warning_not_a_failure(tmp_path, evidence, key):
    r = verify(make(tmp_path, evidence, key))
    assert r.ok
    assert any("signer not confirmed" in w for w in r.warnings)


def test_changed_photo_fails(tmp_path, evidence, key):
    out = make(tmp_path, evidence, key)
    bad = rewrite(out, tmp_path / "bad.zip",
                  lambda n, d: b"edited photo" if n == "files/truck.jpg" else d)
    r = verify(bad)
    assert not r.ok
    assert any("changed after signing: files/truck.jpg" in e for e in r.errors)


def test_changed_manifest_fails(tmp_path, evidence, key):
    out = make(tmp_path, evidence, key)

    def edit(name, data):
        if name == MANIFEST:
            m = json.loads(data)
            m["subject"]["reference"] = "REF-9999"
            return json.dumps(m).encode()
        return data

    r = verify(rewrite(out, tmp_path / "bad.zip", edit))
    assert not r.ok
    assert "manifest was changed" in r.errors[0]


def test_added_file_fails(tmp_path, evidence, key):
    out = make(tmp_path, evidence, key)
    with zipfile.ZipFile(out, "a") as z:
        z.writestr("files/extra.jpg", b"slipped in later")
    r = verify(out)
    assert not r.ok
    assert any("not in the manifest" in e for e in r.errors)


def test_removed_file_fails(tmp_path, evidence, key):
    out = make(tmp_path, evidence, key)
    bad = rewrite(out, tmp_path / "bad.zip", lambda n, d: None if n == "files/permit.pdf" else d)
    r = verify(bad)
    assert not r.ok
    assert any("missing: files/permit.pdf" in e for e in r.errors)


def test_wrong_signer_fails(tmp_path, evidence, key):
    out = make(tmp_path, evidence, key)
    other = generate()
    r = verify(out, fingerprint(other.public_key()))
    assert not r.ok
    assert any("not the expected" in e for e in r.errors)


def test_resigned_by_someone_else_is_caught_by_expected_fingerprint(tmp_path, evidence, key):
    # A forger can re-sign a changed bundle with their own key; the bundle is then
    # internally consistent, so only the expected fingerprint exposes it.
    forger = generate()
    forged = tmp_path / "forged.zip"
    pack(forged, evidence, forger, signer_name="Test Producer")
    assert verify(forged).ok
    assert not verify(forged, fingerprint(key.public_key())).ok


def test_unsafe_path_in_zip_fails(tmp_path, evidence, key):
    out = make(tmp_path, evidence, key)
    with zipfile.ZipFile(out, "a") as z:
        z.writestr("../evil.sh", b"rm -rf /")
    r = verify(out)
    assert not r.ok
    assert "unsafe file name" in r.errors[0]


def test_not_a_zip(tmp_path):
    f = tmp_path / "nope.zip"
    f.write_bytes(b"not a zip")
    assert not verify(f).ok


def test_duplicate_file_names_refused(tmp_path, key):
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.mkdir()
    b.mkdir()
    (a / "photo.jpg").write_bytes(b"1")
    (b / "photo.jpg").write_bytes(b"2")
    with pytest.raises(ValueError, match="both called"):
        pack(tmp_path / "x.zip", [a / "photo.jpg", b / "photo.jpg"], key)


def test_square_is_about_four_hectares():
    area = polygon_area_ha(SQUARE["coordinates"][0])
    assert 3.9 < area < 4.1


def test_open_ring_is_an_error():
    ring = SQUARE["coordinates"][0][:-1] + [[10.5, 50.5]]
    errors, _ = check_location({"type": "Polygon", "coordinates": [ring]})
    assert any("not closed" in e for e in errors)


def test_point_for_large_plot_warns():
    errors, warnings = check_location({"type": "Point", "coordinates": [10.0, 50.0]}, 12.0)
    assert not errors
    assert any("needs a polygon" in w for w in warnings)


def test_out_of_range_point_is_an_error():
    errors, _ = check_location({"type": "Point", "coordinates": [200, -20]})
    assert errors


def test_bad_location_refused_at_pack_time(tmp_path, evidence, key):
    with pytest.raises(ValueError):
        pack(tmp_path / "x.zip", evidence, key, location={"type": "Point", "coordinates": [10, -95]})
