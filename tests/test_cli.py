import json

from evidence_kit.cli import main


def test_cli_end_to_end(tmp_path, capsys):
    key = tmp_path / "me.key.pem"
    assert main(["keygen", "--out", str(key), "--no-passphrase"]) == 0
    fp = [l for l in capsys.readouterr().out.splitlines() if l.startswith("Fingerprint:")][0].split()[-1]

    photo = tmp_path / "load.jpg"
    photo.write_bytes(b"photo")
    loc = tmp_path / "point.geojson"
    loc.write_text(json.dumps({"type": "Feature", "geometry": {"type": "Point", "coordinates": [10.0, 50.0]}}))
    bundle = tmp_path / "lot.zip"
    assert main(["pack", str(photo), "--out", str(bundle), "--key", str(key), "--no-passphrase",
                 "--location", str(loc), "--kind", "shipment", "--reference", "REF-7"]) == 0

    assert main(["verify", str(bundle), "--expect", fp]) == 0
    assert "OK" in capsys.readouterr().out

    assert main(["verify", str(bundle), "--expect", "0000:0000", "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is False


def test_keygen_refuses_to_overwrite(tmp_path):
    key = tmp_path / "me.key.pem"
    key.write_text("existing")
    try:
        main(["keygen", "--out", str(key), "--no-passphrase"])
    except SystemExit as exc:
        assert "refusing to overwrite" in str(exc)
    else:
        raise AssertionError("expected keygen to refuse")
