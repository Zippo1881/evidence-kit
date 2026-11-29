# evidence-kit

A small command-line tool that packs photos, documents and a location into one signed file that anyone can check later.

A lot of everyday trust rides on pictures and paperwork: a photo of a delivery, a scanned permit, a GPS point for a piece of land. Once those files are passed around, nobody can easily tell whether they were changed along the way.

evidence-kit doesn't try to judge whether a photo is real. It does something narrower: it seals a set of files at a point in time, so that if anything is changed, added or removed afterwards, the check fails. Whoever sealed it can be identified by a key fingerprint they share with you directly.

## What's in a bundle

A bundle is an ordinary zip file:

```
manifest.json   what's inside: file hashes, location, a reference, time
manifest.sig    Ed25519 signature over manifest.json
signer.pem      the signer's public key
files/          the photos and documents
```

You can open it with any zip program and look at the files. The signature is what tells you nobody touched them.

## Install

Needs Python 3.10 or newer.

```
pip install .
```

## Use

Make a key once. Keep the private key safe; share only the fingerprint it prints.

```
evidence-kit keygen --out mykey.pem
```

Seal some files:

```
evidence-kit pack photo.jpg permit.pdf \
    --out REF-0412.zip --key mykey.pem \
    --kind shipment --reference REF-0412 \
    --location plot.geojson --area-ha 12 \
    --signer "Your name"
```

The location is a GeoJSON Point or Polygon in normal latitude and longitude. If you give a single point for a plot bigger than 4 ha, you get a warning suggesting an outline instead.

Check a bundle you received:

```
evidence-kit verify REF-0412.zip --expect 26e3:ce8e:9643:c306:02d8:a204:3789:ce21
```

Without `--expect` the check still tells you whether the files were changed, but not who sealed them. Anyone can make a key, so always compare the fingerprint with one you got from the sender some other way.

`evidence-kit inspect REF-0412.zip` shows the manifest without checking it.

## Checking in a browser

If the person receiving a bundle doesn't use the command line, they can open
https://zippo1881.github.io/evidence-kit/web/ and drop the bundle on the page.
The check runs entirely in their browser; the file isn't uploaded. The page is in `web/` and runs the same checks as `evidence-kit verify`.

## What it does not do

- It can't tell whether a photo was real before it was sealed. A fake sealed today stays a fake.
- It doesn't check documents against any official register.
- It doesn't keep keys for you. Lose the private key and you make a new one and share the new fingerprint.

## Tests

```
pip install ".[test]"
pytest
```

If Node 22 or newer is installed, the tests also run the browser checker against the same bundles and make sure both give the same answer.

## Licence

Apache License 2.0. See `LICENSE`.

Parts of this code and text were written with help from Claude, an AI assistant, and reviewed by me.
