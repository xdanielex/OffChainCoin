#!/usr/bin/env python3
"""Restore binary Android assets transported as Base64 text.

The GitHub snapshot connector used for this branch accepts UTF-8 files
only. Fonts and launcher PNGs are therefore stored beside their target
paths with a `.b64` suffix. Run from the repository root before an
Android build; every restored file is SHA-256 verified.
"""
import base64
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = {
    'android-app/app/src/main/res/font/noto_sans_medium.ttf': '013ae62f5187c01e8752de78829ee7e1e0feaed6edee17db0dbf703988c99f3d',
    'android-app/app/src/main/res/font/noto_sans_semibold.ttf': '68543590a7c3185d69ad16664c46df28832beeb72621d2470e86b04099eb4efb',
    'android-app/app/src/main/res/mipmap-hdpi/ic_launcher.png': '0980347dea5e8e85ef058c5732ee6eb6386ba951ea7a1748fb637838a4c83034',
    'android-app/app/src/main/res/mipmap-hdpi/ic_launcher_round.png': 'a23eb455d3ddcb23239d63708be99764d792686cbb9587bb2fe57ddf12ad4db7',
    'android-app/app/src/main/res/mipmap-mdpi/ic_launcher.png': '978f3b7f73fccfe00d64369a307e708c2dc76650e9e09fef869be1e830a5e073',
    'android-app/app/src/main/res/mipmap-mdpi/ic_launcher_round.png': '4751056d428d5655711d7c022a8f2767d5a9519259c4d0f632cb418c9be47211',
    'android-app/app/src/main/res/mipmap-xhdpi/ic_launcher.png': 'ce75e2d377d5472395867f1d54ad626d79410bd0b846dc012959d4a425176ce4',
    'android-app/app/src/main/res/mipmap-xhdpi/ic_launcher_round.png': 'e61de9a8b37a246970295c60ddd443aad6367191be3ea1737c633fa83aba8507',
    'android-app/app/src/main/res/mipmap-xxhdpi/ic_launcher.png': 'd8dd10e167a9f37d9bfe56de13f41a134b353b1cdc24c04c3cbd4f87617c203c',
    'android-app/app/src/main/res/mipmap-xxhdpi/ic_launcher_round.png': '466e3776c97d92bdf01de85962801a06e8a53c5b354c14a7ec758d7a7f5e3d8a',
    'android-app/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png': '0cf73c5d987e331cfba095d67dbdbb92b0094908ce327d0dbae276f086c3e28c',
    'android-app/app/src/main/res/mipmap-xxxhdpi/ic_launcher_round.png': '102f13fc2d283be91ae0cade685085155dc239d559756d069e3d803fb52b1c06',
}

for rel, expected in ASSETS.items():
    src = os.path.join(ROOT, rel + ".b64")
    dst = os.path.join(ROOT, rel)
    data = base64.b64decode(open(src, "rb").read(), validate=False)
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        sys.exit(f"SHA-256 mismatch for {rel}: {actual} != {expected}")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "wb") as fh:
        fh.write(data)
    print(f"restored {rel} ({len(data)} bytes)")
