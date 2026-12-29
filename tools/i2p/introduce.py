"""Tell each router of a test network of all the others: introduce.py DIR N"""
import base64
import hashlib
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
names = [str(i) for i in range(1, int(sys.argv[2]) + 1)]
for name in names:
    info = (root / name / "router.info").read_bytes()
    # The identity: two keys, and a certificate with its length
    identity = info[:387 + int.from_bytes(info[385:387], "big")]
    digest = base64.b64encode(hashlib.sha256(identity).digest(), b"-~").decode()
    for other in names:
        if other != name:
            place = root / other / "netDb" / ("r" + digest[0])
            place.mkdir(parents=True, exist_ok=True)
            (place / f"routerInfo-{digest}.dat").write_bytes(info)
