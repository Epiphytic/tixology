# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Signed media inspection tests on disposable hosts."""
from base64 import b64encode, b64decode
from pathlib import Path
from tempfile import TemporaryDirectory
import struct
import sys
import zlib
from hashlib import sha256
from time import perf_counter
from coincurve import PrivateKey

from run import native, worker
from workspace_artifacts import OPERATOR, build_signer, signed, workerd_config
from workspace_uploads import raw, CHUNK

PROJECT = "/projects/media"
# TIFF GPS IFD with a real latitude reference and three rational coordinates.
GPS = (b"II*\0" + struct.pack("<I", 8)
       + struct.pack("<HHHII", 1, 0x8825, 4, 1, 26) + struct.pack("<I", 0)
       + struct.pack("<H", 2) + struct.pack("<HHI4s", 1, 2, 2, b"N\0\0\0")
       + struct.pack("<HHII", 2, 5, 3, 56) + struct.pack("<I", 0)
       + struct.pack("<IIIIII", 49, 1, 15, 1, 37, 1))

def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

def png(metadata=b"Location\0secret coordinates"):
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 1, 8, 2, 0, 0, 0))
            + (chunk(b"eXIf", GPS) + chunk(b"tEXt", metadata) if metadata else b"")
            + chunk(b"IDAT", zlib.compress(b"\0" + b"\x01\x02\x03" * 2))
            + chunk(b"IEND", b""))

def exercise(origin, signer):
    def send(method, path, data=None, **options):
        return signed(origin, signer, method, PROJECT + path, data, **options)

    def upload(identifier, media_type, data, media_options=None, **options):
        return send("PUT", "/artifacts/" + identifier * 32, {
            "data": b64encode(data).decode(), "media_type": media_type,
            "provenance": "fixture.jpg", "retention_policy": "fixture",
            **({"media_options": media_options} if media_options else {}),
        }, **options)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    upload("1", "image/png", b"not an image", expect=400)
    upload("1", "image/jpeg", png(), expect=400)
    upload("1", "image/png", png()[:-1], expect=400)
    upload("1", "image/png", png(), expect=400)
    retain = {"retain_location": True}
    meta = upload("1", "image/png", png(), retain)
    assert meta["media"]["width"] == 2 and meta["media"]["height"] == 1
    assert meta["media"]["sensitive"] is True
    path = "/artifacts/" + "1" * 32
    send("GET", path + "/bytes", expect=404)
    assert meta == send("GET", path)
    assert meta == upload("1", "image/png", png(), retain)
    opt = {"retain_location": True, "display_location": True}
    upload("1", "image/png", png(), opt, expect=409)
    upload("2", "application/octet-stream", png(), opt)
    retained = "/artifacts/" + "2" * 32 + "/bytes"
    assert b64decode(send("GET", retained)["data"]) == png()
    send("POST", "/grants", {
        "id": "reader", "parent_id": "root-task", "branch": "/task/",
        "recipient": PrivateKey.from_int(2).public_key_xonly.format().hex(),
        "actions": ["read"], "delegable": False,
    }, expect=201)
    send("GET", retained, actor=2, expect=404)
    derivative = {"source_id": "1"*32, "source_sha256": meta["sha256"]}
    upload("3", "image/png", png(), derivative, expect=400)
    preview = upload("3", "image/png", png(b""), derivative)
    assert preview["media"]["sensitive"] is False
    safe = b64decode(send("GET", "/artifacts/"+"3"*32+"/bytes", actor=2)["data"])
    assert safe == png(b"") and b"eXIf" not in safe and GPS not in safe
    assert upload("3", "image/png", png(b""), derivative) == preview

    stream = "/artifact-uploads/" + "4" * 32
    big = png(b"Location\0" + b"A" * CHUNK)
    send("POST", stream, {"size": len(big), "sha256": sha256(big).hexdigest(),
         "media_type": "image/png", "provenance": "fixture", "retention_policy": "fixture",
         "media_options": retain})
    raw(origin, signer, "PUT", PROJECT + stream + "/chunks/0", big[:CHUNK])
    raw(origin, signer, "PUT", PROJECT + stream + "/chunks/1", big[CHUNK:])
    start = perf_counter()
    processed = send("POST", stream + "/finalize", {})
    elapsed = (perf_counter() - start) * 1000
    assert processed["media"] == meta["media"]
    raw(origin, signer, "GET", PROJECT + "/artifacts/" + "4"*32 + "/chunks/0", status=404)
    bad = "/artifact-uploads/" + "5" * 32
    send("POST", bad, {"size": 4, "sha256": sha256(b"oops").hexdigest(),
         "media_type": "image/png", "provenance": "fixture", "retention_policy": "fixture"})
    raw(origin, signer, "PUT", PROJECT + bad + "/chunks/0", b"oops")
    send("POST", bad + "/finalize", {}, expect=400)
    private = "/artifact-uploads/" + "6" * 32
    source = png()
    send("POST", private, {"size": len(source), "sha256": sha256(source).hexdigest(),
         "media_type": "application/octet-stream", "provenance": "fixture", "retention_policy": "fixture"})
    raw(origin, signer, "PUT", PROJECT + private + "/chunks/0", source)
    send("POST", private + "/finalize", {}, expect=400)
    send("GET", "/artifacts/" + "6"*32, expect=404)
    send("DELETE", private)
    print(f"{len(big)}-byte split PNG finalized in {elapsed:.1f} ms")


if __name__ == "__main__":
    signer = build_signer()
    with TemporaryDirectory() as state:
        if sys.argv[1:] == ["--workerd"]:
            with workerd_config() as config, worker(Path(state), config=config) as origin:
                exercise(origin, signer)
        else:
            with TemporaryDirectory() as archive, native(Path(state), environment={
                "TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": archive,
            }) as origin:
                exercise(origin, signer)
