# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Signed media inspection tests on disposable hosts."""
from base64 import b64encode, b64decode
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
import sqlite3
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

def png(metadata=b"Location\0secret coordinates", idat=None):
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 1, 8, 2, 0, 0, 0))
            + (chunk(b"eXIf", GPS) + chunk(b"tEXt", metadata) if metadata else b"")
            + chunk(b"IDAT", idat if idat is not None else zlib.compress(b"\0" + b"\x01\x02\x03" * 2))
            + chunk(b"IEND", b""))

def jpeg(metadata=True):
    def segment(tag, data):
        return bytes([255, tag]) + struct.pack(">H", len(data) + 2) + data
    date = b"2026:12:22 18:23:45\0"
    tiff = (b"II*\0" + struct.pack("<I", 8)
            + struct.pack("<HHHII", 1, 0x8769, 4, 1, 26) + struct.pack("<I", 0)
            + struct.pack("<HHHII", 1, 0x9003, 2, len(date), 44) + struct.pack("<I", 0) + date)
    frame = segment(0xc0, bytes([8,0,1,0,2,1,1,0x11,0]))
    scan = segment(0xda, bytes([1,1,0,0,63,0])) + b"\x12\xff\x00\x34"
    optional = segment(0xe1, b"Exif\0\0" + tiff) + segment(0xfe, b"private GPS comment") if metadata else b""
    return b"\xff\xd8" + optional + frame + scan + b"\xff\xd9"


def mp4():
    def box(tag, data):
        return struct.pack(">I", len(data) + 8) + tag + data
    movie = bytearray(100)
    movie[4:8] = struct.pack(">I", 3_782_844_800)
    movie[12:20] = struct.pack(">II", 1000, 2000)
    track = bytearray(84)
    track[-8:] = struct.pack(">II", 640 << 16, 480 << 16)
    return (box(b"ftyp", b"isom\0\0\0\0isom")
            + box(b"moov", box(b"mvhd", movie) + box(b"trak", box(b"tkhd", track)))
            + box(b"mdat", b"fixture container bytes"))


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
    for index, length in enumerate((0, 0xffffffff)):
        payload = b"RIFF" + struct.pack("<I", length) + b"AVI " + b"legacy GPS metadata"
        target = "/artifact-uploads/" + ("ac" if index == 0 else "ad") * 16
        send("POST", target, {"size": len(payload), "sha256": sha256(payload).hexdigest(),
                              "media_type": "application/octet-stream", "provenance": "fixture",
                              "retention_policy": "fixture"})
        raw(origin, signer, "PUT", PROJECT + target + "/chunks/0", payload)
        send("POST", target + "/finalize", {}, expect=400)
        send("DELETE", target)

    for identifier, notes in TEXT_NOTES.items():
        send("PUT", "/artifacts/" + identifier, {"data": b64encode(notes).decode(), "media_type": "text/plain", "provenance":"notes", "retention_policy":"fixture"})
        assert b64decode(send("GET", "/artifacts/" + identifier + "/bytes")["data"]) == notes

    for prefix in (b"IIU\0", b"IIRO\x08\0\0\0", b"MMOR\0\0\0\x08", b"IIRS\x08\0\0\0", b"ID3\x04\0\0\0\0\0\0", b"II\x1a\0\0\0HEAPCCDR",
                   b"\0MRM", b"II+\0", b"MM\0+", b"\xff\x0a",
                   b"\0\0\0\x0cJXL \r\n\x87\n",
                   b"\0\0\0\x0cjP  \r\n\x87\n", b"8BPS",
                   bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c")):
        upload("1", "application/octet-stream", prefix + b"location metadata fixture", expect=400)
    for unsafe in (b"\x00\x00\x00\x14moov\xa9xyz+001-002",
                   b"RIFF\x04\x00\x00\x00AVI ", b"FUJIFILMCCD-RAW "):
        upload("1", "application/octet-stream", unsafe, expect=400)
    upload("1", " Image/Svg+Xml ; charset=utf-8", b"<svg/>", expect=400)
    upload("1", "VIDEO/QUICKTIME", b"unknown", expect=400)
    normal = zlib.compress(b"\0" + b"\x01\x02\x03" * 2)
    upload("1", "image/png", png(b"", normal + b"hidden GPS trailer"), expect=400)
    upload("1", "image/png", png(b"", zlib.compress(b"\0" * 100_000)), expect=400)
    bad_dqt = b"\xff\xdb" + struct.pack(">H", 67 + 10) + b"\0" + b"\1"*64 + b"GPS SECRET"
    plain = jpeg(False)
    upload("1", "image/jpeg", plain[:2] + bad_dqt + plain[2:], expect=400)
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

    source_report = "/artifact-retention/" + "1"*32
    preview_report = "/artifact-retention/" + "3"*32
    # Retain-only originals have normal catalog metadata, but disallow bytes.
    assert "pinned" in send("PUT", source_report, {
        "finished_days":None,"unused_months":None,"pinned":True,
    })["blockers"]
    send("POST", source_report + "/use", {})
    private = send("GET", preview_report, actor=2)
    assert private == {"id":"3"*32,"kind":"archive_upload","eligible_at":None,
                       "blockers":["unverified_inventory","derivative"]}
    derivative_audit = send("POST", preview_report + "/audit", {})
    assert derivative_audit["status"] == "blocked"
    assert derivative_audit["projected_deadline"] is None, derivative_audit
    send("POST", "/nodes", {"id":"preview-ticket","path":"/task/preview/","title":"Preview"}, expect=201)
    preview_link = "/nodes/preview-ticket/artifact-links/preview"
    send("PUT", preview_link, {"source_project":"media","artifact":"3"*32,"relation":"references"},
         expect=201)
    report = send("GET", source_report)
    assert {"unfinished_ticket","source_hold","pinned"}.issubset(report["blockers"]),report
    assert send("GET", preview_report, actor=2) == private

    captured = {"retain_location": True, "capture_time": True}
    photo = upload("7", "image/jpeg", jpeg(), captured)
    capture = "/artifacts/" + "7"*32 + "/capture"
    assert send("GET", capture)["capture_time"] == "2026:12:22 18:23:45"
    send("GET", capture, actor=2, expect=404)
    assert "capture_time" not in send("GET", "/artifacts/" + "7"*32, actor=2)["media"]
    upload("8", "image/jpeg", jpeg(False), {
        "source_id": "7"*32, "source_sha256": photo["sha256"],
    })
    clean_jpeg = b64decode(send("GET", "/artifacts/" + "8"*32 + "/bytes", actor=2)["data"])
    assert clean_jpeg == jpeg(False) and b"private GPS comment" not in clean_jpeg

    video = upload("a", "video/mp4", mp4(), captured)
    assert video["media"]["duration_ms"] == 2000
    assert video["media"]["aspect_ratio"] == "4:3"
    assert send("GET", "/artifacts/" + "a"*32 + "/capture")["capture_time"] == "2023-11-14T22:13:20Z"
    send("GET", "/artifacts/" + "a"*32 + "/capture", actor=2, expect=404)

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
    upload("b", "application/octet-stream", b"legacy small archive")
    start_legacy(origin, signer)
    print(f"{len(big)}-byte split PNG finalized in {elapsed:.1f} ms")


LEGACY = "/artifact-uploads/" + "9"*32
OLD_PAYLOAD = b"legacy generic archive"

def start_legacy(origin, signer):
    signed(origin, signer, "POST", PROJECT + LEGACY, {
        "size": len(OLD_PAYLOAD), "sha256": sha256(OLD_PAYLOAD).hexdigest(),
        "media_type": "application/octet-stream", "provenance": "old", "retention_policy": "fixture",
    })
    raw(origin, signer, "PUT", PROJECT + LEGACY + "/chunks/0", OLD_PAYLOAD)
    signed(origin, signer, "POST", PROJECT + LEGACY + "/finalize", {})
    unsupported = PROJECT + "/artifact-uploads/" + "c"*32
    signed(origin, signer, "POST", unsupported, {
        "size": len(OLD_PAYLOAD), "sha256": sha256(OLD_PAYLOAD).hexdigest(),
        "media_type": "application/octet-stream", "provenance": "old", "retention_policy": "fixture",
    })
    raw(origin, signer, "PUT", unsupported + "/chunks/0", OLD_PAYLOAD)
    signed(origin, signer, "POST", unsupported + "/finalize", {})

    large = PROJECT + "/artifact-uploads/" + "d"*32
    chunk = b"L" * CHUNK
    old = chunk * 8 + b"x"
    signed(origin, signer, "POST", large, {
        "size": len(old), "sha256": sha256(old).hexdigest(),
        "media_type": "application/octet-stream", "provenance": "old", "retention_policy": "fixture",
    })
    for index, offset in enumerate(range(0, len(old), CHUNK)):
        raw(origin, signer, "PUT", large + f"/chunks/{index}", old[offset:offset+CHUNK])
    signed(origin, signer, "POST", large + "/finalize", {})


TEXT_NOTES = {"e"*32: b"MMORPG design notes", "f"*32: b"IIRS filter notes",
              "0"*32: b"ID3 notes", "f0"*16: b"RIFF notes",
              "a0"*16: b"MMOR\nmeeting notes", "a1"*16: b"IIRS ab\nnext line",
              "a2"*16: b"RIFF ab\nnext line", "a3"*16: b"RIFF vs AVI comparison",
              "a4"*16: b"RIFF or AVI files"}

def forget_classification(state):
    changed = 0
    for path in Path(state).rglob("*"):
        if path.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(path)) as db:
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='workspace_uploads'").fetchone():
                continue
            changed += db.execute(
                "UPDATE workspace_uploads SET media=NULL, media_options=NULL WHERE id=?",
                ("9"*32,),
            ).rowcount
            changed += db.execute(
                "UPDATE workspace_artifacts SET media=NULL, media_options=NULL WHERE id=?",
                ("b"*32,),
            ).rowcount
            db.commit()
            changed += db.execute(
                "UPDATE workspace_artifacts SET media=NULL, media_options=NULL WHERE id=?",
                ("1"*32,),
            ).rowcount
            changed += db.execute(
                "UPDATE workspace_uploads SET media=NULL, media_options=NULL, media_type='image/gif' WHERE id=?",
                ("c"*32,),
            ).rowcount
            changed += db.execute(
                "UPDATE workspace_uploads SET media=NULL, media_options=NULL, media_type='image/jpeg' WHERE id=?",
                ("d"*32,),
            ).rowcount
            db.commit()
            changed += db.executemany(
                "UPDATE workspace_artifacts SET media=NULL, media_options=NULL WHERE id=?",
                [(identifier,) for identifier in TEXT_NOTES],
            ).rowcount
            db.commit()
    assert changed == 5 + len(TEXT_NOTES)

def verify_legacy(origin, signer):
    for identifier, notes in TEXT_NOTES.items():
        assert b64decode(signed(origin, signer, "GET", PROJECT + "/artifacts/" + identifier + "/bytes")["data"]) == notes

    archived = PROJECT + "/artifacts/" + "b"*32
    expected = signed(origin, signer, "GET", archived)
    replay = {"data":b64encode(b"legacy small archive").decode(), "media_type":"application/octet-stream",
              "provenance":"fixture.jpg", "retention_policy":"fixture"}
    assert signed(origin, signer, "PUT", archived, replay) == expected
    published = PROJECT + "/artifacts/" + "9"*32
    raw(origin, signer, "GET", published + "/chunks/0", status=404)
    signed(origin, signer, "POST", PROJECT + LEGACY + "/classify", {}, actor=2, expect=403)
    reply = signed(origin, signer, "POST", PROJECT + LEGACY + "/classify", {})
    assert reply["media"]["format"] == "unverified"
    assert raw(origin, signer, "GET", published + "/chunks/0") == OLD_PAYLOAD
    assert signed(origin, signer, "POST", PROJECT + LEGACY + "/classify", {}) == reply

    opt = {"retain_location": True, "display_location": True}
    private = PROJECT + "/artifacts/" + "1"*32
    signed(origin, signer, "GET", private + "/bytes", expect=404)
    signed(origin, signer, "POST", private + "/recover", {}, expect=400)
    signed(origin, signer, "POST", private + "/recover", opt, actor=2, expect=403)
    signed(origin, signer, "POST", private + "/recover", opt)
    assert b64decode(signed(origin, signer, "GET", private + "/bytes")["data"]) == png()
    signed(origin, signer, "GET", private + "/bytes", actor=2, expect=404)
    unsupported = PROJECT + "/artifact-uploads/" + "c"*32
    unavailable = PROJECT + "/artifacts/" + "c"*32 + "/chunks/0"
    signed(origin, signer, "POST", unsupported + "/classify", {}, expect=400)
    signed(origin, signer, "POST", unsupported + "/recover", opt, actor=2, expect=403)
    signed(origin, signer, "POST", unsupported + "/recover", opt)
    assert raw(origin, signer, "GET", unavailable) == OLD_PAYLOAD
    raw(origin, signer, "GET", unavailable, actor=2, status=404)

    signed(origin, signer, "POST", PROJECT + "/grants", {
        "id": "another-writer", "parent_id": "root-task", "branch": "/task/",
        "recipient": PrivateKey.from_int(3).public_key_xonly.format().hex(),
        "actions": ["read", "write"], "delegable": False,
    }, expect=201)
    signed(origin, signer, "POST", private + "/recover", opt, actor=3, expect=404)
    signed(origin, signer, "POST", unsupported + "/recover", opt, actor=3, expect=404)
    large = PROJECT + "/artifact-uploads/" + "d"*32
    large_bytes = PROJECT + "/artifacts/" + "d"*32 + "/chunks/8"
    signed(origin, signer, "POST", large + "/classify", {}, expect=413)
    recovery = signed(origin, signer, "POST", large + "/recover", opt)
    assert recovery["media"]["sensitive"] and recovery["media"]["format"] == "unverified"
    assert signed(origin, signer, "POST", large + "/recover", opt) == recovery
    assert raw(origin, signer, "GET", large_bytes) == b"x"
    raw(origin, signer, "GET", large_bytes, actor=3, status=404)


if __name__ == "__main__":
    signer = build_signer()
    with TemporaryDirectory() as state:
        if sys.argv[1:] == ["--workerd"]:
            with workerd_config() as config:
                with worker(Path(state), config=config) as origin:
                    exercise(origin, signer)
                forget_classification(state)
                with worker(Path(state), config=config) as origin:
                    verify_legacy(origin, signer)
        else:
            with TemporaryDirectory() as archive:
                environment = {"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": archive}
                with native(Path(state), environment=environment) as origin:
                    exercise(origin, signer)
                forget_classification(state)
                with native(Path(state), environment=environment) as origin:
                    verify_legacy(origin, signer)
