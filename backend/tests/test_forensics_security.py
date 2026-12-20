"""Encrypted storage and process isolation: the parts that keep hostile files away from the server."""
import os
import sys
import threading
import time

import pytest

from backend.stego_forensics import isolation, storage
from backend.stego_forensics.analyze import analyze_bytes
from backend.tests import forensic_samples as S


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_DIR", str(tmp_path / "fx"))
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_KEY", storage.new_key())
    return tmp_path / "fx"


# ----------------------------------------------------------------------------------------- storage ------
def test_files_are_encrypted_at_rest_under_generated_names(store):
    secret = b"PLAINTEXT-MARKER-" * 50
    key = storage.put("org-1", "11111111-aaaa", S.png(secret))
    on_disk = (store / key).read_bytes()
    assert secret not in on_disk and b"PNG" not in on_disk[:40] and on_disk[:4] == storage.MAGIC
    assert key == "org-1/11111111-aaaa.csf"
    assert storage.get("org-1", "11111111-aaaa") == S.png(secret)
    if os.name == "posix":
        assert (store / key).stat().st_mode & 0o077 == 0


def test_tampering_moving_and_wrong_keys_are_detected(store, monkeypatch):
    storage.put("org-1", "f1", b"hello world" * 100)
    path = store / "org-1" / "f1.csf"
    original = path.read_bytes()
    flipped = bytearray(original)
    flipped[-5] ^= 1
    path.write_bytes(bytes(flipped))
    with pytest.raises(storage.StorageCorrupt):
        storage.get("org-1", "f1")
    path.write_bytes(original)
    (store / "org-2").mkdir()
    (store / "org-2" / "f1.csf").write_bytes(original)  # a copy placed in another organization's folder
    with pytest.raises(storage.StorageCorrupt):
        storage.get("org-2", "f1")
    (store / "org-1" / "f2.csf").write_bytes(original)  # the same bytes under another file id
    with pytest.raises(storage.StorageCorrupt):
        storage.get("org-1", "f2")
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_KEY", storage.new_key())
    with pytest.raises(storage.StorageCorrupt):
        storage.get("org-1", "f1")
    with pytest.raises(storage.StorageCorrupt):
        storage.get("org-1", "missing")


@pytest.mark.parametrize("org,file_id", [("../x", "id"), ("org", "../../etc/passwd"), (".", "id"), ("org", ".."), ("a/b", "id"),
                                          ("org", "a\\b"), ("", "id"), ("org", "x" * 70), ("org", "id\x00x"), ("org", "id\n"), ("org\n", "id")])
def test_storage_refuses_path_tricks(store, org, file_id):
    with pytest.raises(ValueError):
        storage.put(org, file_id, b"data")
    storage.delete(org, file_id)  # must not raise or delete anything outside the folder


def test_production_needs_a_configured_key(store, monkeypatch):
    monkeypatch.delenv("CYBERSHIELD_FORENSICS_KEY")
    monkeypatch.setenv("CYBERSHIELD_ENV", "production")
    with pytest.raises(storage.StorageUnavailable):
        storage.put("org", "id", b"x")
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_KEY", "not-a-valid-key")
    with pytest.raises(storage.StorageUnavailable):
        storage.put("org", "id", b"x")
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_KEY", storage.new_key())
    assert storage.put("org", "id", b"x")


def test_development_creates_one_stable_local_key(store, monkeypatch):
    monkeypatch.delenv("CYBERSHIELD_FORENSICS_KEY")
    storage.put("org", "a", b"one")
    key = (store / ".key").read_bytes()
    assert len(key) == 32
    storage.put("org", "b", b"two")
    assert (store / ".key").read_bytes() == key and storage.get("org", "a") == b"one"


def test_delete_removes_the_file(store):
    storage.put("org", "gone", b"x")
    storage.delete("org", "gone")
    assert not (store / "org" / "gone.csf").exists()
    storage.delete("org", "gone")  # a second delete is harmless


def test_upload_limit_is_clamped(monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_MAX_MB", "100000")
    assert storage.max_upload_bytes() == 100 * 1024 * 1024
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_MAX_MB", "oops")
    assert storage.max_upload_bytes() == 25 * 1024 * 1024


# --------------------------------------------------------------------------------------- isolation ------
def fake_command(monkeypatch, code: str):
    monkeypatch.setattr(isolation, "_command", lambda: ([sys.executable, "-c", code], None))


def test_real_isolated_process_gives_the_same_answer_as_in_process():
    data = S.png(S.zip_bytes("inside.txt"))
    isolated = isolation.run_isolated(data, "photo.png", 30)
    direct = analyze_bytes(data, "photo.png", 30)
    assert isolated["sha256"] == direct["sha256"]
    assert [e["offset"] for e in isolated["embedded"]] == [e["offset"] for e in direct["embedded"]]
    assert [f["code"] for f in isolated["findings"]] == [f["code"] for f in direct["findings"]]


def test_isolated_process_does_not_receive_secrets(monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_KEY", "must-not-leak")
    monkeypatch.setenv("SECRET_TOKEN_TEST", "abc")
    fake_command(monkeypatch, "import os,sys,json\nsys.stdin.buffer.read()\n"
                              "print(json.dumps({'ok':True,'result':{'k':os.environ.get('CYBERSHIELD_FORENSICS_KEY'),'s':os.environ.get('SECRET_TOKEN_TEST')}}))")
    assert isolation.run_isolated(b"x", "a.png", 5) == {"k": None, "s": None}


def test_a_crashing_process_is_reported_not_propagated(monkeypatch):
    fake_command(monkeypatch, "import sys\nsys.stdin.buffer.read()\nsys.exit(3)")
    with pytest.raises(RuntimeError, match="stopped without a result"):
        isolation.run_isolated(b"x", "a.png", 5)
    fake_command(monkeypatch, "import sys,json\nsys.stdin.buffer.read()\nprint(json.dumps({'ok':False,'error':'ValueError'}))")
    with pytest.raises(RuntimeError, match="ValueError"):
        isolation.run_isolated(b"x", "a.png", 5)


def test_a_hung_process_is_killed_at_the_deadline(monkeypatch):
    fake_command(monkeypatch, "import time\ntime.sleep(60)")
    monkeypatch.setattr(isolation, "GRACE_SECONDS", 0.2)
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        isolation.run_isolated(b"x" * 1000, "a.png", 0.3)
    assert time.monotonic() - started < 5


def test_cancel_stops_the_process(monkeypatch):
    fake_command(monkeypatch, "import time\ntime.sleep(60)")
    cancel = threading.Event()
    threading.Timer(0.3, cancel.set).start()
    started = time.monotonic()
    with pytest.raises(isolation.AnalysisCancelled):
        isolation.run_isolated(b"x", "a.png", 30, cancel)
    assert time.monotonic() - started < 5


def test_runaway_output_is_cut_off(monkeypatch):
    fake_command(monkeypatch, "import sys\nsys.stdin.buffer.read()\nsys.stdout.write('x' * (12 * 1024 * 1024))")
    with pytest.raises(RuntimeError, match="too much output"):
        isolation.run_isolated(b"x", "a.png", 10)


def test_large_input_goes_through_without_deadlock():
    big = S.png(b"\x01" * (6 * 1024 * 1024))
    result = isolation.run_isolated(big, "big.png", 30)
    assert result["size"] == len(big) and any(f["code"] == "png.trailing_data" for f in result["findings"])


def test_runner_reports_failures_as_json(monkeypatch):
    fake_command(monkeypatch, "import sys,json\nsys.stdin.buffer.read()\nsys.stdout.write('not json')")
    with pytest.raises(RuntimeError):
        isolation.run_isolated(b"x", "a.png", 5)
