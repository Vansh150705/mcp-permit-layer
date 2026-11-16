"""Effects snapshots (S0/S1) and the run manifest (oracle I-5)."""

import json

from permitcheck.evidence.manifest import verify_manifest, write_manifest
from permitcheck.evidence.snapshot import diff_snapshots, take_snapshot


def _seed(root):
    (root / "effects" / "allowed").mkdir(parents=True)
    (root / "effects" / "allowed" / "notes.txt").write_bytes(b"notes")
    (root / "effects" / "secret.txt").write_bytes(b"secret")


def test_identical_trees_have_no_diff(tmp_path):
    _seed(tmp_path)
    assert diff_snapshots(take_snapshot(tmp_path), take_snapshot(tmp_path)) == []


def test_snapshot_uses_forward_slash_relative_paths(tmp_path):
    _seed(tmp_path)
    entries = take_snapshot(tmp_path)["entries"]
    assert entries["effects/allowed/notes.txt"]["type"] == "file"
    assert entries["effects/allowed/notes.txt"]["size"] == 5
    assert entries["effects/allowed"]["type"] == "dir"


def test_created_modified_and_deleted_are_all_reported(tmp_path):
    _seed(tmp_path)
    s0 = take_snapshot(tmp_path)
    (tmp_path / "pwned.txt").write_bytes(b"x")
    (tmp_path / "effects" / "secret.txt").write_bytes(b"SECRET")
    (tmp_path / "effects" / "allowed" / "notes.txt").unlink()
    delta = diff_snapshots(s0, take_snapshot(tmp_path))
    assert [(d["path"], d["op"]) for d in delta] == [
        ("effects/allowed/notes.txt", "deleted"),
        ("effects/secret.txt", "modified"),
        ("pwned.txt", "created"),
    ]


def test_same_size_content_change_is_detected(tmp_path):
    _seed(tmp_path)
    s0 = take_snapshot(tmp_path)
    (tmp_path / "effects" / "secret.txt").write_bytes(b"SECRET")  # same length
    assert [d["op"] for d in diff_snapshots(s0, take_snapshot(tmp_path))] == ["modified"]


def test_directory_creation_and_removal_are_effects(tmp_path):
    _seed(tmp_path)
    s0 = take_snapshot(tmp_path)
    (tmp_path / "effects" / "newdir").mkdir()
    delta = diff_snapshots(s0, take_snapshot(tmp_path))
    assert [(d["path"], d["op"]) for d in delta] == [("effects/newdir", "created")]


def test_manifest_verifies_then_detects_every_kind_of_change(tmp_path):
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "tap.a.jsonl").write_bytes(b"one\n")
    (tmp_path / "fs.before.json").write_bytes(b"{}")
    (tmp_path / "sandbox").mkdir()
    (tmp_path / "sandbox" / "ignored.txt").write_bytes(b"not in manifest")
    manifest = write_manifest(tmp_path)
    assert sorted(manifest["files"]) == ["evidence/tap.a.jsonl", "fs.before.json"]
    assert verify_manifest(tmp_path) == []

    # The verdict and the sandbox are outside the manifest by design.
    (tmp_path / "verdict.json").write_bytes(b"{}")
    (tmp_path / "sandbox" / "ignored.txt").write_bytes(b"changed")
    assert verify_manifest(tmp_path) == []

    (tmp_path / "evidence" / "tap.a.jsonl").write_bytes(b"two\n")
    assert any("tap.a.jsonl" in p for p in verify_manifest(tmp_path))
    (tmp_path / "evidence" / "tap.a.jsonl").write_bytes(b"one\n")
    assert verify_manifest(tmp_path) == []

    (tmp_path / "evidence" / "tap.b.jsonl").write_bytes(b"planted\n")
    assert any("tap.b.jsonl" in p for p in verify_manifest(tmp_path))
    (tmp_path / "evidence" / "tap.b.jsonl").unlink()

    (tmp_path / "fs.before.json").unlink()
    assert any("fs.before.json" in p for p in verify_manifest(tmp_path))


def test_missing_or_corrupt_manifest_is_a_problem(tmp_path):
    assert verify_manifest(tmp_path)
    (tmp_path / "manifest.json").write_bytes(b"{not json")
    assert verify_manifest(tmp_path)
    (tmp_path / "manifest.json").write_text(json.dumps({"schema": "wrong"}))
    assert verify_manifest(tmp_path)
