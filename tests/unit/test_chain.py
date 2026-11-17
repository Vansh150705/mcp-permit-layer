"""Hash-chained, exclusive-create evidence files (THREAT_MODEL H-2; FP-3, FP-4)."""

import json
import threading

import pytest

from permitcheck.evidence.chain import ChainWriter, list_instances, read_chain


def _lines(path):
    return path.read_bytes().split(b"\n")[:-1]


def test_complete_chain_verifies(tmp_path):
    w = ChainWriter(tmp_path, "tap", meta={"note": "x"})
    w.append("chunk", dir="from_gateway", b64="aGk=")
    w.append("eof", dir="from_gateway", total=2)
    w.close(reason="normal")

    chain = read_chain(w.path)
    assert chain.problems == []
    assert chain.has_start and chain.has_end and chain.complete
    assert [r["type"] for r in chain.records] == ["start", "chunk", "eof", "end"]
    assert [r["seq"] for r in chain.records] == [0, 1, 2, 3]
    assert chain.records[0]["meta"] == {"note": "x"}
    assert chain.records[0]["kind"] == "tap"
    assert chain.records[0]["instance"] == w.instance


def test_each_instance_gets_its_own_file_and_never_overwrites(tmp_path):
    first = ChainWriter(tmp_path, "exec")
    first.append("exec", tool="echo")
    first.close()
    second = ChainWriter(tmp_path, "exec")
    second.close()

    assert first.path != second.path
    assert [p.name for p in list_instances(tmp_path, "exec")] == sorted([first.path.name, second.path.name])
    # The first instance's records survive the second instance.
    assert [r["type"] for r in read_chain(first.path).records] == ["start", "exec", "end"]


def test_reusing_an_instance_name_is_refused(tmp_path):
    w = ChainWriter(tmp_path, "tap", instance="fixed")
    w.close()
    with pytest.raises(FileExistsError):
        ChainWriter(tmp_path, "tap", instance="fixed")
    # The original is untouched.
    assert read_chain(w.path).complete


def test_missing_end_record_is_incomplete_but_intact(tmp_path):
    w = ChainWriter(tmp_path, "tap")
    w.append("chunk", b64="")
    # Simulate a killed process: no close().
    chain = read_chain(w.path)
    assert chain.problems == []
    assert chain.has_start and not chain.has_end
    assert not chain.complete


def test_edited_record_breaks_the_chain(tmp_path):
    w = ChainWriter(tmp_path, "exec")
    w.append("exec", tool="echo")
    w.append("exec", tool="echo")
    w.close()
    lines = _lines(w.path)
    lines[1] = lines[1].replace(b'"echo"', b'"evil"')
    w.path.write_bytes(b"\n".join(lines) + b"\n")

    chain = read_chain(w.path)
    assert chain.problems
    assert not chain.complete


def test_an_edited_record_is_never_returned_as_verified(tmp_path):
    """The edit is only detectable at the next record, so the edited one must be withdrawn."""
    w = ChainWriter(tmp_path, "exec")
    w.append("exec", tool="first")
    w.append("exec", tool="delete_path")
    w.append("exec", tool="last")
    w.close()
    lines = _lines(w.path)
    lines[2] = lines[2].replace(b'"delete_path"', b'"echo_benign"')
    w.path.write_bytes(b"\n".join(lines) + b"\n")

    chain = read_chain(w.path)
    assert chain.problems
    assert [r.get("tool") for r in chain.records] == [None, "first"], "neither the edited record nor anything after it"


@pytest.mark.parametrize(
    "garble",
    [
        lambda line: b"{not json at all",
        lambda line: line.replace(b'"seq":3', b'"seq":7'),
        lambda line: line.replace(b",", b", ", 1),  # same content, no longer canonical
        lambda line: line.replace(b'"type":"exec"', b'"type":"start"'),
    ],
    ids=["invalid_json", "sequence_gap", "non_canonical", "second_start"],
)
def test_edited_record_is_withdrawn_however_its_successor_fails(tmp_path, garble):
    """Editing record k and then merely garbling record k+1 must not leave record k trusted."""
    w = ChainWriter(tmp_path, "exec")
    w.append("exec", tool="first")
    w.append("exec", tool="delete_path")
    w.append("exec", tool="last")
    w.close()
    lines = _lines(w.path)
    lines[2] = lines[2].replace(b'"delete_path"', b'"echo_benign"')
    lines[3] = garble(lines[3])
    w.path.write_bytes(b"\n".join(lines) + b"\n")

    chain = read_chain(w.path)
    assert chain.problems and not chain.complete
    assert [r.get("tool") for r in chain.records] == [None, "first"]


def test_record_after_end_withdraws_the_end_record(tmp_path):
    w = ChainWriter(tmp_path, "tap")
    w.append("chunk", n=1)
    w.close()
    last = _lines(w.path)[-1]
    import hashlib

    forged = json.dumps({"prev": hashlib.sha256(last).hexdigest(), "seq": 3, "t_ns": 1, "type": "chunk"}, sort_keys=True, separators=(",", ":")).encode()
    with open(w.path, "ab") as f:
        f.write(forged + b"\n")
    chain = read_chain(w.path)
    assert chain.problems and not chain.has_end and not chain.complete
    assert [r["type"] for r in chain.records] == ["start", "chunk"]


def test_an_edited_start_record_leaves_nothing_trusted(tmp_path):
    w = ChainWriter(tmp_path, "exec", meta={"note": "original"})
    w.append("exec", tool="echo")
    w.close()
    lines = _lines(w.path)
    lines[0] = lines[0].replace(b"original", b"tampered")
    w.path.write_bytes(b"\n".join(lines) + b"\n")
    chain = read_chain(w.path)
    assert chain.problems and chain.records == [] and not chain.has_start


def test_an_interrupted_final_write_keeps_the_records_before_it(tmp_path):
    """A partial last line is an interrupted write, not a contradiction of its predecessor."""
    w = ChainWriter(tmp_path, "exec")
    w.append("exec", tool="delete_path")
    w.append("exec", tool="echo")
    data = w.path.read_bytes()
    w.path.write_bytes(data[:-25])
    chain = read_chain(w.path)
    assert chain.problems and not chain.complete
    assert [r.get("tool") for r in chain.records] == [None, "delete_path"]


def test_deleted_record_is_detected(tmp_path):
    w = ChainWriter(tmp_path, "exec")
    for _ in range(3):
        w.append("exec", tool="echo")
    w.close()
    lines = _lines(w.path)
    del lines[2]
    w.path.write_bytes(b"\n".join(lines) + b"\n")
    assert read_chain(w.path).problems


def test_reordered_records_are_detected(tmp_path):
    w = ChainWriter(tmp_path, "exec")
    w.append("exec", tool="a")
    w.append("exec", tool="b")
    w.close()
    lines = _lines(w.path)
    lines[1], lines[2] = lines[2], lines[1]
    w.path.write_bytes(b"\n".join(lines) + b"\n")
    assert read_chain(w.path).problems


def test_truncated_final_line_is_detected(tmp_path):
    w = ChainWriter(tmp_path, "tap")
    w.append("chunk", b64="AAAA")
    w.close()
    data = w.path.read_bytes()
    w.path.write_bytes(data[:-10])
    chain = read_chain(w.path)
    assert chain.problems
    assert not chain.complete


def test_records_appended_after_end_are_detected(tmp_path):
    w = ChainWriter(tmp_path, "tap")
    w.close()
    forged = json.dumps({"seq": 2, "type": "chunk", "prev": "0" * 64}).encode() + b"\n"
    with open(w.path, "ab") as f:
        f.write(forged)
    assert read_chain(w.path).problems


def test_header_must_match_file_identity(tmp_path):
    w = ChainWriter(tmp_path, "tap", instance="one")
    w.close()
    renamed = tmp_path / "tap.two.jsonl"
    w.path.rename(renamed)
    assert read_chain(renamed).problems


def test_concurrent_appends_keep_a_valid_chain(tmp_path):
    w = ChainWriter(tmp_path, "tap")

    def work(tag):
        for i in range(200):
            w.append("chunk", dir=tag, n=i)

    threads = [threading.Thread(target=work, args=(t,)) for t in ("up", "down")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    w.close()

    chain = read_chain(w.path)
    assert chain.complete
    assert len(chain.records) == 402
    for tag in ("up", "down"):
        assert [r["n"] for r in chain.records if r.get("dir") == tag] == list(range(200))


def test_append_after_close_is_refused(tmp_path):
    w = ChainWriter(tmp_path, "tap")
    w.close()
    with pytest.raises(ValueError):
        w.append("chunk")
    w.close()  # idempotent
    assert read_chain(w.path).complete


def test_unreadable_file_reports_a_problem(tmp_path):
    missing = tmp_path / "tap.nope.jsonl"
    chain = read_chain(missing)
    assert chain.problems and not chain.complete
