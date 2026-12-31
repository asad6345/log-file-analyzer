from pathlib import Path

from log_analyzer import analyze, parse_line, read_lines, section, write_csv

SAMPLE = Path(__file__).parents[1] / "examples" / "access.log"


def test_sample_googlebot():
    r = analyze(read_lines([SAMPLE]))
    assert (r["parsed"], r["hits"], r["parameter_hits"]) == (6, 4, 1)
    assert r["statuses"] == {200: 3, 404: 1}
    assert r["sections"] == {"/": 1, "/blog/": 1, "/shop/": 2}


def test_bingbot():
    assert analyze(read_lines([SAMPLE]), "bingbot")["statuses"] == {301: 1}


def test_unverified_bot_is_ignored():
    r = analyze(read_lines([SAMPLE]), verify=True, verifier=lambda ip, s: False)
    assert (r["hits"], r["fake"]) == (0, 4)


def test_bad_lines():
    assert parse_line("garbage") is None
    assert analyze(["garbage\n", "\n"])["skipped"] == 1


def test_section():
    assert section("/about") == "/"
    assert section("/blog/a/b?x=1") == "/blog/"


def test_csv(tmp_path):
    out = tmp_path / "r.csv"
    write_csv(analyze(read_lines([SAMPLE])), out)
    assert "/shop/old-shoes,1,404:1,2026-01-02" in out.read_text(encoding="utf-8-sig")
