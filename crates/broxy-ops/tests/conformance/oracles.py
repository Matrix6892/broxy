"""With a broxy binary argument, compare its exit status directly. Otherwise emit live verdicts for Rust."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

try:
    import pglast
except ModuleNotFoundError as error:
    if error.name != "pglast":
        raise
    pglast = None


def sql_cases(include_fixtures):
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE t(id, _1); CREATE TABLE u(id);")
    db.execute("ATTACH DATABASE ':memory:' AS schema")
    print(f"sqlite3 {sqlite3.sqlite_version}", file=sys.stderr)
    sqlite_ready = sqlite3.sqlite_version_info >= (3, 46)
    if not sqlite_ready:
        print("SQLite oracle skipped: numeric separator corpus requires SQLite 3.46+", file=sys.stderr)
    print(f"pglast {pglast.__version__}" if pglast else "pglast unavailable", file=sys.stderr)
    for row in Path(__file__).with_name("sql.tsv").read_text(encoding="utf-8").splitlines():
        if row.startswith("#"):
            continue
        dialect, expected, sql = row.split("\t")
        if dialect not in ("both", "pg", "sqlite", "contract") or expected not in ("ok", "bad"):
            raise ValueError(f"invalid fixture: {row}")
        sqlite_case = dialect in ("both", "sqlite") and sqlite_ready
        pg_case = dialect in ("both", "pg") and pglast is not None
        if sqlite_case:
            try:
                # Compile only. A module's constructor or a missing target table is not a syntax oracle.
                db.execute("EXPLAIN " + sql)
                valid = True
            except sqlite3.Error as error:
                diagnostic = str(error)
                if not any(message in diagnostic for message in (
                    "syntax error", "unrecognized token", "incomplete input",
                    "a NATURAL join may not have an ON or USING clause",
                )):
                    raise
                valid = False
            yield "sqlite3", "sql", sql.encode(), valid, expected
        if pg_case:
            try:
                pglast.parse_sql(sql)
                valid = True
            except pglast.parser.ParseError:
                valid = False
            yield "pglast", "sql", sql.encode(), valid, expected
        if include_fixtures and not (sqlite_case or pg_case):
            yield "fixture-only", "sql", sql.encode(), expected == "ok", expected
    db.close()


def json_cases():
    bom = b"\xef\xbb\xbf"
    for raw, expected in [
        (b"{}", "ok"), (bom + b"{}", "ok"), (bom * 2 + b"{}", "bad"),
        (b" " + bom + b"{}", "bad"), (b'"' + bom + b'"', "ok"),
        (bom, "bad"), (bom + b"{", "bad"), (b'"\xff"', "bad"),
    ]:
        try:
            json.loads(raw.decode("utf-8-sig"))
            valid = True
        except ValueError:
            valid = False
        yield "json", "json", raw, valid, expected
    for depth in (127, 128, 129):
        raw = b"[" * depth + b"0" + b"]" * depth
        value = json.loads(raw)
        observed_depth = 0
        while isinstance(value, list):
            value, = value
            observed_depth += 1
        # Python accepts all three; independently measure the tree for serde_json's 128 limit.
        yield "json+depth", "json", raw, observed_depth < 128, "ok" if depth < 128 else "bad"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("broxy", nargs="?", type=Path)
    binary = parser.parse_args().broxy
    counts = Counter()
    for cases in (sql_cases(binary is not None), json_cases()):
        for oracle, kind, raw, valid, expected in cases:
            if valid != (expected == "ok"):
                raise AssertionError(f"{oracle}: expected {expected}, got {valid} for {raw!r}")
            if binary:
                run = subprocess.run([binary.resolve(), "validate", kind], input=raw, capture_output=True)
                if valid:
                    matches = run.returncode == 0 and run.stdout.startswith(b"VALID (")
                elif oracle == "json+depth":
                    matches = run.returncode == 1 and b"recursion limit" in run.stdout
                elif kind == "json" and b"\xff" in raw:
                    matches = run.returncode != 0 and b"UTF-8" in run.stderr
                else:
                    matches = run.returncode == 1 and b"INVALID (" in run.stdout
                if not matches:
                    raise AssertionError(f"{oracle}: {raw!r}: {run.returncode} {run.stdout!r} {run.stderr!r}")
            else:
                print(json.dumps([oracle, kind, list(raw), valid]))
            counts[oracle] += 1
    print(" ".join(f"{name}={count}" for name, count in counts.items()), file=sys.stderr)


if __name__ == "__main__":
    main()
