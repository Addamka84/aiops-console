"""CI gate: the evalkit safety checks on fixed synthetic data (no model, standard library only).

Usage: python tools/eval_gate.py [--days 1] [--seed 1]   -> exit 0 if every check gave the expected result, 1 otherwise.

Checks:
  report  with evalkit/examples/known.good.json   must PASS (no must_keep event suppressed, every real incident surfaced)
  compare good -> evalkit/examples/known.broad.json must FAIL (the change gate must catch a rule that hides must_keep events)
  incidents (canned answers, after the guards)    must PASS (every public incident case: severity, hosts, skip, focus, model input)
  incidents --judge raw (canned answers alone)    must FAIL (the cases carry real model mistakes that only the guards fix)
The second and the fourth check prove the gates still bite: a gate that always passes would also pass the first and the third.
With GITHUB_STEP_SUMMARY set, a markdown table and the report lines are appended to it.
"""
import argparse
import os
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
GOOD = "evalkit/examples/known.good.json"
BROAD = "evalkit/examples/known.broad.json"


def evalkit(*args):
    """Run `python -m evalkit ...` from the repository root; return (exit code, output)."""
    p = subprocess.run([sys.executable, "-m", "evalkit", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    return p.returncode, (p.stdout + p.stderr).strip()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--days", default="1")
    ap.add_argument("--seed", default="1")
    a = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as data:
        rc, out = evalkit("synth", "--out", data, "--days", a.days, "--seed", a.seed)
        print(out)
        if rc != 0:
            print("synth failed")
            return 1
        checks = []   # (name, expected exit code, actual exit code, output)
        rc, out = evalkit("report", "--data", data, "--known", GOOD)
        checks.append(("report (good rules): safety gates pass", 0, rc, out))
        rc, out = evalkit("compare", "--data", data, "--base", GOOD, "--candidate", BROAD)
        checks.append(("compare (broad rules): change gate fails", 2, rc, out))
    rc, out = evalkit("incidents")
    checks.append(("incidents (canned answers, after the guards): pass", 0, rc, out))
    rc, out = evalkit("incidents", "--judge", "raw")
    checks.append(("incidents (canned answers alone): fail", 2, rc, out))
    ok = True
    rows = []
    for name, want, got, out in checks:
        good = got == want
        ok &= good
        print(f"\n== {name}: exit {got} (expected {want}) -> {'OK' if good else 'UNEXPECTED'}\n{out}")
        rows.append(f"| {name} | {want} | {got} | {'OK' if good else 'UNEXPECTED'} |")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"### evalkit gate (synthetic, {a.days} day(s), seed {a.seed})\n| check | expected exit | exit | result |\n|---|---|---|---|\n")
            f.write("\n".join(rows) + "\n\n")
            f.write("```\n" + checks[0][3] + "\n```\n")
            f.write("#### incident cases (canned model answers)\n```\n" + checks[2][3] + "\n```\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
