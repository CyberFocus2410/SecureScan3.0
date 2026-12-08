#!/usr/bin/env python3
"""gate_check.py - evidence-producing gate runner for the SecureScan 3.0 autonomous run.

Usage:
  python scripts/gate_check.py status          # ledger summary + next unblocked work orders
  python scripts/gate_check.py baseline        # regression ratchet (tests, warnings, clean tree)
  python scripts/gate_check.py phase <id>      # run that work order's gate commands, store evidence, set VERIFIED
  python scripts/gate_check.py all             # re-run baseline + every VERIFIED phase gate

Rules enforced here (so they do not depend on an agent's say-so):
  * Evidence is only written from commands this script actually ran (exit code + output digest + git SHA).
  * A phase becomes VERIFIED only if every gate command passes, the baseline ratchet passes,
    and planning/reviews/<id>.md exists with no line starting "BLOCKER:" or "MAJOR:" marked open ("[ ]").
  * High-water marks (passed tests) only increase; warnings may not increase.
Configuration lives in planning/gates.json. Adapt commands to the real repo layout in WO-00.
"""
import hashlib, json, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "planning"
EVID = PLAN / "evidence"
REVIEWS = PLAN / "reviews"
PROGRESS = ROOT / "autonomy" / "PROGRESS.md"
GATES = PLAN / "gates.json"
HIGH = PLAN / "highwater.json"


def sh(cmd, cwd=None, timeout=3600):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, shell=True, cwd=ROOT / (cwd or "."), capture_output=True,
                           text=True, timeout=timeout)
        out, code = (p.stdout or "") + (p.stderr or ""), p.returncode
    except subprocess.TimeoutExpired as e:
        out, code = f"TIMEOUT after {timeout}s\n{(e.stdout or '')}", 124
    return code, out, round(time.time() - t0, 1)


def git_sha():
    c, o, _ = sh("git rev-parse HEAD")
    return o.strip() if c == 0 else "NO_GIT"


def tree_clean():
    c, o, _ = sh("git status --porcelain")
    return c == 0 and o.strip() == "", o.strip()


def load(p, default):
    return json.loads(p.read_text()) if p.exists() else default


def parse_pytest(out):
    def n(word):
        m = re.findall(rf"(\d+) {word}", out.splitlines()[-1] if out.strip() else "")
        return int(m[-1]) if m else 0
    tail = "\n".join(out.strip().splitlines()[-5:])
    nums = {}
    for w in ("passed", "failed", "skipped", "deselected", "xfailed", "xpassed", "error", "errors", "warnings", "warning"):
        m = re.findall(rf"(\d+) {w}\b", tail)
        nums[w] = int(m[-1]) if m else 0
    nums["errors"] += nums.pop("error", 0)
    nums["warnings"] += nums.pop("warning", 0)
    return nums


def cmd_baseline(cfg, quiet=False):
    b = cfg["baseline"]
    code, out, secs = sh(b["backend_tests"], b.get("cwd"))
    r = parse_pytest(out)
    hw = load(HIGH, {"passed": 0, "warnings": None})
    problems = []
    if r["failed"] or r["errors"]:
        problems.append(f"unexpected failures/errors: failed={r['failed']} errors={r['errors']}")
    if r["passed"] == 0:
        problems.append("no tests passed/collected - runner misconfigured?")
    if r["passed"] < hw["passed"]:
        problems.append(f"REGRESSION: passed {r['passed']} < high-water {hw['passed']}")
    if hw["warnings"] is not None and r["warnings"] > hw["warnings"]:
        problems.append(f"warnings increased {hw['warnings']} -> {r['warnings']}")
    if b.get("require_zero_warnings") and r["warnings"] > 0:
        problems.append(f"warnings must be 0 (found {r['warnings']})")
    clean, dirty = tree_clean()
    if b.get("require_clean_tree", True) and not clean:
        problems.append("working tree not clean:\n" + dirty[:500])
    ok = not problems and code == 0
    if ok:
        HIGH.write_text(json.dumps({"passed": max(r["passed"], hw["passed"]),
                                    "warnings": r["warnings"] if hw["warnings"] is None else min(hw["warnings"], r["warnings"])}, indent=2))
    rec = {"gate": "baseline", "ok": ok, "exit": code, "counts": r, "problems": problems,
           "output_sha256": hashlib.sha256(out.encode()).hexdigest(), "git": git_sha(), "secs": secs,
           "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    EVID.mkdir(parents=True, exist_ok=True)
    (EVID / "baseline.json").write_text(json.dumps(rec, indent=2))
    if not quiet:
        print(json.dumps(rec, indent=2))
        if not ok:
            print("--- tail of output ---\n" + "\n".join(out.splitlines()[-30:]))
    return ok


def review_ok(pid):
    f = REVIEWS / f"{pid}.md"
    if not f.exists():
        return False, f"missing review file {f.relative_to(ROOT)}"
    open_items = [l for l in f.read_text().splitlines() if re.match(r"\s*[-*]?\s*\[ \]\s*(BLOCKER|MAJOR):", l)]
    return (not open_items), f"{len(open_items)} open BLOCKER/MAJOR items" if open_items else ""


def set_status(pid, status):
    if not PROGRESS.exists():
        return
    txt = PROGRESS.read_text()
    pat = re.compile(rf"^(\|\s*{re.escape(pid)}\s*\|[^|]*\|\s*)([A-Z_]+)(\s*\|)", re.M)
    PROGRESS.write_text(pat.sub(rf"\g<1>{status}\g<3>", txt, count=1))


def cmd_phase(cfg, pid, skip_review=False):
    ph = cfg["phases"].get(pid)
    if not ph:
        print(f"No gate defined for '{pid}' in planning/gates.json - add commands BEFORE building (tests-first).")
        return False
    if not ph.get("commands"):
        print(f"Gate '{pid}' has no commands; refusing to verify an empty gate.")
        return False
    results, ok = [], True
    for c in ph["commands"]:
        code, out, secs = sh(c["cmd"], c.get("cwd"), c.get("timeout", 3600))
        passed = code == c.get("expect_exit", 0)
        if passed and c.get("must_contain") and c["must_contain"] not in out:
            passed = False
        if passed and c.get("must_not_contain") and c["must_not_contain"] in out:
            passed = False
        ok &= passed
        results.append({"name": c["name"], "cmd": c["cmd"], "exit": code, "passed": passed, "secs": secs,
                        "output_sha256": hashlib.sha256(out.encode()).hexdigest(),
                        "output_tail": "\n".join(out.splitlines()[-15:])})
        print(("PASS " if passed else "FAIL ") + c["name"])
        if not passed:
            print("\n".join(out.splitlines()[-25:]))
    base_ok = cmd_baseline(cfg, quiet=True) if ph.get("run_baseline", True) else True
    rev_ok, rev_msg = (True, "") if skip_review else review_ok(pid)
    final = ok and base_ok and rev_ok
    rec = {"gate": pid, "ok": final, "commands_ok": ok, "baseline_ok": base_ok, "review_ok": rev_ok,
           "review_note": rev_msg, "results": results, "git": git_sha(), "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    prev = load(EVID / f"{pid}.json", {})
    rec["prev_digest"] = prev.get("digest", "")
    rec["digest"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
    EVID.mkdir(parents=True, exist_ok=True)
    (EVID / f"{pid}.json").write_text(json.dumps(rec, indent=2))
    print(f"\nGate {pid}: {'VERIFIED' if final else 'NOT VERIFIED'} "
          f"(commands={ok} baseline={base_ok} review={rev_ok} {rev_msg})  digest={rec['digest'][:12]}")
    if final:
        set_status(pid, "VERIFIED")
    return final


def ledger():
    rows = {}
    if PROGRESS.exists():
        for m in re.finditer(r"^\|\s*([0-9A-Z.F-]+)\s*\|([^|]*)\|\s*([A-Z_]+)\s*\|", PROGRESS.read_text(), re.M):
            if m.group(3) in {"NOT_STARTED", "IN_PROGRESS", "IN_REVIEW", "VERIFIED", "REOPENED", "BLOCKED_HUMAN", "BLOCKED_DEP"}:
                rows[m.group(1)] = (m.group(2).strip(), m.group(3))
    return rows


def cmd_status(cfg):
    rows = ledger()
    deps = cfg.get("deps", {})
    done = {k for k, (_, s) in rows.items() if s == "VERIFIED"}
    print(f"{len(done)}/{len(rows)} work orders VERIFIED\n")
    ready = []
    for k, (title, s) in rows.items():
        if s in ("NOT_STARTED", "IN_PROGRESS", "REOPENED"):
            missing = [d for d in deps.get(k, []) if d not in done]
            if not missing:
                ready.append((0 if s == "REOPENED" else 1, k, title, s))
            else:
                print(f"  waiting  {k:5} {title}  (needs {', '.join(missing)})")
    print()
    for _, k, title, s in sorted(ready):
        print(f"  READY    {k:5} {title}  [{s}]")
    blocked = [k for k, (_, s) in rows.items() if s == "BLOCKED_HUMAN"]
    if blocked:
        print("\n  parked for human:", ", ".join(blocked))
    if not ready:
        left = [k for k, (_, s) in rows.items() if s not in ("VERIFIED", "BLOCKED_HUMAN")]
        print("\nNothing ready." + (" Remaining but dependency-blocked: " + ", ".join(left) if left else
                                    " All done or parked -> run final verification (ACCEPTANCE_GATES F)."))


def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(2)
    cfg = load(GATES, None)
    if cfg is None:
        print("planning/gates.json missing"); sys.exit(2)
    a = sys.argv[1]
    if a == "status":
        cmd_status(cfg)
    elif a == "baseline":
        sys.exit(0 if cmd_baseline(cfg) else 1)
    elif a == "phase" and len(sys.argv) > 2:
        sys.exit(0 if cmd_phase(cfg, sys.argv[2]) else 1)
    elif a == "all":
        ok = cmd_baseline(cfg)
        for pid in [k for k, (_, s) in ledger().items() if s == "VERIFIED"]:
            ok &= cmd_phase(cfg, pid)
        sys.exit(0 if ok else 1)
    else:
        print(__doc__); sys.exit(2)


if __name__ == "__main__":
    main()
