# 00_START_HERE — SecureScan 3.0 autonomous build kit for Antigravity

## What's in the kit
| File | Put it at | Purpose |
|---|---|---|
| `MASTER_PROMPT.md` | repo root | The single prompt you paste. Starts the loop, defines when it may stop. |
| `AGENTS.md` | repo root (merge if one exists) | Permanent invariants + git/verification rules. |
| `autonomy/RUN_PROTOCOL.md` | `autonomy/` | Loop, hard-stop list, parallel lanes, review rules, issue handling. |
| `autonomy/WORK_ORDERS.md` | `autonomy/` | WO-00 → WO-18 + final sweeps, each with tests and exit gate. |
| `autonomy/ACCEPTANCE_GATES.md` | `autonomy/` | Definition of "done" + final verification checklist. |
| `autonomy/PROGRESS.md` | `autonomy/` | The agent's persistent memory/state ledger. |
| `scripts/gate_check.py` | `scripts/` | Runs gates, stores evidence, enforces regression ratchet. |
| `planning/gates.json` + stubs | `planning/` | Gate commands/dependencies; DECISIONS, ISSUES, DEBT. |
| `HANDOFF.md` | repo root | Agent writes items only a human can do. |

## Setup (10 minutes)
1. **Open your LOCAL workspace**, not a fresh clone. Your Phase 02 work (branch `feature/phase02-platform-foundation`,
   374 tests) is not visible on GitHub `main` — the public `SecureScan3.0` repo still shows the SecureScan 2.0 README
   with 164 tests. If that branch exists only locally, push it to a branch first so it can't be lost
   (`git push origin feature/phase02-platform-foundation`).
2. `git checkout feature/phase02-platform-foundation && git status` (must be clean).
3. Copy the kit files into the repo as in the table. Commit them: `git commit -m "chore: autonomous run kit"`.
4. In Antigravity open the workspace, attach (or reference with @) these files: `MASTER_PROMPT.md`, `AGENTS.md`,
   and the whole `autonomy/` folder. Also attach the Master Plan PDF (put a copy in `docs/`).
5. Set Antigravity to run with the most autonomy you're comfortable with (terminal + browser allowed inside the
   workspace). Keep it **off** anything that touches production, your real secrets, or accounts. Use throwaway
   test credentials only.
6. Paste `MASTER_PROMPT.md` as the first message. Enable multiple agents in the Agent Manager so the reviewer
   and the lanes can run as separate agents.

## What to expect (please read)
- **It will not finish in one sitting.** Your own plan estimates 12–18 months for six developers. An agent can
  compress a lot of that, but sessions hit context/quota limits. The kit is built for that: state lives in
  `PROGRESS.md`, and resuming is one line:
  `Resume SecureScan 3.0 run: follow MASTER_PROMPT.md using autonomy/PROGRESS.md.`
- **It will stop for a few things only a human can do**: real secrets/accounts, production deploy, merging to protected
  branches, legal sign-off (DPDP interpretation), independent third-party pen test, formal release approval,
  and verifying real sandbox isolation if Antigravity's environment can't run the isolation tech. It parks those in
  `HANDOFF.md` and keeps building everything else, so the run only ends when nothing unblocked remains.
- **"Verified" is enforced by the script**, not by the agent's claim: `python scripts/gate_check.py phase <id>` must
  pass, the regression count may never drop below its high-water mark, and a review file must exist with no open
  BLOCKER/MAJOR items.
- **Honest limit:** the agent reviewing its own family of work is weaker than an independent human. The reviewer-agent
  setup helps but doesn't replace the independent security assessment your plan requires; that stays in HANDOFF.md.
- I haven't seen your local repo, the Dev Kit folder, or `Upgrade/`. The kit is written to *reconcile* with them
  (WO-00 reads them first and logs conflicts) rather than overwrite. The gate commands in `gates.json` are starters;
  WO-00 adapts them to the real layout.

## Things I noticed in the public repo that WO-00 will chase
- README says "SecureScan 2.0", 164 tests, and clone URL points at `SecureScan` (not `SecureScan3.0`).
- Claims like "100% test coverage" and "100% up" fallback chains, plus DAST/BOLA/TLS engines described as working,
  conflict with your plan's table saying dynamic/runtime execution is currently **unavailable**. Either the code is gated
  off (then docs must say so) or something is executable that shouldn't be.
- The DPDP phase dates in the README need re-verifying against official sources; as of 6 Dec 2026 the 13 Nov 2026
  phase is already in force and 13 May 2027 is upcoming.
- `.env.render` / `.env.vercel` existed in the older repo; WO-00 checks nothing real was committed.
