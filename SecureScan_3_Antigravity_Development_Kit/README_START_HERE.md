# SecureScan 3.0 — Antigravity development kit
This is the full target scope, not an implementation or a verified repository audit. It contains the original 26-section blueprint, 22 engineering specifications, all 18 phase prompts, bootstrap/review/fix prompts and planning registries. No existing source files are modified.

## Setup
1. Open your existing SecureScan repository in Antigravity. Back up your current work and inspect Git status. Create a new feature branch when safe; preserve uncommitted changes.
2. Extract this kit outside the repository first. Copy `docs/`, `prompts/`, and `planning/` into the existing workspace, merging rather than overwriting existing files. Review `AGENTS.md` and merge it with any existing workspace instructions. Keep the kit README as an optional reference.
3. Open a new Antigravity conversation in that workspace. Paste the contents of `prompts/00_START_HERE.md`. It directs the agent to Phase 01, the actual repository audit.
4. Review the generated audit and phase report. Use `prompts/19_REVIEW_GATE.md` to independently check the current phase. If blocked, use `prompts/20_FIX_BLOCKERS.md`. Only continue after evidence-backed PASS and your review.
5. For each next phase, paste: `Read AGENTS.md and planning/PROGRESS.md. Execute prompts/PHASE_02.md only. Follow the mandatory gate and stop for review.` Change the number as you advance through 18.
6. For a large phase, have Antigravity split work into small batches with the same gate; do not mark the phase complete until all required work is verified.

## Inputs to supply when requested
Repository access; local runtime/OS/RAM details; existing environment variable NAMES (not values); approved fixture environments; test accounts; authorized scoped connectors; customer-provided performance thresholds and business assumptions; official regulatory sources and qualified review. Use a local secret vault or environment configuration, never paste keys into agent chats. No paid APIs required for local development, but managed public compute is not guaranteed free.

## Important
All selected tools and policy packs require current version/license and legal verification. The kit intentionally does not supply production secrets, unrestricted scanner scripts, fabricated benchmarks, or automatic deployment. The registry JSON files are planning manifests, not executable engine/agent configuration. Phase 06 defines all roles; later phases supply real engines. Phase 18 is the full release gate, not an MVP.
