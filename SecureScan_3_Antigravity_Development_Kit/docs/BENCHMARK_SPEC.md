# Benchmark Spec

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Maintain versioned ground truth with clean and vulnerable cases, supported categories, revision and expected outcome. Separate tuning from held-out evaluation. Precision=TP/(TP+FP); recall=TP/(TP+FN); report denominators and confidence intervals where appropriate. Duplicate and false-positive reduction compare same cases/configuration; report recall tradeoff. Compare individual tools, aggregation, single agent, Swarm, Swarm+Atlas and full system at comparable budgets. Record versions, hardware, duration, costs, failures and coverage. No metric when denominator zero; publish not measured. Use isolated fixtures only.

## Governing blueprint extracts

### Benchmark and acceptance criteria

| Metric | Proposed target |
|---|---|
| Vulnerability precision | At least 95% on selected benchmarks |
| Vulnerability recall | At least 90% on supported categories |
| Known functional failure detection | At least 95% |
| Build failure classification | At least 95% |
| Duplicate reduction | At least 80% |
| False-positive reduction | At least 30% relative to baseline |
| Finding provenance | 100% for validated findings |
| Retest correctness | At least 95% |
| Accepted agent output schema validity | 100% |
| Required release-gate correctness | 100% on defined fixtures |
| Unauthorized executions, cross-tenant leaks, raw credential leaks, unsupported compliance claims, fabricated results | Zero observed in defined tests |

Use OWASP Benchmark, Juice Shop, WebGoat, crAPI, controlled APIs and database fixtures, known vulnerable and clean samples, broken builds, synthetic personal data and isolated load tests. Compare individual scanners, aggregation, single-agent AI, Swarm, Swarm+Atlas and complete SecureScan. Publish reproducible configurations, coverage, results, uncertainty and failures. These are targets, not attained results.

Research direction: Evidence-Grounded Multi-Agent Application Assurance with Cross-Domain Remediation Verification and Regulatory Intelligence.
