# Risk Engine Spec

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Inputs: asset criticality, likelihood range, impact distribution, currency, time horizon, downtime costs, recovery costs, mitigation cost and residual likelihood/impact. Deterministic single-event expectation and scenario sensitivity; optional reproducible seeded simulation. Validate units, nonnegative amounts and probabilities in [0,1]. Separate operational estimates from statutory ceilings. Avoid double counting correlated losses. Every estimate shows assumptions and missing inputs. Test arithmetic, boundary values and reproducibility; never fabricate business inputs.

## Governing blueprint extracts

### Financial and operational risk

Reuse CyberRiskIQ concepts subject to ownership and licensing. Evaluate severity, likelihood, exposure, asset criticality, downtime, recovery costs, revenue, third-party reliability, performance limits and personal data sensitivity. Use customer assumptions, scenario distributions, uncertainty intervals and sensitivity analysis. Illustrative annual expected loss = annual incident probability × impact (for a single-incident model). At 20% probability and INR 25 lakh impact, expected loss is INR 5 lakh. Do not confuse statutory maximum penalties with expected fines or add ceilings into a predicted liability. Remediation cost and effectiveness must be separately estimated.
