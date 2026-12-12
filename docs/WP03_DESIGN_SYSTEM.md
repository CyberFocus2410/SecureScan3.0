# SecureScan 3.0 — WP-03 Unified Design System

## Primitives (`frontend/src/components/ui/Primitives.tsx`)

WP-03 establishes a clean, light-first enterprise visual language built on existing React 18 + Tailwind CSS without adding any new frontend framework:

1. **`PageHeader`**: Standardized page title, optional engine/domain badge (e.g., `E06–E15`, `H-008 · H-013 · H-014`), subtitle, and right-aligned primary action slot.
2. **`MetricGrid` & `MetricCard`**: Responsive 1/2/4-column metric strip with restrained semantic tones (`default`, `success`, `warning`, `danger`) and optional provenance hint.
3. **`StatusBadge`**: Authoritative status pill normalizing canonical evidence states (`PASS`, `FAIL`, `NOT_VERIFIED`, `NOT_APPLICABLE`, `ERROR`) and capability states (`VERIFIED`, `OPERATIONAL`, `BLOCKED`, `CREDENTIALS_REQUIRED`, `CONFIGURATION_REQUIRED`, `READINESS_ONLY`, `COMPLETED`, `PARTIAL`, `deterministic_mock`).
4. **`SectionCard`**: Structured data-panel container with header, subtitle, optional filter/action slot, and consistent padding/borders.
5. **`RestrictedCapabilityBanner`**: Non-deceptive disclosure banner (`warning` or `info` tone) used wherever live capabilities require operator configuration (`H-013`, `H-014`), target ownership verification, or future work packages (WP-04/WP-05).
6. **`LoadingState`, `ErrorState`, `EmptyState`**: Consistent async lifecycle states with retry callbacks and honest empty-state explanations (zero findings never implies verified absence of risk).
7. **`EvidenceCodeBlock`**: Dark monospace evidence viewer that renders untrusted code/scanner excerpts strictly as escaped React text nodes (`<pre>{text}</pre>`) with explicit `parser-level masked` / untrusted-text labeling.
8. **`WorkspaceRequiredState`**: Actionable onboarding empty state prompting authenticated users without an active project to trigger `POST /api/v1/platform/workspace/bootstrap` ("Create Personal Workspace").

## Security & Accessibility Standards
- Zero `dangerouslySetInnerHTML` in any new component.
- All interactive controls use semantic `<button type="button">`, `<label>`, `<nav aria-label="...">`, and `role="status"` / `role="alert"` landmarks.
- Responsive layouts verified at desktop (`1440x900`) with horizontal-scroll-safe tables and navigation.
