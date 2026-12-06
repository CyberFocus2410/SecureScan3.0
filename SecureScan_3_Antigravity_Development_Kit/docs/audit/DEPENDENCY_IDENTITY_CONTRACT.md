# Dependency identity contract

## Phase 01.13 npm identity contract

Supported npm v2/v3 lock slots supply the component name and version. Optional explicit names must match the ordinary or scoped slot identity. Supported declarations resolve against their slot or an ancestor's hoisted slot and must match exact versions or supported semantic ranges. Missing resolutions, contradictory names or versions, unsupported aliases and workspace inputs cannot satisfy coverage. Strict JSON decoding applies to both the manifest and lock before these checks. `npm-lock-identity-v1` labels the lock identity check and `npm-input-validation-v2` is required for current assurance. [Strict input contract](STRICT_DEPENDENCY_INPUT_CONTRACT.md)
