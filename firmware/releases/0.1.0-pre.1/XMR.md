P3E's first **Vault Firmware XMR** prerelease for the J3R180.

Two explicitly separate builds of the XMR applet are provided:

- **`vault-xmr-0.1.0-pre.1.cap`** — exact funded-test-v2 binary used in a
  successful mainnet self-transfer. Diagnostics are disabled. Card signing was
  14.639 seconds in that run; preparation through signing was 75.315 seconds.
  This is one measured result, not a latency guarantee.
- **`vault-xmr-diagnostic-0.1.0-pre.1.cap`** — fused-scanner and migration-freeze
  research candidate, with diagnostics enabled. **Public test fixtures on an
  empty spare only; do not use it for funds.** This is not a production upgrade
  of the funded-test build.

Both CAPs have corresponding materialized source and reproduce the original
binary components with the documented toolchain. The candidate's 114 simulator
owner/lifecycle tests pass; those tests use instrumented adapters and do not
establish native cryptography or physical security.

General recovery, card management policy and physical-security qualification
remain incomplete. Migration freeze is not a complete recovery handoff. Normal
XMR installation and sending remain gated in the desktop app. Installing a CAP
alone does not provision the authenticated Vault wallet. SOL is not supported.

Includes complete source, build instructions, licenses, validation details and
SHA-256 checksums. No wallet secrets or user transaction identifiers are included.
The common source archive and checksum list cover both currency packages.
