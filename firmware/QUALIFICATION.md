# Qualification at publication

Vault Firmware 0.1.0-pre.1 is a development prerelease, not production certification.

## BTC / ETH

This distribution builds the current portable source with Monero's backend
disabled. Its CAP is freshly built and is not represented as byte-identical to
the older `satochip-v0.16-0.2.cap` bundled with the desktop app. Converter and
simulator results are recorded in VALIDATION.json. This new CAP has not been
flashed during release packaging.

## XMR funded-test-v2

The released CAP is the exact binary tested on a J3R180 for a 0.001 XMR mainnet
self-transfer. Card signing measured 14.639 seconds in that run; preparation
through signing took 75.315 seconds. Network reads, scanning and confirmations
are separate costs. This is one measurement, not a latency guarantee.

Two remote HTTPS nodes agreed on the tested chain data; that is corroboration,
not independently synchronized local consensus. Returned outputs were recognized
after reset. The app cleared its wallet view on disconnect. This profile has
diagnostics disabled and uses host-assisted signing with card-side verification.
No private wallet credentials, addresses, transaction IDs or user backups are
included in the release.

## XMR diagnostic candidate

The additional `diagnostic` CAP contains the latest materialized fused-scanner,
inventory and migration-freeze candidate. Empty-spare hardware samples reduced
transaction binding from 7.846 to 3.260 seconds and an owned-output scan from
9.839 to 6.898 seconds. These are single-operation samples, not full transaction
timings. This binary has diagnostics enabled and is restricted to public test
fixtures. It has not replaced the funded-test-v2 binary.

## Remaining limits

General recovery still needs a complete history strategy, journal-capacity
handling and a qualified handoff protocol. Migration freeze does not implement
durable destination quarantine, terminal source retirement and destination
activation. Do not treat it as complete recovery or permission to erase a source.

Physical power/EM leakage, fault injection, native secret erasure and final card
management policy have not been independently qualified. The custom native
arithmetic use is not covered merely by the underlying chip's certification.
Simulator checks and successful transactions cannot establish those properties.

The normal application release gates remain closed. Rebranding and publishing
these artifacts do not change those gates or create a security audit claim.
