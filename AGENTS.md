# Repository guidance

This repository contains card firmware sources, builds, releases and offline
firmware tests. Desktop UI and Python host-library work belong in the wallet
repository. Keep commits focused on requested work. Use Vault branding without
personal-name branding or speculative feature lists.

Preserve upstream copyrights, licenses, AIDs and protocol compatibility. Never
commit credentials, wallet state or private hardware reports. Do not weaken
PIN, secure-channel, signing or recovery checks.

Use the build commands in `firmware/README.md`. Tests are simulator-only and
must not install, erase or connect to a physical card. Source/binary changes
need converter and relevant simulator checks. Documentation changes need link
checks; release tooling changes need its offline guard tests.

Original release tags and artifacts are immutable. Current release metadata
must verify their pinned hashes before any update. Keep qualification limits
accurate and preserve the original source commit for archive verification.
