# Vault

P3E smart-card firmware for Bitcoin, Ethereum and Monero, targeting the J3R180.

| Package | Source | Release scope |
| --- | --- | --- |
| BTC / ETH | `btc-eth/` | Portable Satochip-derived applet; fresh build from the published source |
| XMR | `xmr/` | Exact source of the funded-test-v2 build used for a successful mainnet self-transfer |
| XMR diagnostic candidate | `xmr-candidate/` | Separate build of the XMR applet with fused scanning and migration-freeze experiments; public fixtures only |

These are prereleases. The XMR diagnostic candidate is not a third currency
applet and must not hold funds. Normal XMR installation, sending and general
recovery remain gated in the desktop application. See [qualification](QUALIFICATION.md).

## Build

Use JDK 17 or newer, the included Gradle 8.10 wrapper, and Oracle's Java Card
3.2 v25.0 kit with the 3.0.4 target API. The verified SDK mirror revision is
`b8a59c0e76454a0c8542dc49cd8b442fa6fd100c` of
[oracle_javacard_sdks](https://github.com/martinpaljak/oracle_javacard_sdks).
Obtain the SDK subject to its license and point `JAVACARD_SDK` at its
`jc320v25.0_kit` directory. The SDK is not part of these downloads.

```sh
cd firmware
export JAVACARD_SDK=/path/to/jc320v25.0_kit
./gradlew :btc-eth:convertJavacard :xmr:convertJavacard :xmr-candidate:convertJavacard
./gradlew :btc-eth:test :xmr-candidate:test
```

CAP files are written to each module's `build/javacard/` directory. All tests
above use the simulator; no task installs, erases or connects to a physical card.
The XMR simulator substitutes an instrumented owner backend and an RSA square
adapter; those adapters cannot enter the CAP build. The owner tests do not prove
the native cryptographic implementation or physical security.

The XMR sources are materialized snapshots, including their fixed `XmrProfile`.
There is no dependency on private reports, local wallet files or research folders.
Source hashes and CAP component hashes are recorded in the release manifest.
CAP ZIP timestamps can differ on rebuild; compare `.cap` component contents with
the following command after building all three modules:

```sh
python3 scripts/verify_release.py --rebuilt --source-commit 319a7c03a6b046bfc7a002f81f6b3d9614af3912
```

The manifest belongs to that original release commit. Current documentation and
branding may evolve without rewriting its source archive, checksums or tags.
To reproduce the complete original archive, check out either release tag and
run its `package_release.py`; the archive is immutable. Current attribution is
also supplied separately on the release page.

## Compatibility

| Build | Package AID | Wallet applet AID |
| --- | --- | --- |
| BTC / ETH | `5361746F43686970` | `5361746F4368697000` |
| XMR funded-test-v2 | `F05641554C54584D` | `F05641554C54584D01` |
| XMR diagnostic candidate | `F05641554C545851` | `F05641554C54585101` |

BTC/ETH also includes the existing NDEF helper applet. A card installation is
not an upgrade of a saved wallet: deleting an applet deletes its card state.
The XMR build requires the Vault authenticated provisioning/host protocol and a
verified recovery plan; a generic CAP loader alone does not configure a wallet.
This publication contains firmware and the existing Python SDK, not the Vault
desktop application or a newly qualified installer. SOL is not supported.

Read the [complete credits](../CREDITS.md), [attribution](NOTICE.md) and the [license](LICENSE) before redistribution.
