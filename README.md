# Vault

Smart-card wallet firmware by **P3E**, for Bitcoin, Ethereum and Monero on the
J3R180. BTC/ETH and XMR run in separate applets.

[Releases](https://github.com/p3e/vault-firmware/releases) ·
[Build instructions](firmware/README.md) ·
[Credits](CREDITS.md) ·
[Qualification status](firmware/QUALIFICATION.md)

## Firmware

| Package | Source | Download |
| --- | --- | --- |
| BTC / ETH | [Portable applet](firmware/btc-eth) | [0.1.0-pre.1](https://github.com/p3e/vault-firmware/releases/tag/vault-btc-eth-v0.1.0-pre.1) |
| XMR | [Funded-test build](firmware/xmr) | [0.1.0-pre.1](https://github.com/p3e/vault-firmware/releases/tag/vault-xmr-v0.1.0-pre.1) |

The XMR release also contains a separately labelled
[diagnostic candidate](firmware/xmr-candidate) for public test fixtures on an
empty spare. It is an experimental build of the XMR applet, not another currency
applet. SOL is not supported.

**These are development prereleases.** XMR has completed a mainnet self-transfer,
but general recovery, card management policy and physical-security qualification
remain incomplete. Normal XMR installation and sending remain gated in the
desktop application. See [the measured results and limits](firmware/QUALIFICATION.md).

Downloads include CAP files, corresponding source and SHA-256 checksums.
The original release tags and binary artifacts stay fixed. Updated project
branding and attribution accompany them in the release descriptions and
attribution supplement.

## Build and develop

```sh
git clone https://github.com/p3e/vault-firmware.git
cd vault-firmware/firmware
export JAVACARD_SDK=/path/to/jc320v25.0_kit
./gradlew :btc-eth:convertJavacard :xmr:convertJavacard :xmr-candidate:convertJavacard
./gradlew :btc-eth:test :xmr-candidate:test
```

Use JDK 17 or newer. The [build guide](firmware/README.md) pins the SDK revision
and explains source verification. These tasks use the simulator and do not
install or erase a physical card.

This repository contains firmware and the retained Python SDK. The Vault desktop
application is not included. The SDK keeps the `pysatochip` import name and
`satochip-cli` command for compatibility; see the
[SDK guide](docs/PYTHON_SDK.md) and [CLI reference](README-CLI.md).

## Credits and licenses

Vault builds on work by **Toporin and the Satochip contributors**, the
**Monero Project**, **Ledger**, **Status/Keycard**, **MUSCLE**, the
**Radboud OV-chip team**, **JCMathLib**, **JCEd25519**, **c25519**,
**Electrum**, **Electron Cash**, and the tool and library authors listed in
[CREDITS.md](CREDITS.md). That file maps code and references to their upstream
repositories, authors, revisions where recorded, and license notices.

P3E maintains this distribution and its Vault-specific work. Original authorship
and license headers remain intact. The firmware and Python SDK have different
license scopes; see [the license map](firmware/NOTICE.md), the
[firmware license](firmware/LICENSE), and the [SDK license](LICENSE).
Vault is an independent project, with no implied upstream endorsement.
