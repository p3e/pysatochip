# Vault Firmware

Smart-card firmware for Bitcoin, Ethereum and Monero on the J3R180. BTC/ETH
and XMR run in separate applets.

[Wallet](https://github.com/p3e/vault-wallet) ·
[Releases](https://github.com/p3e/vault-firmware/releases) ·
[Build instructions](firmware/README.md) · [Credits](CREDITS.md)

| Package | Source | Release |
| --- | --- | --- |
| BTC / ETH | [Portable applet](firmware/btc-eth) | [0.1.0-pre.1](https://github.com/p3e/vault-firmware/releases/tag/vault-btc-eth-v0.1.0-pre.1) |
| XMR | [Funded-test build](firmware/xmr) | [0.1.0-pre.1](https://github.com/p3e/vault-firmware/releases/tag/vault-xmr-v0.1.0-pre.1) |

These are development prereleases. The XMR release includes a separate
[diagnostic candidate](firmware/xmr-candidate) for public test fixtures on an
empty spare. General recovery, card management policy and physical-security
qualification remain incomplete. See [qualification status](firmware/QUALIFICATION.md).

Downloads include CAPs, matching source and checksums. Original release tags
and firmware artifacts remain fixed; current credits and notices accompany
them as a separate attribution supplement.

## Build

Use JDK 17 or newer and the pinned Java Card SDK described in the build guide.

```sh
cd firmware
export JAVACARD_SDK=/path/to/jc320v25.0_kit
./gradlew :btc-eth:convertJavacard :xmr:convertJavacard :xmr-candidate:convertJavacard
./gradlew :btc-eth:test :xmr-candidate:test
```

These tasks use the simulator and do not install or erase a physical card.
Original authorship and license headers are retained. See [credits](CREDITS.md),
[license scope](firmware/NOTICE.md) and the [license](LICENSE).
