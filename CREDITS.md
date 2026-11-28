# Credits

Sources and dependencies used by the card firmware. Original authorship and
license headers are retained.

## Firmware source and research

| Project and authors | Contribution to Vault | Provenance and notices |
| --- | --- | --- |
| [SatochipApplet](https://github.com/Toporin/SatochipApplet), Toporin and contributors | BTC/ETH applet; BIP32, PIN and secure-channel code; shared helpers used by the standalone XMR owner | Base commit [`3e99a03`](https://github.com/Toporin/SatochipApplet/tree/3e99a03a84a3ffb83b3245400d62931a2f2d0cce), with Vault changes. [AGPL distribution license](firmware/LICENSE); individual LGPL, GPL and other headers retained. |
| [MUSCLE / MuscleApplet](https://github.com/martinpaljak/MuscleApplet), Tommaso Cucinotta, David Corcoran and contributors | CardEdge framework inherited through Satochip | [`CardEdge.java` at d005f36](https://github.com/martinpaljak/MuscleApplet/blob/d005f36209bdd7020bac0d783b228243126fd2f8/src/com/musclecard/CardEdge/CardEdge.java); original notices in `Satochip.java` and `SecureChannel.java`; [LGPL-2.1](firmware/licenses/LGPL-2.1). |
| OV-chip 2.0, Digital Security group, Radboud Universiteit Nijmegen | Big-integer implementation inherited through Satochip | The original `Biginteger.java` header credits the 2008–2009 project. That header is retained in all three source profiles; [GPL-2.0-or-later](firmware/licenses/GPL-2). No exact upstream revision is recorded. |
| [JCMathLib](https://github.com/OpenCryptoProject/JCMathLib), Vasilios Mavroudis, Petr Švenda and contributors | RSA-assisted multiplication/modulo techniques adapted in `Biginteger.java`; reference for the native arithmetic research | The method-level source attribution is retained; [MIT notice](firmware/licenses/LICENSE-JCMathLib). The inherited code does not record an exact JCMathLib revision. |
| [Status Keycard](https://github.com/status-im/status-keycard), Status Research & Development GmbH and contributors | NFC `NDEFApplet.java` and `SharedMemory.java` in the BTC/ETH package | Source headers identify commit [`146c049`](https://github.com/status-im/status-keycard/tree/146c049b45c2c20989214d2b37818e7b6222b0dd); [Apache-2.0 license](firmware/licenses/LICENSE-Keycard). |
| [Monero](https://github.com/monero-project/monero), The Monero Project and CryptoNote contributors | Curve constants and mapping references; scanning, key-image, RingCT/CLSAG and transaction-format references; independent host verification during development | Recorded revision [`1930461`](https://github.com/monero-project/monero/tree/193046172348f99863f9fc8087eb41f47b7d3cee), including `crypto-ops.c`, `crypto-ops-data.c`, `crypto.cpp`, `rctOps.cpp` and `rctSigs.cpp`. [License](firmware/licenses/LICENSE-Monero) and [notice](firmware/licenses/Monero-NOTICE). The Monero node/host implementation is not bundled in the CAP. |
| [Ledger Monero app](https://github.com/LedgerHQ/app-monero), Cédric Mesnil, Ledger SAS and contributors | Monero curve/mapping constants and protocol/signing reference, including `monero_crypto.c` and `monero_clsag.c` | Recorded revision [`3f0bed4`](https://github.com/LedgerHQ/app-monero/tree/3f0bed405b6abd5dcc79d108e0fcf5035961f6b7); [Apache-2.0 license](firmware/licenses/LICENSE-Ledger) and [notice](firmware/licenses/Monero-NOTICE). Vault does not contain Ledger's complete firmware. |
| [JCEd25519](https://github.com/dufkan/JCEd25519), Antonín Dufka | Wei25519 domain constants, Edwards/Weierstrass transform and encoding references used in the native arithmetic research | Local research checkout [`401e447`](https://github.com/dufkan/JCEd25519/tree/401e447bdc41c68c397e81f3a4fca4e977e2f61c); [MIT notice](firmware/licenses/LICENSE-JCEd25519). Its complete signing implementation is not used as Vault's XMR signer. |
| [c25519](https://www.dlbeer.co.nz/oss/c25519.html), Daniel Beer; [ncme/c25519](https://github.com/ncme/c25519), Nikolas Rösener | Edwards addition/doubling formulas and encoding reference underlying the Java Card curve research | Mirror revision [`d258c4d`](https://github.com/ncme/c25519/tree/d258c4df528b384d90d6c9b7d17af25c70505e62), notably `src/ed25519.c` and `src/edsign.c`; [retained MIT notice](firmware/licenses/LICENSE-c25519). The original formulas are described as public domain in the research record. |
| [Keccak team](https://keccak.team/keccak.html), Guido Bertoni, Joan Daemen, Michaël Peeters and Gilles Van Assche | Keccak-f[1600] specification and optimization references | Vault's Java implementation is independently written from the specification, with Monero's original Keccak domain suffix. This is specification credit, not a claim that an external Keccak codebase was copied. |

Vault-specific work includes the separate XMR owner, authenticated transport,
resource handling, scanning/signing integration, and the experimental
inventory/freeze path. Their individual AGPL/MIT headers remain in the source.
The frozen release manifest records the exact source hashes; a recorded
reference is not a claim that the complete upstream repository is shipped.

## Build, test and provisioning tools

These are build/runtime dependencies or development tools, not code embedded in
the CAP unless separately identified above.

| Project | Use |
| --- | --- |
| [Gradle](https://github.com/gradle/gradle) and [Apache Ant](https://github.com/apache/ant) | Build orchestration; the Gradle wrapper retains its Apache-2.0 notice. |
| [ant-javacard](https://github.com/martinpaljak/ant-javacard), Martin Paljak and contributors | CAP conversion through Gradle's Ant integration. |
| [Oracle Java Card](https://www.oracle.com/java/technologies/javacard-downloads.html) and [oracle_javacard_sdks mirror](https://github.com/martinpaljak/oracle_javacard_sdks) | Java Card API/converter toolchain; mirror revision `b8a59c0e76454a0c8542dc49cd8b442fa6fd100c`, `jc320v25.0_kit`, targeting 3.0.4. SDK redistribution is governed by its own terms and is not bundled here. |
| [OpenJDK](https://github.com/openjdk/jdk) | Java compiler and host JVM. |
| [JCardEngine](https://github.com/martinpaljak/JCardEngine), Martin Paljak and contributors; inherited [jCardSim](https://github.com/licel/jcardsim) work | Java Card simulator for owner/lifecycle and BTC/ETH tests. |
| [Satochip-Java](https://github.com/Toporin/Satochip-Java) | Java host command library used by firmware tests. |
| [bitcoinj](https://github.com/bitcoinj/bitcoinj) | Test-side Bitcoin/BIP32 utilities. |
| [Bouncy Castle Java](https://github.com/bcgit/bc-java) | Test-side cryptographic provider/reference operations. |
| [JUnit](https://github.com/junit-team/junit5) | Java test framework. |
| [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro) | Card-management tool used during local firmware development and provisioning; not bundled in this repository's firmware release. |
| [actions/checkout](https://github.com/actions/checkout) | GitHub Actions source checkout. |


See [license scope](firmware/NOTICE.md) and [license notices](firmware/licenses).
