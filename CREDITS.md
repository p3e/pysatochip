# Vault — credits and provenance

Vault is maintained by [P3E](https://github.com/p3e). Its firmware, host library
and research build on the projects below. The Vault name identifies this
distribution and its changes; it does not replace upstream authorship.

This inventory distinguishes adapted source, mathematical/protocol references,
external dependencies and work on the companion application. Original source
headers and license texts remain authoritative. No upstream endorsement or
security certification is implied.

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

## Retained Python SDK

| Project or contributor | Where used | License or attribution |
| --- | --- | --- |
| [pysatochip](https://github.com/Toporin/pysatochip), Toporin and contributors | The `pysatochip/` package, `satochip_cli.py`, tests and inherited SDK documentation | [LGPL v3 distribution license](LICENSE); Apache/MIT and individual headers retained. The Python package and command names remain unchanged for compatibility. |
| [Electrum](https://github.com/spesmilo/electrum), Thomas Voegtlin and the Electrum developers | `ecc.py`, the public-math code moved to `ec_math.py`, `electrum_mnemonic.py`, and constants/reference code | MIT-style headers in the files, also collected in [LICENSES/LICENSE-Electrum](LICENSES/LICENSE-Electrum). |
| [Electron Cash](https://github.com/Electron-Cash/Electron-Cash), Electron Cash and inherited Electrum contributors | `pysatochip/util.py`, which identifies the original `lib/util.py` and `lib/bitcoin.py` | [MIT license](LICENSES/LICENSE-Electron-Cash); source links retained in the module. |
| [bip44-constants](https://github.com/bitcoinjs/bip44-constants), BitcoinJS contributors | Coin constants adapted in `pysatochip/slip44.py` | [MIT notice](LICENSES/LICENSE-bip44-constants). |
| [Stephen Rothery / 3rdIteration](https://github.com/3rdIteration) | `pysatochip/SecretDecryption.py` | Original 2023 copyright and LGPL-3.0-or-later header retained. |
| [Eli Bendersky](https://eli.thegreenplace.net/2009/03/07/computing-modular-square-roots-in-python/) | Modular-square-root algorithm reference named in `ec_math.py` | Original source attribution retained; this is a reference credit, not a newly assigned license. |

Bitcoin derivation/signing tests cite the authors of the
[Bitcoin BIPs](https://github.com/bitcoin/bips), including BIP32, BIP327, BIP340,
BIP341 and BIP86. Coin types and blinding-key derivation also refer to
[SatoshiLabs SLIPs](https://github.com/satoshilabs/slips), including SLIP44 and
SLIP77. The corresponding comments and test-vector provenance remain intact.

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
| [Eclipse JDT](https://github.com/eclipse-jdt/eclipse.jdt.core) | ECJ compiler used in earlier standalone arithmetic probes; not the published Gradle build's compiler. |
| [actions/checkout](https://github.com/actions/checkout) | GitHub Actions source checkout. |

The Python SDK declares dependencies on
[pyscard](https://github.com/LudovicRousseau/pyscard),
[cryptography](https://github.com/pyca/cryptography),
[pyOpenSSL](https://github.com/pyca/pyopenssl),
[PyCryptodome](https://github.com/Legrandin/pycryptodome),
[pyaes](https://github.com/ricmoo/pyaes), and
[certifi](https://github.com/certifi/python-certifi).
The optional embedded backend uses
[embit](https://github.com/diybitcoinhardware/embit) and
[libsecp256k1](https://github.com/bitcoin-core/secp256k1).
CLI extras use [python-mnemonic](https://github.com/trezor/python-mnemonic),
[Click](https://github.com/pallets/click),
[websockets](https://github.com/python-websockets/websockets),
[python-nostr](https://github.com/jeffthibault/python-nostr), and
[cbor2](https://github.com/agronholm/cbor2).
[Python](https://github.com/python/cpython),
[setuptools](https://github.com/pypa/setuptools), and their dependency authors
provide the host/build environment. OpenSSL is supplied through the relevant
cryptography packages. These external packages retain their own licenses and
are resolved from the dependency declarations rather than vendored here.

## Companion application and development references

The desktop wallet is not included in this firmware repository. To credit the
broader Vault work without implying these projects are firmware dependencies:

- [Hallmark](https://github.com/nutlope/hallmark), including its Vantage theme,
  informed the desktop interface design.
- [Geologica](https://github.com/google/fonts/tree/main/ofl/geologica) supplied
  the desktop typeface under the SIL Open Font License.
- [GTK](https://gitlab.gnome.org/GNOME/gtk),
  [PyGObject](https://gitlab.gnome.org/GNOME/pygobject) and
  [WebKitGTK/WebKit](https://github.com/WebKit/WebKit) support the native wrapper.
- [NEAR Intents 1Click SDK](https://github.com/defuse-protocol/one-click-sdk-typescript)
  supplied quote-signature payload references and fixtures used by the desktop
  swap integration; its ISC notice is retained with that application.
- The [Ethereum JSON-RPC specification](https://ethereum.org/developers/docs/apis/json-rpc/),
  Bitcoin BIPs and Monero protocol sources informed the host transaction paths.
  Public RPC providers are services, not bundled source code.

## License map and release history

The repository-root [LICENSE](LICENSE) belongs to the Python SDK. The firmware
has its own [LICENSE](firmware/LICENSE), [NOTICE](firmware/NOTICE.md) and
[license directory](firmware/licenses/). SDK-specific supplementary notices are
in [LICENSES](LICENSES). Each file's original copyright and license still applies.

The `0.1.0-pre.1` release tags and original source/CAP assets refer to commit
`319a7c03a6b046bfc7a002f81f6b3d9614af3912`. Rebranding the repository does not
rewrite those artifacts. Their release pages link to this inventory and attach
a separate attribution supplement containing the updated credits and notices.
