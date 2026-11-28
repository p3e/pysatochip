# Vault — attribution and license scope

Vault is P3E's distribution of the BTC/ETH applet and the separate
Vault XMR applet. Branding does not replace the original authorship or licenses.
The technical `org.satochip` namespace, AIDs and protocol names are retained for
compatibility; this is not an official Satochip, Ledger or Trezor release.

The BTC/ETH source is based on Toporin/SatochipApplet, commit
`3e99a03a84a3ffb83b3245400d62931a2f2d0cce`, with local Vault development changes.
The XMR owner and shared helpers also derive from that project. Its distribution
license is GNU AGPL v3; see LICENSE. Individual source headers retain the
applicable LGPL-2.1-or-later (including MUSCLE-derived code), GPL-2.0-or-later
(OV-chip arithmetic), AGPL-3.0-or-later and MIT notices. Do not remove them.

Monero arithmetic and constants retain The Monero Project/CryptoNote notices
and Ledger reference attribution in `licenses/`. See each source header for
its specific provenance. Gradle wrapper files retain their Apache-2.0 notice.
The Java Card SDK and simulator are external dependencies and are not bundled.

The Python SDK at the repository root remains `pysatochip`, under its existing
LGPL v3 distribution license and individual file notices. The firmware license
does not replace that license or rename the Python package.

## Complete attribution

[CREDITS.md](../CREDITS.md) maps the reused source and research references to
their upstream repositories. In particular, the NFC helper derives from
Status/Keycard (Apache-2.0), and big-integer multiplication also derives from
OpenCryptoProject/JCMathLib (MIT). Their complete notices are retained in
`licenses/LICENSE-Keycard` and `licenses/LICENSE-JCMathLib` alongside the
existing Monero, Ledger, JCEd25519 and c25519 notices. SDK-specific notices are
under `../LICENSES/` and in the original Python headers.

The original 0.1.0-pre.1 archives are immutable. Their release descriptions link
to the current credits and provide a separate attribution supplement. This
documentation update does not change any CAP, Java implementation or protocol.
