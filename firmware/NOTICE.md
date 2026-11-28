# Vault Firmware — attribution and license scope

Vault Firmware is P3E's distribution of the BTC/ETH applet and the separate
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
