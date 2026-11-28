P3E's first **Vault Firmware BTC / ETH** prerelease for Java Card 3.0.4.

Includes the current portable Satochip-derived source, a newly built CAP,
corresponding source archive, SHA-256 checksums, attribution and build instructions.
The wallet AID and protocol namespace remain compatible with existing clients.
The CAP also contains the existing NDEF helper.

The converter passed and 35 simulator tests passed, with five skipped. This new
binary has not been hardware-qualified during packaging and is not the older
0.16-0.2 CAP bundled with the desktop application. The distribution version is
separate from the applet's internal protocol version.

The source archive contains both currency applets and the separately labelled
XMR diagnostic candidate. `SHA256SUMS` covers the complete distribution; each
release attaches its relevant CAP files. The original Python SDK remains in
the repository; this release does not rename or release that Python package.

See `firmware/QUALIFICATION.md` and `firmware/releases/0.1.0-pre.1/VALIDATION.json`
in the source archive for test scope and remaining limitations. Original
copyright and license notices are preserved. No production certification is claimed.
