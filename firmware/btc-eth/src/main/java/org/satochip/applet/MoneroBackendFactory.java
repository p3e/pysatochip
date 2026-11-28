/* SPDX-License-Identifier: AGPL-3.0-or-later */
package org.satochip.applet;

import javacard.security.KeyAgreement;
import javacard.security.RandomData;
import javacardx.crypto.Cipher;

/** Portable builds retain the authenticated capability command, but allocate
 * no Monero keys or scratch and cannot open, scan or sign a Monero account. */
final class MoneroBackendFactory {
    static final boolean INSTALL_DIAGNOSTICS = false;
    static MoneroAccountBackend create(byte[] scratch, RandomData random, KeyAgreement agreement, Cipher aes) {
        return null;
    }
}
