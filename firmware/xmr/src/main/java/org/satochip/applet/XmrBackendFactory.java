/* SPDX-License-Identifier: AGPL-3.0-or-later */
package org.satochip.applet;
import javacard.security.*;
import javacardx.crypto.Cipher;
final class XmrBackendFactory {
    static MoneroAccountBackend create(byte[] shared,RandomData random,KeyAgreement xy,Cipher aes){
        return new MoneroEngine(shared,Biginteger.buffer1,Biginteger.buffer2,random,xy,
            Biginteger.borrowRsaForMonero(),HmacSha512.borrowDigestForMonero(),aes,
            XmrProfile.INSTALL_DIAGNOSTICS,XmrProfile.ASSISTED_ENABLED);
    }
}
