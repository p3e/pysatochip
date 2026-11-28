/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Simulator adapter only. CAP conversion always selects src/card explicitly.
 */
package org.satochip.applet;
import javacard.security.*;
import javacard.framework.*;
import javacardx.crypto.Cipher;
final class XmrBackendFactory {
    // Simulator-only allocation faults and owner-binding observation. Neither
    // this adapter nor its non-cryptographic backend enters the CAP sources.
    static short calls,failure;
    static MoneroAccountBackend next;
    static MoneroAccountBackend create(byte[] shared,RandomData random,KeyAgreement xy,Cipher aes){
        calls++;
        if(failure==1)SystemException.throwIt(SystemException.NO_TRANSIENT_SPACE);
        if(failure==2)return null;
        return next==null?new Unavailable():next;
    }
    private static final class Unavailable implements MoneroAccountBackend {
        public void bindOwnerPIN(OwnerPIN owner){}
        private static void denied(){ISOException.throwIt((short)0x9c03);}
        public void openFromBip32Child(byte[] child,short offset){denied();}
        public short copyPublic(byte[] output,short offset){denied();return 0;}
        public short beginScan(byte[] output,short offset){denied();return 0;}
        public void bindTransaction(byte[] frame,short offset,short length){denied();}
        public short scanOutput(byte[] frame,short offset,short length,byte[] output,short out){denied();return 0;}
        public void endScan(byte[] frame,short offset,short length){denied();}
        public void prepareLegacy(byte[] frame,short offset,short length){denied();}
        public short signerCommand(byte op,byte[] frame,short offset,short length,byte[] output,short out){denied();return 0;}
        public boolean isSigning(){return false;}
        public boolean acceptsFreshPin(){return false;}
        public boolean permitsWithoutPin(byte op){return false;}
        public boolean isActive(){return false;}
        public boolean isTerminal(){return false;}
        public void close(){}
    }
}
