/* Production port of the reviewed Vault research source.
 * SPDX-License-Identifier: MIT
 * Provenance and resource ownership: monero/PORT.md.
 * Same applet context only; no standalone applet or hardware installer.
 */
/* One non-reentrant transient arena for the two mutually exclusive helpers.
 * Native EC uses input/output/r only after helper cleanup. Never shared across
 * applet contexts, concurrent commands, objects with independent lifetimes,
 * or with an operation that retains an unfinished blind.
 */
package org.satochip.applet;
import javacard.security.RandomData;
import javacard.framework.JCSystem;
import javacard.framework.ISOException;
import javacardx.crypto.Cipher;
final class MoneroBlindingScratch {
    final byte[] r=MoneroField25519.ram((short)32),d=MoneroField25519.ram((short)32);
    final byte[] result=MoneroField25519.ram((short)32),factor=MoneroField25519.ram((short)32);
    // RSA processes bytes0..63; EC processes bytes0..64. No native in-place IO.
    final byte[] input,output;
    final RandomData random;
    final Cipher rsa;
    MoneroBlindingScratch(byte[] input,byte[] output,RandomData random,Cipher rsa){
        if(input==null||output==null||input==output||input.length<65||output.length<65
            ||JCSystem.isTransient(input)!=JCSystem.CLEAR_ON_DESELECT
            ||JCSystem.isTransient(output)!=JCSystem.CLEAR_ON_DESELECT||random==null||rsa==null)
            ISOException.throwIt((short)0x6a80);
        this.input=input;this.output=output;this.random=random;this.rsa=rsa;
        // The whole borrowed arrays are scratch for the duration of this lease.
        // In particular no unrelated BIP32/secp state may survive in their tails.
        clear();
    }
    void clear(){MoneroField25519.zero(r);MoneroField25519.zero(d);MoneroField25519.zero(result);MoneroField25519.zero(factor);MoneroField25519.zero(input);MoneroField25519.zero(output);}
}
