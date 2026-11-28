/* SPDX-License-Identifier: AGPL-3.0-or-later
 * TEST ONLY: JCardEngine/BouncyCastle rejects public RSA exponent two. This
 * substitutes that native primitive, not the actual curve predicate. Excluded
 * from canonical CAP sources; never handles a private exponent or scalar.
 */
package org.satochip.applet;
import java.math.BigInteger;
import java.util.Arrays;
import javacard.security.*;
import javacardx.crypto.Cipher;
final class XmrPublicSquareCipher extends Cipher {
    private BigInteger modulus;
    public byte getAlgorithm(){return ALG_RSA_NOPAD;}
    public byte getCipherAlgorithm(){return ALG_RSA_NOPAD;}
    public byte getPaddingAlgorithm(){return 0;}
    public void init(Key key,byte mode){
        if(!(key instanceof RSAPublicKey)||mode!=MODE_ENCRYPT)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        byte[] n=new byte[96],e=new byte[96];RSAPublicKey rsa=(RSAPublicKey)key;
        short ns=rsa.getModulus(n,(short)0),es=rsa.getExponent(e,(short)0);
        if(ns!=96||!new BigInteger(1,Arrays.copyOf(e,es)).equals(BigInteger.valueOf(2)))CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        modulus=new BigInteger(1,n);
    }
    public void init(Key key,byte mode,byte[] iv,short offset,short length){CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);}
    public short update(byte[] input,short offset,short length,byte[] output,short at){CryptoException.throwIt(CryptoException.ILLEGAL_USE);return 0;}
    public short doFinal(byte[] input,short offset,short length,byte[] output,short at){
        if(modulus==null||length<0||length>96)CryptoException.throwIt(CryptoException.INVALID_INIT);
        byte[] result=new BigInteger(1,Arrays.copyOfRange(input,offset,offset+length)).modPow(BigInteger.valueOf(2),modulus).toByteArray();
        Arrays.fill(output,at,at+96,(byte)0);int n=Math.min(result.length,96);System.arraycopy(result,result.length-n,output,at+96-n,n);return 96;
    }
}
