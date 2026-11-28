/* Production port of the reviewed Vault research source.
 * SPDX-License-Identifier: MIT
 * Provenance and resource ownership: monero/PORT.md.
 * Same applet context only; no standalone applet or hardware installer.
 */
/* Research-only multiplicatively blinded field inversion. Native RSA receives
 * t=d*r, uniform over Fp* independently of d. Never export or reuse r.
 */
package org.satochip.applet;
import javacard.security.*;
import javacardx.crypto.Cipher;
final class MoneroBlindedInverse {
    private final MoneroField25519 field;
    private final RandomData random;
    private final RSAPrivateKey exponent;
    private final Cipher rsa;
    private final MoneroBlindingScratch scratch;
    private final byte[] r,d,result,input,output;
    MoneroBlindedInverse(MoneroField25519 arithmetic,MoneroBlindingScratch workspace){
        field=arithmetic;scratch=workspace;random=workspace.random;r=workspace.r;d=workspace.d;result=workspace.result;
        input=workspace.input;output=workspace.output;rsa=workspace.rsa;
        exponent=(RSAPrivateKey)KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PRIVATE,(short)512,false);
        for(short i=0;i<32;i++)input[(short)(63-i)]=MoneroField25519.P[i];
        exponent.setModulus(input,(short)0,(short)64);input[63]=(byte)0xeb;
        exponent.setExponent(input,(short)32,(short)32);MoneroField25519.zero(input);
    }
    void inverse(byte[] out,byte[] value){
        try{
            MoneroField25519.copy(d,value);
            short wasZero=(short)(1^MoneroField25519.nonzero(d));d[0]|=(byte)wasZero;
            // Bounded rejection is unbiased; branches depend on fresh RNG only.
            short accepted=0;
            for(short attempt=0;attempt<4;attempt++){
                random.generateData(r,(short)0,(short)32);r[31]&=0x7f;
                if((short)(MoneroField25519.canonical(r)&MoneroField25519.nonzero(r))==1){accepted=1;break;}
            }
            if(accepted==0)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            field.mul(result,d,r);
            MoneroField25519.zero(input);MoneroField25519.zero(output);
            for(short i=0;i<32;i++)input[(short)(63-i)]=result[i];
            rsa.init(exponent,Cipher.MODE_DECRYPT);
            short length=rsa.doFinal(input,(short)0,(short)64,output,(short)0);
            short high=0;for(short i=0;i<32;i++)high|=(short)(output[i]&255);
            if(length!=64 || high!=0)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            for(short i=0;i<32;i++)result[i]=output[(short)(63-i)];
            if(MoneroField25519.canonical(result)!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            field.mul(result,result,r);
            field.mul(r,d,result);MoneroField25519.one(d);
            if(MoneroField25519.equal(r,d)!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            short mask=(short)(wasZero-1);
            for(short i=0;i<32;i++)out[i]=(byte)(result[i]&mask);
        }finally{clear();field.clear();}
    }
    // PUBLIC-ONLY preparation. Never call with private ECDH/nonces/partial sums.
    // Reuses a fixed public exponent key; no secret scalar enters this helper.
    void inversePublic(byte[] out,byte[] value){
        try{
            MoneroField25519.copy(d,value);short wasZero=(short)(1^MoneroField25519.nonzero(d));d[0]|=(byte)wasZero;
            MoneroField25519.zero(input);MoneroField25519.zero(output);
            for(short i=0;i<32;i++)input[(short)(63-i)]=d[i];
            rsa.init(exponent,Cipher.MODE_DECRYPT);
            short length=rsa.doFinal(input,(short)0,(short)64,output,(short)0);
            short high=0;for(short i=0;i<32;i++)high|=(short)(output[i]&255);
            if(length!=64 || high!=0)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            for(short i=0;i<32;i++)result[i]=output[(short)(63-i)];
            if(MoneroField25519.canonical(result)!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            field.mul(r,d,result);MoneroField25519.one(d);
            if(MoneroField25519.equal(r,d)!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            short mask=(short)(wasZero-1);for(short i=0;i<32;i++)out[i]=(byte)(result[i]&mask);
        }finally{clear();field.clear();}
    }
    void clear(){scratch.clear();}
}
