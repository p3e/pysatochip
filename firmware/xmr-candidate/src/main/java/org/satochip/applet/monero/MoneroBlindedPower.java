/* Production port of the reviewed Vault research source.
 * SPDX-License-Identifier: MIT
 * Provenance and resource ownership: monero/PORT.md.
 * Same applet context only; no standalone applet or hardware installer.
 */
/* Research-only blinding of d^e, e=(p-5)/8. Fresh r in Fp*, independent k in
 * {0,1,2,3}: t=d*r^8*2^k is uniform in Fp*. t^e*r^4*2^(-k*e)=d^e.
 * No randomizer or coset selector is sent through another native operation.
 */
package org.satochip.applet;
import javacard.security.*;
import javacardx.crypto.Cipher;
final class MoneroBlindedPower {
    private final MoneroField25519 field;
    private final RandomData random;
    private final RSAPrivateKey exponent;
    private final Cipher rsa;
    private final MoneroBlindingScratch scratch;
    private final byte[] r,d,result,factor,input,output;
    MoneroBlindedPower(MoneroField25519 arithmetic,MoneroBlindingScratch workspace){
        field=arithmetic;scratch=workspace;random=workspace.random;r=workspace.r;d=workspace.d;result=workspace.result;
        factor=workspace.factor;
        input=workspace.input;output=workspace.output;rsa=workspace.rsa;
        exponent=(RSAPrivateKey)KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PRIVATE,(short)512,false);
        for(short i=0;i<32;i++)input[(short)(63-i)]=MoneroField25519.P[i];
        exponent.setModulus(input,(short)0,(short)64);exponent.setExponent(MoneroPointConstants.POW_EXPONENT_BE,(short)0,(short)32);
        MoneroField25519.zero(input);
    }
    void pow22523(byte[] out,byte[] value){
        try{
            MoneroField25519.copy(d,value);short wasZero=(short)(1^MoneroField25519.nonzero(d));d[0]|=(byte)wasZero;
            short accepted=0;
            for(short attempt=0;attempt<4;attempt++){
                random.generateData(r,(short)0,(short)32);r[31]&=0x7f;
                if((short)(MoneroField25519.canonical(r)&MoneroField25519.nonzero(r))==1){accepted=1;break;}
            }
            if(accepted==0)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            random.generateData(output,(short)0,(short)1);short choice=(short)(output[0]&3);
            field.mul(r,r,r);field.mul(r,r,r);field.mul(result,r,r);field.mul(result,result,d);
            MoneroField25519.zero(factor);
            for(short j=0;j<4;j++){
                short diff=(short)(j^choice),match=(short)(1+((short)(diff|(short)-diff)>>15));
                factor[0]|=(byte)((1<<j)&(short)-match);
            }
            field.mul(result,result,factor);MoneroField25519.zero(input);MoneroField25519.zero(output);
            for(short i=0;i<32;i++)input[(short)(63-i)]=result[i];
            rsa.init(exponent,Cipher.MODE_DECRYPT);
            short length=rsa.doFinal(input,(short)0,(short)64,output,(short)0);
            short high=0;for(short i=0;i<32;i++)high|=(short)(output[i]&255);
            if(length!=64 || high!=0)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            for(short i=0;i<32;i++)result[i]=output[(short)(63-i)];
            if(MoneroField25519.canonical(result)!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            field.mul(result,result,r);MoneroField25519.zero(factor);
            for(short j=0;j<4;j++){
                short diff=(short)(j^choice),mask=(short)-(short)(1+((short)(diff|(short)-diff)>>15));
                for(short i=0;i<32;i++)factor[i]|=(byte)(MoneroPointConstants.POW_CORRECTIONS[(short)(32*j+i)]&mask);
            }
            field.mul(result,result,factor);
            // Necessary consistency check; caller additionally verifies its root.
            // This does not detect every coherent fault or prove fault resistance.
            field.mul(r,result,result);field.mul(r,r,r);field.mul(r,r,r);
            field.mul(d,d,d);field.mul(d,d,d);field.mul(r,r,d);MoneroField25519.one(d);
            if(MoneroField25519.equal(r,d)!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            short mask=(short)(wasZero-1);for(short i=0;i<32;i++)out[i]=(byte)(result[i]&mask);
        }finally{clear();field.clear();}
    }
    // PUBLIC-ONLY preparation. Never call with private ECDH/nonces/partial sums.
    // Reuses a fixed public exponent key; no secret scalar enters this helper.
    void powerPublic(byte[] out,byte[] value){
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
            field.mul(r,result,result);field.mul(r,r,r);field.mul(r,r,r);field.mul(d,d,d);field.mul(d,d,d);field.mul(r,r,d);MoneroField25519.one(d);
            if(MoneroField25519.equal(r,d)!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            short mask=(short)(wasZero-1);for(short i=0;i<32;i++)out[i]=(byte)(result[i]&mask);
        }finally{clear();field.clear();}
    }
    void clear(){scratch.clear();}
}
