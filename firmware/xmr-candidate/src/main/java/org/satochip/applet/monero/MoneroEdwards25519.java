/* Production port of the reviewed Vault research source.
 * SPDX-License-Identifier: MIT
 * Provenance and resource ownership: monero/PORT.md.
 * Same applet context only; no standalone applet or hardware installer.
 */
/* Isolated Monero point research. No applet, wallet exports or host signing.
 * Complete Edwards formulas follow c25519/ref10; native EC is plain XY DH.
 * Every inversion involving a secret-derived point is multiplicatively blinded.
 */
package org.satochip.applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.security.*;
import javacardx.crypto.Cipher;
public final class MoneroEdwards25519 {
    private static final short INVALID=(short)0x6a80;
    private final MoneroField25519 field=new MoneroField25519();
    private final MoneroBlindingScratch scratch;
    private final MoneroBlindedInverse inverse;
    private final MoneroBlindedPower power;
    private final ECPrivateKey key;
    private final KeyAgreement ec,pace;
    private final byte[] linearWork;
    private final short linearOffset;
    private static final class Point {
        final byte[] x=MoneroField25519.ram((short)32),y=MoneroField25519.ram((short)32),z=MoneroField25519.ram((short)32),t=MoneroField25519.ram((short)32);
        void clear(){MoneroField25519.zero(x);MoneroField25519.zero(y);MoneroField25519.zero(z);MoneroField25519.zero(t);}
    }
    private final Point p=new Point(),q=new Point();
    private final byte[] a=MoneroField25519.ram((short)32),b=MoneroField25519.ram((short)32),c=MoneroField25519.ram((short)32),d=MoneroField25519.ram((short)32);
    private final byte[] e=MoneroField25519.ram((short)32),f=MoneroField25519.ram((short)32),g=MoneroField25519.ram((short)32),h=MoneroField25519.ram((short)32);
    // Helpers are never live across native EC calls. The map consumes native
    // output coordinates before invoking an inverse, so these buffers can share.
    private final byte[] nativeInput,nativeOutput,nativeScalar;
    /** Shared record is borrowed ONLY during linear calls, bytes65..129.
     * Generic operations and clear never alter that caller-owned record. */
    MoneroEdwards25519(byte[] sharedRecord,byte[] nativeInput,byte[] nativeOutput,
                      RandomData random,KeyAgreement plainXY,Cipher rsa){
        if(sharedRecord==null||sharedRecord.length<146
            ||JCSystem.isTransient(sharedRecord)!=JCSystem.CLEAR_ON_DESELECT
            ||sharedRecord==nativeInput||sharedRecord==nativeOutput||plainXY==null)
            ISOException.throwIt(INVALID);
        linearWork=sharedRecord;linearOffset=65;
        scratch=new MoneroBlindingScratch(nativeInput,nativeOutput,random,rsa);
        inverse=new MoneroBlindedInverse(field,scratch);power=new MoneroBlindedPower(field,scratch);
        this.nativeInput=scratch.input;this.nativeOutput=scratch.output;nativeScalar=scratch.r;
        key=(ECPrivateKey)KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT,(short)255,false);
        ec=plainXY;pace=KeyAgreement.getInstance((byte)5,false);
    }
    /** Construct once for this engine's exclusive same-applet owner. Scalar
     * arithmetic runs only between complete point calls. It borrows a/b and
     * native I/O, never a live point, account field or caller output record.
     * Both engines clear these buffers on success and failure. */
    MoneroScalarOps createScalarLease(){return new MoneroScalarOps(nativeInput,nativeOutput,a,b);}
    MoneroKeccak256 createHashLease(){return field.createHashLease();}
    boolean ownsTransportBuffer(byte[] value){
        return value==linearWork||value==nativeInput||value==nativeOutput||value==nativeScalar
            ||value==a||value==b||value==c||value==d||value==e||value==f||value==g||value==h
            ||value==p.x||value==p.y||value==p.z||value==p.t||value==q.x||value==q.y||value==q.z||value==q.t;
    }
    private static void require32(byte[] x){if(x==null || x.length!=32)ISOException.throwIt(INVALID);}
    private static void requireOutput(byte[] out,byte[] first,byte[] second){require32(out);if(out==first || out==second)ISOException.throwIt(INVALID);}
    private static short scalarCanonical(byte[] x){short borrow=0;for(short i=0;i<32;i++)borrow=(short)(((short)((x[i]&255)-(MoneroPointConstants.ORDER[i]&255)-borrow)>>15)&1);return borrow;}
    private static void requireScalar(byte[] x){require32(x);if(scalarCanonical(x)!=1)ISOException.throwIt(INVALID);}
    private void basePoint(Point out){MoneroField25519.copy(out.x,MoneroPointConstants.BASE_X);MoneroField25519.copy(out.y,MoneroPointConstants.BASE_Y);MoneroField25519.one(out.z);field.mul(out.t,out.x,out.y);}
    private static void identity(Point out){MoneroField25519.zero(out.x);MoneroField25519.one(out.y);MoneroField25519.one(out.z);MoneroField25519.zero(out.t);}
    private static short isIdentity(Point point){return(short)((1^MoneroField25519.nonzero(point.x))&MoneroField25519.equal(point.y,point.z));}
    private static void select(Point out,Point first,Point second,short bit){MoneroField25519.select(out.x,first.x,second.x,bit);MoneroField25519.select(out.y,first.y,second.y,bit);MoneroField25519.select(out.z,first.z,second.z,bit);MoneroField25519.select(out.t,first.t,second.t,bit);}
    private void decode(Point out,byte[] encoded,boolean publicOnly){
        MoneroField25519.copy(out.y,encoded);short sign=(short)((out.y[31]>>7)&1);out.y[31]&=0x7f;
        if(MoneroField25519.canonical(out.y)!=1)ISOException.throwIt(INVALID);
        MoneroField25519.one(out.z);field.mul(a,out.y,out.y);field.mul(b,a,MoneroPointConstants.D);
        MoneroField25519.one(c);field.sub(c,a,c);MoneroField25519.one(d);field.add(d,b,d);
        field.mul(e,d,d);field.mul(e,e,d);field.mul(f,e,e);field.mul(f,f,d);
        field.mul(g,c,f);if(publicOnly)power.powerPublic(h,g);else power.pow22523(h,g);field.mul(g,c,e);field.mul(out.x,g,h);
        field.mul(e,out.x,out.x);field.mul(e,e,d);field.sub(f,e,c);field.add(g,e,c);
        short first=(short)(1^MoneroField25519.nonzero(f)),second=(short)(1^MoneroField25519.nonzero(g));
        field.mul(h,out.x,MoneroPointConstants.SQRT_M1);MoneroField25519.select(out.x,out.x,h,(short)(first^1));
        short flip=(short)((out.x[0]&1)^sign);MoneroField25519.zero(e);field.sub(e,e,out.x);MoneroField25519.select(out.x,out.x,e,flip);
        short valid=(short)((first|second)&(1^((1^MoneroField25519.nonzero(out.x))&sign)));
        if(valid!=1)ISOException.throwIt(INVALID);
        field.mul(out.t,out.x,out.y);
    }
    private void encode(Point point,byte[] out){
        inverse.inverse(a,point.z);field.mul(b,point.x,a);field.mul(c,point.y,a);
        MoneroField25519.copy(out,c);out[31]|=(byte)((b[0]&1)<<7);
    }
    private void addPoint(Point out,Point first,Point second){
        field.sub(c,first.y,first.x);field.sub(d,second.y,second.x);field.mul(a,c,d);
        field.add(c,first.y,first.x);field.add(d,second.y,second.x);field.mul(b,c,d);
        field.mul(d,first.t,second.t);field.mul(c,d,MoneroPointConstants.D2);field.mul(d,first.z,second.z);field.add(d,d,d);
        field.sub(e,b,a);field.sub(f,d,c);field.add(g,d,c);field.add(h,b,a);
        field.mul(out.x,e,f);field.mul(out.y,g,h);field.mul(out.t,e,h);field.mul(out.z,f,g);
    }
    private void doublePoint(Point out){
        field.mul(a,out.x,out.x);field.mul(b,out.y,out.y);field.mul(c,out.z,out.z);field.add(c,c,c);
        field.add(f,out.x,out.y);field.mul(e,f,f);field.sub(e,e,a);field.sub(e,e,b);
        field.sub(g,b,a);field.sub(f,g,c);MoneroField25519.zero(h);field.sub(h,h,b);field.sub(h,h,a);
        field.mul(out.x,e,f);field.mul(out.y,g,h);field.mul(out.t,e,h);field.mul(out.z,f,g);
    }
    private void checkPoint(Point point){
        field.mul(a,point.x,point.x);field.mul(b,point.y,point.y);field.mul(c,point.z,point.z);
        field.sub(d,b,a);field.mul(d,d,c);field.mul(c,c,c);
        field.mul(e,a,b);field.mul(e,e,MoneroPointConstants.D);field.add(c,c,e);
        field.mul(a,point.x,point.y);field.mul(b,point.z,point.t);
        if((short)(MoneroField25519.equal(c,d)&MoneroField25519.equal(a,b)&MoneroField25519.nonzero(point.z))!=1)
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
    }
    private static void bigEndian(byte[] out,short offset,byte[] input){for(short i=0;i<32;i++)out[(short)(offset+31-i)]=input[i];}
    private static void littleEndian(byte[] out,byte[] input,short offset){for(short i=0;i<32;i++)out[i]=input[(short)(offset+31-i)];}
    // Caller substitutes the trusted base for identity/order-two exceptions.
    private void toWei(Point point,boolean publicOnly){
        field.sub(a,point.z,point.y);field.mul(a,a,point.x);if(publicOnly)inverse.inversePublic(b,a);else inverse.inverse(b,a);
        field.add(c,point.z,point.y);field.mul(d,c,point.x);field.mul(d,d,b);field.add(d,d,MoneroPointConstants.TRANSFORM_A3_LE);
        field.mul(e,c,point.z);field.mul(e,e,MoneroPointConstants.TRANSFORM_C_LE);field.mul(e,e,b);
        nativeInput[0]=4;bigEndian(nativeInput,(short)1,d);bigEndian(nativeInput,(short)33,e);
    }
    private void domains(){key.setFieldFP(MoneroPointConstants.WEI_P,(short)0,(short)32);key.setA(MoneroPointConstants.WEI_A,(short)0,(short)32);key.setB(MoneroPointConstants.WEI_B,(short)0,(short)32);key.setG(MoneroPointConstants.WEI_G,(short)0,(short)65);key.setR(MoneroPointConstants.WEI_R,(short)0,(short)32);key.setK((short)1);}
    /** publicG MUST be fixed G or a canonical validated public signer cache.
     * Native key domain storage is NOT guaranteed transient by the API. */
    private void nativeCall(byte[] scalar,byte[] publicG,short offset,boolean addition){
        try{
            bigEndian(nativeScalar,(short)0,scalar);domains();
            if(addition)key.setG(publicG,offset,(short)65);
            key.setS(nativeScalar,(short)0,(short)32);
            KeyAgreement operation=addition?pace:ec;operation.init(key);
            short count=operation.generateSecret(nativeInput,(short)0,(short)65,nativeOutput,(short)0);
            if(count!=65 || nativeOutput[0]!=4)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        littleEndian(a,nativeOutput,(short)1);littleEndian(b,nativeOutput,(short)33);
        if((short)(MoneroField25519.canonical(a)&MoneroField25519.canonical(b))!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        field.mul(c,b,b);field.sub(d,a,MoneroPointConstants.TRANSFORM_A3_LE);field.mul(e,d,d);field.mul(f,e,d);field.mulMontgomeryA(e,e);field.add(f,f,e);field.add(d,f,d);
        // A nonidentity prime-order native result cannot be a Weierstrass
        // order-two point. Reject it before cancellation masking can hide it.
        if((short)(MoneroField25519.equal(c,d)&MoneroField25519.nonzero(b))!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);

        }finally{
            MoneroField25519.zero(nativeScalar);
            // Attempt both operations even if restoration fails. A native cleanup
            // failure is terminal for the applet session; no retry/fallback.
            try{key.setG(MoneroPointConstants.WEI_G,(short)0,(short)65);}finally{key.clearKey();}
        }
    }
    // Only fixed public scalar l-1 is used here: (l-1)P=-P iff lP=identity.
    // A native implementation that silently cofactor-clears input is unsuitable.
    private boolean prime(Point point,boolean allowIdentity,boolean publicOnly){
        short id=isIdentity(point),exception=(short)(1^MoneroField25519.nonzero(point.x));
        basePoint(q);select(q,point,q,exception);toWei(q,publicOnly);
        short same=nativePrime();
        short ordinary=(short)((1^exception)&same);
        short allowed=allowIdentity?id:0;
        return(short)(ordinary|allowed)==1;
    }
    private short nativePrime(){
        try{nativeCall(MoneroPointConstants.ORDER_MINUS_ONE,MoneroPointConstants.WEI_G,(short)0,false);}catch(CryptoException invalidPoint){return 0;}
        short difference=0;
        for(short i=1;i<33;i++)difference|=(short)((nativeInput[i]^nativeOutput[i])&255);
        littleEndian(a,nativeInput,(short)33);MoneroField25519.zero(b);field.sub(b,b,a);littleEndian(a,nativeOutput,(short)33);
        short same=(short)((1^((short)(difference|(short)-difference)>>15&1))&MoneroField25519.equal(a,b));
        return same;
    }
    private void fromWei(Point point,boolean projective,boolean checked){
        if(checked){MoneroField25519.copy(point.x,a);MoneroField25519.copy(point.y,b);}
        else{
        littleEndian(point.x,nativeOutput,(short)1);littleEndian(point.y,nativeOutput,(short)33);
        if((short)(MoneroField25519.canonical(point.x)&MoneroField25519.canonical(point.y))!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        field.mul(a,point.y,point.y);field.sub(b,point.x,MoneroPointConstants.TRANSFORM_A3_LE);field.mul(c,b,b);field.mul(d,c,b);field.mulMontgomeryA(c,c);field.add(d,d,c);field.add(b,d,b);
        if(MoneroField25519.equal(a,b)!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        }
        field.sub(point.x,point.x,MoneroPointConstants.TRANSFORM_A3_LE);MoneroField25519.one(a);field.add(point.z,point.x,a);
        field.mul(a,point.y,point.z);if(MoneroField25519.nonzero(a)!=1)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        if(projective){
            // a is the checked nonzero denominator v*(u+1).
            MoneroField25519.one(b);field.sub(c,point.x,b);
            field.mul(d,point.x,MoneroPointConstants.TRANSFORM_C_LE);
            field.mul(point.t,d,c);field.mul(point.x,d,point.z);
            field.mul(point.y,c,point.y);MoneroField25519.copy(point.z,a);
        }else{
        inverse.inverse(b,a);MoneroField25519.one(a);field.sub(c,point.x,a);field.mul(c,c,point.y);field.mul(c,c,b);
        field.mul(a,point.x,MoneroPointConstants.TRANSFORM_C_LE);field.mul(a,a,point.z);field.mul(a,a,b);
        MoneroField25519.copy(point.x,a);MoneroField25519.copy(point.y,c);MoneroField25519.one(point.z);
        // All nonprojective callers encode immediately, never add/check T.
        MoneroField25519.zero(point.t);
        }
    }
    private void multiplyValidatedNative(short pointZero,byte[] scalar,byte[] out,boolean checkPrime){
        short scalarZero=(short)(1^MoneroField25519.nonzero(scalar));
        // prime() or the trusted transient cache supplied the safe native input.
        // Preserve its private/public preprocessing and identity substitution.
        MoneroField25519.copy(h,scalar);h[0]|=(byte)scalarZero;nativeCall(h,MoneroPointConstants.WEI_G,(short)0,false);
        if(checkPrime){
            if((short)(pointZero|scalarZero)!=0)ISOException.throwIt(INVALID);
            // Check the very same native result before compression. Input
            // remains immutable across nativePrime, including key cleanup.
            copy65(nativeOutput,(short)0,nativeInput,(short)0);
            if(nativePrime()!=1)ISOException.throwIt(INVALID);
            // Recover the original already-checked coordinates; nativePrime
            // left its checked negative in nativeOutput and used a/b scratch.
            littleEndian(a,nativeInput,(short)1);littleEndian(b,nativeInput,(short)33);
        }
        fromWei(p,false,true);
        identity(q);select(p,p,q,(short)(pointZero|scalarZero));encodeAffine(p,out);
    }
    public boolean validatePrime(byte[] encoded,boolean allowIdentity){
        try{require32(encoded);decode(p,encoded,false);return prime(p,allowIdentity,false);}
        catch(ISOException invalid){return false;}finally{clear();}
    }
    private static void encodeAffine(Point point,byte[] out){MoneroField25519.copy(out,point.y);out[31]|=(byte)((point.x[0]&1)<<7);}
    public void base(byte[] scalar,byte[] out){multiplyMode(scalar,null,out,(byte)4);}
    public void multiplyPrime(byte[] scalar,byte[] encoded,byte[] out){multiplyMode(scalar,encoded,out,(byte)0);}
    /** Clear torsion before any secret multiplication. Retain the point in
     * transient projective coordinates across the nonidentity subgroup check. */
    void multiplyPublicCofactorPrime(byte[] scalar,byte[] encoded,byte[] out){multiplyMode(scalar,encoded,out,(byte)1);}
    /** Scanner-only fused path. The input is PUBLIC transaction R; cofactor
     * clearing and its nonidentity subgroup check precede private multiplication.
     * Check the exact native result's subgroup BEFORE compression, avoiding a
     * second decode of the private derivation. Private output inversion remains
     * blinded; no private scalar or derivation crosses the owner boundary. */
    void multiplyPublicCofactorPrimeChecked(byte[] scalar,byte[] encoded,byte[] out){multiplyMode(scalar,encoded,out,(byte)6);}
    /** Scanner key-image path. hash is the hash of the PUBLIC on-chain output
     * key, never a private point/hash. Preserve the complete Monero map/cofactor,
     * pre-scalar subgroup check and exact private-result subgroup check. */
    void multiplyPublicHashPrimeChecked(byte[] scalar,byte[] hash,byte[] out){multiplyMode(scalar,hash,out,(byte)7);}
    /** Caller has multiplied the scalar by eight modulo l. This is valid only
     * after the encoded point has passed the nonidentity prime-order check. */
    void multiplyPublicNonidentityPrime(byte[] scalar,byte[] encoded,byte[] out){multiplyMode(scalar,encoded,out,(byte)2);}
    private void multiplyMode(byte[] scalar,byte[] encoded,byte[] out,byte mode){
        boolean wrote=false;
        try{
            requireScalar(scalar);requireOutput(out,scalar,encoded);
            if(mode==4){
                for(short i=0;i<65;i++)nativeInput[i]=MoneroPointConstants.WEI_G[i];
                multiplyValidatedNative((short)0,scalar,out,false);
            }else if(mode==3||mode==5){
                if(encoded==null || encoded.length!=65 || encoded==linearWork || out==linearWork
                    || JCSystem.isTransient(encoded)!=JCSystem.CLEAR_ON_DESELECT)ISOException.throwIt(INVALID);
                requireCache(encoded,(short)0);short id=nativeIdentity(encoded,(short)0);
                copySafeNative(encoded,(short)0,nativeInput,id);
                multiplyValidatedNative(id,scalar,out,mode==5);
            }else{
            require32(encoded);
            // Modes 1/2/6 have public points; mode7 has a public output-key
            // hash. Generic mode0 can receive private intermediate points.
            boolean publicInput=mode!=0;
            if(mode==7)mapPoint(encoded,true);
            else{
                decode(p,encoded,publicInput);
                if(mode==1||mode==6){doublePoint(p);doublePoint(p);doublePoint(p);}
            }
            if(!prime(p,mode==0,publicInput))ISOException.throwIt(INVALID);
            multiplyValidatedNative(isIdentity(p),scalar,out,mode==6||mode==7);
            }
            wrote=true;
        }finally{try{clear();}catch(RuntimeException failure){if(wrote)MoneroField25519.zero(out);throw failure;}}
    }
    public void add(byte[] first,byte[] second,byte[] out){addOrBase(first,second,out,false);}
    /** Fixed-generator multiplication plus an independently validated recipient
     * point. Recipient metadata never enters the native key's domain G. */
    void addBasePublicPrime(byte[] scalar,byte[] encoded,byte[] out){addOrBase(scalar,encoded,out,true);}
    private void addOrBase(byte[] first,byte[] second,byte[] out,boolean base){
        try{
            require32(first);require32(second);requireOutput(out,first,second);
            if(base){
                requireScalar(first);decode(p,second,true);if(!prime(p,false,true))ISOException.throwIt(INVALID);
                short zero=(short)(1^MoneroField25519.nonzero(first));
                for(short i=0;i<65;i++)nativeInput[i]=MoneroPointConstants.WEI_G[i];
                MoneroField25519.copy(h,first);h[0]|=(byte)zero;nativeCall(h,MoneroPointConstants.WEI_G,(short)0,false);fromWei(q,true,true);
                MoneroField25519.zero(a);MoneroField25519.one(b);
                MoneroField25519.select(q.x,q.x,a,zero);MoneroField25519.select(q.y,q.y,b,zero);
                MoneroField25519.select(q.z,q.z,b,zero);MoneroField25519.select(q.t,q.t,a,zero);
            }else{decode(p,first,false);decode(q,second,false);}
            addPoint(p,p,q);encode(p,out);
        }finally{clear();}
    }
    public void subtract(byte[] first,byte[] second,byte[] out){try{require32(first);require32(second);requireOutput(out,first,second);decode(p,first,false);decode(q,second,false);MoneroField25519.zero(a);field.sub(q.x,a,q.x);field.sub(q.t,a,q.t);addPoint(p,p,q);encode(p,out);}finally{clear();}}
    public void clearCofactor(byte[] encoded,byte[] out){try{require32(encoded);requireOutput(out,encoded,null);decode(p,encoded,false);doublePoint(p);doublePoint(p);doublePoint(p);encode(p,out);}finally{clear();}}
    // Input is already Keccak-256. Monero ge_fromfe followed by cofactor8;
    // unlike an Edwards decoder this reduces ALL256 input bits modulo p.
    private void mapPoint(byte[] hash,boolean publicOnly){
            MoneroField25519.copy(a,hash);field.normalize(a);
            field.mul(b,a,a);field.add(b,b,b);MoneroField25519.one(c);field.add(c,c,b);
            field.mul(d,c,c);field.mul(e,MoneroPointConstants.MAP_MA2,b);field.add(d,d,e);
            field.mul(g,d,d);field.mul(g,g,d);field.mul(h,g,g);field.mul(h,h,d);field.mul(h,h,c);
            if(publicOnly)power.powerPublic(h,h);else power.pow22523(h,h);field.mul(h,h,g);field.mul(p.x,h,c);
            field.mul(e,p.x,p.x);field.mul(d,e,d);field.sub(e,c,d);
            short first=(short)(1^MoneroField25519.nonzero(e));field.add(e,c,d);
            short second=(short)(1^MoneroField25519.nonzero(e)),negative=(short)(1^(first|second));
            field.mul(d,d,MoneroPointConstants.SQRT_M1);field.sub(e,c,d);
            short third=MoneroField25519.nonzero(e);
            // Both original branch families execute; only masks select values.
            MoneroField25519.select(g,MoneroPointConstants.MAP_FFFB1,MoneroPointConstants.MAP_FFFB2,first);
            MoneroField25519.select(h,MoneroPointConstants.MAP_FFFB4,MoneroPointConstants.MAP_FFFB3,third);
            MoneroField25519.select(g,g,h,negative);field.mul(p.x,p.x,g);
            field.mul(e,p.x,a);MoneroField25519.select(p.x,e,p.x,negative);
            field.mul(f,MoneroPointConstants.MAP_MA,b);MoneroField25519.select(f,f,MoneroPointConstants.MAP_MA,negative);
            short flip=(short)((p.x[0]&1)^negative);MoneroField25519.zero(e);field.sub(e,e,p.x);MoneroField25519.select(p.x,p.x,e,flip);
            field.add(p.z,f,c);field.sub(p.y,f,c);field.mul(p.t,p.x,p.y);field.mul(p.x,p.x,p.z);
            checkPoint(p);
            doublePoint(p);doublePoint(p);doublePoint(p);
    }
    public void hashToPoint(byte[] hash,byte[] out){
        try{require32(hash);requireOutput(out,hash,null);mapPoint(hash,false);encode(p,out);}finally{clear();}
    }
    /** Same mapping and subgroup check as hashToPoint + multiplyPrime,
     * with no compressed intermediate. Caller owns an exclusive transient
     * cache lease and MUST wipe it on completion or failure. */
    void preparePrivateHashNative(byte[] hash,byte[] out){
        if(out==null || out.length!=65 || JCSystem.isTransient(out)!=JCSystem.CLEAR_ON_DESELECT)ISOException.throwIt(INVALID);
        prepareNative(hash,out,(short)0,true,false,true);
    }
    /** Trusted Java-only cache from preparePrivateHashNative. Never accept
     * host-provided native bytes; only fixed G enters native key domains. */
    void multiplyPrivateHashNative(byte[] scalar,byte[] cache,byte[] out){
        multiplyMode(scalar,cache,out,(byte)3);
    }
    /** Trusted private H cache; preserve nonidentity l-subgroup validation
     * of the derived key image without decoding the just-compressed result. */
    void multiplyPrivateHashNativeChecked(byte[] scalar,byte[] cache,byte[] out){
        multiplyMode(scalar,cache,out,(byte)5);
    }
    private static void requireRange65(byte[] value,short offset){if(value==null || offset<0 || offset>(short)(value.length-65))ISOException.throwIt(INVALID);}
    private static void copy65(byte[] source,short sourceOffset,byte[] out,short offset){MoneroField25519.copyRange(source,sourceOffset,out,offset,(short)65);}
    private static void wipe65(byte[] value,short offset){MoneroField25519.zeroRange(value,offset,(short)65);}
    private static short equal65(byte[] first,short firstOffset,byte[] second,short secondOffset){
        short diff=0;for(short i=0;i<65;i++)diff|=(short)((first[(short)(firstOffset+i)]^second[(short)(secondOffset+i)])&255);
        return(short)(1^((short)(diff|(short)-diff)>>15&1));
    }
    private static short nativeIdentity(byte[] encoded,short offset){
        short diff=0;for(short i=0;i<65;i++)diff|=(short)(encoded[(short)(offset+i)]&255);
        return(short)(1^((short)(diff|(short)-diff)>>15&1));
    }
    private static void copySafeNative(byte[] source,short offset,byte[] out,short identity){
        short mask=(short)-identity;
        for(short i=0;i<65;i++)out[i]=(byte)((source[(short)(offset+i)]&~mask)|(MoneroPointConstants.WEI_G[i]&mask));
    }
    // Cache provenance is a trusted Java caller invariant: only the preparation
    // methods below create cache entries. This checks bounds/shape, not subgroup
    // membership again; no host APDU may supply arbitrary native cache bytes.
    private static void requireCache(byte[] cache,short offset){
        requireRange65(cache,offset);short id=nativeIdentity(cache,offset);
        short prefix=(short)((cache[offset]^4)&255);short ordinary=(short)(1^((short)(prefix|(short)-prefix)>>15&1));
        if((short)(id|ordinary)!=1)ISOException.throwIt(INVALID);
    }
    private void writeNativeCache(byte[] out,short offset,short id){
        short mask=(short)(id-1);for(short i=0;i<65;i++)out[(short)(offset+i)]=(byte)(nativeInput[i]&mask);
    }
    /** Canonical PUBLIC compressed point -> trusted native cache, with lP check.
     * Uses public field exponentiation. Never call with secret ECDH/nonces/D. */
    public void preparePublicNative(byte[] encoded,byte[] out,short offset,boolean allowIdentity){prepareNative(encoded,out,offset,allowIdentity,true,false);}
    /** Private point remains transient; it is never used as a native domain G. */
    public void preparePrivateNative(byte[] encoded,byte[] out){
        if(out==null || out.length!=65 || JCSystem.isTransient(out)!=JCSystem.CLEAR_ON_DESELECT)ISOException.throwIt(INVALID);
        prepareNative(encoded,out,(short)0,true,false,false);
    }
    private void prepareNative(byte[] encoded,byte[] out,short offset,boolean allowIdentity,boolean publicOnly,boolean hashInput){
        boolean wrote=false;
        try{
            require32(encoded);requireRange65(out,offset);if(out==encoded || out==linearWork)ISOException.throwIt(INVALID);
            if(hashInput){
            MoneroField25519.copy(a,encoded);field.normalize(a);
            field.mul(b,a,a);field.add(b,b,b);MoneroField25519.one(c);field.add(c,c,b);
            field.mul(d,c,c);field.mul(e,MoneroPointConstants.MAP_MA2,b);field.add(d,d,e);
            field.mul(g,d,d);field.mul(g,g,d);field.mul(h,g,g);field.mul(h,h,d);field.mul(h,h,c);
            power.pow22523(h,h);field.mul(h,h,g);field.mul(p.x,h,c);
            field.mul(e,p.x,p.x);field.mul(d,e,d);field.sub(e,c,d);
            short first=(short)(1^MoneroField25519.nonzero(e));field.add(e,c,d);
            short second=(short)(1^MoneroField25519.nonzero(e)),negative=(short)(1^(first|second));
            field.mul(d,d,MoneroPointConstants.SQRT_M1);field.sub(e,c,d);
            short third=MoneroField25519.nonzero(e);
            // Both original branch families execute; only masks select values.
            MoneroField25519.select(g,MoneroPointConstants.MAP_FFFB1,MoneroPointConstants.MAP_FFFB2,first);
            MoneroField25519.select(h,MoneroPointConstants.MAP_FFFB4,MoneroPointConstants.MAP_FFFB3,third);
            MoneroField25519.select(g,g,h,negative);field.mul(p.x,p.x,g);
            field.mul(e,p.x,a);MoneroField25519.select(p.x,e,p.x,negative);
            field.mul(f,MoneroPointConstants.MAP_MA,b);MoneroField25519.select(f,f,MoneroPointConstants.MAP_MA,negative);
            short flip=(short)((p.x[0]&1)^negative);MoneroField25519.zero(e);field.sub(e,e,p.x);MoneroField25519.select(p.x,p.x,e,flip);
            field.add(p.z,f,c);field.sub(p.y,f,c);field.mul(p.t,p.x,p.y);field.mul(p.x,p.x,p.z);
            checkPoint(p);
            doublePoint(p);doublePoint(p);doublePoint(p);
    
            checkPoint(p);}else decode(p,encoded,publicOnly);
            short id=isIdentity(p);
            if(!prime(p,allowIdentity,publicOnly))ISOException.throwIt(INVALID);
            // prime retains the original safe native input; no second conversion.
            writeNativeCache(out,offset,id);wrote=true;
        }finally{try{clear();}catch(RuntimeException failure){if(wrote)wipe65(out,offset);throw failure;}}
    }
    /** Both arguments are public prime-order commitments; identity is allowed. */
    public void preparePublicDifferenceNative(byte[] first,byte[] second,byte[] out,short offset){
        boolean staged=false,ok=false;
        try{
            require32(first);require32(second);requireRange65(out,offset);
            if(out==first || out==second || out==linearWork)ISOException.throwIt(INVALID);
            decode(p,first,true);short firstZero=isIdentity(p);if(!prime(p,true,true))ISOException.throwIt(INVALID);
            writeNativeCache(out,offset,firstZero);staged=true;
            decode(p,second,true);short secondZero=isIdentity(p);if(!prime(p,true,true))ISOException.throwIt(INVALID);
            // These identities are canonical PUBLIC input values. Branching here
            // avoids native infinity without any private-data decision.
            if(firstZero==1){
                short live=(short)(secondZero-1);for(short i=0;i<65;i++)out[(short)(offset+i)]=(byte)(nativeOutput[i]&live);
                ok=true;return;
            }
            if(secondZero==1){ok=true;return;}
            short cancel=equal65(out,offset,nativeInput,(short)0),mask=(short)-cancel;
            // prime's result is -second. Cancellation instead computes 2*first;
            // its checked native result is discarded and identity is selected.
            for(short i=0;i<65;i++)nativeInput[i]=(byte)((nativeOutput[i]&~mask)|(out[(short)(offset+i)]&mask));
            MoneroField25519.one(h);nativeCall(h,out,offset,true);
            mask=(short)(cancel-1);for(short i=0;i<65;i++)out[(short)(offset+i)]=(byte)(nativeOutput[i]&mask);
            ok=true;
        }finally{
            try{clear();}catch(RuntimeException failure){if(staged)wipe65(out,offset);throw failure;}
            finally{if(staged && !ok)wipe65(out,offset);}
        }
    }
    /** Already-Keccak32 PUBLIC ring key; map+cofactor8 directly to native cache. */
    public void preparePublicHashNative(byte[] hash,byte[] out,short offset){
        boolean wrote=false;
        try{
            require32(hash);requireRange65(out,offset);if(out==hash || out==linearWork)ISOException.throwIt(INVALID);
            mapPoint(hash,true);short id=isIdentity(p);basePoint(q);select(p,p,q,id);toWei(p,true);
            writeNativeCache(out,offset,id);wrote=true;
        }finally{try{clear();}catch(RuntimeException failure){if(wrote)wipe65(out,offset);throw failure;}}
    }
    private void firstNativeTerm(byte[] scalar,byte[] point,short offset){
        short scalarZero=(short)(1^MoneroField25519.nonzero(scalar)),pointZero=nativeIdentity(point,offset);
        copySafeNative(point,offset,nativeInput,pointZero);MoneroField25519.copy(h,scalar);h[0]|=(byte)scalarZero;
        nativeCall(h,MoneroPointConstants.WEI_G,(short)0,false);short mask=(short)((scalarZero|pointZero)-1);
        for(short i=0;i<65;i++)linearWork[(short)(linearOffset+i)]=(byte)(nativeOutput[i]&mask);
    }
    private void addNativeTerm(byte[] scalar,byte[] publicBase,short offset){
        short scalarZero=(short)(1^MoneroField25519.nonzero(scalar)),baseZero=nativeIdentity(publicBase,offset);
        short termZero=(short)(scalarZero|baseZero),accZero=nativeIdentity(linearWork,linearOffset);
        copySafeNative(publicBase,offset,nativeInput,baseZero);MoneroField25519.copy(h,scalar);h[0]|=(byte)scalarZero;
        nativeCall(h,MoneroPointConstants.WEI_G,(short)0,false); // Checked nonidentity temp=(safe scalar)*(safe public base).
        short difference=0;for(short i=1;i<33;i++)difference|=(short)((linearWork[(short)(linearOffset+i)]^nativeOutput[i])&255);
        littleEndian(a,linearWork,(short)(linearOffset+33));littleEndian(b,nativeOutput,(short)33);field.add(c,a,b);
        short cancel=(short)((1^accZero)&(1^termZero)&(1^MoneroField25519.nonzero(c))&(1^((short)(difference|(short)-difference)>>15&1)));
        short exceptional=(short)(accZero|termZero|cancel),mask=(short)-exceptional;
        // Exceptional H=temp makes PACE return 2*temp, always valid in l subgroup.
        // Retaining H also preserves temp for the acc==identity selection below.
        for(short i=0;i<65;i++)nativeInput[i]=(byte)((linearWork[(short)(linearOffset+i)]&~mask)|(nativeOutput[i]&mask));
        MoneroField25519.copy(h,scalar);h[0]|=(byte)scalarZero;
        // baseZero is PUBLIC (prepared cache), so choosing this domain is public.
        nativeCall(h,baseZero==1?MoneroPointConstants.WEI_G:publicBase,baseZero==1?(short)0:offset,true);
        short accMask=(short)-accZero,termMask=(short)-termZero,liveMask=(short)(cancel-1);
        for(short i=0;i<65;i++){
            short value=(short)((nativeOutput[i]&~accMask)|(nativeInput[i]&accMask));
            value=(short)((value&~termMask)|(linearWork[(short)(linearOffset+i)]&termMask));
            linearWork[(short)(linearOffset+i)]=(byte)(value&liveMask);
        }
    }
    /** Complete linear combination s0*P0+s1*P1+s2*P2. Only P0 may be secret;
     * P1/P2 MUST be validated PUBLIC caches or fixedG, never nonce/view points.
     * Native input is 04||Xbe||Ybe; identity is allzero65. Cache inputs are
     * immutable and all output/scalar/work aliases are rejected. */
    public void linearNative(byte[] s0,byte[] n0,short o0,byte[] s1,byte[] n1,short o1,byte[] s2,byte[] n2,short o2,byte[] out){
        linearNative(s0,n0,o0,s1,n1,o1,s2,n2,o2,out,false);
    }
    /** Java-only transient cache from commitmentNativeCached, no host bytes. */
    void addBasePrivateNative(byte[] scalar,byte[] cache,byte[] out){
        if(cache==null||cache.length!=65||JCSystem.isTransient(cache)!=JCSystem.CLEAR_ON_DESELECT||ownsTransportBuffer(cache))ISOException.throwIt(INVALID);
        linearNative(scalar,cache,(short)0,scalar,MoneroPointConstants.WEI_G,(short)0,scalar,MoneroPointConstants.WEI_G,(short)0,out,true);
    }
    private void linearNative(byte[] s0,byte[] n0,short o0,byte[] s1,byte[] n1,short o1,byte[] s2,byte[] n2,short o2,byte[] out,boolean cachedPair){
        boolean wrote=false;
        try{
            requireScalar(s0);requireScalar(s1);requireScalar(s2);require32(out);requireCache(n0,o0);requireCache(n1,o1);requireCache(n2,o2);
            if(out==s0||out==s1||out==s2||out==n0||out==n1||out==n2||out==linearWork
                ||s0==n0||s0==n1||s0==n2||s1==n0||s1==n1||s1==n2||s2==n0||s2==n1||s2==n2
                ||linearWork==s0||linearWork==s1||linearWork==s2||linearWork==n0||linearWork==n1||linearWork==n2)ISOException.throwIt(INVALID);
            if(cachedPair)copy65(n0,o0,linearWork,linearOffset);else firstNativeTerm(s0,n0,o0);
            addNativeTerm(s1,n1,o1);if(!cachedPair)addNativeTerm(s2,n2,o2);
            short id=nativeIdentity(linearWork,linearOffset);copySafeNative(linearWork,linearOffset,nativeOutput,id);
            fromWei(p,false,false);identity(q);select(p,p,q,id);encodeAffine(p,out);wrote=true;
        }finally{
            wipe65(linearWork,linearOffset);
            try{clear();}catch(RuntimeException failure){if(wrote)MoneroField25519.zero(out);throw failure;}
        }
    }
    public void linearBaseNative(byte[] s0,byte[] n0,short o0,byte[] s1,byte[] n1,short o1,byte[] s2,byte[] out){
        linearNative(s0,n0,o0,s1,n1,o1,s2,MoneroPointConstants.WEI_G,(short)0,out);
    }
    /** Fixed Monero commitment mask*G + amount*H. The two public generators
     * are pinned constants; native domains remain fixed G. All scalars and
     * partial sums stay transient. This method REQUIRES an exclusive lease of
     * sharedRecord bytes65..129, just like linearNative. Caller must assemble
     * output metadata only AFTER this call returns; this slice is always wiped.
     * amount is an unsigned little-endian uint64, hence automatically below l.
     */
    public void commitmentNative(byte[] mask,byte[] amount,byte[] out){
        commitmentNative(mask,amount,(short)0,out,true,null);
    }
    /** Trusted same-applet bounded transport view; no point/native scratch
     * array may be the amount frame. The legacy exact8 API is unchanged. */
    void commitmentNative(byte[] mask,byte[] amount,short amountOffset,byte[] out){
        commitmentNative(mask,amount,amountOffset,out,false,null);
    }
    /** Caller-owned private cache; never an externally supplied point. */
    void commitmentNativeCached(byte[] mask,byte[] amount,byte[] out,byte[] cache){
        requireScalar(mask);requireOutput(out,mask,amount);
        if(amount==null||amount.length!=8||ownsTransportBuffer(mask)||ownsTransportBuffer(amount)||ownsTransportBuffer(out)
            ||cache==null||cache.length!=65||JCSystem.isTransient(cache)!=JCSystem.CLEAR_ON_DESELECT
            ||ownsTransportBuffer(cache)||cache==mask||cache==amount||cache==out)ISOException.throwIt(INVALID);
        commitmentNative(mask,amount,(short)0,out,true,cache);
    }
    private void commitmentNative(byte[] mask,byte[] amount,short amountOffset,byte[] out,boolean exact,byte[] cache){
        boolean wrote=false,cacheDone=cache==null;
        try{
            requireScalar(mask);require32(out);
            if(amount==null || amountOffset<0 || amount.length<8 || amountOffset>(short)(amount.length-8)
                ||(exact&&amount.length!=8)||(!exact&&(JCSystem.isTransient(amount)!=JCSystem.CLEAR_ON_DESELECT||ownsTransportBuffer(amount)))
                ||out==mask||out==amount||amount==mask||amount==nativeInput||amount==nativeOutput
                ||mask==linearWork||amount==linearWork||out==linearWork)ISOException.throwIt(INVALID);
            // p.x is dead until final affine conversion; stage the uint64 here
            // without reserving another scalar buffer or retaining caller bytes.
            MoneroField25519.zero(p.x);for(short i=0;i<8;i++)p.x[i]=amount[(short)(amountOffset+i)];
            firstNativeTerm(p.x,MoneroPointConstants.COMMITMENT_H_WEI,(short)0);
            addNativeTerm(mask,MoneroPointConstants.WEI_G,(short)0);
            short id=nativeIdentity(linearWork,linearOffset);copySafeNative(linearWork,linearOffset,nativeOutput,id);
            fromWei(p,false,false);identity(q);select(p,p,q,id);encodeAffine(p,out);wrote=true;
            if(cache!=null){
                // Bind the actual compressed output bytes to the point whose
                // native representation will survive in the caller's cache.
                short mismatch=0;for(short i=0;i<31;i++)mismatch|=(short)((out[i]^p.y[i])&255);
                mismatch|=(short)((out[31]^(byte)(p.y[31]|((p.x[0]&1)<<7)))&255);
                if(mismatch!=0)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
                copy65(linearWork,linearOffset,cache,(short)0);cacheDone=true;
            }
        }finally{
            if(!cacheDone){MoneroField25519.zero(out);MoneroField25519.zero(cache);}
            wipe65(linearWork,linearOffset);
            try{clear();}catch(RuntimeException failure){if(wrote)MoneroField25519.zero(out);if(cache!=null)MoneroField25519.zero(cache);throw failure;}
        }
    }
    public void clear(){p.clear();q.clear();MoneroField25519.zero(a);MoneroField25519.zero(b);MoneroField25519.zero(c);MoneroField25519.zero(d);MoneroField25519.zero(e);MoneroField25519.zero(f);MoneroField25519.zero(g);MoneroField25519.zero(h);field.clear();scratch.clear();key.clearKey();}
}
