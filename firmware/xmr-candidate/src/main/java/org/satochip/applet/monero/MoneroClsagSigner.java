/* Production port, SPDX-License-Identifier: MIT.
 * Provenance and exclusive resource ownership: monero/PORT.md.
 * No APDU is wired to this signer before combined resource qualification.
 */
/* SPDX-License-Identifier: MIT
 * Separate fixed-order PRF-response research candidate; NOT a production applet.
 * Output metadata persists only as transient-key authenticated ciphertext.
 * Public ring members and completed signature scratch remain persistent.
 * All private scalars, masks, nonce, derivations and authorization stay transient.
 * One owned input, two primary-address outputs, ring size 16, RingCT v6.
 * Follows Monero 193046172348f99863f9fc8087eb41f47b7d3cee CLSAG_Gen.
 * Wallet keys, one-time input keys, transaction keys and nonces remain on-card.
 * The trusted review component must bind the complete canonical transaction.
 */
package org.satochip.applet;

import javacard.framework.JCSystem;
import javacard.framework.ISOException;
import javacard.security.RandomData;
import javacard.security.MessageDigest;
import javacardx.crypto.Cipher;
public final class MoneroClsagSigner {
    // Canonical generator sets this false only for explicit assisted builds.
    private static final boolean LEGACY_COMPILED = false;
    public static final short SIGNATURE_SIZE=608, OUTPUT_RECORD_SIZE=146;
    private static final byte NONE=0, ACCOUNT=1, INPUT=2, OUTPUTS=3, READY=4,
        RING=5, FROZEN=6, SEALED=7, SIGNING=8, COMPLETE=9, RING_LOADING=10, RESULT=11, INPUT_PENDING=12,
        ASSISTED_RESULT=13;
    private static final short DENIED=(short)0x6985, INVALID=(short)0x6a80;
    private static final byte[] COMMITMENT_LABEL={99,111,109,109,105,116,109,101,110,116,95,109,97,115,107};
    private static final byte[] AMOUNT_LABEL={97,109,111,117,110,116};
    private static final byte[] VIEW_LABEL={118,105,101,119,95,116,97,103};
    private static final byte[] H={
        (byte)0x8b,0x65,0x59,0x70,0x15,0x37,(byte)0x99,(byte)0xaf,0x2a,(byte)0xea,(byte)0xdc,(byte)0x9f,(byte)0xf1,(byte)0xad,(byte)0xd0,(byte)0xea,
        0x6c,0x72,0x51,(byte)0xd5,0x41,0x54,(byte)0xcf,(byte)0xa9,0x2c,0x17,0x3a,0x0d,(byte)0xd3,(byte)0x9c,0x1f,(byte)0x94};
    private static final byte[] INV8={0x79,0x2f,(byte)0xdc,(byte)0xe2,0x29,(byte)0xe5,0x06,0x61,(byte)0xd0,(byte)0xda,0x1c,0x7d,(byte)0xb3,(byte)0x9d,(byte)0xd3,0x07,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x06};
    private static final byte[] AGG0={67,76,83,65,71,95,97,103,103,95,48,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    private static final byte[] AGG1={67,76,83,65,71,95,97,103,103,95,49,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    private static final byte[] ROUND={67,76,83,65,71,95,114,111,117,110,100,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    private final MoneroEdwards25519 points;
    private final MoneroSigningSession guard;
    private final MoneroScalarOps scalar;
    private final MoneroKeccak256 hash;
    private final RandomData rng;
    // phase, real index, output count, account flag, next signing index,
    // rounds done, next ring member, result offset high/low, result sequence.
    // All lifecycle and every secret remain transient.
    private final byte[] state;
    private final byte[] spend,view,publicA,publicB;
    private final byte[] inputX,inputMask,inputAmount,inputP,inputC,image;
    private final byte[] txR,txPublic,maskSum,pseudo,z;
    // Public-only EEPROM records: access requires live transient state.
    // The applet must clear them on select/deselect/abort; reset alone revokes access.
    private final byte[] ringP=new byte[512],ringC=new byte[512];
    // Validated PUBLIC ring-derived native points; never private derivations or
    // nonce commitments. Source records and caches freeze together for review.
    private final byte[] nativeP,nativeQ,nativeH,nativeImage;
    private final byte[] roundPrefix=new byte[200];
    private final boolean legacyEnabled;
    // D_raw is kept transient even though8D is final signature metadata. It is
    // passed only as native XY input, never installed as a PACE domain base.
    private final byte[] nativeD;
    private final MoneroEncryptedRecords outputStore;
    private final byte[] outputRecord;
    private final MoneroResponsePrfSha512 responses;
    private final MessageDigest responseDigest;
    private final byte[] outputMask0,outputMask1;
    private final byte[] message,review,signature;
    // Disjoint phases share secret storage: masks are wiped at freeze;
    // inputMask becomes z only after input validation/output construction;
    // transaction r and mask sum are dead before nonce/challenge generation.
    private final byte[] nonce,muP,muC,rawD,realH,challenge;
    private final byte[] w0,w1,w2,w3,w4;
    private final byte[] p0,p1,p2,p3,p4;
    private final byte[] digest,indexEncoding;
    private static final short RANDOM_OFFSET=160;

    /** Trusted same-applet injection only. The caller must create SHA512 with
     * externalAccess=false and grant exclusive ownership during EVERY public
     * signer/review operation and the complete SIGNING lifecycle. No other
     * operation may use the digest between signing steps. This assertion is
     * an integration contract, not a detectable native storage guarantee.
     * No caller-owned live digest computation may exist at entry or abort. */
    MoneroClsagSigner(MoneroEdwards25519 pointEngine,MoneroSigningSession signingGuard,byte[] sharedRecord,
        MessageDigest exclusivelyBorrowedSameAppletSha512,MoneroScalarOps sharedScalar,MoneroKeccak256 sharedHash,
        RandomData sharedRng,MoneroWorkspace work,Cipher sharedAes,boolean legacyEnabled,boolean installDiagnostics) {
        if(pointEngine==null || signingGuard==null || sharedRecord==null || sharedRecord.length<224
            || JCSystem.isTransient(sharedRecord)!=JCSystem.CLEAR_ON_DESELECT
            ||sharedScalar==null||sharedHash==null||sharedRng==null||work==null||!work.signing||sharedAes==null
            ||exclusivelyBorrowedSameAppletSha512==null
            ||exclusivelyBorrowedSameAppletSha512.getAlgorithm()!=MessageDigest.ALG_SHA_512
            ||exclusivelyBorrowedSameAppletSha512.getLength()!=64) ISOException.throwIt(INVALID);
        // Assisted signing never reads legacy native caches. Keep the public
        // relative-offset arena (16*8 bytes) but omit the 608-byte legacy result.
        // Constructor-only public sizing; no late/persistent private allocation.
        this.legacyEnabled=legacyEnabled&&LEGACY_COMPILED;
        nativeP=new byte[this.legacyEnabled?1040:0];nativeQ=new byte[this.legacyEnabled?1040:0];
        nativeH=new byte[this.legacyEnabled?1040:0];nativeImage=new byte[this.legacyEnabled?65:0];
        signature=new byte[this.legacyEnabled?SIGNATURE_SIZE:128];
        points=pointEngine;guard=signingGuard;outputRecord=sharedRecord;
        scalar=sharedScalar;hash=sharedHash;rng=sharedRng;state=work.signState;
        spend=work.spend;view=work.view;publicA=work.publicA;publicB=work.publicB;
        inputX=work.inputX;inputMask=work.inputMask;inputAmount=work.inputAmount;inputP=work.inputP;inputC=work.inputC;image=work.image;
        txR=work.txR;txPublic=work.txPublic;maskSum=work.maskSum;pseudo=work.pseudo;z=inputMask;nativeD=work.nativeD;
        outputMask0=work.outputMask0;outputMask1=work.outputMask1;message=work.message;review=work.review;
        nonce=txR;muP=outputMask0;muC=outputMask1;rawD=work.rawD;realH=work.realH;challenge=maskSum;
        w0=work.w0;w1=work.w1;w2=work.w2;w3=work.w3;w4=work.w4;
        p0=work.p0;p1=work.p1;p2=work.p2;p3=work.p3;p4=work.p4;digest=work.digest;indexEncoding=work.indexEncoding;
        // Qualification-only constructor breadcrumbs in the existing transient
        // record; fixed public categories, before any seed/PIN exists. The
        // owning Engine consumes and clears the byte on resource failure.
        if(installDiagnostics)sharedRecord[0]=7;
        outputStore=new MoneroEncryptedRecords(sharedRng,sharedAes);
        if(installDiagnostics)sharedRecord[0]=8;
        responses=LEGACY_COMPILED?new MoneroResponsePrfSha512(exclusivelyBorrowedSameAppletSha512,scalar,outputRecord,outputRecord,RANDOM_OFFSET,rawD):null;
        responseDigest=exclusivelyBorrowedSameAppletSha512;
    }


    private static void wipe(byte[] a){MoneroField25519.zero(a);}
    // Public EEPROM records only: avoid writing unchanged zeros on repeated
    // select/abort. Secret arrays always use the fixed-schedule wipe above.
    private static void wipePublic(byte[] a){short any=0;for(short i=0;i<a.length;i++)any|=a[i];if(any!=0)MoneroField25519.zero(a);}
    private static void copy(byte[] from,short offset,byte[] to,short target,short count){MoneroField25519.copyRange(from,offset,to,target,count);}
    private static void copy32(byte[] from,byte[] to){copy(from,(short)0,to,(short)0,(short)32);}
    private void requireSize(byte[] a,short size){if(a==null || a.length!=size)fail(INVALID);}
    private static boolean equal(byte[] a,short offA,byte[] b,short offB,short count){short diff=0;for(short i=0;i<count;i++)diff|=(short)(a[(short)(offA+i)]^b[(short)(offB+i)]);return diff==0;}
    private static boolean equal32(byte[] a,byte[] b){return equal(a,(short)0,b,(short)0,(short)32);}
    private void requirePhase(byte phase){if(state[0]!=phase)fail(DENIED);}
    boolean inputPending(){return state[0]==INPUT_PENDING;}
    boolean readyForMetadata(){return state[0]==READY;}
    boolean resultReady(){return state[0]==RESULT;}
    boolean ownsBuffer(byte[] value){return inputAlias(value);}
    private void requireFrame(byte[] frame,short offset,short length){
        if(frame==null||offset<0||length<0||frame.length<length||offset>(short)(frame.length-length)
            ||JCSystem.isTransient(frame)!=JCSystem.CLEAR_ON_DESELECT||inputAlias(frame)||points.ownsTransportBuffer(frame))fail(INVALID);
    }
    private void requirePublicOutput(byte[] out,short offset,short length){
        if(out==null||offset<0||out.length<length||offset>(short)(out.length-length)
            ||JCSystem.isTransient(out)!=JCSystem.CLEAR_ON_DESELECT
            ||(out!=outputRecord&&(inputAlias(out)||points.ownsTransportBuffer(out))))fail(INVALID);
    }
    private void fail(short status){abortTransaction();ISOException.throwIt(status);}
    private void hashToPoint(byte[] publicPoint,byte[] out){hash.reset();if(!hash.update(publicPoint,(short)0,(short)publicPoint.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);points.hashToPoint(digest,out);}

    private short encodeIndex(short index){
        if(index<0)fail(INVALID);short count=0;
        do{byte v=(byte)(index&127);index=(short)(index>>>7);if(index!=0)v|=(byte)128;indexEncoding[count++]=v;}while(index!=0);
        return count;
    }
    private void amountKey(byte[] derivation,short index,byte[] out){short count=encodeIndex(index);hash.reset();if(!hash.update(derivation,(short)0,(short)derivation.length))fail(INVALID);if(!hash.update(indexEncoding,(short)0,count))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);scalar.reduce(out,digest);}
    private void commitmentMask(byte[] amountKey,byte[] out){hash.reset();if(!hash.update(COMMITMENT_LABEL,(short)0,(short)COMMITMENT_LABEL.length))fail(INVALID);if(!hash.update(amountKey,(short)0,(short)amountKey.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);scalar.reduce(out,digest);}
    private void amountFactor(byte[] amountKey){hash.reset();if(!hash.update(AMOUNT_LABEL,(short)0,(short)AMOUNT_LABEL.length))fail(INVALID);if(!hash.update(amountKey,(short)0,(short)amountKey.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);}
    private void commitment(byte[] mask,byte[] amount,byte[] out){
        // Exclusive lease of the shared record: no output metadata is staged
        // until all point operations in createOutput have completed.
        points.commitmentNative(mask,amount,out);
    }
    private void clearRandom(){MoneroField25519.zeroRange(outputRecord,RANDOM_OFFSET,(short)64);}
    private void newScalar(byte[] out){
        try{rng.generateData(outputRecord,RANDOM_OFFSET,(short)64);scalar.reduce(out,outputRecord,RANDOM_OFFSET,(short)64);}
        finally{clearRandom();}
        if(MoneroScalarOps.zero(out))fail(INVALID);
    }


    /** Trusted MoneroEngine-only handoff. The scanner already derived this
     * account from the fixed on-card BIP32 path into the SAME workspace.
     * No key bytes, caller-selected source or account import are accepted. */
    void adoptSharedAccount(){
        boolean ok=false;
        try{
            requirePhase(NONE);
            if(MoneroScalarOps.zero(spend)||MoneroScalarOps.zero(view))fail(INVALID);
            state[3]=1;state[0]=ACCOUNT;ok=true;
        }finally{finishOperation(ok);}
    }

    /** Trusted owner input verification. Profile0 is compact ECDH8, profile1
     * legacy encoded mask32||amount32, profile2 transparent amountLE8/mask1.
     * This proves key ownership/commitment, not chain membership or amount
     * bucket. The host must independently verify that the input belongs to
     * amount0 (including v2 miner outputs) before this CLSAG transaction path.
     * Historical v1 nonzero amount buckets are outside the review prefix.
     * Payload is public chain ciphertext/metadata, never an input-mask import.
     * Transport metadata is R32||indexBE2||profile1||P32||C32. The only
     * retained secret while pending is amountKey in the dead inputMask slot.
     * The authenticated Engine permits only the immediate payload or CLOSE. */
    void prepareOwnedInputFrame(byte[] frame,short offset){
        boolean ok=false;
        try{
            requirePhase(ACCOUNT);requireFrame(frame,offset,(short)99);
            short index=(short)(((frame[(short)(offset+32)]&255)<<8)|(frame[(short)(offset+33)]&255));
            byte profile=frame[(short)(offset+34)];
            ownedInputMetadata(frame,offset,index,frame,(short)(offset+35),frame,(short)(offset+67),profile);ok=true;
        }finally{finishOperation(ok);}
    }
    void finishOwnedInputFrame(byte[] frame,short offset,short length){
        boolean ok=false;
        try{
            requirePhase(INPUT_PENDING);
            if(length!=(state[4]==1?(short)64:(short)8))fail(INVALID);
            requireFrame(frame,offset,length);

        byte profile=state[4];copy32(inputMask,w0);
        if(profile==0){
            commitmentMask(w0,inputMask);amountFactor(w0);
            for(short i=0;i<8;i++)inputAmount[i]=(byte)(frame[(short)(offset+i)]^digest[i]);
        }else if(profile==1){
            // Full-width public ciphertext reduction follows Monero sc_sub
            // only after the metadata command has proved one-time ownership.
            copy(frame,offset,inputMask,(short)0,(short)32);
            copy(frame,(short)(offset+32),w1,(short)0,(short)32);
            scalar.reduce(inputMask,inputMask);scalar.reduce(w1,w1);
            hash.reset();if(!hash.update(w0,(short)0,(short)w0.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);scalar.reduce(w0,digest);scalar.subtract(inputMask,inputMask,w0);
            hash.reset();if(!hash.update(w0,(short)0,(short)w0.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);scalar.reduce(w0,digest);scalar.subtract(w1,w1,w0);
            short upper=0;for(short i=8;i<32;i++)upper|=(short)(w1[i]&255);if(upper!=0)fail(INVALID);
            copy(w1,(short)0,inputAmount,(short)0,(short)8);
        }else{
            wipe(inputMask);inputMask[0]=1;copy(frame,offset,inputAmount,(short)0,(short)8);
        }
        commitment(inputMask,inputAmount,p2);if(!equal32(p2,inputC))fail(INVALID);
        hash.reset();if(!hash.update(inputP,(short)0,(short)inputP.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);points.preparePrivateHashNative(digest,nativeD);points.multiplyPrivateHashNativeChecked(inputX,nativeD,image);
        state[4]=0;state[0]=INPUT;
    
            ok=true;
        }finally{finishOperation(ok);}
    }
    private void ownedInputMetadata(byte[] R,short rOffset,short index,byte[] P,short pOffset,
                                    byte[] C,short cOffset,byte profile){
        if(profile<0||profile>2||index<0)fail(INVALID);
        // Stage only public R in work storage. Clear the cofactor BEFORE the
        // private view multiplication, retaining the prior subgroup checks.
        copy(R,rOffset,p3,(short)0,(short)32);
        points.multiplyPublicCofactorPrime(view,p3,p1);amountKey(p1,index,w0);scalar.add(inputX,w0,spend);
        if(MoneroScalarOps.zero(inputX))fail(INVALID);points.base(inputX,p2);
        if(!equal(p2,(short)0,P,pOffset,(short)32))fail(INVALID);
        copy32(p2,inputP);copy(C,cOffset,inputC,(short)0,(short)32);copy32(w0,inputMask);
        state[4]=profile;state[0]=INPUT_PENDING;
    }
    private void ownedInputPayload(byte[] payload,short offset){
        byte profile=state[4];copy32(inputMask,w0);
        if(profile==0){
            commitmentMask(w0,inputMask);amountFactor(w0);
            for(short i=0;i<8;i++)inputAmount[i]=(byte)(payload[(short)(offset+i)]^digest[i]);
        }else if(profile==1){
            // Full-width public ciphertext reduction follows Monero sc_sub
            // only after the metadata command has proved one-time ownership.
            copy(payload,offset,inputMask,(short)0,(short)32);
            copy(payload,(short)(offset+32),w1,(short)0,(short)32);
            scalar.reduce(inputMask,inputMask);scalar.reduce(w1,w1);
            hash.reset();if(!hash.update(w0,(short)0,(short)w0.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);scalar.reduce(w0,digest);scalar.subtract(inputMask,inputMask,w0);
            hash.reset();if(!hash.update(w0,(short)0,(short)w0.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);scalar.reduce(w0,digest);scalar.subtract(w1,w1,w0);
            short upper=0;for(short i=8;i<32;i++)upper|=(short)(w1[i]&255);if(upper!=0)fail(INVALID);
            copy(w1,(short)0,inputAmount,(short)0,(short)8);
        }else{
            wipe(inputMask);inputMask[0]=1;copy(payload,offset,inputAmount,(short)0,(short)8);
        }
        commitment(inputMask,inputAmount,p2);if(!equal32(p2,inputC))fail(INVALID);
        hash.reset();if(!hash.update(inputP,(short)0,(short)inputP.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);points.preparePrivateHashNative(digest,nativeD);points.multiplyPrivateHashNativeChecked(inputX,nativeD,image);
        state[4]=0;state[0]=INPUT;
    }
    private boolean inputAlias(byte[] a){
        return a==state||a==spend||a==view||a==publicA||a==publicB||a==inputX||a==inputMask
            ||a==inputAmount||a==inputP||a==inputC||a==image||a==txR||a==txPublic||a==maskSum||a==pseudo
            ||a==outputMask0||a==outputMask1||a==message||a==review||a==rawD||a==realH
            ||a==w0||a==w1||a==w2||a==w3||a==w4||a==p0||a==p1||a==p2||a==p3||a==p4
            ||a==digest||a==indexEncoding||a==nativeD||a==outputRecord;
    }
    public void beginOutputs(){
        boolean ok=false;try{requirePhase(INPUT);outputStore.begin();newScalar(txR);points.base(txR,txPublic);state[2]=0;state[0]=OUTPUTS;ok=true;}
        finally{finishOperation(ok);}
    }

    /** index1||view32||spend32||amount8; only public addresses are staged in
     * dead p3/p4. The amount remains in the bounded immutable transport frame. */
    void createOutputFrame(byte[] frame,short offset){
        boolean ok=false;
        try{
            requirePhase(OUTPUTS);requireFrame(frame,offset,(short)73);
            short index=(short)(frame[offset]&255);
            copy(frame,(short)(offset+1),p3,(short)0,(short)32);
            copy(frame,(short)(offset+33),p4,(short)0,(short)32);
            createOutputInternal(index,p3,p4,frame,(short)(offset+65),index==1);ok=true;
        }finally{wipe(outputRecord);finishOperation(ok);}
    }
    private void createOutputInternal(short index,byte[] addressView,byte[] addressSpend,byte[] amount,short amountOffset,boolean change){
        if(index!=state[2] || index<0 || index>1 || change!=(index==1))fail(INVALID);
        if(change && (!equal32(addressView,publicA)||!equal32(addressSpend,publicB)))fail(INVALID);
        short off=0;wipe(outputRecord);
        // Nonidentity subgroup validation occurs before private multiplication.
        // Recipient points stay transient and are never native domain parameters.
        scalar.add(w1,txR,txR);scalar.add(w1,w1,w1);scalar.add(w1,w1,w1);
        // change is the public output position, not a secret-dependent branch.
        // Both address components have just matched the on-card account.
        // (8*r)*A=(8*r*a)*G; only the existing scalar and point engines see a.
        if(change){scalar.multiply(w2,w1,view);points.base(w2,p1);wipe(w2);}
        else points.multiplyPublicNonidentityPrime(w1,addressView,p1);
        amountKey(p1,index,w0);
        // Preserve derivation until the view tag is computed.
        hash.reset();if(!hash.update(VIEW_LABEL,(short)0,(short)VIEW_LABEL.length))fail(INVALID);if(!hash.update(p1,(short)0,(short)p1.length))fail(INVALID);short count=encodeIndex(index);if(!hash.update(indexEncoding,(short)0,count))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);byte outputViewTag=digest[0];
        if(index==0){
            // Standard encrypted dummy payment ID: zero XOR first8
            // Keccak(8*r*destinationView || 0x8d), per device_default.
            // message is dead until sealValidatedReview; retain only this
            // public ciphertext there, never the raw derivation or tx r.
            hash.reset();if(!hash.update(p1,(short)0,(short)p1.length))fail(INVALID);indexEncoding[0]=(byte)0x8d;
            if(!hash.update(indexEncoding,(short)0,(short)1))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);
            copy(digest,(short)0,message,(short)0,(short)8);
        }
        // Hs(derivation,index)*G+B=(Hs(derivation,index)+b)*G.
        if(change){scalar.add(w2,w0,spend);points.base(w2,p0);wipe(w2);}
        else points.addBasePublicPrime(w0,addressSpend,p0);
        commitmentMask(w0,w1);copy32(w1,index==0?outputMask0:outputMask1);scalar.add(maskSum,maskSum,w1);
        if(amount.length==8)commitment(w1,amount,p2);else points.commitmentNative(w1,amount,amountOffset,p2);
        // Point operations above may borrow record[65:130]. Assemble the
        // entire plaintext record only after that lease has ended.
        copy(addressView,(short)0,outputRecord,off,(short)32);copy(addressSpend,(short)0,outputRecord,(short)(off+32),(short)32);copy(amount,amountOffset,outputRecord,(short)(off+64),(short)8);
        copy(p0,(short)0,outputRecord,(short)(off+72),(short)32);copy(p2,(short)0,outputRecord,(short)(off+104),(short)32);outputRecord[(short)(off+144)]=outputViewTag;
        amountFactor(w0);for(short i=0;i<8;i++)outputRecord[(short)(off+136+i)]=(byte)(amount[(short)(amountOffset+i)]^digest[i]);outputRecord[(short)(off+145)]=(byte)(change?1:0);
        outputStore.put((byte)index,outputRecord);
        state[2]++;
        if(state[2]==2){
            // The fixed owned-input H cache is live, while rawD/review are
            // dead until signing/review. Borrow exactly these transient slots.
            if(nativeD[0]!=4)fail(INVALID);
            copy(nativeD,(short)1,rawD,(short)0,(short)32);copy(nativeD,(short)33,review,(short)0,(short)32);
            if(!equal(nativeD,(short)1,rawD,(short)0,(short)32)||!equal(nativeD,(short)33,review,(short)0,(short)32))fail(INVALID);
            points.commitmentNativeCached(maskSum,inputAmount,pseudo,nativeD);scalar.subtract(z,inputMask,maskSum);if(MoneroScalarOps.zero(z))fail(INVALID);
            points.addBasePrivateNative(z,nativeD,p0);wipe(nativeD);if(!equal32(p0,inputC))fail(INVALID);
            nativeD[0]=4;copy(rawD,(short)0,nativeD,(short)1,(short)32);copy(review,(short)0,nativeD,(short)33,(short)32);
            if(!equal(nativeD,(short)1,rawD,(short)0,(short)32)||!equal(nativeD,(short)33,review,(short)0,(short)32))fail(INVALID);
            wipe(rawD);wipe(review);
            state[0]=READY;wipe(txR);wipe(maskSum);
        }
    }
    public void beginRing(short realIndex){
        if(LEGACY_COMPILED){
        beginRingMode(realIndex,false);
    
        }else{fail(DENIED);}
    }
    void beginAssistedRing(short realIndex){
        beginRingMode(realIndex,true);
    }
    private void beginRingMode(short realIndex,boolean assisted){
        boolean ok=false;
        try{
            requirePhase(READY);
            if(!assisted&&!legacyEnabled)fail(DENIED);
            if(realIndex<0 || realIndex>=16)fail(INVALID);
            wipePublic(ringP);wipePublic(ringC);wipePublic(nativeP);wipePublic(nativeQ);wipePublic(nativeH);wipePublic(roundPrefix);
            if(LEGACY_COMPILED&&!assisted){wipe(nativeD);points.preparePublicNative(image,nativeImage,(short)0,false);}
            // Byte7 is idle until legacy result reads. Keep mode immutable
            // through review/approval; mixed protocol commands abort.
            state[7]=(byte)(assisted?1:0);
            state[1]=(byte)realIndex;state[6]=0;state[0]=RING_LOADING;ok=true;
        }finally{finishOperation(ok);}
    }
    /** Validate exactly one public ring pair per call, in immutable order. */
    public void loadRingMember(short index,byte[] publicKey,byte[] commitment){
        if(LEGACY_COMPILED){
        loadRingMemberMode(index,publicKey,commitment,false);
    
        }else{fail(DENIED);}
    }
    private void loadRingMemberMode(short index,byte[] publicKey,byte[] commitment,boolean assisted){
        boolean ok=false;
        try{
            requirePhase(RING_LOADING);requireSize(publicKey,(short)32);requireSize(commitment,(short)32);
            if(state[7]!=(assisted?(byte)1:(byte)0))fail(DENIED);
            if(index!=state[6] || index<0 || index>=16)fail(INVALID);
            // Both full comparisons execute for every public ring index. Only an
            // invalid real member may branch; no successful index-selected read.
            short requiredMask=(short)(((short)((index^state[1])-1))>>15);
            short mismatch=0;
            for(short k=0;k<32;k++)mismatch|=(short)((publicKey[k]^inputP[k])|(commitment[k]^inputC[k]));
            if((mismatch&requiredMask)!=0)fail(INVALID);
            if(LEGACY_COMPILED&&!assisted){
                short nativeOffset=(short)(index*65);
                points.preparePublicNative(publicKey,nativeP,nativeOffset,false);
                points.preparePublicDifferenceNative(commitment,pseudo,nativeQ,nativeOffset);
                hash.reset();if(!hash.update(publicKey,(short)0,(short)publicKey.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);
                points.preparePublicHashNative(digest,nativeH,nativeOffset);
            }
            // Assisted decoys are immutable transcript bytes only. They never
            // reach a private multiplication or native key/domain setter.
            // Real P/C still match the independently proven owned input above.
            copy(publicKey,(short)0,ringP,(short)(index*32),(short)32);copy(commitment,(short)0,ringC,(short)(index*32),(short)32);
            state[6]++;
            if(state[6]==16){
                //1088 bytes is exactly8 complete136-byte Keccak rate blocks.
                // This snapshot contains public immutable transcript only.
                hash.reset();if(!hash.update(ROUND,(short)0,(short)ROUND.length))fail(INVALID);if(!hash.update(ringP,(short)0,(short)ringP.length))fail(INVALID);if(!hash.update(ringC,(short)0,(short)ringC.length))fail(INVALID);if(!hash.update(pseudo,(short)0,(short)pseudo.length))fail(INVALID);
                if(!hash.savePublicBlockState(roundPrefix))fail(INVALID);
                state[0]=RING;
            }
            ok=true;
        }finally{finishOperation(ok);}
    }
    void loadRingMemberFrame(byte[] frame,short offset){
        if(LEGACY_COMPILED){
        requireFrame(frame,offset,(short)65);
        copy(frame,(short)(offset+1),w3,(short)0,(short)32);
        copy(frame,(short)(offset+33),w4,(short)0,(short)32);
        loadRingMember((short)(frame[offset]&255),w3,w4);
    
        }else{fail(DENIED);}
    }
    void loadAssistedRingMemberFrame(byte[] frame,short offset){
        requireFrame(frame,offset,(short)65);
        copy(frame,(short)(offset+1),w3,(short)0,(short)32);
        copy(frame,(short)(offset+33),w4,(short)0,(short)32);
        loadRingMemberMode((short)(frame[offset]&255),w3,w4,true);
    }
    // Trusted review only. The unused PUBLIC signature arena holds the sixteen
    // public relative ring offsets until the v1 review digest is sealed. Writes
    // follow public ring order, never the secret real-member index. No private
    // input, key, mask, hash state or approval is persisted in this lease.
    void freezeForReview(byte[] offsets,short start){
        requirePhase(RING);
        if(offsets==null||start<0||offsets.length<128||start>(short)(offsets.length-128)
            ||inputAlias(offsets)||points.ownsTransportBuffer(offsets))fail(INVALID);
        wipe(outputMask0);wipe(outputMask1);wipePublic(signature);
        copy(offsets,start,signature,(short)0,(short)128);state[0]=FROZEN;
    }
    void copyReviewRingRecord(short index,byte[] out){
        requirePhase(FROZEN);
        if(out!=outputRecord||index<0||index>=16)fail(INVALID);
        copyRingRecord(index,out);
        copy(signature,(short)(index*8),out,(short)64,(short)8);
    }
    // Review compares addresses in the existing record; no duplicate64-byte
    // account staging survives through the transcript lifetime.
    boolean isOwnAddress(byte[] record){
        requirePhase(FROZEN);if(record==null||record.length<64)fail(INVALID);
        return equal(record,(short)0,publicA,(short)0,(short)32)
            &&equal(record,(short)32,publicB,(short)0,(short)32);
    }
    // Trusted review borrows this workspace only after records are frozen.
    MoneroKeccak256 borrowHashForReview(){requirePhase(FROZEN);return hash;}
    void sealValidatedReview(byte[] prehash,byte[] reviewDigest){
        requirePhase(FROZEN);requireSize(prehash,(short)32);requireSize(reviewDigest,(short)32);copy32(prehash,message);copy32(reviewDigest,review);
        wipePublic(signature);state[0]=SEALED;
    }
    private void aggregation(byte[] domain,byte[] out){
        hash.reset();if(!hash.update(domain,(short)0,(short)domain.length))fail(INVALID);if(!hash.update(ringP,(short)0,(short)ringP.length))fail(INVALID);if(!hash.update(ringC,(short)0,(short)ringC.length))fail(INVALID);if(!hash.update(image,(short)0,(short)image.length))fail(INVALID);if(!hash.update(signature,(short)32,(short)32))fail(INVALID);if(!hash.update(pseudo,(short)0,(short)pseudo.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);scalar.reduce(out,digest);
    }
    private void round(byte[] L,byte[] R){
        if(!hash.restorePublicBlockState(roundPrefix))fail(INVALID);
        if(!hash.update(message,(short)0,(short)message.length))fail(INVALID);if(!hash.update(L,(short)0,(short)L.length))fail(INVALID);if(!hash.update(R,(short)0,(short)R.length))fail(INVALID);if(!hash.finish(digest,(short)0))fail(INVALID);scalar.reduce(challenge,digest);
    }
    private void prepareSignature(boolean assisted){
        copy(image,(short)0,signature,(short)0,(short)32);
        // The checked H cache belongs to this immutable owned input. The
        // assisted phase is reachable only after input/output/ring/review checks.
        // It remains transient and is erased after both products or any abort.
        if(assisted){if(nativeD[0]!=4)fail(INVALID);}else if(LEGACY_COMPILED)hashToPoint(inputP,realH);else fail(DENIED);
        if(assisted){
            // H is prime-order: [1/8]([z]H) = [z/8 mod l]H. Keep the
            // combined scalar in existing transient work only. The outer
            // operation also wipes it on every failure, including cleanup.
            scalar.multiply(w0,z,INV8);points.multiplyPrivateHashNative(w0,nativeD,p0);wipe(w0);
        }else if(LEGACY_COMPILED){
            points.multiplyPrime(z,realH,rawD);points.multiplyPrime(INV8,rawD,p0);
        }
        copy(p0,(short)0,signature,(short)32,(short)32);
        if(LEGACY_COMPILED&&!assisted)points.preparePrivateNative(rawD,nativeD);
        aggregation(AGG0,muP);aggregation(AGG1,muC);
        // Compressed D is dead after nativeD preparation. Reuse only its
        // transient array for independent fresh response randomness. This
        // anonymity secret is never the nonce, exported, or saved for retry.
        if(LEGACY_COMPILED&&!assisted){
            rng.generateData(rawD,(short)0,(short)32);
            if(MoneroScalarOps.zero(rawD))fail(INVALID); // Detect the known all-zero RNG failure.
        }else wipe(rawD);
        newScalar(nonce);
        points.base(nonce,p0);
        if(assisted){points.multiplyPrivateHashNative(nonce,nativeD,p1);wipe(nativeD);}
        else if(LEGACY_COMPILED)points.multiplyPrime(nonce,realH,p1);else fail(DENIED);
        round(p0,p1);
        state[4]=assisted?(byte)((state[1]+1)&15):(byte)0;state[5]=0;
        if(assisted){
            if(MoneroScalarOps.zero(challenge))fail(INVALID);
            if(state[4]==0)copy(challenge,(short)0,signature,(short)64,(short)32);
        }
    }
    private void scheduledRound(){
        if(LEGACY_COMPILED){
        short i=state[4];
        // PRF owns the entire shared record until return, then the point
        // engine may borrow record[65:130]. No response is persisted here.
        responses.derive(i,message,review,w0);
        // Preserve nonzero response policy and catch all-zero PRF faults.
        if(MoneroScalarOps.zero(w0))fail(INVALID);
        copy32(challenge,w3);
        scalar.multiply(w1,challenge,muP);scalar.multiply(w2,challenge,muC);
        short nativeOffset=(short)(i*65);
        points.linearBaseNative(w2,nativeQ,nativeOffset,w1,nativeP,nativeOffset,w0,p3);
        points.linearNative(w2,nativeD,(short)0,w1,nativeImage,(short)0,w0,nativeH,nativeOffset,p4);
        round(p3,p4);
        // Pass is public. All32 candidates execute; only j+1..15,0..j-1
        // advance the challenge. Differences are bounded to[-15,15].
        short active;
        if(state[5]<16)active=(short)(((short)(state[1]-i))>>15);
        else active=(short)(((short)(i-state[1]))>>15);
        for(short k=0;k<32;k++)challenge[k]=(byte)((challenge[k]&active)|(w3[k]&~active));
        state[4]=(byte)((i+1)&15);state[5]++;
        // This fixed boundary is c0 for every real index, including15.
        if(state[5]==16)copy(challenge,(short)0,signature,(short)64,(short)32);
    
        }else{fail(DENIED);}
    }
    private void writeFinalResponse(){
        if(LEGACY_COMPILED){
        if(state[5]<32 || state[5]>=48 || state[4]!=(short)(state[5]-32))fail(DENIED);
        if(state[5]==32){
            scalar.multiply(w0,muP,inputX);scalar.multiply(w1,muC,z);scalar.add(w2,w0,w1);
            scalar.multiply(w0,challenge,w2);
            // The one-time private input scalar has no further use. Retain the
            // final real response in that existing transient array across
            // clearWork(), never in generic scratch or persistent storage.
            scalar.subtract(inputX,nonce,w0);wipe(nonce);
        }
        short i=state[4];responses.derive(i,message,review,w0);
        // Preserve nonzero response policy and catch all-zero PRF faults.
        if(MoneroScalarOps.zero(w0))fail(INVALID);
        short realMask=(short)(((short)((i^state[1])-1))>>15);
        for(short k=0;k<32;k++)w0[k]=(byte)((w0[k]&~realMask)|(inputX[k]&realMask));
        // One final response per call, public0..15 order; no placeholders.
        copy(w0,(short)0,signature,(short)(96+i*32),(short)32);
        state[4]=(byte)((i+1)&15);state[5]++;
        if(state[5]==48){wipe(rawD);wipe(inputX);}
    
        }else{fail(DENIED);}
    }
    /** Consume authorization once, before generating any signing nonce.
     * This stage computes D, aggregation coefficients and initial challenge.
     * Remaining work is bounded to one ring round per signNextStep call. */
    public void beginApproved(byte[] sessionTag,byte[] reviewDigest,byte[] prehash){
        if(LEGACY_COMPILED){
        beginApprovedMode(sessionTag,reviewDigest,prehash,false);
    
        }else{fail(DENIED);}
    }
    void beginApprovedAssisted(byte[] sessionTag,byte[] reviewDigest,byte[] prehash){
        beginApprovedMode(sessionTag,reviewDigest,prehash,true);
    }
    private void beginApprovedMode(byte[] sessionTag,byte[] reviewDigest,byte[] prehash,boolean assisted){
        boolean ok=false;
        try{
            requirePhase(SEALED);requireSize(sessionTag,(short)16);requireSize(reviewDigest,(short)32);requireSize(prehash,(short)32);
            if(state[7]!=(assisted?(byte)1:(byte)0))fail(DENIED);
            if(!equal32(reviewDigest,review)||!equal32(prehash,message))fail(DENIED);
            if(guard.beginInput((short)0,sessionTag)!=MoneroSigningSession.OK || guard.consumeInput((short)0,sessionTag,reviewDigest,prehash)!=MoneroSigningSession.OK)fail(DENIED);
            state[0]=SIGNING;prepareSignature(assisted);ok=true;
        }finally{finishOperation(ok);}
    }
    /** No host-selected coefficients, ring index or challenge is accepted.
     * First32 calls evaluate two public0..15 passes; next16 write one
     * final response each in public order. Exactly48 calls complete signing. */
    public boolean signNextStep(){
        if(LEGACY_COMPILED){
        boolean ok=false,complete=false;
        try{
            requirePhase(SIGNING);
            if(state[7]!=0)fail(DENIED);
            if(state[5]<32)scheduledRound();
            else{
                writeFinalResponse();
                if(state[5]==48){
                    if(guard.finishInput(true)!=MoneroSigningSession.OK)fail(DENIED);
                    state[0]=COMPLETE;complete=true;
                }
            }
            ok=true;return complete;
        }finally{finishOperation(ok);}
    
        }else{fail(DENIED);return false;}
    }
    /** Drop all wallet/transaction secrets BEFORE any completed-result byte
     * can be exported. Only signature and transient cursor/phase survive. */
    public void prepareCompletedResult(){
        if(LEGACY_COMPILED){
        boolean ok=false;
        try{
            requirePhase(COMPLETE);wipe(spend);wipe(view);wipe(publicA);wipe(publicB);state[3]=0;
            eraseTransactionState(false);outputStore.clear();state[0]=RESULT;ok=true;
        }finally{finishOperation(ok);}
    
        }else{fail(DENIED);}
    }
    /** Assisted commands expose only public transcript values. No host c, mu,
     * nonce, private scalar, message or ring replacement is accepted. */
    void copyAssistedStart(byte[] out,short offset){
        requirePhase(SIGNING);requirePublicOutput(out,offset,(short)96);
        if(state[7]!=1||state[5]!=0)fail(DENIED);
        copy(signature,(short)0,out,offset,(short)64);
        copy(challenge,(short)0,out,(short)(offset+64),(short)32);
    }
    void assistedRoundFrame(byte[] frame,short offset){
        // Caller is MoneroEngine.signerCommand: its outer failure path
        // erases response/account/nonce even when native cleanup throws.

            requirePhase(SIGNING);requireFrame(frame,offset,(short)65);
            if(state[7]!=1||state[5]>=15||(frame[offset]&255)!=(state[4]&255))fail(DENIED);
            copy(frame,(short)(offset+1),w3,(short)0,(short)32);
            copy(frame,(short)(offset+33),w4,(short)0,(short)32);
            round(w3,w4);if(MoneroScalarOps.zero(challenge))fail(INVALID);
            state[4]=(byte)((state[4]+1)&15);state[5]++;
            if(state[4]==0)copy(challenge,(short)0,signature,(short)64,(short)32);
        clearWork();
    }
    void copyAssistedChallenge(byte[] out,short offset){
        requirePhase(SIGNING);requirePublicOutput(out,offset,(short)32);
        if(state[7]!=1||state[5]<1||state[5]>15)fail(DENIED);
        copy(challenge,(short)0,out,offset,(short)32);
    }
    void finishAssisted(){
        // Caller is MoneroEngine.signerCommand: its outer failure path
        // erases response/account/nonce even when native cleanup throws.

            requirePhase(SIGNING);
            if(state[7]!=1||state[5]!=15||state[4]!=state[1])fail(DENIED);
            scalar.multiply(w0,muP,inputX);scalar.multiply(w1,muC,z);scalar.add(w2,w0,w1);
            scalar.multiply(w0,challenge,w2);scalar.subtract(w1,nonce,w0);
            // Fixed result slot; no persistent write indexed by the real input.
            // Consume nonce before making the response available, even if the
            // eventual authenticated transport response is lost.
            wipe(nonce);copy(w1,(short)0,signature,(short)96,(short)32);wipe(w1);
            if(guard.finishInput(true)!=MoneroSigningSession.OK)fail(DENIED);
            wipe(spend);wipe(view);wipe(publicA);wipe(publicB);state[3]=0;
            eraseTransactionState(false);outputStore.clear();state[0]=ASSISTED_RESULT;
        clearWork();
    }
    void copyAssistedResult(byte[] out,short offset){
        // Engine wipes any partially staged reply before its unconditional
        // private-state cleanup. This package-private method has no APDU entry.
        requirePhase(ASSISTED_RESULT);requirePublicOutput(out,offset,(short)64);
        copy(signature,(short)64,out,offset,(short)64);
        wipePublic(signature);wipe(state);clearWork();
    }
    /** Sequential public result reads. No partial live nonce transcript exists.
     * Retry, skipped byte, wrong sequence, overflow and extra reads abort. */
    public boolean copyCompletedSignatureChunk(short sequence,short offset,byte[] out,short outOffset,short count){
        if(LEGACY_COMPILED){
        boolean ok=false,complete=false;
        try{
            requirePhase(RESULT);
            short expected=(short)(((state[7]&255)<<8)|(state[8]&255));
            if(sequence!=(short)(state[9]&255)||offset!=expected||count<1||count>160||count>(short)(SIGNATURE_SIZE-offset)
                ||out==null||outOffset<0||out.length<count||outOffset>(short)(out.length-count))fail(INVALID);
            copy(signature,offset,out,outOffset,count);
            short next=(short)(offset+count);state[7]=(byte)(next>>8);state[8]=(byte)next;state[9]++;
            if(next==SIGNATURE_SIZE){wipePublic(signature);wipe(state);complete=true;}
            ok=true;return complete;
        }finally{
            boolean cleaned=false;
            try{clearWork();cleaned=true;}
            finally{if(!ok||!cleaned){if(out!=null)wipe(out);abortTransaction();}}
        }
    
        }else{fail(DENIED);return false;}
    }

    /** Fixed public transport staging. Exclusively leases the entire existing
     * transient record, replacing its contents with A||B followed by zeros.
     * The caller must consume/copy these 64 bytes before any point, output,
     * review or PRF operation reclaims the shared record. No native work is
     * performed on success, so the staged response survives this call. */
    public void copyAccountPublicToSharedRecord(){
        if(state[3]!=1)fail(DENIED);
        wipe(outputRecord);
        copy(publicA,(short)0,outputRecord,(short)0,(short)32);
        copy(publicB,(short)0,outputRecord,(short)32,(short)32);
    }
    public void copyInputSummary(byte[] out){if(out==null||out.length<104)fail(INVALID);if(state[0]<INPUT||state[0]==RESULT||state[0]==INPUT_PENDING)fail(DENIED);copy(inputP,(short)0,out,(short)0,(short)32);copy(inputC,(short)0,out,(short)32,(short)32);copy(inputAmount,(short)0,out,(short)64,(short)8);copy(image,(short)0,out,(short)72,(short)32);}
    /** Fixed public encrypted-zero nonce for canonical primary-address extra.
     * Read only during construction/frozen-prefix review, BEFORE prehash seal
     * reuses message. No arbitrary payment-ID input or derivation export. */
    void copyEncryptedPaymentId(byte[] out,short offset){
        if(out==null||offset<0||offset>(short)(out.length-8)||out.length<8
            ||JCSystem.isTransient(out)!=JCSystem.CLEAR_ON_DESELECT
            ||(out!=outputRecord&&inputAlias(out)))fail(INVALID);
        if(state[2]<1||(state[0]!=OUTPUTS&&state[0]!=READY&&state[0]!=RING_LOADING
            &&state[0]!=RING&&state[0]!=FROZEN))fail(DENIED);
        copy(message,(short)0,out,offset,(short)8);
    }
    void copyTxPublicKeyFrame(byte[] out,short offset){
        requirePublicOutput(out,offset,(short)32);requirePhase(OUTPUTS);
        copy(txPublic,(short)0,out,offset,(short)32);
    }
    void copyProofMaskFrame(short index,byte[] out,short offset){
        requirePublicOutput(out,offset,(short)32);requirePhase(READY);
        if(index<0||index>1)fail(INVALID);
        copy(index==0?outputMask0:outputMask1,(short)0,out,offset,(short)32);
    }
    void copyConstructionSummary(byte[] out,short offset){
        requirePublicOutput(out,offset,(short)72);requirePhase(READY);
        copy(txPublic,(short)0,out,offset,(short)32);copy(pseudo,(short)0,out,(short)(offset+32),(short)32);
        copy(message,(short)0,out,(short)(offset+64),(short)8);
    }
    public void copyTxPublicKey(byte[] out){requireSize(out,(short)32);if(state[0]<OUTPUTS||state[0]==RESULT||state[0]==INPUT_PENDING)fail(DENIED);copy32(txPublic,out);}
    /** Only a trusted transient record can receive authenticated plaintext.
     * Do not reset the borrowed hash or wipe the shared record on success: the
     * canonical review consumes this output synchronously before its next call. */
    public void copyOutputRecord(short index,byte[] out){
        boolean ok=false;
        try{
            if(out==null||out.length<OUTPUT_RECORD_SIZE)fail(INVALID);
            if(state[0]<OUTPUTS||state[0]==RESULT||state[0]==INPUT_PENDING||index<0||index>=state[2])fail(DENIED);
            outputStore.read((byte)index,out);ok=true;
        }finally{
            if(!ok){try{if(out!=null && JCSystem.isTransient(out)==JCSystem.CLEAR_ON_DESELECT)wipe(out);}finally{abortTransaction();}}
        }
    }

    public void copyPseudoOut(byte[] out){requireSize(out,(short)32);if(state[0]<READY||state[0]==RESULT||state[0]==INPUT_PENDING)fail(DENIED);copy32(pseudo,out);}
    public void copyRingRecord(short index,byte[] out){if(out==null||out.length<64)fail(INVALID);if(state[0]<RING||state[0]==RING_LOADING||state[0]==RESULT||state[0]==INPUT_PENDING||index<0||index>=16)fail(DENIED);copy(ringP,(short)(index*32),out,(short)0,(short)32);copy(ringC,(short)(index*32),out,(short)32,(short)32);}
    private void clearWork(){
        wipe(w0);wipe(w1);wipe(w2);wipe(w3);wipe(w4);wipe(p0);wipe(p1);wipe(p2);wipe(p3);wipe(p4);wipe(digest);wipe(indexEncoding);scalar.clear();hash.reset();
        // newScalar/PRF erase the record tail before returning. Do not clear
        // it here: public result chunks may occupy any valid record slice.
        // Do not call responses.clear(): result chunks may borrow the record.
        // Explicit native reset is fallible; still attempt EC cleanup. Any
        // failure revokes authority and requires terminal reset/disconnect.
        try{responseDigest.reset();}finally{points.clear();}
    }
    // Native clearKey implementations may throw. An exception during otherwise
    // successful cleanup must also invalidate every nonce and authorization.
    // abortTransaction wipes all signer-owned state BEFORE native cleanup.
    private void finishOperation(boolean success){
        boolean cleaned=false;
        try{clearWork();cleaned=true;}
        finally{if(!success||!cleaned)abortTransaction();}
    }
    private void eraseTransactionState(boolean eraseSignature){
        guard.reset();wipe(inputX);wipe(inputMask);wipe(inputAmount);wipe(inputP);wipe(inputC);wipe(image);wipe(txR);wipe(txPublic);wipe(maskSum);wipe(pseudo);wipe(z);wipePublic(ringP);wipePublic(ringC);wipePublic(nativeP);wipePublic(nativeQ);wipePublic(nativeH);wipePublic(nativeImage);wipePublic(roundPrefix);wipe(nativeD);wipe(outputRecord);wipe(outputMask0);wipe(outputMask1);wipe(message);wipe(review);if(eraseSignature)wipePublic(signature);wipe(nonce);wipe(muP);wipe(muC);wipe(rawD);wipe(realH);wipe(challenge);
        byte account=state[3];wipe(state);state[3]=account;state[0]=(byte)(account==1?ACCOUNT:NONE);
    }
    public void abortTransaction(){eraseTransactionState(true);try{outputStore.clear();}finally{clearWork();}}
    // Call on PIN invalidation, channel loss, select, deselect and disconnect.
    // Runtime deselect clears secrets/authorization even without this callback;
    // public EEPROM metadata requires this explicit erasure on next selection.
    public void clearAccount(){wipe(spend);wipe(view);wipe(publicA);wipe(publicB);state[3]=0;abortTransaction();}
}
