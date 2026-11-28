/* Production port of the reviewed Vault research source.
 * SPDX-License-Identifier: MIT
 * Provenance and resource ownership: monero/PORT.md.
 * Same applet context only; no standalone applet or hardware installer.
 */
/* SPDX-License-Identifier: MIT
 * Isolated primary-address scanner, not a production applet or chain verifier.
 * One account owner; injected engines require exclusive same-applet access.
 * Private keys, raw derivation/cache and scan authority are CLEAR_ON_DESELECT.
 */
package org.satochip.applet;
import javacard.framework.JCSystem;
import javacard.framework.ISOException;
import javacard.framework.OwnerPIN;
import javacard.security.RandomData;
public final class MoneroScanner {
    public static final short RESULT_SIZE=72;
    private static final byte CLOSED=0,ACCOUNT=1,SCAN=2,BOUND=3,TERMINAL=4,LEGACY_PENDING=5,SIGNER=6;
    private static final short INVALID=(short)0x6a80,DENIED=(short)0x6985;
    private static final byte[] VIEW_TAG={118,105,101,119,95,116,97,103};
    private static final byte[] COMMITMENT={99,111,109,109,105,116,109,101,110,116,95,109,97,115,107};
    private static final byte[] AMOUNT={97,109,111,117,110,116};
    private final MoneroEdwards25519 points;
    private final MoneroKeccak256 hash;
    private final MoneroScalarOps scalar;
    private final RandomData rng;
    private OwnerPIN pin;
    // phase, expected sequence high/low. Sequence0..32766; no wrap/resume.
    private final byte[] state,session;
    private final byte[] spend,view,publicA,publicB;
    private final byte[] transactionR,derivation;
    private final byte[] w0,w1,p0,p1,p2,digest;
    private final byte[] amount,encodedIndex;
    /** Engines are allocated once by the trusted owner and exclusively leased
     * during all scanner calls and the entire live scan. No signing/review,
     * other account or callback may reuse them until endScan/close succeeds.
     * The OwnerPIN must belong to the authenticated same-applet dispatcher. */
    public MoneroScanner(MoneroEdwards25519 points,MoneroKeccak256 hash,MoneroScalarOps scalar,RandomData rng,OwnerPIN pin){
        this(points,hash,scalar,rng,pin,new MoneroWorkspace(false));
    }
    MoneroScanner(MoneroEdwards25519 points,MoneroKeccak256 hash,MoneroScalarOps scalar,RandomData rng,OwnerPIN pin,MoneroWorkspace work){
        if(points==null||hash==null||scalar==null||rng==null||work==null)ISOException.throwIt(INVALID);
        this.points=points;this.hash=hash;this.scalar=scalar;this.rng=rng;this.pin=pin;
        state=work.scanState;session=work.scanSession;
        spend=work.spend;view=work.view;publicA=work.publicA;publicB=work.publicB;
        transactionR=work.inputP;derivation=work.inputC;
        w0=work.w0;w1=work.w1;p0=work.p0;p1=work.p1;p2=work.p2;digest=work.digest;
        amount=work.inputAmount;encodedIndex=work.indexEncoding;
    }
    /** Setup creates Satochip's OwnerPIN after the install-time resource graph.
     * Rebinding a different owner requires a closed, nonterminal account. */
    void bindOwnerPIN(OwnerPIN owner){
        boolean ok=false;
        try{
            require(owner!=null&&state[0]!=TERMINAL,DENIED);
            require(pin==owner||state[0]==CLOSED,DENIED);
            if(pin!=owner){if(pin!=null)pin.reset();pin=owner;}
            ok=true;
        }finally{if(!ok)finish(false,null,false);}
    }
    boolean isActive(){return state[0]==ACCOUNT||state[0]==SCAN||state[0]==BOUND||state[0]==LEGACY_PENDING||state[0]==SIGNER;}
    boolean isTerminal(){return state[0]==TERMINAL;}
    boolean isSigningPhase(){return state[0]==SIGNER;}
    boolean ownerPinValidated(){return state[0]!=TERMINAL&&pin!=null&&pin.isValidated();}
    /** Same-account handoff only after an explicit scan END (or before BEGIN).
     * Account keys stay in their shared transient slots; scan cache/sequence
     * and work are erased before the signer may reuse those buffers. */
    void enterSigningPhase(){
        boolean ok=false;
        try{
            authenticated(true);require(state[0]==ACCOUNT,DENIED);
            wipe(session);wipeCache();wipeWork();wipe(state);state[0]=SIGNER;ok=true;
        }finally{finish(ok,null,false);}
    }
    void rejectOperation(){state[0]=TERMINAL;close();ISOException.throwIt(INVALID);}
    private static byte[] ram(short n){return JCSystem.makeTransientByteArray(n,JCSystem.CLEAR_ON_DESELECT);}
    private static byte[] ram32(){return ram((short)32);}
    private static void wipe(byte[] x){for(short i=0;i<x.length;i++)x[i]=0;}
    private static void copy(byte[] in,short offset,byte[] out,short at,short n){for(short i=0;i<n;i++)out[(short)(at+i)]=in[(short)(offset+i)];}
    private static boolean equal(byte[] a,byte[] b){short diff=0;for(short i=0;i<a.length;i++)diff|=(short)(a[i]^b[i]);return diff==0;}
    private static boolean nonzero(byte[] a){short bits=0;for(short i=0;i<a.length;i++)bits|=(short)(a[i]&255);return bits!=0;}
    private static boolean transientSize(byte[] a,short n){return a!=null&&a.length==n&&JCSystem.isTransient(a)==JCSystem.CLEAR_ON_DESELECT;}
    private boolean transientRange(byte[] a,short offset,short length){
        return a!=null&&!owned(a)&&offset>=0&&length>=0&&a.length>=length
            &&offset<=(short)(a.length-length)&&JCSystem.isTransient(a)==JCSystem.CLEAR_ON_DESELECT;
    }
    private static void wipeRange(byte[] a,short offset,short length){for(short i=0;i<length;i++)a[(short)(offset+i)]=0;}
    private boolean owned(byte[] a){return a==state||a==session||a==spend||a==view||a==publicA||a==publicB||a==transactionR||a==derivation||a==w0||a==w1||a==p0||a==p1||a==p2||a==digest||a==amount||a==encodedIndex;}
    private void require(boolean b,short code){if(!b)ISOException.throwIt(code);}
    private void publicInput(byte[] a,short n){require(a!=null&&a.length==n&&!owned(a),INVALID);}
    private boolean safeOutput(byte[] out,short n){return transientSize(out,n)&&!owned(out);}
    private void authenticated(boolean channel){require(state[0]!=TERMINAL&&channel&&pin!=null&&pin.isValidated(),DENIED);}
    private void update(byte[] in,short length){require(hash.update(in,(short)0,length),INVALID);}
    private void finishHash(){require(hash.finish(digest,(short)0),INVALID);}
    private void hashScalar(byte[] out){finishHash();scalar.reduce(out,digest);}
    private short encodeIndex(short index){
        require(index>=0,INVALID);short n=0;
        do{byte digit=(byte)(index&127);index=(short)(index>>>7);if(index!=0)digit|=(byte)128;encodedIndex[n++]=digit;}while(index!=0);
        return n;
    }
    private void wipeCache(){wipe(transactionR);wipe(derivation);}
    private void wipeWork(){
        wipe(w0);wipe(w1);wipe(p0);wipe(p1);wipe(p2);wipe(digest);wipe(amount);wipe(encodedIndex);
    }
    private void clearWork(){
        wipeWork();
        // Scalar/hash cleanup is pure transient-array work, but still attempt
        // every cleanup if a runtime fault interrupts an earlier component.
        try{scalar.clear();}finally{try{hash.reset();}finally{points.clear();}}
    }
    private void eraseAll(){
        byte phase=state[0];wipe(state);state[0]=(byte)(phase==TERMINAL?TERMINAL:CLOSED);
        wipe(session);wipe(spend);wipe(view);wipe(publicA);wipe(publicB);wipeCache();
    }
    // Combined owner revokes shared account/scan authority before attempting
    // any signer/review native cleanup. No engine calls in this method.
    void erasePrivateState(){eraseAll();wipeWork();if(pin!=null)pin.reset();}
    void markTerminal(){state[0]=TERMINAL;erasePrivateState();}
    /** Trusted dispatcher must call on logout, select/deselect, channel loss,
     * cancel and transport failure. Any cleanup exception latches TERMINAL;
     * only actual runtime deselect/reset can clear that transient latch. */
    public void close(){
        eraseAll();if(pin!=null)pin.reset();
        try{clearWork();}catch(RuntimeException failure){state[0]=TERMINAL;throw failure;}
    }
    private void finish(boolean ok,byte[] out,boolean safe){
        // Already-known failures revoke account/cache/authority BEFORE any
        // additional fallible native cleanup, not merely after it throws.
        if(!ok){
            // The frozen point API can translate native cleanup failure into
            // failed validation. Conservatively latch EVERY failed operation;
            // only ordinary no-match false results remain successful.
            state[0]=TERMINAL;if(safe)wipe(out);close();return;
        }
        try{clearWork();}
        catch(RuntimeException failure){
            state[0]=TERMINAL;if(safe)wipe(out);close();throw failure;
        }
    }
    /** INTERNAL bridge only. The owner must derive m/44'/128'/0'/0/0 from an
     * existing seeded on-card BIP32 root and pass its transient32-byte child.
     * This package-private method is not an import/APDU endpoint. No host path
     * or seed is accepted. Child is wiped on exit; reinit invalidates cache.
     * Ledger-compatible spend=Hs(child), view=Hs(spend), A=aG, B=bG. */
    void initializeFromBip32Child(boolean channel,boolean seededBip32,byte[] child){
        initializeFromBip32Child(channel,seededBip32,child,(short)0);
    }
    /** Offset form consumes only a bounded transient child slice, allowing the
     * authenticated BIP32 bridge to reuse its existing receive buffer. */
    void initializeFromBip32Child(boolean channel,boolean seededBip32,byte[] child,short childOffset){
        boolean ok=false,safe=transientRange(child,childOffset,(short)32);
        try{
            authenticated(channel);require(seededBip32&&safe,INVALID);eraseAll();
            hash.reset();require(hash.update(child,childOffset,(short)32),INVALID);hashScalar(spend);require(!MoneroScalarOps.zero(spend),INVALID);
            hash.reset();update(spend,(short)32);hashScalar(view);require(!MoneroScalarOps.zero(view),INVALID);
            points.base(view,publicA);points.base(spend,publicB);state[0]=ACCOUNT;ok=true;
        }finally{if(safe)wipeRange(child,childOffset,(short)32);finish(ok,null,false);}
    }
    /** Public view key A then public spend key B; caller address encoding uses
     * spend then view. Only transient transport output is accepted. */
    public void copyAccountPublic(boolean channel,byte[] out){
        boolean ok=false,safe=safeOutput(out,(short)64);
        try{authenticated(channel);require((state[0]==ACCOUNT||state[0]==SCAN||state[0]==BOUND)&&safe,DENIED);wipe(out);copy(publicA,(short)0,out,(short)0,(short)32);copy(publicB,(short)0,out,(short)32,(short)32);ok=true;}
        finally{finish(ok,out,safe);}
    }
    /** Fixed 64-byte transport slice. No cleanup may erase staged output on a
     * successful call; failures erase the full designated output slice. */
    short copyAccountPublic(boolean channel,byte[] out,short offset){
        boolean ok=false,safe=transientRange(out,offset,(short)64),completed=false;
        try{
            authenticated(channel);require(isActive()&&state[0]!=LEGACY_PENDING&&safe,DENIED);
            wipeRange(out,offset,(short)64);
            copy(publicA,(short)0,out,offset,(short)32);
            copy(publicB,(short)0,out,(short)(offset+32),(short)32);ok=true;return 64;
        }finally{
            try{finish(ok,null,false);completed=ok;}
            finally{if(!completed&&safe)wipeRange(out,offset,(short)64);}
        }
    }
    public void beginScan(boolean channel,byte[] outSession){
        boolean ok=false,safe=safeOutput(outSession,(short)16);
        try{
            authenticated(channel);require(state[0]==ACCOUNT&&safe,DENIED);wipe(outSession);wipeCache();wipe(session);
            rng.generateData(session,(short)0,(short)16);require(nonzero(session),INVALID);state[1]=state[2]=0;state[0]=SCAN;
            copy(session,(short)0,outSession,(short)0,(short)16);ok=true;
        }finally{finish(ok,outSession,safe);}
    }
    private void command(boolean channel,byte[] tag,short sequence){
        authenticated(channel);publicInput(tag,(short)16);require(state[0]==SCAN||state[0]==BOUND,DENIED);
        short expected=(short)(((state[1]&255)<<8)|(state[2]&255));
        require(sequence>=0&&sequence<32767&&sequence==expected&&equal(session,tag),DENIED);
        short next=(short)(sequence+1);state[1]=(byte)(next>>8);state[2]=(byte)next;
    }
    /** Canonical transaction R may have a torsion component. Clear cofactor
     * BEFORE multiplying by private view; never use (8*a mod l)*original R.
     * Cache hit is only exact R in the same live account/session. */
    public void bindTransaction(boolean channel,byte[] tag,short sequence,byte[] R){
        boolean ok=false;
        try{
            command(channel,tag,sequence);publicInput(R,(short)32);
            if(state[0]==BOUND&&equal(transactionR,R)){ok=true;return;}
            wipeCache();state[0]=SCAN;
            points.clearCofactor(R,p0);require(points.validatePrime(p0,false),INVALID);
            points.multiplyPrime(view,p0,derivation);require(points.validatePrime(derivation,false),INVALID);
            copy(R,(short)0,transactionR,(short)0,(short)32);state[0]=BOUND;ok=true;
        }finally{finish(ok,null,false);}
    }
    /** Primary addresses only, tagged outputs and uint64 compact RingCT amount.
     * index0..32767; exactR must match the bound key, including torsion bits.
     * Return false with allzero72-byte output for tag/ownership nonmatches.
     * True output is amountLE8 || keyImage32 || verifiedCommitment32.
     * A matching tag alone never returns ownership or decrypts an amount.
     * Chain membership, unlock state and spentness are not established. */
    public boolean scanOutput(boolean channel,byte[] tag,short sequence,byte[] exactR,short index,
        byte viewTag,byte[] publicKey,byte[] commitment,byte[] encryptedAmount,byte[] out){
        boolean ok=false,safe=safeOutput(out,RESULT_SIZE);
        try{
            command(channel,tag,sequence);require(state[0]==BOUND,DENIED);require(safe,INVALID);wipe(out);
            publicInput(exactR,(short)32);publicInput(publicKey,(short)32);publicInput(commitment,(short)32);publicInput(encryptedAmount,(short)8);
            require(index>=0&&equal(exactR,transactionR),INVALID);
            boolean matched=verifyOutput(index,true,viewTag,(byte)0,publicKey,(short)0,
                commitment,(short)0,encryptedAmount,(short)0,out,(short)0);
            ok=true;return matched;
        }finally{finish(ok,out,safe);}
    }
    // Fixed wire profiles:0 compact ECDH8,1 staged legacy scalar tuple,
    //2 transparent clear amount. No unsupported profile becomes a nonmatch.
    private static boolean equalRange(byte[] value,byte[] input,short offset){
        short diff=0;for(short i=0;i<32;i++)diff|=(short)(value[i]^input[(short)(offset+i)]);return diff==0;
    }
    private void hashRange(byte[] input,short offset,short length){require(hash.update(input,offset,length),INVALID);}
    private boolean verifyOutput(short index,boolean tagged,byte tag,byte profile,
        byte[] publicKey,short publicOffset,byte[] commitment,short commitmentOffset,
        byte[] payload,short payloadOffset,byte[] out,short outOffset){
        // A pending legacy tuple occupies w0/w1 only between commands. Preserve
        // it in p1/p2 before amount-key/private-input calculations reuse w0/w1.
        if(profile==1){copy(w0,(short)0,p1,(short)0,(short)32);copy(w1,(short)0,p2,(short)0,(short)32);}
        short count=encodeIndex(index);
        if(tagged){
            hash.reset();update(VIEW_TAG,(short)8);update(derivation,(short)32);update(encodedIndex,count);finishHash();
            if(digest[0]!=tag)return false;
        }
        hash.reset();update(derivation,(short)32);update(encodedIndex,count);hashScalar(w0);
        scalar.add(w1,w0,spend);require(!MoneroScalarOps.zero(w1),INVALID);points.base(w1,p0);
        if(!equalRange(p0,publicKey,publicOffset))return false;
        if(profile==0){
            hash.reset();update(AMOUNT,(short)6);update(w0,(short)32);finishHash();
            for(short i=0;i<8;i++)amount[i]=(byte)(payload[(short)(payloadOffset+i)]^digest[i]);
            hash.reset();update(COMMITMENT,(short)15);update(w0,(short)32);hashScalar(w0);
        }else if(profile==1){
            // rctOps::ecdhDecode(v2=false): subtract Hs(amountKey) and
            // Hs(Hs(amountKey)), modulo l. Ciphertexts need not be canonical;
            // reduce only after ownership, matching upstream sc_sub semantics.
            scalar.reduce(p1,p1);scalar.reduce(p2,p2);
            hash.reset();update(w0,(short)32);hashScalar(w0);scalar.subtract(p1,p1,w0);
            hash.reset();update(w0,(short)32);hashScalar(w0);scalar.subtract(p2,p2,w0);
            short upper=0;for(short i=8;i<32;i++)upper|=(short)(p2[i]&255);require(upper==0,INVALID);
            copy(p2,(short)0,amount,(short)0,(short)8);copy(p1,(short)0,w0,(short)0,(short)32);
        }else{
            // Historical transparent outputs use Monero's zeroCommit(amount),
            // whose mask is ONE: G + amount*H (not amount*H).
            copy(payload,payloadOffset,amount,(short)0,(short)8);wipe(w0);w0[0]=1;
        }
        points.commitmentNative(w0,amount,p1);require(equalRange(p1,commitment,commitmentOffset),INVALID);
        hash.reset();hashRange(publicKey,publicOffset,(short)32);finishHash();points.hashToPoint(digest,p0);
        points.multiplyPrime(w1,p0,p2);require(points.validatePrime(p2,false),INVALID);
        copy(amount,(short)0,out,outOffset,(short)8);copy(p2,(short)0,out,(short)(outOffset+8),(short)32);
        copy(p1,(short)0,out,(short)(outOffset+40),(short)32);return true;
    }
    private void finishRange(boolean ok,byte[] out,short offset,short length,boolean safe){
        boolean completed=false;
        try{finish(ok,null,false);completed=ok;}
        finally{if(!completed&&safe)wipeRange(out,offset,length);}
    }
    private void commandFrame(byte[] frame,short offset,short length,boolean allowPending){
        authenticated(true);require(transientRange(frame,offset,length)&&length>=18,INVALID);
        require(state[0]==SCAN||state[0]==BOUND||(allowPending&&state[0]==LEGACY_PENDING),DENIED);
        short difference=0;for(short i=0;i<16;i++)difference|=(short)(session[i]^frame[(short)(offset+i)]);
        short sequence=(short)(((frame[(short)(offset+16)]&255)<<8)|(frame[(short)(offset+17)]&255));
        short expected=(short)(((state[1]&255)<<8)|(state[2]&255));
        require(difference==0&&sequence>=0&&sequence<32767&&sequence==expected,DENIED);
        short next=(short)(sequence+1);state[1]=(byte)(next>>8);state[2]=(byte)next;
    }
    short beginScan(byte[] out,short offset){
        boolean ok=false,safe=transientRange(out,offset,(short)16);
        try{
            authenticated(true);require(state[0]==ACCOUNT&&safe,DENIED);wipeRange(out,offset,(short)16);wipeCache();wipe(session);
            rng.generateData(session,(short)0,(short)16);require(nonzero(session),INVALID);
            state[1]=state[2]=0;state[0]=SCAN;copy(session,(short)0,out,offset,(short)16);ok=true;return 16;
        }finally{finishRange(ok,out,offset,(short)16,safe);}
    }
    void bindTransaction(byte[] frame,short offset,short length){
        boolean ok=false;
        try{
            require(length==50,INVALID);commandFrame(frame,offset,length,false);
            short at=(short)(offset+18);
            if(state[0]==BOUND&&equalRange(transactionR,frame,at)){ok=true;return;}
            wipeCache();state[0]=SCAN;copy(frame,at,w0,(short)0,(short)32);
            points.clearCofactor(w0,p0);require(points.validatePrime(p0,false),INVALID);
            points.multiplyPrime(view,p0,derivation);require(points.validatePrime(derivation,false),INVALID);
            copy(frame,at,transactionR,(short)0,(short)32);state[0]=BOUND;ok=true;
        }finally{finish(ok,null,false);}
    }
    void prepareLegacy(byte[] frame,short offset,short length){
        boolean ok=false;
        try{
            require(length==82,INVALID);commandFrame(frame,offset,length,false);require(state[0]==BOUND,DENIED);
            copy(frame,(short)(offset+18),w0,(short)0,(short)32);copy(frame,(short)(offset+50),w1,(short)0,(short)32);
            // No engine is called here. Previous bind/scan already cleared it.
            // w0/w1 are immutable ciphertext staging until the very next scan.
            state[0]=LEGACY_PENDING;ok=true;
        }finally{if(!ok)finish(false,null,false);}
    }
    short scanOutput(byte[] frame,short offset,short length,byte[] out,short outOffset){
        boolean ok=false,safe=transientRange(out,outOffset,(short)73);
        try{
            require((length==127||length==119)&&safe&&frame!=out,INVALID);
            commandFrame(frame,offset,length,true);wipeRange(out,outOffset,(short)73);
            short profile=(short)(frame[(short)(offset+52)]&255),tagged=(short)(frame[(short)(offset+53)]&255);
            byte tag=frame[(short)(offset+54)];short index=(short)(((frame[(short)(offset+50)]&255)<<8)|(frame[(short)(offset+51)]&255));
            require(profile<=2&&tagged<=1&&(tagged==1||tag==0)&&index>=0,INVALID);
            require(equalRange(transactionR,frame,(short)(offset+18)),INVALID);
            require((profile==1&&length==119&&state[0]==LEGACY_PENDING)
                ||(profile!=1&&length==127&&state[0]==BOUND),DENIED);
            // Consume the pending tuple even on an ordinary tag/nonowner miss.
            state[0]=BOUND;
            boolean matched=verifyOutput(index,tagged==1,tag,(byte)profile,frame,(short)(offset+55),
                frame,(short)(offset+87),frame,(short)(offset+119),out,(short)(outOffset+1));
            out[outOffset]=matched?(byte)1:(byte)0;ok=true;return 73;
        }finally{finishRange(ok,out,outOffset,(short)73,safe);}
    }
    void endScan(byte[] frame,short offset,short length){
        boolean ok=false;
        try{require(length==18,INVALID);commandFrame(frame,offset,length,false);wipeCache();wipe(session);state[1]=state[2]=0;state[0]=ACCOUNT;ok=true;}
        finally{finish(ok,null,false);}
    }
    public void endScan(boolean channel,byte[] tag,short sequence){
        boolean ok=false;
        try{command(channel,tag,sequence);wipeCache();wipe(session);state[1]=state[2]=0;state[0]=ACCOUNT;ok=true;}
        finally{finish(ok,null,false);}
    }
}
