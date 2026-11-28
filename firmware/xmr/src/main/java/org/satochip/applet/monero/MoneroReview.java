/* Production port, SPDX-License-Identifier: MIT.
 * Provenance and exclusive resource ownership: monero/PORT.md.
 * No APDU is wired to this signer before combined resource qualification.
 */
/* Vault Monero research, 2026. SPDX-License-Identifier: MIT.
 * Canonical one-input/two-output v2/BulletproofPlus transcript binding.
 * No APDU dispatcher: only an authenticated applet may call these methods.
 * Proof bytes are structurally bound, not a BulletproofPlus proof verifier.
 */
package org.satochip.applet;

import javacard.framework.JCSystem;
import javacard.framework.ISOException;
import javacard.framework.OwnerPIN;
import javacard.security.RandomData;

public final class MoneroReview {
    private static final short IDLE=0, PREFIX=1, BASE=2, PROOF=3, REVIEW=4, APPROVED=5, SIGNING=6, COMPLETE=7;
    private static final short PHASE=0, SEQUENCE=1, POSITION=2, LENGTH=3, PREFIX_LENGTH=4, BASE_LENGTH=5;
    private static final short BAD=(short)0x6a80, DENIED=(short)0x6982;
    private static final byte[] DOMAIN={86,65,85,76,84,95,88,77,82,95,82,69,86,73,69,87,95,86,49};
    private static final byte[] ORDER={(byte)0xed,(byte)0xd3,(byte)0xf5,0x5c,0x1a,0x63,0x12,0x58,
        (byte)0xd6,(byte)0x9c,(byte)0xf7,(byte)0xa2,(byte)0xde,(byte)0xf9,(byte)0xde,0x14,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10};
    private final MoneroClsagSigner owner;
    private final MoneroSigningSession guard;
    private OwnerPIN pin;
    private final RandomData rng;
    private MoneroKeccak256 hash;
    private final short[] state=JCSystem.makeTransientShortArray((short)6,JCSystem.CLEAR_ON_DESELECT);
    private final byte[] tag=ram((short)16);
    // Exclusive review-phase lease. Point arithmetic is finished before the
    // owner freezes its records, and resumes only after message/digest copies
    // have been sealed into independent review/guard/owner storage.
    private final byte[] prefixHash,baseHash,proofHash,prehash;
    private final byte[] fee, inputAmount=ram((short)8), outputSum=ram((short)8);
    // Offset encoding precedes input-amount staging. The input amount is dead
    // once the fee has been checked, before fee encoding reuses number.
    private final byte[] record, number=inputAmount, encoded=ram((short)10);
    // Offset overflow validation finishes before output-sum accumulation.
    private final byte[] offsetSum=outputSum, field;
    private final byte[] messageView,digestView;

    MoneroReview(MoneroClsagSigner owner,MoneroSigningSession guard,OwnerPIN pin,RandomData rng,
                 byte[] sharedRecord,MoneroWorkspace work){
        if(owner==null||guard==null||rng==null||work==null||!work.signing||sharedRecord==null||sharedRecord.length<146
            ||JCSystem.isTransient(sharedRecord)!=JCSystem.CLEAR_ON_DESELECT)ISOException.throwIt(BAD);
        if(!wordBuffer(work.p0)||!wordBuffer(work.p1)||!wordBuffer(work.p2)||!wordBuffer(work.p3)
            ||work.p0==work.p1||work.p0==work.p2||work.p0==work.p3
            ||work.p1==work.p2||work.p1==work.p3||work.p2==work.p3)ISOException.throwIt(BAD);
        if(!reviewWord(work.w0,work)||!reviewWord(work.w1,work)||!reviewWord(work.p4,work)
            ||work.w0==work.w1||work.w0==work.p4||work.w1==work.p4)ISOException.throwIt(BAD);
        this.owner=owner;this.guard=guard;this.pin=pin;this.rng=rng;this.record=sharedRecord;
        prefixHash=work.p0;baseHash=work.p1;proofHash=work.p2;prehash=work.p3;
        // These copies stay independent of the owner's sealed message/review
        // and the guard. Their scratch lease ends ONLY after beginApproved
        // compares all copies and consumes the one-use approval. Review reads
        // are unavailable in SIGNING, before owner work can overwrite them.
        field=work.w0;digestView=field;messageView=work.w1;fee=work.p4;
    }
    private static boolean wordBuffer(byte[] value){return value!=null&&value.length==32&&JCSystem.isTransient(value)==JCSystem.CLEAR_ON_DESELECT;}
    private static boolean reviewWord(byte[] value,MoneroWorkspace work){return wordBuffer(value)&&value!=work.p0&&value!=work.p1&&value!=work.p2&&value!=work.p3;}
    void bindOwnerPIN(OwnerPIN ownerPIN){
        require(ownerPIN!=null&&(pin==ownerPIN||state[PHASE]==IDLE));pin=ownerPIN;
    }
    private static byte[] ram(short size){return JCSystem.makeTransientByteArray(size,JCSystem.CLEAR_ON_DESELECT);}
    private static void zero(byte[] a){for(short i=0;i<(short)a.length;i++)a[i]=0;}
    private static void copy(byte[] in,short offset,byte[] out,short at,short count){
        for(short i=0;i<count;i++)out[(short)(at+i)]=in[(short)(offset+i)];
    }
    private static boolean equal(byte[] a,short ao,byte[] b,short bo,short count){
        short diff=0;for(short i=0;i<count;i++)diff|=(short)(a[(short)(ao+i)]^b[(short)(bo+i)]);return diff==0;
    }
    private static boolean nonzero(byte[] a,short offset,short count){
        short bits=0;for(short i=0;i<count;i++)bits|=a[(short)(offset+i)];return bits!=0;
    }
    private static boolean range(byte[] a,short offset,short count){
        return a!=null && offset>=0 && count>=0 && a.length>=count && offset<=(short)(a.length-count);
    }
    private void clearLocal(){
        for(short i=0;i<6;i++)state[i]=0;
        zero(tag);zero(prefixHash);zero(baseHash);zero(proofHash);zero(prehash);zero(fee);zero(inputAmount);zero(outputSum);
        zero(record);zero(number);zero(encoded);zero(offsetSum);zero(field);zero(messageView);
        if(hash!=null)hash.reset();
    }
    public void abort(){if(pin!=null)pin.reset();clearLocal();guard.reset();owner.abortTransaction();}
    private void fail(short status){abort();ISOException.throwIt(status);}
    private void require(boolean condition){if(!condition)fail(BAD);}
    boolean ownsBuffer(byte[] value){return value==tag||value==prefixHash||value==baseHash||value==proofHash||value==prehash||value==fee||value==inputAmount||value==outputSum
        ||value==record||value==number||value==encoded||value==offsetSum||value==field||value==messageView;}
    private void requireFrame(byte[] value,short offset,short count){
        require(range(value,offset,count)&&JCSystem.isTransient(value)==JCSystem.CLEAR_ON_DESELECT&&!ownsBuffer(value));
    }
    boolean acceptsFreshPin(){return state[PHASE]==REVIEW&&pin!=null&&!pin.isValidated();}
    boolean permitsWithoutPin(byte operation){
        return(operation==(byte)0x1d&&(state[PHASE]==REVIEW||state[PHASE]==APPROVED))
            ||((operation==(byte)0x1f||operation==(byte)0x27)&&state[PHASE]==APPROVED)
            ||((operation==(byte)0x20||operation==(byte)0x28||operation==(byte)0x29)&&state[PHASE]==SIGNING)
            ||(operation==(byte)0x21&&state[PHASE]==COMPLETE);
    }
    private void put(byte[] value,short offset,short count){
        require(hash.update(value,offset,count));state[LENGTH]=(short)(state[LENGTH]+count);
        require(state[LENGTH]>=0 && state[LENGTH]<=512);
    }
    private void byteValue(byte value){encoded[0]=value;put(encoded,(short)0,(short)1);}
    /** Reconstruct the identical v1 digest from frozen records after the
     * prefix/base/proof hashes have been checked. No live second sponge and
     * no private hash state need to survive between authenticated commands. */
    private void finishReview(){
        try{
        hash.reset();require(hash.update(DOMAIN,(short)0,(short)DOMAIN.length));require(hash.update(tag,(short)0,(short)16));
        owner.copyAccountPublicToSharedRecord();require(hash.update(record,(short)0,(short)64));
        for(short i=0;i<16;i++){owner.copyReviewRingRecord(i,record);require(hash.update(record,(short)0,(short)72));}
        owner.copyInputSummary(record);require(hash.update(record,(short)0,(short)104));
        for(short i=0;i<2;i++){owner.copyOutputRecord(i,record);require(hash.update(record,(short)0,(short)146));}
        require(hash.update(fee,(short)0,(short)8));owner.copyPseudoOut(field);require(hash.update(field,(short)0,(short)32));
        require(hash.update(prefixHash,(short)0,(short)32));require(hash.update(baseHash,(short)0,(short)32));
        require(hash.update(proofHash,(short)0,(short)32));require(hash.update(prehash,(short)0,(short)32));
        require(hash.finish(field,(short)0));
        sealOwnerAndGuard();zero(record);pin.reset();state[PHASE]=REVIEW;
        }catch(RuntimeException failure){abort();throw failure;}
    }
    // All number encodings here are public transaction metadata. No secret
    // scalar or key material reaches this variable-length encoder.
    private void varint(byte[] value,short offset){
        copy(value,offset,number,(short)0,(short)8);short length=0;
        do {
            byte digit=(byte)(number[0]&127);
            for(short i=0;i<7;i++)number[i]=(byte)(((number[i]&255)>>7)|((number[(short)(i+1)]&127)<<1));
            number[7]=(byte)((number[7]&255)>>7);
            if(nonzero(number,(short)0,(short)8))digit|=(byte)128;
            encoded[length++]=digit;
        }while(nonzero(number,(short)0,(short)8));
        put(encoded,(short)0,length);
    }
    private void addAmount(byte[] total,byte[] value,short offset){
        short carry=0;
        for(short i=0;i<8;i++){
            short sum=(short)((total[i]&255)+(value[(short)(offset+i)]&255)+carry);
            total[i]=(byte)sum;carry=(short)(sum>>8);
        }
        require(carry==0);
    }
    private void resetStream(short phase){state[PHASE]=phase;state[SEQUENCE]=0;state[POSITION]=0;hash.reset();}

    /** offsets are 16 little-endian uint64 relative ring offsets. Owner must
     * already have verified the input and built outputs/ring itself. */
    public void begin(boolean authenticatedChannel,byte[] offsets){
        require(offsets!=null&&offsets.length==128);
        beginOffsets(authenticatedChannel,offsets,(short)0);
    }
    void beginFrame(boolean authenticatedChannel,byte[] frame,short offset){
        requireFrame(frame,offset,(short)128);beginOffsets(authenticatedChannel,frame,offset);
    }
    private void beginOffsets(boolean authenticatedChannel,byte[] offsets,short offsetsStart){
        if(state[PHASE]!=IDLE || !authenticatedChannel || (pin==null||!pin.isValidated()))fail(DENIED);
        try {
            owner.freezeForReview(offsets,offsetsStart);
            hash=owner.borrowHashForReview();hash.reset();
            rng.generateData(tag,(short)0,(short)16);
            require(nonzero(tag,(short)0,(short)16));
            require(guard.begin(true,true,(byte)1,(byte)0,(short)16,(short)1,(short)2,tag)==MoneroSigningSession.OK);
            // Exact canonical prefix: version 2, unlock_time 0, one txin_to_key.
            byteValue((byte)2);byteValue((byte)0);byteValue((byte)1);
            byteValue((byte)2);byteValue((byte)0);byteValue((byte)16);
            for(short i=0;i<16;i++){
                short at=(short)(offsetsStart+i*8);
                require(i==0 || nonzero(offsets,at,(short)8));
                addAmount(offsetSum,offsets,at);varint(offsets,at);
            }
            zero(outputSum); // Release the cumulative-offset lease.
            owner.copyInputSummary(record);
            require(nonzero(record,(short)64,(short)8));
            copy(record,(short)64,inputAmount,(short)0,(short)8);
            put(record,(short)72,(short)32);
            require(guard.validatedInput((short)0)==MoneroSigningSession.OK);
            byteValue((byte)2);
            for(short i=0;i<2;i++){
                owner.copyOutputRecord(i,record);
                boolean own=owner.isOwnAddress(record);
                require(record[145]==(byte)i && (i==0 || own));
                addAmount(outputSum,record,(short)64);
                byteValue((byte)0);byteValue((byte)3);put(record,(short)72,(short)32);put(record,(short)144,(short)1);
                require(guard.validatedOutput(i)==MoneroSigningSession.OK);
            }
            // Standard primary transaction extra: public R then encrypted
            // dummy payment-ID nonce (tag2, length9, encrypted subtag1).
            byteValue((byte)44);byteValue((byte)1);
            owner.copyTxPublicKey(field);put(field,(short)0,(short)32);
            byteValue((byte)2);byteValue((byte)9);byteValue((byte)1);
            owner.copyEncryptedPaymentId(record,(short)0);put(record,(short)0,(short)8);
            state[PREFIX_LENGTH]=state[LENGTH];require(hash.finish(prefixHash,(short)0));
            short borrow=0;
            for(short i=0;i<8;i++){
                short difference=(short)((inputAmount[i]&255)-(outputSum[i]&255)-borrow);
                fee[i]=(byte)difference;borrow=(short)((difference>>15)&1);
            }
            require(borrow==0);
            state[LENGTH]=0;byteValue((byte)6);varint(fee,(short)0);
            // Frozen card records can be reread without another 80-byte stash.
            for(short i=0;i<2;i++){owner.copyOutputRecord(i,record);put(record,(short)136,(short)8);}
            for(short i=0;i<2;i++){owner.copyOutputRecord(i,record);put(record,(short)104,(short)32);}
            state[BASE_LENGTH]=state[LENGTH];require(hash.finish(baseHash,(short)0));
            zero(record);zero(number);zero(encoded);zero(field);zero(offsetSum);
            resetStream(PREFIX);
        }catch(RuntimeException failure){abort();throw failure;}
    }

    /** Ordered bounded fragments. All fields are bound to this fresh tag.
     * Sequence/offset/declared length/last are checked before hashing. */
    public void chunk(boolean authenticatedChannel,byte[] sessionTag,byte phase,short sequence,
                      short offset,short total,byte[] data,short dataOffset,short count,boolean last){
        require(sessionTag!=null&&sessionTag.length==16);
        if(chunkOffsets(authenticatedChannel,sessionTag,(short)0,phase,sequence,offset,total,data,dataOffset,count,last))finishReview();
    }
    /** tag16||phase1||sequenceBE2||offsetBE2||totalBE2||last1||data1..96. */
    void chunkFrame(boolean authenticatedChannel,byte[] frame,short at,short count){
        requireFrame(frame,at,count);require(count>=25&&count<=120);
        byte last=frame[(short)(at+23)];require(last==0||last==1);
        if(chunkOffsets(authenticatedChannel,frame,at,frame[(short)(at+16)],word(frame,(short)(at+17)),
            word(frame,(short)(at+19)),word(frame,(short)(at+21)),frame,(short)(at+24),(short)(count-24),last==1))finishReview();
    }
    private static short word(byte[] frame,short at){return(short)(((frame[at]&255)<<8)|(frame[(short)(at+1)]&255));}
    private boolean chunkOffsets(boolean authenticatedChannel,byte[] sessionTag,short tagOffset,byte phase,short sequence,
                      short offset,short total,byte[] data,short dataOffset,short count,boolean last){
        if(!authenticatedChannel || state[PHASE]<PREFIX || state[PHASE]>PROOF)fail(DENIED);
        require(range(sessionTag,tagOffset,(short)16)&&equal(sessionTag,tagOffset,tag,(short)0,(short)16));
        require(phase==state[PHASE] && sequence==state[SEQUENCE] && offset==state[POSITION]);
        short expected=phase==PREFIX?state[PREFIX_LENGTH]:(phase==BASE?state[BASE_LENGTH]:(short)643);
        require(total==expected && count>0 && count<=160 && range(data,dataOffset,count)
            && offset>=0 && count<=(short)(total-offset) && last==((short)(offset+count)==total));
        try{
            if(phase!=PROOF)require(hash.update(data,dataOffset,count));
            else{
                for(short i=0;i<count;i++){
                    short position=(short)(offset+i);byte value=data[(short)(dataOffset+i)];
                    if(position==0)require(value==1);
                    else if(position==193 || position==418)require(value==7);
                    else{
                        // Scalars r1,s1,d1 must have canonical encodings. Proof
                        // point/proof validity is independently checked by host.
                        if(position>=97 && position<=192){
                            short at=(short)(((short)(position-97))%32);field[at]=value;
                            if(at==31){
                                short borrow=0;
                                for(short j=0;j<32;j++)borrow=(short)(((short)((field[j]&255)-(ORDER[j]&255)-borrow)>>15)&1);
                                require(borrow==1);zero(field);
                            }
                        }
                    }
                }
                // Validate above, then hash contiguous public spans, excluding
                // only the three vector-count bytes omitted by Monero's hash.
                short begin=dataOffset,end=(short)(dataOffset+count);
                for(short marker=0;marker<3;marker++){
                    short position=marker==0?(short)0:(marker==1?(short)193:(short)418);
                    if(position>=offset && position<(short)(offset+count)){
                        short boundary=(short)(dataOffset+position-offset);
                        require(hash.update(data,begin,(short)(boundary-begin)));
                        begin=(short)(boundary+1);
                    }
                }
                require(hash.update(data,begin,(short)(end-begin)));
            }
            state[POSITION]=(short)(offset+count);state[SEQUENCE]++;
            if(!last)return false;
            if(phase==PREFIX || phase==BASE){
                require(hash.finish(record,(short)0));
                require(equal(record,(short)0,phase==PREFIX?prefixHash:baseHash,(short)0,(short)32));
                zero(record);
                if(phase==PREFIX){
                    copy(prefixHash,(short)0,field,(short)0,(short)32);
                    require(guard.validatedPrefix(field)==MoneroSigningSession.OK);zero(field);resetStream(BASE);
                }else resetStream(PROOF);
                return false;
            }
            require(hash.finish(proofHash,(short)0));
            require(hash.update(prefixHash,(short)0,(short)32));require(hash.update(baseHash,(short)0,(short)32));
            require(hash.update(proofHash,(short)0,(short)32));require(hash.finish(prehash,(short)0));
            copy(prefixHash,(short)0,field,(short)0,(short)32);
            // Guard accepts exact 32-byte buffers, not prefix views.
            bytePrehashGuard();
            return true; // Caller completes review within this same authenticated command.
        }catch(RuntimeException failure){abort();throw failure;}
    }
    // The field validator/prefix buffer is no longer live when the final
    // review digest is sealed. Reuse it without exposing a mutable host view.
    private void bytePrehashGuard(){
        copy(prehash,(short)0,messageView,(short)0,(short)32);
        require(guard.validatedPrehash(field,messageView)==MoneroSigningSession.OK);
    }
    private void sealOwnerAndGuard(){
        owner.sealValidatedReview(messageView,digestView);
        require(guard.sealReview(messageView,digestView)==MoneroSigningSession.OK);
    }
    public void approve(boolean authenticatedChannel){
        if(state[PHASE]!=REVIEW || !authenticatedChannel || (pin==null||!pin.isValidated()))fail(DENIED);
        require(guard.approve(true,true,tag,digestView)==MoneroSigningSession.OK);
        state[PHASE]=APPROVED;pin.reset();
    }
    void approveFrame(boolean authenticatedChannel,byte[] frame,short offset){
        requireFrame(frame,offset,(short)48);
        short difference=0;
        for(short i=0;i<16;i++)difference|=(short)(frame[(short)(offset+i)]^tag[i]);
        for(short i=0;i<32;i++)difference|=(short)(frame[(short)(offset+16+i)]^digestView[i]);
        require(difference==0);approve(authenticatedChannel);
    }
    void copySessionTagFrame(byte[] out,short offset){
        require(state[PHASE]!=IDLE&&range(out,offset,(short)16)
            &&JCSystem.isTransient(out)==JCSystem.CLEAR_ON_DESELECT&&(out==record||!ownsBuffer(out)));
        copy(tag,(short)0,out,offset,(short)16);
    }
    public void copySessionTag(byte[] out){require(state[PHASE]!=IDLE && out!=null && out.length==16);copy(tag,(short)0,out,(short)0,(short)16);}
    public void copyReview(byte[] out){
        require((state[PHASE]==REVIEW || state[PHASE]==APPROVED) && out!=null && out.length==72);
        copy(messageView,(short)0,out,(short)0,(short)32);copy(digestView,(short)0,out,(short)32,(short)32);copy(fee,(short)0,out,(short)64,(short)8);
    }
    /** Fixed public transport staging. Exclusively leases the entire existing
     * transient record, replacing it with message||reviewDigest||fee and zeros.
     * Consume these 72 bytes before another shared-record operation; the
     * transport owner must wipe the record after sending or on transport error.
     * No hash reset or owner cleanup occurs on a successful copy. */
    public void copyReviewToSharedRecord(){
        require((state[PHASE]==REVIEW || state[PHASE]==APPROVED)
            && JCSystem.isTransient(record)==JCSystem.CLEAR_ON_DESELECT);
        zero(record);
        copy(messageView,(short)0,record,(short)0,(short)32);
        copy(digestView,(short)0,record,(short)32,(short)32);
        copy(fee,(short)0,record,(short)64,(short)8);
    }
    public void startSigning(boolean authenticatedChannel){
        if(state[PHASE]!=APPROVED || !authenticatedChannel)fail(DENIED);
        state[PHASE]=SIGNING; // Consume before invoking fallible cryptography.
        try{owner.beginApproved(tag,digestView,messageView);}
        catch(RuntimeException failure){abort();throw failure;}
    }
    public boolean signStep(boolean authenticatedChannel){
        if(state[PHASE]!=SIGNING || !authenticatedChannel)fail(DENIED);
        try{
            boolean complete=owner.signNextStep();
            if(complete)state[PHASE]=COMPLETE;
            return complete;
        }catch(RuntimeException failure){abort();throw failure;}
    }
    void startAssisted(boolean authenticatedChannel,byte[] out,short offset){
        if(state[PHASE]!=APPROVED||!authenticatedChannel)fail(DENIED);
        state[PHASE]=SIGNING;
        // Package-private entry, exclusively under Engine.signerCommand's
        // response-first wipe and terminal account cleanup handler.
        owner.beginApprovedAssisted(tag,digestView,messageView);owner.copyAssistedStart(out,offset);
    }
    void assistedRound(boolean authenticatedChannel,byte[] frame,short offset,byte[] out,short outOffset){
        if(state[PHASE]!=SIGNING||!authenticatedChannel)fail(DENIED);
        owner.assistedRoundFrame(frame,offset);owner.copyAssistedChallenge(out,outOffset);
    }
    void finishAssisted(boolean authenticatedChannel,byte[] out,short offset){
        if(state[PHASE]!=SIGNING||!authenticatedChannel)fail(DENIED);
        state[PHASE]=IDLE;
        owner.finishAssisted();clearLocal();guard.reset();pin.reset();
        owner.copyAssistedResult(out,offset);
    }
    /** The owner erases all account/transaction secrets before enabling its
     * bounded public-result reader. Do not abort the owner after success: that
     * would destroy the completed result before transport can read it. */
    public void prepareSigningResult(boolean authenticatedChannel){
        if(state[PHASE]!=COMPLETE || !authenticatedChannel)fail(DENIED);
        state[PHASE]=IDLE;
        try{owner.prepareCompletedResult();clearLocal();guard.reset();pin.reset();}
        catch(RuntimeException failure){abort();throw failure;}
    }
}
