/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Same-applet, PIN-protected ring retention. No private key, seed, mask,
 * amount, destination, nonce or transaction is stored here.
 */
package org.satochip.applet;

import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.MessageDigest;

final class XmrRingJournal {
    static final short CAPACITY=64, REPLY_LENGTH=130;
    private static final short BODY=224, ROW=225, IMAGE=0, OFFSETS=32, HASH=160;
    private static final short PHASE=2, NEXT=3, SLOT=4;
    private static final byte INPUT=1, RING=2, FROZEN=3, APPROVED=4, COMMITTED=5;
    private static final short DENIED=(short)0x9c03;
    private static final byte[] DOMAIN={'V','A','U','L','T','_','X','M','R','_','R','I','N','G','_','V','1'};
    private static final byte[] SNAPSHOT_DOMAIN={'V','A','U','L','T','_','X','M','R','_','F','R','O','Z','E','N','_','J','O','U','R','N','A','L','_','V','1'};
    // A row's single-byte marker is published LAST. A torn nonatomic body
    // copy remains invisible and can never authorize a signature. Committed
    // rows are immutable until the owning wallet is explicitly erased.
    private final byte[] rows=new byte[CAPACITY*ROW], draft=new byte[BODY];
    private final byte[] state;
    private boolean dirty;

    XmrRingJournal(byte[] ownerState){
        require(ownerState!=null&&ownerState.length>=5
            &&JCSystem.isTransient(ownerState)==JCSystem.CLEAR_ON_DESELECT);
        state=ownerState;
    }
    private static void require(boolean value){if(!value)ISOException.throwIt(DENIED);}
    private static boolean equal(byte[] a,short at,byte[] b,short bt,short length){
        short difference=0;
        for(short i=0;i<length;i++)difference|=(short)(a[(short)(at+i)]^b[(short)(bt+i)]);
        return difference==0;
    }
    private static void range(byte[] value,short at,short size){
        require(value!=null&&at>=0&&size>=0&&at<=(short)(value.length-size));
    }
    private static void scratch(byte[] value,short at){
        range(value,at,(short)193);
        require(JCSystem.isTransient(value)==JCSystem.CLEAR_ON_DESELECT);
    }
    private short locate(byte[] image,short at){
        range(image,at,(short)32);
        short found=-1;
        for(short i=0;i<CAPACITY;i++){
            short row=(short)(i*ROW);require(rows[row]==0||rows[row]==1);
            if(rows[row]==1&&equal(rows,(short)(row+1),image,at,(short)32)){
                require(found<0);found=i;
            }
        }
        return found;
    }
    private short vacant(){
        for(short i=0;i<CAPACITY;i++)if(rows[(short)(i*ROW)]==0)return i;
        return -1;
    }
    /** Read-only owner inventory. Committed rows form an immutable prefix;
     * a gap or invalid marker is corruption, never permission to skip history.
     */
    private short count(){
        short total=0;boolean end=false;
        for(short i=0;i<CAPACITY;i++){
            byte marker=rows[(short)(i*ROW)];require(marker==0||marker==1);
            if(marker==0)end=true;else{require(!end);total++;}
        }
        return total;
    }
    short inventory(short slot,byte[] output){
        require(state[PHASE]==0);scratch(output,(short)0);
        short total=count();output[0]=1;
        if(slot==-1){output[1]=(byte)total;return 2;}
        require(slot>=0&&slot<total);output[1]=(byte)slot;
        short row=(short)(slot*ROW+1);
        Util.arrayCopyNonAtomic(rows,row,output,(short)2,(short)32);
        Util.arrayCopyNonAtomic(rows,(short)(row+HASH),output,(short)34,(short)64);
        return 98;
    }
    /** Fixed complete public journal digest for owner-built frozen proofs. */
    void snapshot(MessageDigest digest,byte[] output,short at){
        require(state[PHASE]==0);range(output,at,(short)65);
        short total=count();output[at]=(byte)total;digest.reset();
        digest.update(SNAPSHOT_DOMAIN,(short)0,(short)SNAPSHOT_DOMAIN.length);
        digest.update(output,at,(short)1);
        for(short slot=0;slot<total;slot++){
            short row=(short)(slot*ROW+1);
            digest.update(rows,row,(short)32);digest.update(rows,(short)(row+HASH),(short)64);
        }
        require(digest.doFinal(output,at,(short)0,output,(short)(at+1))==64);digest.reset();
    }
    /** Authenticated owner only, outside signing. 0=new,1=retained,2=full.
     * Only canonical relative offsets are returned; no real-member index.
     */
    short query(byte[] image,short at,byte[] output,short out){
        require(state[PHASE]==0);range(output,out,REPLY_LENGTH);
        require(image!=output&&JCSystem.isTransient(output)==JCSystem.CLEAR_ON_DESELECT);
        short slot=locate(image,at);
        Util.arrayFillNonAtomic(output,out,REPLY_LENGTH,(byte)0);output[out]=1;
        if(slot>=0){
            output[(short)(out+1)]=1;
            Util.arrayCopyNonAtomic(rows,(short)(slot*ROW+1+OFFSETS),output,(short)(out+2),(short)128);
        }else if(vacant()<0)output[(short)(out+1)]=2;
        return REPLY_LENGTH;
    }
    /** Called only with the backend's successfully verified input summary. */
    void input(byte[] summary){
        require(state[PHASE]==0);range(summary,(short)72,(short)32);
        short slot=locate(summary,(short)72);if(slot<0)slot=vacant();require(slot>=0);
        dirty=true;
        Util.arrayFillNonAtomic(draft,(short)0,BODY,(byte)0);
        Util.arrayCopyNonAtomic(summary,(short)72,draft,IMAGE,(short)32);
        state[SLOT]=(byte)slot;state[NEXT]=0;state[PHASE]=INPUT;
    }
    private void hash(MessageDigest digest,byte[] work,short at,short length){
        require(digest!=null&&digest.getAlgorithm()==MessageDigest.ALG_SHA_512&&digest.getLength()==64);
        digest.reset();
        require(digest.doFinal(work,at,length,draft,HASH)==64);
        digest.reset();
        Util.arrayFillNonAtomic(work,at,length,(byte)0);
        // A native exception is handled by the owner's terminal cleanup;
        // this class has no independent recovery or retry path.
    }
    void beginRing(MessageDigest digest,byte[] work,short at){
        require(state[PHASE]==INPUT);scratch(work,at);
        Util.arrayCopyNonAtomic(DOMAIN,(short)0,work,at,(short)DOMAIN.length);
        Util.arrayCopyNonAtomic(draft,IMAGE,work,(short)(at+DOMAIN.length),(short)32);
        hash(digest,work,at,(short)(DOMAIN.length+32));state[PHASE]=RING;
    }
    /** Called AFTER the engine validates each public key/commitment pair. */
    void member(byte[] frame,short from,MessageDigest digest,byte[] work,short at){
        require(state[PHASE]==RING&&state[NEXT]>=0&&state[NEXT]<16);
        range(frame,from,(short)65);scratch(work,at);
        require(frame[from]==state[NEXT]&&frame!=work);
        work[at]=1;
        Util.arrayCopyNonAtomic(draft,HASH,work,(short)(at+1),(short)64);
        Util.arrayCopyNonAtomic(frame,from,work,(short)(at+65),(short)65);
        hash(digest,work,at,(short)130);state[NEXT]++;
    }
    /** The engine has already frozen and validated the canonical offsets. */
    void freeze(byte[] offsets,short from,MessageDigest digest,byte[] work,short at){
        require(state[PHASE]==RING&&state[NEXT]==16);range(offsets,from,(short)128);scratch(work,at);
        require(offsets!=work);
        Util.arrayCopyNonAtomic(offsets,from,draft,OFFSETS,(short)128);
        work[at]=2;
        Util.arrayCopyNonAtomic(draft,HASH,work,(short)(at+1),(short)64);
        Util.arrayCopyNonAtomic(draft,OFFSETS,work,(short)(at+65),(short)128);
        hash(digest,work,at,(short)193);state[PHASE]=FROZEN;
        short row=(short)((state[SLOT]&255)*ROW);
        if(rows[row]==1)require(equal(rows,(short)(row+1),draft,(short)0,BODY));
    }
    /** Called only after the engine accepted its fresh-PIN sealed review. */
    void approved(){require(state[PHASE]==FROZEN);state[PHASE]=APPROVED;}
    /** Must complete BEFORE entering the engine's nonce/signing operation. */
    void commit(){
        require(state[PHASE]==APPROVED&&JCSystem.getTransactionDepth()==0);
        short slot=(short)(state[SLOT]&255);require(slot<CAPACITY);
        short row=(short)(slot*ROW);require(rows[row]==0||rows[row]==1);
        if(rows[row]==0){
            Util.arrayCopyNonAtomic(draft,(short)0,rows,(short)(row+1),BODY);
            // Java Card single-component persistent update is atomic. Never
            // wrap the body copy and this marker in an outer transaction.
            rows[row]=1;
        }
        require(equal(rows,(short)(row+1),draft,(short)0,BODY));
        state[PHASE]=COMMITTED;
    }
    void close(){
        state[PHASE]=0;state[NEXT]=0;state[SLOT]=0;
        if(dirty){Util.arrayFillNonAtomic(draft,(short)0,BODY,(byte)0);dirty=false;}
    }
    /** Owner must revoke the root first, and retain erase intent on failure. */
    void erase(){
        close();Util.arrayFillNonAtomic(rows,(short)0,(short)rows.length,(byte)0);
    }
}
