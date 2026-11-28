/* Production port, SPDX-License-Identifier: MIT.
 * Provenance and exclusive resource ownership: monero/PORT.md.
 * No APDU is wired to this signer before combined resource qualification.
 */
/* SPDX-License-Identifier: MIT
 * Isolated standard HMAC-SHA512 response helper. No signer or applet API.
 * Caller owns fresh transient seed lifetime and the separately drawn nonce.
 * Native digest allocation, internal state and physical leakage are platform
 * properties; this helper does not promise transient native implementation.
 */
package org.satochip.applet;
import javacard.framework.JCSystem;
import javacard.framework.ISOException;
import javacard.security.MessageDigest;
public final class MoneroResponsePrfSha512 {
    private static final short INVALID=(short)0x6a80,FAILED=(short)0x6985;
    private static final byte[] DOMAIN={86,97,117,108,116,47,77,111,110,101,114,111,47,67,76,83,65,71,47,114,101,115,112,111,110,115,101,47,118,49,0,0};
    private static final byte[] EMPTY=new byte[0];
    private final MessageDigest hash;
    private final MoneroScalarOps scalar;
    private final byte[] record,expansion,seed;
    private final short expansionOffset;
    /** No transient array or native engine allocation. The injected SHA512
     * digest, scalar engine and full record/expansion require exclusive leases.
     * A rejected constructor never clears or modifies caller-owned buffers. */
    public MoneroResponsePrfSha512(MessageDigest borrowedHash,MoneroScalarOps borrowedScalar,byte[] sharedRecord,byte[] wideExpansion,byte[] responseSeed){
        this(borrowedHash,borrowedScalar,sharedRecord,wideExpansion,(short)0,responseSeed);
    }
    /** Expansion may occupy a disjoint tail of the same exclusive record.
     * Pad/index use bytes0..129 and are fully absorbed before doFinal. */
    MoneroResponsePrfSha512(MessageDigest borrowedHash,MoneroScalarOps borrowedScalar,byte[] sharedRecord,byte[] wideExpansion,short at,byte[] responseSeed){
        if(borrowedHash==null || borrowedScalar==null || borrowedHash.getAlgorithm()!=MessageDigest.ALG_SHA_512 || borrowedHash.getLength()!=64)ISOException.throwIt(INVALID);
        if(sharedRecord==null||sharedRecord.length<146||JCSystem.isTransient(sharedRecord)!=JCSystem.CLEAR_ON_DESELECT)ISOException.throwIt(INVALID);
        if(wideExpansion==null||wideExpansion.length<64||at<0||at>(short)(wideExpansion.length-64)
            ||JCSystem.isTransient(wideExpansion)!=JCSystem.CLEAR_ON_DESELECT)ISOException.throwIt(INVALID);
        requireTransient(responseSeed,(short)32);
        if((sharedRecord==wideExpansion&&at<130)||sharedRecord==responseSeed||wideExpansion==responseSeed)ISOException.throwIt(INVALID);
        hash=borrowedHash;scalar=borrowedScalar;record=sharedRecord;expansion=wideExpansion;expansionOffset=at;seed=responseSeed;
    }
    private static void requireTransient(byte[] value,short size){
        if(value==null || value.length!=size || JCSystem.isTransient(value)!=JCSystem.CLEAR_ON_DESELECT)ISOException.throwIt(INVALID);
    }
    private static void wipe(byte[] value){for(short i=0;i<value.length;i++)value[i]=0;}
    private void pad(byte value){
        for(short i=0;i<128;i++)record[i]=value;
        for(short i=0;i<32;i++)record[i]^=seed[i];
    }
    private void finish(){
        // The empty immutable input is disjoint from expansion. The native
        // digest has already absorbed all data through update().
        if(hash.doFinal(EMPTY,(short)0,(short)0,expansion,expansionOffset)!=64)ISOException.throwIt(FAILED);
    }
    /** HMAC input is exactly domain32||index_u16be||message32||review32.
     * Reduce the single 64-byte tag as a little-endian integer modulo l.
     * All inputs/output are distinct CLEAR_ON_DESELECT arrays. Zero is valid.
     * The seed survives; the owner must wipe it on abort and before export. */
    public void derive(short index,byte[] message,byte[] review,byte[] out){
        boolean success=false;
        boolean outputSafe=out!=null && out.length==32 && JCSystem.isTransient(out)==JCSystem.CLEAR_ON_DESELECT
            &&out!=seed&&out!=message&&out!=review&&out!=record&&out!=expansion;
        try{
            if(index<0 || index>=16)ISOException.throwIt(INVALID);
            requireTransient(message,(short)32);requireTransient(review,(short)32);requireTransient(out,(short)32);
            if(message==review || message==seed || review==seed || !outputSafe)ISOException.throwIt(INVALID);
            record[128]=(byte)(index>>8);record[129]=(byte)index;
            pad((byte)0x36);hash.reset();hash.update(record,(short)0,(short)128);
            hash.update(DOMAIN,(short)0,(short)32);hash.update(record,(short)128,(short)2);
            hash.update(message,(short)0,(short)32);hash.update(review,(short)0,(short)32);finish();
            // doFinal resets the native digest. The inner hash is absorbed
            // completely before the same expansion buffer receives the tag.
            pad((byte)0x5c);hash.update(record,(short)0,(short)128);hash.update(expansion,expansionOffset,(short)64);finish();
            scalar.reduce(out,expansion,expansionOffset,(short)64);success=true;
        }finally{
            boolean cleaned=false;
            try{clear();cleaned=true;}
            finally{if(outputSafe && (!success || !cleaned))wipe(out);}
        }
    }
    /** Wipe caller scratch first and attempt scalar cleanup even if native
     * reset fails. Such failure requires owner abort and terminal card reset;
     * no software claim of native state erasure is made. Seed is caller-owned. */
    public void clear(){wipe(record);wipe(expansion);try{hash.reset();}finally{scalar.clear();}}
}
