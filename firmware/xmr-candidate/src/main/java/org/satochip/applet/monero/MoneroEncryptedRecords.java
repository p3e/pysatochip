/* Production port, SPDX-License-Identifier: MIT.
 * Provenance and exclusive resource ownership: monero/PORT.md.
 * No APDU is wired to this signer before combined resource qualification.
 */
/* Isolated two-record encrypted scratch prototype. SPDX-License-Identifier: MIT
 * AES-128-CBC encrypt-then-AES-CMAC; independent transient-deselect keys.
 * No applet dispatcher, permanent key fallback, user seed or export interface.
 */
package org.satochip.applet;
import javacard.framework.JCSystem;
import javacard.framework.ISOException;
import javacard.security.AESKey;
import javacard.security.KeyBuilder;
import javacard.security.RandomData;
import javacardx.crypto.Cipher;
public final class MoneroEncryptedRecords {
    private static final short BAD=(short)0x6a80,DENIED=(short)0x6985;
    public static final short RECORD_BYTES=146;
    private static final short SLOT_BYTES=192;
    private static final byte[] DOMAIN={86,88,77,82,82,69,67,49}; // VXMRREC1
    // The only persistent data array: two [IV16 | ciphertext160 | CMAC16] slots.
    private final byte[] encrypted=new byte[384];
    private final byte[] session=ram((short)16),state=ram((short)4);
    private final byte[] block=ram((short)16),tag=ram((short)16);
    private final AESKey encryptionKey,authenticationKey;
    private final Cipher aes;
    private final RandomData random;
    MoneroEncryptedRecords(RandomData sharedRandom,Cipher sharedAes){
        require(sharedRandom!=null&&sharedAes!=null,BAD);
        // Deliberately no catch/fallback to persistent or reset-only AES keys.
        encryptionKey=(AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_DESELECT,KeyBuilder.LENGTH_AES_128,false);
        authenticationKey=(AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_DESELECT,KeyBuilder.LENGTH_AES_128,false);
        aes=sharedAes;
        random=sharedRandom;
    }
    private static byte[] ram(short n){return JCSystem.makeTransientByteArray(n,JCSystem.CLEAR_ON_DESELECT);}
    private static void zero(byte[] value){for(short i=0;i<(short)value.length;i++)value[i]=0;}
    private static void require(boolean ok,short status){if(!ok)ISOException.throwIt(status);}
    private static boolean isRecord(byte[] value){return value!=null && value.length>=RECORD_BYTES && JCSystem.isTransient(value)==JCSystem.CLEAR_ON_DESELECT;}
    private static void wipeRecord(byte[] value){if(isRecord(value))zero(value);}
    private void ready(byte index){require(index>=0 && index<2 && state[0]==1 && state[3]==0 && encryptionKey.isInitialized() && authenticationKey.isInitialized(),DENIED);}
    /** Starts an unrelated ephemeral session; old ciphertext becomes unreadable. */
    public void begin(){
        boolean success=false;
        try{
            clear();
            random.generateData(block,(short)0,(short)16);encryptionKey.setKey(block,(short)0);zero(block);
            random.generateData(block,(short)0,(short)16);authenticationKey.setKey(block,(short)0);zero(block);
            random.generateData(session,(short)0,(short)16);state[0]=1;success=true;
        }finally{zero(block);zero(tag);if(!success)clear();}
    }
    // CBC with a zero IV on exactly one block is the AES block permutation.
    // Explicit init+doFinal avoids streaming-buffer or overlap assumptions.
    private void encryptBlock(AESKey key,byte[] input,short offset,byte[] output,short at){
        aes.init(key,Cipher.MODE_ENCRYPT);
        require(aes.doFinal(input,offset,(short)16,output,at)==16,BAD);
    }
    private void cmacBlock(byte[] input,short offset){
        for(short i=0;i<16;i++)block[i]=(byte)(input[(short)(offset+i)]^tag[i]);
        encryptBlock(authenticationKey,block,(short)0,tag,(short)0);
    }
    /** Only called with a trusted transient 146-byte workspace. Its first
     * 16 bytes hold K1 after encryption/before decryption, never live plaintext. */
    private void authenticate(byte index,short slot,byte[] workspace){
        zero(block);encryptBlock(authenticationKey,block,(short)0,workspace,(short)0);
        // NIST SP800-38B K1=double(AES_K(0)); full-block messages need no K2.
        short carry=0;
        for(short i=15;i>=0;i--){short value=(short)(workspace[i]&255);workspace[i]=(byte)((value<<1)|carry);carry=(short)(value>>7);}
        workspace[15]^=(byte)(0x87&(short)-carry);
        zero(tag);zero(block);
        for(short i=0;i<8;i++)block[i]=DOMAIN[i];
        block[8]=index;block[10]=0;block[11]=(byte)RECORD_BYTES;
        // The header is the first block, whose chaining value is zero.
        encryptBlock(authenticationKey,block,(short)0,tag,(short)0);
        cmacBlock(session,(short)0);cmacBlock(encrypted,slot);
        for(short at=0;at<144;at+=16)cmacBlock(encrypted,(short)(slot+16+at));
        for(short i=0;i<16;i++)block[i]=(byte)(encrypted[(short)(slot+160+i)]^tag[i]^workspace[i]);
        encryptBlock(authenticationKey,block,(short)0,tag,(short)0);
    }
    /** Consumes and wipes plaintext on success or failure. Each slot may be
     * written once per session; committed flags are transient and set last. */
    public void put(byte index,byte[] plaintext){
        boolean success=false;
        try{
            require(isRecord(plaintext),BAD);ready(index);require(state[(short)(index+1)]==0,DENIED);state[3]=1;
            short slot=(short)(index*SLOT_BYTES);
            random.generateData(tag,(short)0,(short)16);
            for(short i=0;i<16;i++)encrypted[(short)(slot+i)]=tag[i];
            for(short at=0;at<144;at+=16){
                for(short i=0;i<16;i++)block[i]=(byte)(plaintext[(short)(at+i)]^tag[i]);
                encryptBlock(encryptionKey,block,(short)0,tag,(short)0);
                for(short i=0;i<16;i++)encrypted[(short)(slot+16+at+i)]=tag[i];
            }
            // ISO/IEC9797-1 method2 padding: two final bytes,80,13 zero bytes.
            zero(block);block[0]=plaintext[144];block[1]=plaintext[145];block[2]=(byte)0x80;
            for(short i=0;i<16;i++)block[i]^=tag[i];
            encryptBlock(encryptionKey,block,(short)0,tag,(short)0);
            for(short i=0;i<16;i++)encrypted[(short)(slot+160+i)]=tag[i];
            authenticate(index,slot,plaintext);
            for(short i=0;i<16;i++)encrypted[(short)(slot+176+i)]=tag[i];
            state[(short)(index+1)]=1;state[3]=0;success=true;
        }finally{wipeRecord(plaintext);zero(block);zero(tag);if(!success)clear();}
    }
    /** Authenticates before any decryption. Returns plaintext only into a
     * caller-owned transient-deselect record; failures erase that whole record. */
    public void read(byte index,byte[] plaintext){
        boolean success=false;
        try{
            require(isRecord(plaintext),BAD);zero(plaintext);ready(index);require(state[(short)(index+1)]==1,DENIED);state[3]=1;
            short slot=(short)(index*SLOT_BYTES);
            authenticate(index,slot,plaintext);
            short difference=0;for(short i=0;i<16;i++)difference|=(short)((tag[i]^encrypted[(short)(slot+176+i)])&255);
            require(difference==0,BAD);
            for(short at=0;at<160;at+=16){
                aes.init(encryptionKey,Cipher.MODE_DECRYPT);
                require(aes.doFinal(encrypted,(short)(slot+16+at),(short)16,block,(short)0)==16,BAD);
                for(short i=0;i<16;i++)block[i]^=encrypted[(short)(slot+at+i)];
                if(at<144){for(short i=0;i<16;i++)plaintext[(short)(at+i)]=block[i];}
                else{
                    short padding=(short)((block[2]^(byte)0x80)&255);for(short i=3;i<16;i++)padding|=(short)(block[i]&255);
                    require(padding==0,BAD);plaintext[144]=block[0];plaintext[145]=block[1];
                }
            }
            state[3]=0;success=true;
        }finally{zero(block);zero(tag);if(!success){wipeRecord(plaintext);clear();}}
    }
    /** Cryptographic erasure: encrypted bytes may remain, but access state,
     * session and both transient keys are discarded. Always attempt both keys. */
    public void clear(){
        zero(state);zero(session);zero(block);zero(tag);
        try{encryptionKey.clearKey();}finally{authenticationKey.clearKey();}
    }
}
