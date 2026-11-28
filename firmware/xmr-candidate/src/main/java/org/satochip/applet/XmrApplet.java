/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Dedicated Monero owner. Security-sensitive channel/BIP32 conventions derive
 * from Satochip; shared helper provenance is pinned by shared-source-manifest.
 * This CAP has a distinct package AID and never accesses the BTC/ETH context.
 */
package org.satochip.applet;

import javacard.framework.*;
import javacard.security.*;
import javacardx.crypto.Cipher;

public final class XmrApplet extends Applet {
    static final short SW_UNSUPPORTED_FEATURE=(short)0x9c05,SW_INVALID_PARAMETER=(short)0x9c0f;
    static final short SW_HMAC_UNSUPPORTED_KEYSIZE=(short)0x9c1e,SW_HMAC_UNSUPPORTED_MSGSIZE=(short)0x9c1f;
    private static final short DENIED=(short)0x9c03,UNAUTHORIZED=(short)0x9c06;
    private static final byte[] BITCOIN_SEED={'B','i','t','c','o','i','n',' ','s','e','e','d'};
    private static final byte[] INSTALL_DOMAIN={'V','a','u','l','t',' ','X','M','R',' ','i','n','s','t','a','l','l',' ','v','1',0};
    private static final byte[] ERASE_CONFIRMATION={'E','R','A','S','E',' ','X','M','R',' ','W','A','L','L','E','T'};
    private static final byte[] FREEZE_DOMAIN={'V','A','U','L','T','_','X','M','R','_','F','R','E','E','Z','E','_','V','1'};
    // Public MAC only. The per-install secret is never retained by the applet.
    private final byte[] installationTag;
    // Public token only. 1 revokes signing before any nonatomic freeze work;
    // 2 publishes a complete token. Reset never clears this persistent state.
    private final byte[] migrationToken;
    private byte migration;
    private final byte[] recv,tmp,state;
    private XmrRingJournal ringJournal;
    private final OwnerPIN pin,puk;
    private final RandomData random;
    private final Signature signatures;
    private final KeyAgreement xy;
    private final Cipher aes;
    private final ECPrivateKey ephemeral,authPrivate;
    private final ECPublicKey authPublic;
    private final AESKey master,chain;
    private final SecureChannel channel;
    private MoneroAccountBackend account;
    // Persistent, published outside a transaction: 0=unprepared, 1=started
    // (including interrupted/failed), 2=ready. Never retry partial allocation.
    private byte initialization;
    private boolean setup,seeded,erasing;
    private byte policy=1; // DISABLED until explicit authenticated enable.
    private short memoryBeforeEngine,memoryAfterEngine,memoryAfterWarmup;
    private short resetBeforeEngine,resetAfterEngine,resetAfterWarmup;

    private XmrApplet(byte[] installData,short keyOffset){
        short stage=1;
        try{
            // Installation performs public allocations and native setup before
            // any wallet exists. Request processing time at fixed boundaries;
            // never obtain an APDU reference during installation or swallow an
            // I/O failure. Automatic-timer cards may treat this as a no-op.
            APDU.waitExtension();
            state=JCSystem.makeTransientByteArray((short)5,JCSystem.CLEAR_ON_DESELECT);
            APDU.waitExtension();
            tmp=JCSystem.makeTransientByteArray((short)256,JCSystem.CLEAR_ON_DESELECT);
            // B1 requests <=146; authenticated reply MAC input <=182; fixed
            // BIP32 scratch <=161. The channel's request MAC uses [172,192).
            recv=JCSystem.makeTransientByteArray((short)192,JCSystem.CLEAR_ON_DESELECT);
            stage=2;pin=new OwnerPIN((byte)5,(byte)16);puk=new OwnerPIN((byte)5,(byte)16);
            stage=3;APDU.waitExtension();random=RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
            signatures=Signature.getInstance(Signature.ALG_ECDSA_SHA_256,false);
            xy=KeyAgreement.getInstance((byte)6,false);
            aes=Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD,false);
            HmacSha160.init(tmp);HmacSha512.init(tmp);
            ephemeral=(ECPrivateKey)KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT,(short)256,false);
            stage=4;
            APDU.waitExtension();
            authPrivate=(ECPrivateKey)KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE,(short)256,false);
            authPublic=(ECPublicKey)KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC,(short)256,false);
            Secp256k1.setCommonCurveParameters(authPrivate);Secp256k1.setCommonCurveParameters(authPublic);
            random.generateData(recv,(short)0,(short)32);requireScalar(recv,(short)0);
            authPrivate.setS(recv,(short)0,(short)32);xy.init(authPrivate);
            if(xy.generateSecret(Secp256k1.SECP256K1,Secp256k1.OFFSET_SECP256K1_G,(short)65,recv,(short)0)!=65||recv[0]!=4)
                ISOException.throwIt(SW_INVALID_PARAMETER);
            authPublic.setW(recv,(short)0,(short)65);wipe(recv);
            stage=5;APDU.waitExtension();channel=new SecureChannel(aes,ephemeral,true,xy,signatures,random,authPrivate,authPublic,recv,tmp);
            stage=6;APDU.waitExtension();master=(AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES,KeyBuilder.LENGTH_AES_256,false);
            chain=(AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES,KeyBuilder.LENGTH_AES_256,false);
            Biginteger.init();
            if(!Biginteger.FLAG_FAST_MULT_VIA_RSA||!channel.hasStrictTransientResources())ISOException.throwIt(SW_UNSUPPORTED_FEATURE);
            stage=9;APDU.waitExtension();installationTag=new byte[64];
            migrationToken=XmrProfile.MIGRATION_FREEZE_ENABLED?new byte[32]:null;
            bindInstallation(installData,keyOffset);
            wipe(recv);wipe(tmp);register();
        }catch(SystemException failure){
            if(XmrProfile.INSTALL_DIAGNOSTICS)ISOException.throwIt((short)(0x6b00|(stage<<4)|reason(failure.getReason())));
            throw failure;
        }catch(CryptoException failure){
            if(XmrProfile.INSTALL_DIAGNOSTICS)ISOException.throwIt((short)(0x6c00|(stage<<4)|reason(failure.getReason())));
            throw failure;
        }
    }
    private static short reason(short value){return value>0&&value<16?value:0;}
    static short installationKeyOffset(byte[] data,short offset,byte length){
        require(data!=null&&offset>=0&&length>=3&&offset<=data.length-length,ISO7816.SW_WRONG_LENGTH);
        short end=(short)(offset+length),p=offset,n=(short)(data[p++]&255);
        require((n==0||(n>=5&&n<=16))&&p+n<end,ISO7816.SW_WRONG_LENGTH);p+=n;
        n=(short)(data[p++]&255);require(p+n<end,ISO7816.SW_WRONG_LENGTH);p+=n;
        n=(short)(data[p++]&255);require(n==32&&p+n==end,ISO7816.SW_WRONG_LENGTH);
        return p;
    }
    public static void install(byte[] data,short offset,byte length){
        try{new XmrApplet(data,installationKeyOffset(data,offset,length));}
        finally{
            // The JCRE also clears its global install buffer. Do not retain a
            // reference, including when parsing or native allocation fails.
            if(data!=null&&offset>=0&&length>=0&&offset<=data.length-length)
                Util.arrayFillNonAtomic(data,offset,(short)length,(byte)0);
        }
    }
    private void bindInstallation(byte[] key,short offset){
        try{
            require(authPublic.getW(recv,(short)0)==65&&recv[0]==4,SW_INVALID_PARAMETER);
            recv[0]=(byte)(2|(recv[64]&1));
            Util.arrayCopyNonAtomic(recv,(short)0,recv,(short)INSTALL_DOMAIN.length,(short)33);
            Util.arrayCopyNonAtomic(INSTALL_DOMAIN,(short)0,recv,(short)0,(short)INSTALL_DOMAIN.length);
            require(HmacSha512.computeHmacSha512(key,offset,(short)32,recv,(short)0,(short)(INSTALL_DOMAIN.length+33),installationTag,(short)0)==64,SW_INVALID_PARAMETER);
        }finally{clearInstallationScratch();}
    }
    private void clearInstallationScratch(){try{HmacSha512.clear();}finally{wipe(tmp);wipe(recv);}}
    static AESKey buildTransientAES128Key(){return(AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_DESELECT,KeyBuilder.LENGTH_AES_128,false);}
    static boolean arrayCompareConstantTime(byte[] a,short ao,byte[] b,short bo,short count){
        short difference=0;for(short i=0;i<count;i++)difference|=(short)(a[(short)(ao+i)]^b[(short)(bo+i)]);return difference==0;
    }
    private static void wipe(byte[] value){if(value!=null)Util.arrayFillNonAtomic(value,(short)0,(short)value.length,(byte)0);}
    private static void require(boolean value,short status){if(!value)ISOException.throwIt(status);}
    private static void requireScalar(byte[] value,short offset){
        short bits=0;for(short i=0;i<32;i++)bits|=(short)(value[(short)(offset+i)]&255);
        require(bits!=0&&Biginteger.lessThanCT(value,offset,Secp256k1.SECP256K1,Secp256k1.OFFSET_SECP256K1_R,(short)32),SW_INVALID_PARAMETER);
    }
    private void initializeWallet(){
        if(initialization==2)return;
        require(initialization==0&&JCSystem.getTransactionDepth()==0,DENIED);
        initialization=1;
        // Called only after an exact, secure-channel-protected setup request.
        // No PIN/root becomes callable until all allocation, binding, warmup
        // and cleanup succeed. A tear requires replacement of the empty applet.
        APDU.waitExtension();ringJournal=new XmrRingJournal(state);
        memoryBeforeEngine=JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);
        resetBeforeEngine=JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
        APDU.waitExtension();account=XmrBackendFactory.create(tmp,random,xy,aes);
        require(account!=null,SW_UNSUPPORTED_FEATURE);account.bindOwnerPIN(pin);
        memoryAfterEngine=JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);
        resetAfterEngine=JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
        APDU.waitExtension();warmDigest();
        memoryAfterWarmup=JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);
        resetAfterWarmup=JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
        closeAccountResources();ringJournal.close();
        initialization=2;
    }
    private void warmDigest(){
        // Allocation warmup only: same update lengths/order as the native
        // response PRF, using public zeroes. This is not a digest selftest.
        MessageDigest digest=HmacSha512.borrowDigestForMonero();
        try{
            wipe(recv);wipe(tmp);digest.reset();digest.update(tmp,(short)0,(short)128);
            digest.update(recv,(short)0,(short)32);digest.update(recv,(short)32,(short)2);
            digest.update(recv,(short)34,(short)32);digest.update(recv,(short)66,(short)32);
            require(digest.doFinal(BITCOIN_SEED,(short)0,(short)0,recv,(short)0)==64,SW_INVALID_PARAMETER);
            digest.update(tmp,(short)0,(short)128);digest.update(recv,(short)0,(short)64);
            require(digest.doFinal(BITCOIN_SEED,(short)0,(short)0,recv,(short)0)==64,SW_INVALID_PARAMETER);
        }finally{wipe(recv);wipe(tmp);digest.reset();}
    }
    private void clearScratch(){
        wipe(recv);wipe(tmp);wipe(Biginteger.buffer1);wipe(Biginteger.buffer2);
        try{HmacSha160.clear();}finally{clearDigestAndEphemeral();}
    }
    private void clearDigestAndEphemeral(){try{HmacSha512.clear();}finally{ephemeral.clearKey();}}
    private void closeAccount(boolean terminal){
        if(terminal)state[0]=2;
        pin.reset();puk.reset();
        boolean complete=false;
        try{
            closeAccountResources();
            if(ringJournal!=null)ringJournal.close();
            complete=true;
        }finally{finishAccountClose(complete);}
    }
    private void closeAccountResources(){try{if(account!=null)account.close();}finally{clearScratch();}}
    private void finishAccountClose(boolean complete){if(!complete)state[0]=2;else if(state[0]!=2)state[0]=0;}
    private void close(boolean terminal){
        boolean cleaned=false;
        try{closeResources(terminal);cleaned=true;}
        finally{finishClose(cleaned);}
    }
    private void closeResources(boolean terminal){try{closeAccount(terminal);}finally{channel.close();}}
    private void finishClose(boolean cleaned){if(!cleaned)state[0]=2;}
    public boolean select(){close(false);return true;}
    public void deselect(){close(false);}
    // Reuse the account-state byte: 1=open idle/signing, 3=open scanning.
    // The owner must enforce scan exclusion for journal commands too, since
    // those do not pass through the engine's own phase checks.
    private boolean active(){return state[0]==1||state[0]==3;}
    private void authenticated(){require(setup&&(pin.isValidated()),UNAUTHORIZED);require(state[0]!=2,DENIED);}
    private short status(byte[] b){
        wipe(b);b[0]=1;b[3]=1;b[4]=pin.getTriesRemaining();b[5]=puk.getTriesRemaining();
        b[9]=seeded?(byte)1:0;b[10]=setup?(byte)1:0;b[11]=1;
        b[12]='V';b[13]='X';b[14]='M';b[15]='R';b[16]=1;b[17]=1;return 18;
    }
    public void process(APDU apdu){
        byte[] b=apdu.getBuffer();boolean complete=false;
        try{processInner(apdu,b);complete=true;}
        finally{finishCommand(b,complete);}
    }
    private void finishCommand(byte[] b,boolean complete){
        try{if(!complete){wipe(b);close(true);}}
        finally{state[1]=0;}
    }
    private void processInner(APDU apdu,byte[] b){
        if(selectingApplet()){apdu.setOutgoingAndSend((short)0,status(b));return;}
        require(b[0]==(byte)0xb0,ISO7816.SW_CLA_NOT_SUPPORTED);
        byte ins=b[1];
        if(ins==0x3c){require(b[2]==0&&b[3]==0,SW_INVALID_PARAMETER);apdu.setOutgoingAndSend((short)0,status(b));return;}
        short received=receive(apdu,b);
        if(ins==(byte)0x80){
            require(b[2]==0&&b[3]==0&&received==0,ISO7816.SW_WRONG_LENGTH);
            require(!setup&&!seeded&&!erasing,DENIED);
            Util.arrayCopyNonAtomic(installationTag,(short)0,b,(short)0,(short)64);
            apdu.setOutgoingAndSend((short)0,(short)64);return;
        }
        if(ins==(byte)0x81){
            require(b.length>=248,ISO7816.SW_WRONG_LENGTH);
            require(b[2]==0&&b[3]==0&&received==65,ISO7816.SW_WRONG_LENGTH);close(false);
            short n=0;boolean ok=false;
            try{n=channel.initiate(b);ok=true;}
            finally{clearScratch();if(!ok)channel.close();}
            apdu.setOutgoingAndSend((short)0,n);return;
        }
        require(ins==(byte)0x82,(short)0x9c20);
        require(b[2]==0&&b[3]==0,SW_INVALID_PARAMETER);
        require(received>=56,ISO7816.SW_WRONG_LENGTH);
        short encrypted=Util.getShort(b,(short)21);
        require(encrypted>=16&&encrypted<=160&&(encrypted&15)==0
            &&received==(short)(40+encrypted)&&Util.getShort(b,(short)(23+encrypted))==20,ISO7816.SW_WRONG_LENGTH);
        short inner=channel.unwrap(b);require(inner==(short)(5+(b[4]&255)),ISO7816.SW_WRONG_LENGTH);
        require(b[0]==(byte)0xb0,ISO7816.SW_CLA_NOT_SUPPORTED);ins=b[1];byte op=b[2];
        require(b[3]==0,(short)0x9c11);require(state[0]!=2,DENIED);
        // Persistent erase intent revokes every wallet/credential operation,
        // including after a power tear. Only authenticated inspection or an
        // explicit completion of that already-authorized erase is permitted.
        require(!erasing||(ins==(byte)0xb1&&(op==8||op==14)),DENIED);
        boolean fresh=active()&&ins==0x42&&account!=null&&account.isSigning()&&!pin.isValidated()&&account.acceptsFreshPin();
        if(active()&&ins!=(byte)0xb1&&ins!=0x60&&!fresh)ISOException.throwIt(DENIED);
        short n=0;
        switch(ins){
        case 0x2a:setup(b);break;
        case 0x42:verify(b,pin);break;
        case 0x44:changePin(b);break;
        case 0x46:recoverPin(b);break;
        case 0x6c:n=importSeed(b);break;
        case 0x3a:setPolicy(b);break;
        case 0x60:require(op==0&&b[4]==0,ISO7816.SW_WRONG_LENGTH);close(false);return;
        case 0x77:eraseSeed(b);break;
        case (byte)0xb1:n=monero(b);break;
        case 0x7e:
            require(XmrProfile.INSTALL_DIAGNOSTICS&&op==0&&b[4]==0,ISO7816.SW_INS_NOT_SUPPORTED);
            require(initialization==2,DENIED);
            Util.setShort(b,(short)0,memoryBeforeEngine);Util.setShort(b,(short)2,memoryAfterEngine);Util.setShort(b,(short)4,memoryAfterWarmup);
            Util.setShort(b,(short)6,resetBeforeEngine);Util.setShort(b,(short)8,resetAfterEngine);Util.setShort(b,(short)10,resetAfterWarmup);n=12;break;
        default:ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        // PIN/setup/import plaintext never survives a response, even on error.
        if(n==0&&ins!=(byte)0xb1){wipe(b);clearScratch();return;}
        try{n=ins==(byte)0xb1?channel.wrapAuthenticatedMonero(b,n,op):channel.wrap(b,n);}
        finally{wipe(tmp);wipe(recv);}
        if(ins==(byte)0xb1&&op==2)channel.close();
        apdu.setOutgoingAndSend((short)0,n);
    }
    private static void pinShape(byte[] b,short offset,short length){
        require(length>=4&&length<=16&&offset>=0&&offset<=(short)(b.length-length),SW_INVALID_PARAMETER);
    }
    private static short receive(APDU apdu,byte[] b){
        short received=apdu.setIncomingAndReceive(),total=apdu.getIncomingLength();
        require(apdu.getOffsetCdata()==5&&total==(short)(b[4]&255)&&total<=(short)(b.length-5)
            &&received>=0&&received<=total,ISO7816.SW_WRONG_LENGTH);
        while(received<total){
            short next=apdu.receiveBytes((short)(5+received));
            require(next>0&&next<=(short)(total-received),ISO7816.SW_WRONG_LENGTH);received+=next;
        }
        return total;
    }
    private void setup(byte[] b){
        require(!setup&&!seeded&&b[2]==0,DENIED);short length=(short)(b[4]&255);require(length>=10,ISO7816.SW_WRONG_LENGTH);
        short n=(short)(b[5]&255);pinShape(b,(short)6,n);require((short)(n+7)<=b.length&&n+2<=length,ISO7816.SW_WRONG_LENGTH);
        short m=(short)(b[(short)(6+n)]&255);pinShape(b,(short)(7+n),m);require(length==(short)(n+m+2),ISO7816.SW_WRONG_LENGTH);
        initializeWallet();
        JCSystem.beginTransaction();
        try{pin.update(b,(short)6,(byte)n);puk.update(b,(short)(7+n),(byte)m);setup=true;JCSystem.commitTransaction();}
        finally{abortIncompleteTransaction();}
        pin.resetAndUnblock();puk.resetAndUnblock();
    }
    private void verify(byte[] b,OwnerPIN owner){
        require(setup&&b[2]==0,DENIED);short n=(short)(b[4]&255);pinShape(b,(short)5,n);
        require(owner.getTriesRemaining()!=0,(short)0x9c0c);
        if(!owner.check(b,(short)5,(byte)n))ISOException.throwIt((short)(0x63c0|owner.getTriesRemaining()));
    }
    private void changePin(byte[] b){
        authenticated();require(!active()&&b[2]==0,DENIED);short n=(short)(b[4]&255);pinShape(b,(short)5,n);
        JCSystem.beginTransaction();
        try{pin.update(b,(short)5,(byte)n);JCSystem.commitTransaction();}
        finally{abortIncompleteTransaction();}
        pin.reset();
    }
    private void recoverPin(byte[] b){
        require(setup&&!active()&&b[2]==0,DENIED);short length=(short)(b[4]&255);require(length>=10,ISO7816.SW_WRONG_LENGTH);
        short n=(short)(b[5]&255);pinShape(b,(short)6,n);require(n+2<=length,ISO7816.SW_WRONG_LENGTH);
        short m=(short)(b[(short)(6+n)]&255);pinShape(b,(short)(7+n),m);require(length==n+m+2,ISO7816.SW_WRONG_LENGTH);
        require(puk.getTriesRemaining()!=0,(short)0x9c0c);
        if(!puk.check(b,(short)6,(byte)n))ISOException.throwIt((short)(0x63c0|puk.getTriesRemaining()));
        JCSystem.beginTransaction();
        try{pin.update(b,(short)(7+n),(byte)m);JCSystem.commitTransaction();}
        finally{abortIncompleteTransaction();}
        pin.resetAndUnblock();puk.reset();
    }
    private short importSeed(byte[] b){
        authenticated();require(!active()&&!seeded,DENIED);short size=(short)(b[4]&255);
        require(size>=16&&size<=64&&b[2]==(byte)size,ISO7816.SW_WRONG_LENGTH);boolean prepared=false;
        try{
            ringJournal.erase();
            clearMigration();
            master.clearKey();chain.clearKey();
            HmacSha512.computeHmacSha512(BITCOIN_SEED,(short)0,(short)12,b,(short)5,size,recv,(short)0);requireScalar(recv,(short)0);
            master.setKey(recv,(short)0);chain.setKey(recv,(short)32);prepared=true;
        }finally{
            wipe(b);wipe(recv);wipe(tmp);
            finishImport(prepared);
        }
        // Commit callable state only after native key writes and HMAC cleanup.
        // A tear before this byte leaves any partial native root inaccessible.
        seeded=true;
        return authenticPublic(b);
    }
    private void clearRoot(){seeded=false;try{master.clearKey();}finally{chain.clearKey();}ringJournal.erase();clearMigration();}
    private void clearMigration(){wipe(migrationToken);migration=0;}
    private void finishImport(boolean prepared){
        boolean cleaned=false;
        try{HmacSha512.clear();cleaned=true;}
        finally{if(!prepared||!cleaned)clearRoot();}
    }
    private short authenticPublic(byte[] b){
        require(authPublic.getW(b,(short)1)==65,SW_INVALID_PARAMETER);Util.setShort(b,(short)0,(short)32);
        signatures.init(authPrivate,Signature.MODE_SIGN);short n=signatures.sign(b,(short)0,(short)34,b,(short)36);
        Util.setShort(b,(short)34,n);return(short)(36+n);
    }
    private void setPolicy(byte[] b){
        authenticated();require(!active()&&b[2]==5&&b[4]==1,DENIED);byte next=b[5];require(next==0||next==1,SW_INVALID_PARAMETER);policy=next;
    }
    private void eraseSeed(byte[] b){
        authenticated();require(!active()&&b[2]==0&&b[4]==0,DENIED);clearRoot();policy=1;pin.reset();
    }
    private static void abortIncompleteTransaction(){if(JCSystem.getTransactionDepth()!=0)JCSystem.abortTransaction();}
    static short authenticatedReplyLength(byte operation){
        if(operation>=0x32&&operation<=0x35)return operation==0x34?(short)0:(operation==0x35?(short)74:(short)34);
        return operation==8?(short)14:(operation>=9&&operation<=14?(short)0:(operation==0x24?XmrRingJournal.REPLY_LENGTH:(operation==0x30?(short)2:(operation==0x31?(short)98:MoneroProtocol.replyLength(operation)))));
    }
    private void eraseWallet(byte[] b){
        require(!active()&&b[4]==16&&arrayCompareConstantTime(b,(short)5,ERASE_CONFIRMATION,(short)0,(short)16),DENIED);
        if(!erasing)authenticated();
        // Commit intent first. No rollback can make a partially erased root
        // callable; a new explicitly reviewed erase can finish after a tear.
        erasing=true;clearRoot();closeAccount(false);
        require(!master.isInitialized()&&!chain.isInitialized(),DENIED);
        policy=1;wipe(tmp);
        JCSystem.beginTransaction();
        try{pin.update(tmp,(short)0,(byte)16);puk.update(tmp,(short)0,(byte)16);setup=false;JCSystem.commitTransaction();}
        finally{abortIncompleteTransaction();}
        pin.resetAndUnblock();puk.resetAndUnblock();
        erasing=false;
    }
    private short lifecycle(byte op,byte[] b){
        require(!active(),DENIED);
        short length=(short)(b[4]&255);
        if(op==8){
            require(length==0,ISO7816.SW_WRONG_LENGTH);wipe(b);header(b);
            b[6]=setup?(byte)1:0;b[7]=seeded?(byte)1:0;b[8]=erasing?(byte)1:0;
            b[9]=(byte)((master.isInitialized()?1:0)|(chain.isInitialized()?2:0));
            b[10]=policy;b[11]=pin.getTriesRemaining();b[12]=puk.getTriesRemaining();b[13]=1;return 14;
        }
        switch(op){
        case 9:b[2]=0;setup(b);break;
        case 10:b[2]=0;changePin(b);break;
        case 11:b[2]=0;recoverPin(b);break;
        case 12:b[2]=(byte)length;importSeed(b);break;
        case 13:b[2]=5;setPolicy(b);break;
        case 14:eraseWallet(b);break;
        default:ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        // Lifecycle responses, including zero-length acknowledgements, use
        // the same directional MAC and counter binding as Monero signing.
        // Remove credential/seed plaintext before framing any response.
        wipe(b);clearScratch();return 0;
    }
    private short monero(byte[] b){
        byte op=b[2];short length=(short)(b[4]&255);
        if(op>=8&&op<=14)return lifecycle(op,b);
        if(MoneroProtocol.isAssisted(op))require(XmrProfile.ASSISTED_ENABLED,DENIED);
        if(op==0x30||op==0x31)require(XmrProfile.RECOVERY_INVENTORY_ENABLED,DENIED);
        if(op>=0x32&&op<=0x35)require(XmrProfile.MIGRATION_FREEZE_ENABLED,DENIED);
        if(MoneroProtocol.isSigner(op))require(migration==0,DENIED);
        require(authenticatedReplyLength(op)>=0,(short)0x9c10);
        require(op>=0x32&&op<=0x35?length==(op==0x34?32:0):(op==0x24?length==32:(op==0x30?length==0:(op==0x31?length==1:MoneroProtocol.validLength(op,length)))),ISO7816.SW_WRONG_LENGTH);
        require(setup&&(pin.isValidated()||(active()&&account!=null&&account.permitsWithoutPin(op))),UNAUTHORIZED);
        if(account!=null&&account.isSigning()&&op!=2&&!MoneroProtocol.isSigner(op))ISOException.throwIt(DENIED);
        if(op==2){closeAccount(false);return 0;}
        if(op==0)return capability(b);
        require(account!=null&&seeded&&policy==0,DENIED);
        if(op==1)return openAccount(b);
        require(active(),DENIED);
        if(op>=0x32&&op<=0x35)return migration(op,b);
        try{
            Util.arrayCopyNonAtomic(b,(short)5,recv,(short)0,length);
            short n=dispatchMonero(op,length);
            require(n==authenticatedReplyLength(op),DENIED);
            Util.arrayCopyNonAtomic(tmp,(short)0,b,(short)0,n);return n;
        }finally{wipe(recv);wipe(tmp);}
    }
    private short capability(byte[] b){
        short flags=0;
        if(account!=null){flags=1;if(state[0]!=2)flags=3;}
        if(flags==3&&seeded&&policy==0)flags|=36; // Active account + mandatory persistent ring journal.
        // Explicit qualification or funded-test artifacts only. The ordinary
        // release still does not advertise scanning or signing.
        if((flags&4)!=0&&XmrProfile.SIGNING_ENABLED){flags|=8;if(migration==0)flags|=16;}
        if((flags&16)!=0&&XmrProfile.ASSISTED_ENABLED)flags|=64;
        if((flags&36)==36&&XmrProfile.RECOVERY_INVENTORY_ENABLED)flags|=128;
        if((flags&36)==36&&XmrProfile.MIGRATION_FREEZE_ENABLED)flags|=256;
        header(b);Util.setShort(b,(short)6,flags);b[8]=policy;
        b[9]=seeded?(byte)1:0;b[10]=0;b[11]=1;return 12;
    }
    private short migration(byte op,byte[] b){
        require(state[0]==1&&migration>=0&&migration<=2&&JCSystem.getTransactionDepth()==0,DENIED);
        // Also rejects any unfinished journal draft, even if backend state is
        // inconsistent. No digest or token operation may overlap signing/scan.
        ringJournal.inventory((short)-1,tmp);
        if(op==0x33){
            require(migration!=2,DENIED);migration=1;
            random.generateData(tmp,(short)0,(short)32);
            short bits=0;for(short i=0;i<32;i++)bits|=(short)(tmp[i]&255);
            require(bits!=0&&!arrayCompareConstantTime(tmp,(short)0,migrationToken,(short)0,(short)32),DENIED);
            JCSystem.beginTransaction();
            try{Util.arrayCopy(tmp,(short)0,migrationToken,(short)0,(short)32);migration=2;JCSystem.commitTransaction();}
            finally{abortIncompleteTransaction();}
        }else if(op==0x34){
            require(migration==2&&arrayCompareConstantTime(b,(short)5,migrationToken,(short)0,(short)32),DENIED);
            // Retain only the public previous token to reject immediate RNG
            // reuse. Query hides it; a root erase clears it after revocation.
            migration=0;wipe(b);return 0;
        }else if(op==0x35){
            require(migration==2,DENIED);
            Util.arrayCopyNonAtomic(FREEZE_DOMAIN,(short)0,tmp,(short)0,(short)19);
            Util.arrayCopyNonAtomic(migrationToken,(short)0,tmp,(short)19,(short)32);
            require(account.copyPublic(tmp,(short)51)==64,DENIED);
            ringJournal.snapshot(HmacSha512.borrowDigestForMonero(),tmp,(short)115);
            wipe(b);signatures.init(authPrivate,Signature.MODE_SIGN);
            short size=signatures.sign(tmp,(short)0,(short)180,b,(short)2);
            require(size>=8&&size<=72,DENIED);b[0]=1;b[1]=(byte)size;return 74;
        }
        wipe(b);b[0]=1;b[1]=migration;
        if(migration==2)Util.arrayCopyNonAtomic(migrationToken,(short)0,b,(short)2,(short)32);
        return 34;
    }
    private short openAccount(byte[] b){
        require(!active(),DENIED);state[0]=1;
        try{XmrBip32.derive(master,chain,ephemeral,xy,recv,tmp);account.openFromBip32Child(recv,(short)33);}
        finally{clearScratch();}
        require(account.copyPublic(recv,(short)0)==64,DENIED);
        header(b);Util.setShort(b,(short)6,(short)64);
        Util.arrayCopyNonAtomic(recv,(short)0,b,(short)8,(short)64);wipe(recv);return 72;
    }
    private short dispatchMonero(byte op,short length){
        if(op==0x24){require(state[0]==1,DENIED);return ringJournal.query(recv,(short)0,tmp,(short)0);}
        if(op==0x30||op==0x31){require(state[0]==1,DENIED);return ringJournal.inventory(op==0x30?(short)-1:(short)(recv[0]&255),tmp);}
        if(MoneroProtocol.isSigner(op)){require(state[0]==1,DENIED);return signerCommand(op,length);}
        if(op==3){require(state[0]==1,DENIED);short n=account.beginScan(tmp,(short)0);state[0]=3;return n;}
        require(state[0]==3,DENIED);
        if(op==4){account.bindTransaction(recv,(short)0,length);return 0;}
        if(op==5)return account.scanOutput(recv,(short)0,length,tmp,(short)0);
        if(op==6){account.endScan(recv,(short)0,length);state[0]=1;return 0;}
        if(op==7){account.prepareLegacy(recv,(short)0,length);return 0;}
        ISOException.throwIt(DENIED);return 0;
    }
    private short signerCommand(byte op,short length){
        // The immutable, approved ring must survive a reset BEFORE any new
        // signing nonce or signature step can run. Lost replies never unbind it.
        if(op==0x1f||op==0x27)ringJournal.commit();
        short n=account.signerCommand(op,recv,(short)0,length,tmp,(short)0);
        require(n==MoneroProtocol.replyLength(op),DENIED);
        if(op==0x12)ringJournal.input(tmp);
        else if(op==0x19||op==0x25)ringJournal.beginRing(HmacSha512.borrowDigestForMonero(),tmp,(short)32);
        else if(op==0x1a||op==0x26)ringJournal.member(recv,(short)18,HmacSha512.borrowDigestForMonero(),tmp,(short)32);
        else if(op==0x1b)ringJournal.freeze(recv,(short)18,HmacSha512.borrowDigestForMonero(),tmp,(short)32);
        else if(op==0x1e)ringJournal.approved();
        return n;
    }
    private static void header(byte[] b){b[0]='V';b[1]='X';b[2]='M';b[3]='R';b[4]=1;b[5]=1;}
}
