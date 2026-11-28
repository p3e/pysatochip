/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Real owner/channel/PIN/persistent journal and authentikey signature, using
 * only an in-process JavaCardEngine. Curve account backend is a public double;
 * injected tear states do not constitute physical power/fault qualification.
 */
package org.satochip.applet;

import javacard.security.RandomData;
import org.bitcoinj.core.ECKey;
import org.junit.jupiter.api.*;
import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class XmrMigrationFreezeTest {
    XmrAppletTest owner;
    static final byte[] EMPTY={};
    @BeforeEach void install()throws Exception{owner=new XmrAppletTest();owner.install();}
    @AfterEach void close()throws Exception{owner.stop();}
    void open()throws Exception{assumeTrue(XmrProfile.MIGRATION_FREEZE_ENABLED);owner.open();}
    byte[] command(int op,byte[] body)throws Exception{return owner.monero(op,body);}
    byte[] query()throws Exception{return command(0x32,EMPTY);}
    byte[] freeze()throws Exception{
        byte[] reply=command(0x33,EMPTY);assertEquals(34,reply.length);assertEquals(1,reply[0]);assertEquals(2,reply[1]);
        assertFalse(Arrays.equals(new byte[32],Arrays.copyOfRange(reply,2,34)));return Arrays.copyOfRange(reply,2,34);
    }
    int denied(int op,byte[] body){return owner.cmd.sendRawSecure(0xb1,op,0,body).getSw();}
    int flags()throws Exception{byte[] b=command(0,EMPTY);return((b[6]&255)<<8)|(b[7]&255);}
    void noSigning()throws Exception{
        assertEquals(0,flags()&0x50);assertEquals(0x1af,flags());
        assertEquals(0x9c03,denied(0x10,EMPTY));assertEquals(0,owner.backend.starts);
        owner.clean(true);owner.reopen();
    }
    byte[] transcript(byte[] token)throws Exception{
        byte[] rows=owner.journalRows();int count=0;while(count<64&&rows[count*225]==1)count++;
        MessageDigest digest=MessageDigest.getInstance("SHA-512");
        digest.update("VAULT_XMR_FROZEN_JOURNAL_V1".getBytes("US-ASCII"));digest.update((byte)count);
        for(int i=0;i<count;i++){digest.update(rows,i*225+1,32);digest.update(rows,i*225+161,64);}
        ByteArrayOutputStream message=new ByteArrayOutputStream();message.write("VAULT_XMR_FREEZE_V1".getBytes("US-ASCII"));
        message.write(token);byte[] publicAccount=new byte[64];Arrays.fill(publicAccount,(byte)0x42);message.write(publicAccount);
        message.write(count);message.write(digest.digest());assertEquals(180,message.size());return message.toByteArray();
    }
    ECKey authentikey()throws Exception{
        Object key=owner.get("authPublic");byte[] publicKey=new byte[65];
        assertEquals((short)65,key.getClass().getMethod("getW",byte[].class,short.class).invoke(key,publicKey,(short)0));
        return ECKey.fromPublicOnly(publicKey);
    }
    byte[] proof()throws Exception{
        byte[] framed=command(0x35,EMPTY);assertEquals(74,framed.length);assertEquals(1,framed[0]);
        int size=framed[1]&255;assertTrue(size>=8&&size<=72);
        assertArrayEquals(new byte[72-size],Arrays.copyOfRange(framed,2+size,74));
        byte[] der=Arrays.copyOfRange(framed,2,2+size);
        assertArrayEquals(der,ECKey.ECDSASignature.decodeFromDER(der).encodeToDER());return der;
    }
    @Test void defaultProfileRejectsEveryFreezeOperation()throws Exception{
        if(XmrProfile.MIGRATION_FREEZE_ENABLED)return;
        owner.open();assertEquals(0,flags()&256);
        for(int op=0x32;op<=0x35;op++){assertEquals(0x9c03,denied(op,op==0x34?new byte[32]:EMPTY));owner.reopen();}
    }
    @Test void freezePersistsAcrossResetAndKeepsReadScanLookupInventory()throws Exception{
        open();assertEquals(0x1ff,flags());assertArrayEquals(new byte[]{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},query());
        byte[] token=freeze();noSigning();assertArrayEquals(token,Arrays.copyOfRange(query(),2,34));
        assertArrayEquals(new byte[]{1,0},command(0x30,EMPTY));assertEquals(0,command(0x24,owner.journalImage())[1]);
        command(3,EMPTY);command(6,new byte[18]);assertArrayEquals(token,Arrays.copyOfRange(query(),2,34));
    }
    @Test void repeatedFreezeRejectsWithoutRotatingToken()throws Exception{
        open();byte[] token=freeze();assertEquals(0x9c03,denied(0x33,EMPTY));owner.reopen();
        assertArrayEquals(token,Arrays.copyOfRange(query(),2,34));noSigning();
    }
    @Test void allLegacyAndAssistedSignerOperationsBlockedWhenFrozen()throws Exception{
        open();freeze();byte[] rows=owner.journalRows().clone();
        for(int op=0x10;op<=0x29;op++)if(op!=0x24){assertEquals(0x9c03,denied(op,EMPTY));owner.reopen();}
        assertEquals(0,owner.backend.starts);assertArrayEquals(rows,owner.journalRows());
    }
    @Test void exactTokenCancelRestoresCapabilitiesAndNextFreezeUsesNewToken()throws Exception{
        open();byte[] old=freeze();owner.reopen();assertEquals(0,command(0x34,old).length);
        assertEquals(0x1ff,flags());assertEquals(0,query()[1]);assertArrayEquals(new byte[32],Arrays.copyOfRange(query(),2,34));
        byte[] next=freeze();assertFalse(Arrays.equals(old,next));assertEquals(0x9c03,denied(0x34,old));owner.reopen();
        assertArrayEquals(next,Arrays.copyOfRange(query(),2,34));noSigning();
    }
    @Test void wrongTokenCannotCancelAndErrorPreservesFrozenState()throws Exception{
        open();byte[] token=freeze(),wrong=token.clone();wrong[0]^=1;
        assertEquals(0x9c03,denied(0x34,wrong));owner.reopen();assertArrayEquals(token,Arrays.copyOfRange(query(),2,34));noSigning();
    }
    @Test void unauthenticatedQueryFreezeCancelAndProofCannotUseState()throws Exception{
        open();byte[] token=freeze();
        for(int op=0x32;op<=0x35;op++){
            owner.deselectAndReconnect();assertEquals(0x9c06,denied(op,op==0x34?token:EMPTY));
        }
        owner.reopen();assertArrayEquals(token,Arrays.copyOfRange(query(),2,34));
    }
    @Test void closedAccountCannotQueryFreezeCancelOrProve()throws Exception{
        open();byte[] token=freeze();
        for(int op=0x32;op<=0x35;op++){
            owner.deselectAndReconnect();owner.verify();assertEquals(0x9c03,denied(op,op==0x34?token:EMPTY));
        }
        owner.reopen();assertArrayEquals(token,Arrays.copyOfRange(query(),2,34));
    }
    @Test void malformedLengthsNeverMutateFreeze()throws Exception{
        open();for(int op=0x32;op<=0x35;op++){
            assertEquals(0x6700,denied(op,op==0x34?new byte[31]:new byte[1]));owner.reopen();assertEquals(0,query()[1]);
        }
    }
    @Test void noFreezeDuringScanSigningOrIndependentJournalDraft()throws Exception{
        open();command(3,EMPTY);assertEquals(0x9c03,denied(0x33,EMPTY));owner.reopen();assertEquals(0,query()[1]);
        command(0x10,EMPTY);assertEquals(0x9c03,denied(0x33,EMPTY));owner.reopen();assertEquals(0,query()[1]);
        ((byte[])owner.get("state"))[2]=1;assertEquals(0x9c03,denied(0x33,EMPTY));owner.reopen();assertEquals(0,query()[1]);
    }
    @Test void queryAndProofNeverBorrowActiveScanOrSigningResources()throws Exception{
        open();byte[] token=freeze();
        for(int op:new int[]{0x32,0x35}){
            command(3,EMPTY);assertEquals(0x9c03,denied(op,EMPTY));owner.reopen();
            assertArrayEquals(token,Arrays.copyOfRange(query(),2,34));
        }
        command(0x34,token);
        for(int op=0x32;op<=0x35;op++){
            command(0x10,EMPTY);assertEquals(0x9c03,denied(op,op==0x34?token:EMPTY));owner.reopen();assertEquals(0,query()[1]);
        }
    }
    @Test void pendingFreezeNeverPublishesPartialTokenAndExplicitRetryCompletes()throws Exception{
        open();owner.set("migration",(byte)1);Arrays.fill((byte[])owner.get("migrationToken"),(byte)0x6f);owner.reopen();
        byte[] pending=query();assertEquals(1,pending[1]);assertArrayEquals(new byte[32],Arrays.copyOfRange(pending,2,34));noSigning();
        assertEquals(0x9c03,denied(0x35,EMPTY));owner.reopen();assertEquals(0x9c03,denied(0x34,new byte[32]));owner.reopen();freeze();
    }
    @Test void failedOrZeroRandomLeavesDurablePendingFreeze()throws Exception{
        open();RandomData real=(RandomData)owner.get("random");
        for(int mode=0;mode<2;mode++){
            owner.set("random",new FixedRandom(mode,new byte[32]));assertNotEquals(0x9000,denied(0x33,EMPTY));owner.reopen();
            assertEquals(1,query()[1]);noSigning();
        }
        owner.set("random",real);freeze();
    }
    @Test void repeatedRandomCannotReuseCancelledSnapshotToken()throws Exception{
        open();byte[] token=freeze();command(0x34,token);owner.set("random",new FixedRandom(1,token));
        assertEquals(0x9c03,denied(0x33,EMPTY));owner.reopen();assertEquals(1,query()[1]);noSigning();
    }
    @Test void invalidPersistentStateRejectsQueryAndEverySigner()throws Exception{
        open();owner.set("migration",(byte)3);owner.reopen();assertEquals(0x9c03,denied(0x32,EMPTY));owner.reopen();noSigning();
    }
    @Test void proofBindsEmptyJournalTokenAccountAndTrustedAuthentikey()throws Exception{
        open();byte[] token=freeze(),signature=proof(),message=transcript(token);ECKey identity=authentikey();
        assertTrue(identity.verify(MessageDigest.getInstance("SHA-256").digest(message),signature));
        for(int at:new int[]{0,19,51,83,115,116,179}){
            byte[] changed=message.clone();changed[at]^=1;assertFalse(identity.verify(MessageDigest.getInstance("SHA-256").digest(changed),signature));
        }
        assertFalse(new ECKey().verify(MessageDigest.getInstance("SHA-256").digest(message),signature));
        owner.reopen();assertTrue(identity.verify(MessageDigest.getInstance("SHA-256").digest(transcript(token)),proof()));
    }
    @Test void proofBindsOrderedNonemptyJournalAndCanonicalFraming()throws Exception{
        open();owner.journalSign();owner.reopen();byte[] rows=owner.journalRows();
        System.arraycopy(rows,0,rows,225,225);rows[226]^=1;rows[386]^=1;
        byte[] token=freeze(),signature=proof();ECKey identity=authentikey();
        assertTrue(identity.verify(MessageDigest.getInstance("SHA-256").digest(transcript(token)),signature));
        byte[] first=Arrays.copyOfRange(rows,0,225);System.arraycopy(rows,225,rows,0,225);System.arraycopy(first,0,rows,225,225);
        assertFalse(identity.verify(MessageDigest.getInstance("SHA-256").digest(transcript(token)),signature));
    }
    @Test void fullInventoryProofFitsWithoutNewScratch()throws Exception{
        open();byte[] rows=owner.journalRows();for(int slot=0;slot<64;slot++){rows[slot*225]=1;Arrays.fill(rows,slot*225+1,(slot+1)*225,(byte)(slot+1));}
        byte[] token=freeze();assertTrue(authentikey().verify(MessageDigest.getInstance("SHA-256").digest(transcript(token)),proof()));
        assertEquals(256,((byte[])owner.get("tmp")).length);assertEquals(192,((byte[])owner.get("recv")).length);
    }
    @Test void proofUnavailableUnfrozenAndAfterCancel()throws Exception{
        open();assertEquals(0x9c03,denied(0x35,EMPTY));owner.reopen();byte[] token=freeze();command(0x34,token);
        assertEquals(0x9c03,denied(0x35,EMPTY));owner.reopen();assertEquals(0,query()[1]);
    }
    @Test void proofFailureLeavesFreezeAndNoSignatureReply()throws Exception{
        open();byte[] token=freeze();owner.digestFault(0,1);assertEquals(0x9c03,denied(0x35,EMPTY));owner.reopen();
        assertArrayEquals(token,Arrays.copyOfRange(query(),2,34));noSigning();
    }
    @Test void corruptJournalBlocksProofAndFreeze()throws Exception{
        open();owner.journalRows()[225]=1;assertEquals(0x9c03,denied(0x33,EMPTY));owner.reopen();assertEquals((byte)0,owner.get("migration"));
        owner.journalRows()[225]=0;freeze();owner.journalRows()[0]=2;assertEquals(0x9c03,denied(0x35,EMPTY));assertEquals((byte)2,owner.get("migration"));
    }
    @Test void rootEraseAndImportClearTokenOnlyAfterRootRevocation()throws Exception{
        open();freeze();owner.deselectAndReconnect();owner.verify();assertEquals(0x9000,owner.cmd.sendRawSecure(0x77,0,0,EMPTY).getSw());
        assertFalse((Boolean)owner.get("seeded"));assertEquals((byte)0,owner.get("migration"));assertArrayEquals(new byte[32],(byte[])owner.get("migrationToken"));
        owner.deselectAndReconnect();owner.verify();command(12,XmrAppletTest.SEED);command(13,new byte[]{0});command(1,EMPTY);assertEquals(0,query()[1]);
    }
    @Test void failedNativeEraseCannotUnfreezeLiveOrPartialRoot()throws Exception{
        open();byte[] token=freeze();owner.deselectAndReconnect();owner.verify();owner.keyFault("master","clearKey",1);
        assertNotEquals(0x9000,owner.cmd.sendRawSecure(0x77,0,0,EMPTY).getSw());
        assertFalse((Boolean)owner.get("seeded"));assertEquals((byte)2,owner.get("migration"));assertArrayEquals(token,(byte[])owner.get("migrationToken"));
        owner.deselectAndReconnect();owner.verify();assertEquals(0x9c03,denied(1,EMPTY));
    }
    @Test void interruptedWholeEraseKeepsFreezeUntilExplicitEraseCompletion()throws Exception{
        open();byte[] token=freeze();owner.deselectAndReconnect();owner.verify();owner.keyFault("master","clearKey",1);
        assertNotEquals(0x9000,denied(14,XmrAppletTest.ERASE));assertTrue((Boolean)owner.get("erasing"));
        assertFalse((Boolean)owner.get("seeded"));assertEquals((byte)2,owner.get("migration"));assertArrayEquals(token,(byte[])owner.get("migrationToken"));
        owner.deselectAndReconnect();assertEquals(0x9c03,denied(0x32,EMPTY));
        owner.deselectAndReconnect();command(14,XmrAppletTest.ERASE);
        assertFalse((Boolean)owner.get("erasing"));assertFalse((Boolean)owner.get("seeded"));
        assertEquals((byte)0,owner.get("migration"));assertArrayEquals(new byte[32],(byte[])owner.get("migrationToken"));
    }
    @Test void pinRecoveryAndPolicyChangesDoNotCancelFreeze()throws Exception{
        open();byte[] token=freeze();owner.deselectAndReconnect();command(11,XmrAppletTest.setupBody(XmrAppletTest.PUK,XmrAppletTest.PIN));owner.verify();
        command(13,new byte[]{1});command(13,new byte[]{0});command(1,EMPTY);assertArrayEquals(token,Arrays.copyOfRange(query(),2,34));noSigning();
    }
    static class FixedRandom extends RandomData {
        final int mode;final byte[] value;FixedRandom(int mode,byte[] value){this.mode=mode;this.value=value.clone();}
        public void generateData(byte[] out,short at,short size){if(mode==0)throw new IllegalStateException("fixed random failure");System.arraycopy(value,0,out,at,size);}
        public short nextBytes(byte[] out,short at,short size){generateData(out,at,size);return(short)(at+size);}
        public void setSeed(byte[] in,short at,short size){}public byte getAlgorithm(){return RandomData.ALG_SECURE_RANDOM;}
    }
}
