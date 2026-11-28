/* SPDX-License-Identifier: AGPL-3.0-or-later */
package org.satochip.applet;
import javacard.framework.AID;
import org.bitcoinj.crypto.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.*;
import org.satochip.client.*;
import org.satochip.desktop.PCSCCardChannel;
import org.satochip.io.*;
import pro.javacard.engine.JavaCardEngine;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.smartcardio.Card;
import javax.smartcardio.CommandAPDU;
import java.lang.reflect.*;
import java.security.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

/** Real isolated applet/SC/PIN/root. Only Monero curve backend is reflected. */
class XmrAppletTest {
    static final byte[] AID_BYTES=HexFormat.of().parseHex("f05641554c54584d01");
    static final byte[] SEED=HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f");
    static final byte[] INSTALL_KEY=HexFormat.of().parseHex("c90102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    static final byte[] PIN={'1','2','3','4'},PUK={'8','7','6','5','4','3','2','1'},EMPTY={};
    static final byte[] DOMAIN={'V','X','M','R','-','R','E','P','L','Y','-','V','1',0,0,0};
    static final byte[] ERASE="ERASE XMR WALLET".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    JavaCardEngine engine;Card physical;Object applet;TestSatochipCommandSet cmd;Backend backend;
    static{Security.addProvider(new BouncyCastleProvider());}
    static Field field(Class<?> type,String name)throws Exception{for(Class<?> c=type;c!=null;c=c.getSuperclass()){try{Field f=c.getDeclaredField(name);f.setAccessible(true);return f;}catch(NoSuchFieldException ignored){}}throw new NoSuchFieldException(name);}
    Object get(String name)throws Exception{return field(applet.getClass(),name).get(applet);}
    void set(String name,Object value)throws Exception{field(applet.getClass(),name).set(applet,value);}
    @BeforeEach void install()throws Exception{
        engine=JavaCardEngine.create();AID aid=new AID(AID_BYTES,(short)0,(byte)AID_BYTES.length);engine.installApplet(aid,XmrApplet.class,INSTALL_KEY.clone());
        Object registry=field(engine.getClass(),"globalPlatform").get(engine);Object entry=registry.getClass().getMethod("lookup",AID.class).invoke(registry,aid);
        applet=field(entry.getClass(),"instance").get(entry);physical=engine.toTerminalFactory().terminals().list().get(0).connect("*");
        assertEquals(0x9000,physical.getBasicChannel().transmit(new CommandAPDU(0,0xa4,4,0,AID_BYTES)).getSW());
        cmd=new TestSatochipCommandSet(new PCSCCardChannel(physical.getBasicChannel()));
    }
    @AfterEach void stop()throws Exception{if(physical!=null)physical.disconnect(true);}
    static byte[] setupBody(byte[] pin,byte[] puk){byte[] b=new byte[pin.length+puk.length+2];b[0]=(byte)pin.length;System.arraycopy(pin,0,b,1,pin.length);b[pin.length+1]=(byte)puk.length;System.arraycopy(puk,0,b,pin.length+2,puk.length);return b;}
    void setup()throws Exception{assertEquals(0x9000,cmd.sendRawSecure(0x2a,0,0,setupBody(PIN,PUK)).getSw());verify();}
    void verify(){assertEquals(0x9000,cmd.sendRawSecure(0x42,0,0,PIN).getSw());}
    void seeded()throws Exception{setup();assertEquals(0x9000,cmd.sendRawSecure(0x6c,SEED.length,0,SEED).getSw());}
    byte[] status(){return cmd.sendRawPlain(0x3c,0,0,EMPTY).getData();}
    void clean(boolean terminal)throws Exception{
        assertEquals(terminal?2:0,((byte[])get("state"))[0]);
        assertFalse((Boolean)get("pin").getClass().getMethod("isValidated").invoke(get("pin")));
        for(String name:new String[]{"recv","tmp"})assertArrayEquals(new byte[((byte[])get(name)).length],(byte[])get(name));
    }
    void inject()throws Exception{backend=new Backend();Class<?> api=field(applet.getClass(),"account").getType();set("account",Proxy.newProxyInstance(api.getClassLoader(),new Class<?>[]{api},backend));backend.pin=get("pin");}
    Field factoryField(String name)throws Exception{return field(Class.forName("org.satochip.applet.XmrBackendFactory",true,applet.getClass().getClassLoader()),name);}
    int allocations()throws Exception{return factoryField("calls").getShort(null);}
    void initializationBackend(String failAt)throws Exception{
        backend=new Backend();backend.pin=get("pin");Class<?> api=field(applet.getClass(),"account").getType();boolean[] failed={false};
        factoryField("next").set(null,Proxy.newProxyInstance(api.getClassLoader(),new Class<?>[]{api},(proxy,method,args)->{
            if(method.getName().equals(failAt)&&!failed[0]){failed[0]=true;throw new IllegalStateException("fixed initialization fault");}
            return backend.invoke(proxy,method,args);
        }));
    }
    void initializationFailureStaysClosed()throws Exception{
        assertEquals((byte)1,get("initialization"));assertEquals(1,allocations());
        assertFalse((Boolean)get("setup"));assertFalse((Boolean)get("seeded"));
        for(String name:new String[]{"master","chain"})assertFalse((Boolean)get(name).getClass().getMethod("isInitialized").invoke(get(name)));
        clean(true);channelErased();
        deselectAndReconnect();assertEquals(0,lifecycle()[6]);
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,9,0,setupBody(PIN,PUK)).getSw());
        assertEquals((byte)1,get("initialization"));assertEquals(1,allocations());clean(true);
        deselectAndReconnect();assertEquals(0x9c03,cmd.sendRawSecure(0x42,0,0,PIN).getSw());assertEquals(5,status()[4]);
        deselectAndReconnect();assertEquals(0x9c06,cmd.sendRawSecure(0x6c,16,0,SEED).getSw());assertEquals(0,status()[9]);
    }
    @Test void inspectionAndMalformedSetupDoNotAllocateWallet()throws Exception{
        status();lifecycle();cmd.sendRawPlain(0x80,0,0,EMPTY);
        assertEquals(0,allocations());assertEquals((byte)0,get("initialization"));assertNull(get("ringJournal"));
        assertEquals(0x6700,cmd.sendRawSecure(0x2a,0,0,Arrays.copyOf(setupBody(PIN,PUK),15)).getSw());
        assertEquals(0,allocations());assertEquals((byte)0,get("initialization"));assertNull(get("ringJournal"));
        deselectAndReconnect();setup();assertEquals(1,allocations());assertEquals((byte)2,get("initialization"));
    }
    @Test void setupBindsOwnerAndEraseReusesPreparedResources()throws Exception{
        initializationBackend(null);seeded();assertSame(get("pin"),backend.pin);assertEquals((byte)2,get("initialization"));
        Object journal=get("ringJournal"),account=get("account");assertEquals(1,allocations());
        assertEquals(0,monero(14,ERASE).length);deselectAndReconnect();setup();
        assertSame(journal,get("ringJournal"));assertSame(account,get("account"));assertEquals(1,allocations());
        assertEquals((byte)2,get("initialization"));assertEquals(0,status()[9]);
    }
    @Test void failedBackendAllocationCannotRetryAfterDeselect()throws Exception{
        factoryField("failure").setShort(null,(short)1);
        assertNotEquals(0x9000,cmd.sendRawSecure(0x2a,0,0,setupBody(PIN,PUK)).getSw());initializationFailureStaysClosed();
    }
    @Test void nullBackendCannotPublishReadySetup()throws Exception{
        factoryField("failure").setShort(null,(short)2);
        assertEquals(0x9c05,cmd.sendRawSecure(0x2a,0,0,setupBody(PIN,PUK)).getSw());initializationFailureStaysClosed();
    }
    @Test void failedOwnerBindingCannotPublishReadySetup()throws Exception{
        initializationBackend("bindOwnerPIN");assertNotEquals(0x9000,cmd.sendRawSecure(0x2a,0,0,setupBody(PIN,PUK)).getSw());initializationFailureStaysClosed();
    }
    @Test void failedWarmupCannotPublishReadySetup()throws Exception{
        APDUCommand request=cmd.encrypt(0x2a,0,0,setupBody(PIN,PUK));digestFault(0,1);
        assertEquals(0x9c0f,cmd.replay(request).getSw());initializationFailureStaysClosed();
    }
    @Test void failedPreparationCleanupCannotPublishReadySetup()throws Exception{
        initializationBackend("close");assertNotEquals(0x9000,cmd.sendRawSecure(0x2a,0,0,setupBody(PIN,PUK)).getSw());initializationFailureStaysClosed();
    }
    @Test void tornPreparationMarkerWithoutResourcesCannotRetry()throws Exception{
        set("initialization",(byte)1);deselectAndReconnect();
        assertEquals(0x9c03,cmd.sendRawSecure(0x2a,0,0,setupBody(PIN,PUK)).getSw());
        assertEquals(0,allocations());assertNull(get("account"));assertNull(get("ringJournal"));clean(true);channelErased();
    }
    @Test void installTagBindsCompressedIdentityAndLeavesScratchEmpty()throws Exception{
        byte[] pub=new byte[65];assertEquals((short)65,get("authPublic").getClass().getMethod("getW",byte[].class,short.class).invoke(get("authPublic"),pub,(short)0));
        byte[] compressed=Arrays.copyOf(pub,33);compressed[0]=(byte)(2|(pub[64]&1));
        Mac hmac=Mac.getInstance("HmacSHA512");hmac.init(new SecretKeySpec(INSTALL_KEY,"HmacSHA512"));
        hmac.update("Vault XMR install v1\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        byte[] expected=hmac.doFinal(compressed);
        APDUResponse reply=cmd.sendRawPlain(0x80,0,0,EMPTY);assertEquals(0x9000,reply.getSw());assertArrayEquals(expected,reply.getData());
        clean(false);deselectAndReconnect();assertArrayEquals(expected,cmd.sendRawPlain(0x80,0,0,EMPTY).getData());
    }
    @Test void publicInstallTagDoesNotInvalidateFreshChannel()throws Exception{
        APDUCommand request=cmd.encrypt(0x2a,0,0,setupBody(PIN,PUK));
        assertEquals(64,cmd.sendRawPlain(0x80,0,0,EMPTY).getData().length);
        assertEquals(0x9000,cmd.replay(request).getSw());verify();
        assertEquals(1,status()[10]);
    }
    @Test void installTagUnavailableAfterSetupAndRootErasure()throws Exception{
        seeded();assertEquals(0x9000,cmd.sendRawSecure(0x77,0,0,EMPTY).getSw());
        APDUResponse reply=cmd.sendRawPlain(0x80,0,0,EMPTY);assertEquals(0x9c03,reply.getSw());assertEquals(0,reply.getData().length);clean(true);channelErased();
    }
    @Test void installTagRejectsMalformedCommands()throws Exception{
        for(int[] header:new int[][]{{1,0,0},{0,1,0},{0,0,1}}){
            APDUResponse reply=cmd.sendRawPlain(0x80,header[0],header[1],new byte[header[2]]);
            assertEquals(0x6700,reply.getSw());assertEquals(0,reply.getData().length);clean(true);deselectAndReconnect();
        }
    }
    @Test void installationRequiresExactly32ApplicationBytes()throws Exception{
        for(int length:new int[]{0,1,31,33,64}){
            JavaCardEngine isolated=JavaCardEngine.create();AID aid=new AID(AID_BYTES,(short)0,(byte)AID_BYTES.length);
            assertThrows(Exception.class,()->isolated.installApplet(aid,XmrApplet.class,new byte[length]));
        }
    }
    @Test void installParameterBoundsAndFailedInstallWiping()throws Exception{
        byte[] valid=new byte[44];valid[0]=9;System.arraycopy(AID_BYTES,0,valid,1,9);valid[11]=32;System.arraycopy(INSTALL_KEY,0,valid,12,32);
        assertEquals(12,XmrApplet.installationKeyOffset(valid,(short)0,(byte)44));
        byte[] shifted=new byte[50];System.arraycopy(valid,0,shifted,3,44);assertEquals(15,XmrApplet.installationKeyOffset(shifted,(short)3,(byte)44));
        for(int size=0;size<44;size++){byte[] truncated=Arrays.copyOf(valid,size);assertThrows(Exception.class,()->XmrApplet.install(truncated,(short)0,(byte)truncated.length));assertArrayEquals(new byte[size],truncated);}
        for(int index:new int[]{0,10,11}){byte[] changed=valid.clone();changed[index]=(byte)255;assertThrows(Exception.class,()->XmrApplet.install(changed,(short)0,(byte)44));assertArrayEquals(new byte[44],changed);}
        assertThrows(Exception.class,()->XmrApplet.installationKeyOffset(valid,(short)-1,(byte)44));
        assertThrows(Exception.class,()->XmrApplet.installationKeyOffset(valid,(short)1,(byte)44));
        assertThrows(Exception.class,()->XmrApplet.installationKeyOffset(valid,(short)0,(byte)-1));
        assertThrows(Exception.class,()->XmrApplet.installationKeyOffset(Arrays.copyOf(valid,45),(short)0,(byte)45));
    }
    void open()throws Exception{seeded();inject();assertEquals(0x9000,cmd.sendRawSecure(0x3a,5,0,new byte[]{0}).getSw());monero(1,EMPTY);}
    static long counter(byte[] x,int p){return((x[p]&255L)<<24)|((x[p+1]&255L)<<16)|((x[p+2]&255L)<<8)|(x[p+3]&255L);}
    byte[] monero(int op,byte[] body)throws Exception{
        APDUCommand request=cmd.encrypt(0xb1,op,0,body);SecureChannelSession sc=(SecureChannelSession)field(SatochipCommandSet.class,"secureChannel").get(cmd);
        byte[] key=((byte[])field(SecureChannelSession.class,"derived_key").get(sc)).clone(),macKey=((byte[])field(SecureChannelSession.class,"mac_key").get(sc)).clone();
        APDUResponse answer=cmd.replay(request);assertEquals(0x9000,answer.getSw());byte[] frame=answer.getData();int n=((frame[16]&255)<<8)|(frame[17]&255);
        assertEquals(18+n+20,frame.length);assertEquals(counter(request.getData(),12)+1,counter(frame,12));
        Mac mac=Mac.getInstance("HmacSHA1");mac.init(new SecretKeySpec(macKey,"HmacSHA1"));mac.update(DOMAIN);mac.update(new byte[]{(byte)0xb0,(byte)0xb1,(byte)op,0});mac.update(frame,0,18+n);
        assertArrayEquals(mac.doFinal(),Arrays.copyOfRange(frame,18+n,frame.length));
        javax.crypto.Cipher aes=javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");aes.init(javax.crypto.Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(frame,0,16));return aes.doFinal(frame,18,n);
    }
    byte[] lifecycle()throws Exception{return monero(8,EMPTY);}
    @Test void lifecycleStatusAndMutationAcksAreAuthenticatedBeforeSetup()throws Exception{
        assertArrayEquals(new byte[]{'V','X','M','R',1,1,0,0,0,0,1,5,5,1},lifecycle());
        assertEquals(0,monero(9,setupBody(PIN,PUK)).length);assertEquals(1,lifecycle()[6]);
        verify();assertEquals(0,monero(12,SEED).length);
        assertEquals(1,lifecycle()[7]);assertEquals(3,lifecycle()[9]);
        assertEquals(0,monero(13,new byte[]{0}).length);assertEquals(0,lifecycle()[10]);
        for(String name:new String[]{"recv","tmp"})assertArrayEquals(new byte[((byte[])get(name)).length],(byte[])get(name));
    }
    @Test void lifecycleRecoveryDoesNotNeedOrAutomaticallyVerifyPin()throws Exception{
        seeded();deselectAndReconnect();byte[] next={'5','6','7','8'};
        assertEquals(0,monero(11,setupBody(PUK,next)).length);
        assertFalse((Boolean)get("pin").getClass().getMethod("isValidated").invoke(get("pin")));
        assertEquals(5,lifecycle()[11]);assertEquals(1,lifecycle()[7]);
        assertEquals(0x9000,cmd.sendRawSecure(0x42,0,0,next).getSw());
        assertEquals(0,monero(10,PIN).length);verify();
    }
    @Test void lifecycleWrongRecoveryCountsOnlyOnceAndRevokesChannel()throws Exception{
        seeded();deselectAndReconnect();
        assertEquals(0x63c4,cmd.sendRawSecure(0xb1,11,0,setupBody(new byte[8],PIN)).getSw());
        assertEquals(4,status()[5]);clean(true);channelErased();
    }
    @Test void wholeXmrEraseClearsRootsAndCredentialsButRetainsIdentity()throws Exception{
        seeded();Object identity=get("authPublic");byte[] before=new byte[65],after=new byte[65];
        identity.getClass().getMethod("getW",byte[].class,short.class).invoke(identity,before,(short)0);
        assertEquals(0,monero(14,ERASE).length);clean(false);
        assertArrayEquals(new byte[]{'V','X','M','R',1,1,0,0,0,0,1,5,5,1},lifecycle());
        identity.getClass().getMethod("getW",byte[].class,short.class).invoke(identity,after,(short)0);assertArrayEquals(before,after);
        assertEquals(0,monero(9,setupBody(new byte[]{'6','7','8','9'},new byte[]{'1','2','3','4','5','6','7','8'})).length);
        assertEquals(0x63c4,cmd.sendRawSecure(0x42,0,0,PIN).getSw());
    }
    @Test void eraseRequiresOwnPinAndExactConfirmation()throws Exception{
        seeded();deselectAndReconnect();assertEquals(0x9c06,cmd.sendRawSecure(0xb1,14,0,ERASE).getSw());
        assertFalse((Boolean)get("erasing"));assertTrue((Boolean)get("seeded"));
        deselectAndReconnect();verify();byte[] wrong=ERASE.clone();wrong[0]^=1;
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,14,0,wrong).getSw());assertFalse((Boolean)get("erasing"));assertTrue((Boolean)get("seeded"));
    }
    @Test void interruptedEraseLatchesIntentUntilExplicitCompletion()throws Exception{
        seeded();KeyFault m=keyFault("master","clearKey",1),c=keyFault("chain",null,0);
        assertNotEquals(0x9000,cmd.sendRawSecure(0xb1,14,0,ERASE).getSw());
        assertTrue((Boolean)get("erasing"));assertFalse((Boolean)get("seeded"));assertTrue(m.initialized());assertFalse(c.initialized());clean(true);
        deselectAndReconnect();assertEquals(1,lifecycle()[8]);assertEquals(1,lifecycle()[9]);
        assertEquals(0x9c03,cmd.sendRawSecure(0x42,0,0,PIN).getSw());
        deselectAndReconnect();assertEquals(0,monero(14,ERASE).length);assertEquals(0,lifecycle()[8]);assertEquals(0,lifecycle()[9]);
        assertFalse((Boolean)get("setup"));assertFalse(m.initialized());
    }
    @Test void pinEraseFailureCannotReenableSetupOrWallet()throws Exception{
        seeded();FaultPin fault=makeFaultPin(false);fault.update(PIN,(short)0,(byte)PIN.length);set("pin",fault);verify();fault.fail=true;
        assertNotEquals(0x9000,cmd.sendRawSecure(0xb1,14,0,ERASE).getSw());
        assertTrue((Boolean)get("erasing"));assertFalse((Boolean)get("seeded"));
        assertEquals((byte)0,engine.getClass().getMethod("getTransactionDepth").invoke(engine));
        deselectAndReconnect();assertEquals(1,lifecycle()[8]);assertEquals(0,lifecycle()[9]);
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,9,0,setupBody(PIN,PUK)).getSw());
        fault.fail=false;deselectAndReconnect();assertEquals(0,monero(14,ERASE).length);assertEquals(0,lifecycle()[8]);
    }
    @Test void activeAccountCannotInspectOrMutateLifecycle()throws Exception{
        open();assertEquals(0x9c03,cmd.sendRawSecure(0xb1,8,0,EMPTY).getSw());clean(true);assertFalse(backend.active);
    }
    @Test void pendingEraseBlocksEveryNonLifecycleCommandAcrossReset()throws Exception{
        seeded();set("erasing",true);
        for(int[] command:new int[][]{{0x2a,0},{0x42,0},{0x46,0},{0x6c,16},{0xb1,0},{0xb1,1},{0xb1,9},{0xb1,10},{0xb1,11},{0xb1,12},{0xb1,13}}){
            deselectAndReconnect();assertEquals(0x9c03,cmd.sendRawSecure(command[0],command[1],0,SEED).getSw());
            assertTrue((Boolean)get("erasing"));assertTrue((Boolean)get("seeded"));clean(true);
        }
        deselectAndReconnect();assertEquals(0,monero(14,ERASE).length);assertEquals(0,lifecycle()[8]);
    }
    @Test void ownStatusAndPinObjectsExistBeforeSetup()throws Exception{
        assertArrayEquals(new byte[]{1,0,0,1,5,5,0,0,0,0,0,1,'V','X','M','R',1,1},status());assertNotNull(get("pin"));assertNotNull(get("puk"));assertNull(get("account"));
    }
    @Test void setupImportDerivesIndependentRootAndNeverExportsIt()throws Exception{
        seeded();assertEquals(1,status()[9]);assertEquals(1,status()[10]);DeterministicKey expected=HDKeyDerivation.createMasterPrivateKey(SEED);
        byte[] actual=new byte[32];get("master").getClass().getMethod("getKey",byte[].class,short.class).invoke(get("master"),actual,(short)0);assertArrayEquals(expected.getPrivKeyBytes(),actual);
        get("chain").getClass().getMethod("getKey",byte[].class,short.class).invoke(get("chain"),actual,(short)0);assertArrayEquals(expected.getChainCode(),actual);
        assertArrayEquals(new byte[192],(byte[])get("recv"));assertArrayEquals(new byte[256],(byte[])get("tmp"));
    }
    @Test void plaintextSetupCannotInitialize()throws Exception{assertEquals(0x9c20,cmd.sendRawPlain(0x2a,0,0,setupBody(PIN,PUK)).getSw());assertEquals(0,status()[10]);assertEquals(0,allocations());assertNull(get("ringJournal"));clean(true);}
    @Test void exactSetupLengthsAndNoOldSetupFormat()throws Exception{assertEquals(0x6700,cmd.sendRawSecure(0x2a,0,0,Arrays.copyOf(setupBody(PIN,PUK),15)).getSw());assertEquals(0,status()[10]);clean(true);}
    @Test void rootCannotBeImportedWithoutPin()throws Exception{assertEquals(0x9000,cmd.sendRawSecure(0x2a,0,0,setupBody(PIN,PUK)).getSw());assertEquals(0x9c06,cmd.sendRawSecure(0x6c,16,0,SEED).getSw());assertEquals(0,status()[9]);clean(true);}
    @Test void rootImportCannotReplaceExistingSeed()throws Exception{seeded();assertEquals(0x9c03,cmd.sendRawSecure(0x6c,16,0,SEED).getSw());assertEquals(1,status()[9]);clean(true);}
    @Test void wrongPinCountsOnceAndTerminalUntilDeselect()throws Exception{setup();assertNotEquals(0x9000,cmd.sendRawSecure(0x42,0,0,new byte[]{'0','0','0','0'}).getSw());assertEquals(4,status()[4]);clean(true);cmd.forgetSecureChannel();assertEquals(0x9c03,cmd.sendRawSecure(0x42,0,0,PIN).getSw());assertEquals(4,status()[4]);}
    @Test void fixedAccountChildAndAuthenticatedClose()throws Exception{open();assertEquals(1,backend.openings);assertEquals(0,monero(2,EMPTY).length);clean(false);}
    @Test void absentBackendDoesNotAdvertiseSupport()throws Exception{setup();set("account",null);assertEquals(0,monero(0,EMPTY)[7]);assertEquals(0x9c03,cmd.sendRawSecure(0xb1,1,0,EMPTY).getSw());clean(true);}
    @Test void fundedProfileKeepsDiagnosticsAndPublicQualificationOff()throws Exception{
        if(!XmrProfile.FUNDED_TEST)return;
        assertFalse(XmrProfile.INSTALL_DIAGNOSTICS);
        assertFalse(XmrProfile.QUALIFY_SIGNING);assertFalse(XmrProfile.QUALIFY_ASSISTED);
        assertTrue(XmrProfile.SIGNING_ENABLED);assertTrue(XmrProfile.ASSISTED_ENABLED);
        setup();assertEquals(0x6d00,cmd.sendRawSecure(0x7e,0,0,EMPTY).getSw());clean(true);
    }
    @Test void signingCapabilitiesRequireSeedAndEnabledPolicy()throws Exception{
        setup();inject();assertEquals(3,monero(0,EMPTY)[7]);
        assertEquals(0x9000,cmd.sendRawSecure(0x6c,SEED.length,0,SEED).getSw());assertEquals(3,monero(0,EMPTY)[7]);
        assertEquals(0x9000,cmd.sendRawSecure(0x3a,5,0,new byte[]{0}).getSw());
        assertEquals((XmrProfile.ASSISTED_ENABLED?127:(XmrProfile.SIGNING_ENABLED?63:39))|(XmrProfile.RECOVERY_INVENTORY_ENABLED?128:0),monero(0,EMPTY)[7]&255);
        assertEquals(0x9000,cmd.sendRawSecure(0x3a,5,0,new byte[]{1}).getSw());assertEquals(3,monero(0,EMPTY)[7]);
    }
    @Test void cannotExportLegacyKeysOrConfigureUnsupportedSecondFactor()throws Exception{setup();assertEquals(0x6d00,cmd.sendRawSecure(0x73,0,0,EMPTY).getSw());clean(true);}
    @Test void legacyCommandDuringAccountLeaseTerminates()throws Exception{open();assertEquals(0x9c03,cmd.sendRawSecure(0x44,0,0,PIN).getSw());clean(true);assertFalse(backend.active);}
    @Test void freshPinOnlyAfterSealedReview()throws Exception{open();journalReview((byte)2,false);assertEquals(72,monero(0x1d,new byte[18]).length);verify();monero(0x1e,new byte[66]);monero(2,EMPTY);clean(false);}
    @Test void duplicateReviewPinTerminates()throws Exception{open();monero(0x10,EMPTY);monero(0x1c,new byte[43]);verify();assertEquals(0x9c03,cmd.sendRawSecure(0x42,0,0,PIN).getSw());clean(true);}
    @Test void boundReplyAtMaximumLength()throws Exception{open();monero(0x10,EMPTY);assertEquals(128,monero(0x15,new byte[19]).length);assertArrayEquals(new byte[192],(byte[])get("recv"));assertArrayEquals(new byte[256],(byte[])get("tmp"));}
    @Test void eraseOnlyOwnRootRequiresPinAndRetainsOwnSetup()throws Exception{seeded();assertEquals(0x9000,cmd.sendRawSecure(0x77,0,0,EMPTY).getSw());assertEquals(0,status()[9]);assertEquals(1,status()[10]);assertFalse((Boolean)get("master").getClass().getMethod("isInitialized").invoke(get("master")));}
    byte[] journalImage(){byte[] image=new byte[32];Arrays.fill(image,(byte)0x55);return image;}
    byte[] journalOffsets(){byte[] data=new byte[128];for(int i=0;i<16;i++)data[8*i]=1;return data;}
    byte[] journalRows()throws Exception{Object journal=get("ringJournal");return(byte[])field(journal.getClass(),"rows").get(journal);}
    void reopen()throws Exception{deselectAndReconnect();verify();monero(1,EMPTY);}
    void journalRing(byte marker,boolean changedOffsets)throws Exception{
        journalRing(marker,changedOffsets,false);
    }
    void journalRing(byte marker,boolean changedOffsets,boolean assisted)throws Exception{
        monero(0x10,EMPTY);monero(0x12,new byte[26]);monero(assisted?0x25:0x19,new byte[19]);
        for(int i=0;i<16;i++){byte[] member=new byte[83];member[18]=(byte)i;Arrays.fill(member,19,83,marker);monero(assisted?0x26:0x1a,member);}
        byte[] offsets=new byte[146];System.arraycopy(journalOffsets(),0,offsets,18,128);if(changedOffsets)offsets[18]=2;
        monero(0x1b,offsets);
    }
    void journalReview(byte marker,boolean changedOffsets)throws Exception{journalRing(marker,changedOffsets);monero(0x1c,new byte[43]);}
    void journalSign()throws Exception{journalReview((byte)2,false);verify();monero(0x1e,new byte[66]);monero(0x1f,new byte[18]);}
    @Test void inventoryRequiresExplicitProfileAndNeverExportsInOrdinaryBuild()throws Exception{
        open();
        if(XmrProfile.RECOVERY_INVENTORY_ENABLED){assertEquals(128,monero(0,EMPTY)[7]&128);return;}
        assertEquals(0,monero(0,EMPTY)[7]&128);
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x30,0,EMPTY).getSw());clean(true);
        reopen();assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x31,0,new byte[]{0}).getSw());clean(true);
    }
    @Test void inventoryNeedsChannelPinAndOpenAccount()throws Exception{
        if(!XmrProfile.RECOVERY_INVENTORY_ENABLED)return;
        assertEquals(0x9c20,cmd.sendRawPlain(0xb1,0x30,0,EMPTY).getSw());clean(true);
        deselectAndReconnect();seeded();deselectAndReconnect();
        assertEquals(0x9c06,cmd.sendRawSecure(0xb1,0x30,0,EMPTY).getSw());clean(true);
        deselectAndReconnect();verify();
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x30,0,EMPTY).getSw());clean(true);
    }
    @Test void inventoryEmptySummaryAndAbsentPageBounds()throws Exception{
        if(!XmrProfile.RECOVERY_INVENTORY_ENABLED)return;
        open();assertArrayEquals(new byte[]{1,0},monero(0x30,EMPTY));
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x31,0,new byte[]{0}).getSw());clean(true);
        assertArrayEquals(new byte[journalRows().length],journalRows());
    }
    @Test void inventoryEnumeratesCommittedPublicImageAndDigestAfterReset()throws Exception{
        if(!XmrProfile.RECOVERY_INVENTORY_ENABLED)return;
        open();journalSign();byte[] rows=journalRows().clone();reopen();
        assertArrayEquals(new byte[]{1,1},monero(0x30,EMPTY));
        byte[] page=monero(0x31,new byte[]{0});assertEquals(98,page.length);
        assertEquals(1,page[0]);assertEquals(0,page[1]);
        assertArrayEquals(Arrays.copyOfRange(rows,1,33),Arrays.copyOfRange(page,2,34));
        assertArrayEquals(Arrays.copyOfRange(rows,161,225),Arrays.copyOfRange(page,34,98));
        assertArrayEquals(rows,journalRows());assertEquals(1,backend.starts);
        assertArrayEquals(new byte[192],(byte[])get("recv"));assertArrayEquals(new byte[256],(byte[])get("tmp"));
        assertEquals(5,((byte[])get("state")).length);
    }
    @Test void inventoryCannotInterleaveSigningOrScanning()throws Exception{
        if(!XmrProfile.RECOVERY_INVENTORY_ENABLED)return;
        open();monero(0x10,EMPTY);assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x30,0,EMPTY).getSw());clean(true);
        reopen();monero(3,EMPTY);assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x31,0,new byte[]{0}).getSw());clean(true);
        reopen();assertArrayEquals(new byte[]{1,0},monero(0x30,EMPTY));assertEquals(0,backend.starts);
    }
    @Test void inventoryRejectsGapsAndInvalidPersistentMarkers()throws Exception{
        if(!XmrProfile.RECOVERY_INVENTORY_ENABLED)return;
        open();journalRows()[225]=1;
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x30,0,EMPTY).getSw());clean(true);
        reopen();journalRows()[225]=0;journalRows()[0]=2;
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x31,0,new byte[]{0}).getSw());clean(true);
    }
    @Test void inventoryFullCapacityAndPageBoundsRemainReadOnly()throws Exception{
        if(!XmrProfile.RECOVERY_INVENTORY_ENABLED)return;
        open();byte[] rows=journalRows();for(int i=0;i<64;i++){rows[i*225]=1;rows[i*225+1]=(byte)i;}
        byte[] before=rows.clone();assertArrayEquals(new byte[]{1,64},monero(0x30,EMPTY));
        for(int i=0;i<64;i++){byte[] result=monero(0x31,new byte[]{(byte)i});assertEquals(i,result[1]);assertEquals(i,result[2]);}
        assertArrayEquals(before,rows);
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x31,0,new byte[]{64}).getSw());clean(true);
        reopen();assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x31,0,new byte[]{(byte)255}).getSw());clean(true);
    }
    @Test void inventoryExactRequestLengths()throws Exception{
        if(!XmrProfile.RECOVERY_INVENTORY_ENABLED)return;
        open();assertEquals(0x6700,cmd.sendRawSecure(0xb1,0x30,0,new byte[]{0}).getSw());clean(true);
        reopen();assertEquals(0x6700,cmd.sendRawSecure(0xb1,0x31,0,EMPTY).getSw());clean(true);
        reopen();assertEquals(0x6700,cmd.sendRawSecure(0xb1,0x31,0,new byte[2]).getSw());clean(true);
    }
    @Test void journalQueryRequiresOpenAuthenticatedAccountAndUsesBoundReply()throws Exception{
        setup();assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x24,0,new byte[32]).getSw());clean(true);
        deselectAndReconnect();verify();assertEquals(0x9000,cmd.sendRawSecure(0x6c,SEED.length,0,SEED).getSw());inject();
        assertEquals(0x9000,cmd.sendRawSecure(0x3a,5,0,new byte[]{0}).getSw());monero(1,EMPTY);
        byte[] result=monero(0x24,journalImage());assertEquals(130,result.length);assertEquals(1,result[0]);assertArrayEquals(new byte[129],Arrays.copyOfRange(result,1,130));
        assertEquals(0x6700,cmd.sendRawSecure(0xb1,0x24,0,new byte[31]).getSw());clean(true);
    }
    @Test void journalCommitsBeforeSigningAndSurvivesDeselect()throws Exception{
        open();journalSign();assertEquals(1,backend.starts);assertTrue(backend.observedCommittedJournal);
        reopen();byte[] result=monero(0x24,journalImage());assertEquals(1,result[1]);assertArrayEquals(journalOffsets(),Arrays.copyOfRange(result,2,130));
        journalSign();assertEquals(2,backend.starts);assertEquals(1,journalRows()[0]);assertEquals(0,journalRows()[225]);
    }
    @Test void journalDigestMatchesIndependentSha512Transcript()throws Exception{
        open();journalSign();byte[] rows=journalRows();
        java.security.MessageDigest hash=java.security.MessageDigest.getInstance("SHA-512");
        hash.update("VAULT_XMR_RING_V1".getBytes(java.nio.charset.StandardCharsets.US_ASCII));byte[] value=hash.digest(journalImage());
        for(int i=0;i<16;i++){hash.update((byte)1);hash.update(value);hash.update((byte)i);byte[] pair=new byte[64];Arrays.fill(pair,(byte)2);value=hash.digest(pair);}
        hash.update((byte)2);hash.update(value);value=hash.digest(journalOffsets());
        assertArrayEquals(value,Arrays.copyOfRange(rows,161,225));
    }
    @Test void changedRingPointsCannotReplaceStoredBinding()throws Exception{
        open();journalSign();byte[] original=journalRows().clone();reopen();
        assertThrows(AssertionError.class,()->journalRing((byte)3,false));clean(true);
        assertEquals(1,backend.starts);assertArrayEquals(original,journalRows());
    }
    @Test void changedRingIndicesCannotReplaceStoredBinding()throws Exception{
        open();journalSign();byte[] original=journalRows().clone();reopen();
        assertThrows(AssertionError.class,()->journalRing((byte)2,true));clean(true);
        assertEquals(1,backend.starts);assertArrayEquals(original,journalRows());
    }
    @Test void signingWithoutJournalAndFreshApprovalCannotReachBackend()throws Exception{
        open();monero(0x10,EMPTY);assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x1f,0,new byte[18]).getSw());
        clean(true);assertEquals(0,backend.starts);assertArrayEquals(new byte[journalRows().length],journalRows());
    }
    @Test void failingSigningStartKeepsAlreadyCommittedRing()throws Exception{
        open();journalReview((byte)2,false);verify();monero(0x1e,new byte[66]);backend.failStart=true;
        assertNotEquals(0x9000,cmd.sendRawSecure(0xb1,0x1f,0,new byte[18]).getSw());clean(true);
        assertTrue(backend.observedCommittedJournal);assertEquals(1,journalRows()[0]);
        backend.failStart=false;reopen();assertEquals(1,monero(0x24,journalImage())[1]);
    }
    @Test void assistedCommandsRequireExplicitSigningProfile()throws Exception{
        open();
        if(XmrProfile.ASSISTED_ENABLED){assertEquals(XmrProfile.RECOVERY_INVENTORY_ENABLED?255:127,monero(0,EMPTY)[7]&255);return;}
        int[] ops={0x25,0x26,0x27,0x28,0x29},lengths={19,83,18,83,18};
        for(int i=0;i<ops.length;i++){
            if(i>0)reopen();
            assertEquals(0x9c03,cmd.sendRawSecure(0xb1,ops[i],0,new byte[lengths[i]]).getSw());clean(true);
        }
        assertEquals(0,backend.starts);
    }
    @Test void assistedRepliesAuthenticatedAndJournalCommittedBeforeBegin()throws Exception{
        if(!XmrProfile.ASSISTED_ENABLED)return;
        open();journalRing((byte)2,false,true);monero(0x1c,new byte[43]);verify();monero(0x1e,new byte[66]);
        assertEquals(96,monero(0x27,new byte[18]).length);assertTrue(backend.observedCommittedJournal);
        assertEquals(1,backend.starts);assertEquals(1,journalRows()[0]);
        assertEquals(32,monero(0x28,new byte[83]).length);
        assertEquals(64,monero(0x29,new byte[18]).length);
        assertArrayEquals(new byte[192],(byte[])get("recv"));assertArrayEquals(new byte[256],(byte[])get("tmp"));
        monero(2,EMPTY);clean(false);reopen();assertEquals(1,monero(0x24,journalImage())[1]);
    }
    @Test void assistedCannotStartWithoutPersistentApprovedRing()throws Exception{
        if(!XmrProfile.ASSISTED_ENABLED)return;
        open();monero(0x10,EMPTY);assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x27,0,new byte[18]).getSw());
        clean(true);assertEquals(0,backend.starts);assertArrayEquals(new byte[journalRows().length],journalRows());
    }
    @Test void assistedLostBeginRetainsRingAfterBackendFailure()throws Exception{
        if(!XmrProfile.ASSISTED_ENABLED)return;
        open();journalRing((byte)2,false,true);monero(0x1c,new byte[43]);verify();monero(0x1e,new byte[66]);backend.failStart=true;
        assertNotEquals(0x9000,cmd.sendRawSecure(0xb1,0x27,0,new byte[18]).getSw());clean(true);
        assertTrue(backend.observedCommittedJournal);assertEquals(1,journalRows()[0]);
        backend.failStart=false;reopen();assertEquals(1,monero(0x24,journalImage())[1]);
    }
    @Test void journalQueryCannotInterleaveSigning()throws Exception{
        open();monero(0x10,EMPTY);assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x24,0,journalImage()).getSw());clean(true);
    }
    @Test void journalQueryCannotInterleaveScanning()throws Exception{
        open();monero(3,EMPTY);assertEquals(3,((byte[])get("state"))[0]);
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x24,0,journalImage()).getSw());clean(true);
        assertFalse(backend.scanning);assertArrayEquals(new byte[journalRows().length],journalRows());
    }
    @Test void journalQueryWorksAfterAuthenticatedScanEnd()throws Exception{
        open();monero(3,EMPTY);monero(6,new byte[18]);assertEquals(1,((byte[])get("state"))[0]);
        assertFalse(backend.scanning);assertEquals(0,monero(0x24,journalImage())[1]);
    }
    @Test void closeDuringScanDoesNotLeaveJournalLocked()throws Exception{
        open();monero(3,EMPTY);monero(2,EMPTY);clean(false);assertFalse(backend.scanning);
        reopen();assertEquals(0,monero(0x24,journalImage())[1]);
    }
    @Test void signerCannotStartDuringScan()throws Exception{
        open();monero(3,EMPTY);assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x10,0,EMPTY).getSw());
        clean(true);assertEquals(0,backend.starts);assertFalse(backend.scanning);
    }
    @Test void incompletePersistentBodyIsInvisibleUntilFinalMarker()throws Exception{
        open();byte[] rows=journalRows();Arrays.fill(rows,1,225,(byte)0x55);
        assertEquals(0,monero(0x24,journalImage())[1]);journalSign();reopen();
        assertArrayEquals(journalOffsets(),Arrays.copyOfRange(monero(0x24,journalImage()),2,130));
    }
    @Test void fullJournalRefusesNewInputWithoutEviction()throws Exception{
        open();byte[] rows=journalRows();
        for(int i=0;i<64;i++){rows[225*i]=1;Arrays.fill(rows,225*i+1,225*i+33,(byte)i);}
        byte[] original=rows.clone();assertEquals(2,monero(0x24,journalImage())[1]);monero(0x10,EMPTY);
        assertEquals(0x9c03,cmd.sendRawSecure(0xb1,0x12,0,new byte[26]).getSw());clean(true);assertArrayEquals(original,rows);
    }
    @Test void shortNativeJournalDigestCannotPublishOrSign()throws Exception{
        open();monero(0x10,EMPTY);monero(0x12,new byte[26]);digestFault(0,1);
        assertNotEquals(0x9000,cmd.sendRawSecure(0xb1,0x19,0,new byte[19]).getSw());clean(true);
        assertEquals(0,backend.starts);assertArrayEquals(new byte[journalRows().length],journalRows());
    }
    @Test void explicitEraseClearsJournalAndNewImportStartsEmpty()throws Exception{
        open();journalSign();deselectAndReconnect();verify();monero(14,ERASE);
        assertArrayEquals(new byte[journalRows().length],journalRows());
        seeded();assertEquals(0x9000,cmd.sendRawSecure(0x3a,5,0,new byte[]{0}).getSw());monero(1,EMPTY);
        assertEquals(0,monero(0x24,journalImage())[1]);
    }
    @Test void pinRecoveryRetainsJournalWithSameRoot()throws Exception{
        open();journalSign();deselectAndReconnect();monero(11,setupBody(PUK,PIN));verify();monero(1,EMPTY);
        assertEquals(1,monero(0x24,journalImage())[1]);
    }
    @Test void pukRecoveryChoosesNewPinWithoutRootExport()throws Exception{seeded();byte[] next={'5','6','7','8'};assertEquals(0x9000,cmd.sendRawSecure(0x46,0,0,setupBody(PUK,next)).getSw());assertEquals(0x9000,cmd.sendRawSecure(0x42,0,0,next).getSw());assertEquals(1,status()[9]);}
    @Test void simulatorLimitationIsRsaExponentTwoNotTransientChannelKey()throws Exception{
        Object sc=get("channel");Method strict=sc.getClass().getDeclaredMethod("hasStrictTransientResources");strict.setAccessible(true);
        Class<?> type=Class.forName("org.satochip.applet.Biginteger",true,applet.getClass().getClassLoader());Object rsa=field(type,"rsa_pubkey_pow2").get(null);
        try(AutoCloseable scope=(AutoCloseable)engine.getClass().getMethod("asCurrent").invoke(engine)){
            assertEquals(true,strict.invoke(sc));
            javacardx.crypto.Cipher nativeRsa=javacardx.crypto.Cipher.getInstance(javacardx.crypto.Cipher.ALG_RSA_NOPAD,false);
            assertThrows(IllegalArgumentException.class,()->nativeRsa.init((javacard.security.Key)rsa,javacardx.crypto.Cipher.MODE_ENCRYPT));
        }
        assertEquals(true,field(type,"FLAG_FAST_MULT_VIA_RSA").get(null));
    }
    @Test void replayedAuthenticatedCommandTerminatesWithoutReexecution()throws Exception{
        setup();APDUCommand request=cmd.encrypt(0x6c,16,0,SEED);assertEquals(0x9000,cmd.replay(request).getSw());assertNotEquals(0x9000,cmd.replay(request).getSw());assertTrue((Boolean)get("seeded"));clean(true);channelErased();
    }
    @Test void qualificationTelemetryHasOnlySixPublicMemoryCounters()throws Exception{
        APDUResponse response=cmd.sendRawSecure(0x7e,0,0,EMPTY);
        assertEquals(XmrProfile.INSTALL_DIAGNOSTICS?0x9c03:0x6d00,response.getSw());
        assertEquals(0,allocations());assertEquals(0,response.getData().length);
        assertFalse((Boolean)get("setup"));assertFalse((Boolean)get("seeded"));
        deselectAndReconnect();assertEquals(0x9000,cmd.sendRawSecure(0x2a,0,0,setupBody(PIN,PUK)).getSw());
        response=cmd.sendRawSecure(0x7e,0,0,EMPTY);
        if(XmrProfile.INSTALL_DIAGNOSTICS){assertEquals(0x9000,response.getSw());assertEquals(12,response.getData().length);}
        else assertEquals(0x6d00,response.getSw());
        assertTrue((Boolean)get("setup"));assertFalse((Boolean)get("seeded"));
        assertFalse((Boolean)get("pin").getClass().getMethod("isValidated").invoke(get("pin")));
    }
    void channelErased()throws Exception{Object sc=get("channel");byte[] value=(byte[])field(sc.getClass(),"sc_buffer").get(sc);assertArrayEquals(new byte[value.length],value);}
    void deselectAndReconnect()throws Exception{
        physical.disconnect(true);physical=engine.toTerminalFactory().terminals().list().get(0).connect("*");
        assertEquals(0x9000,physical.getBasicChannel().transmit(new CommandAPDU(0,0xa4,4,0,AID_BYTES)).getSW());
        cmd=new TestSatochipCommandSet(new PCSCCardChannel(physical.getBasicChannel()));
    }
    @Test void publicStatusBetweenProtectedCommandsPreservesChannelAndPin()throws Exception{
        setup();for(int i=0;i<8;i++){assertEquals(1,status()[10]);assertEquals(12,monero(0,EMPTY).length);}
        assertTrue((Boolean)get("pin").getClass().getMethod("isValidated").invoke(get("pin")));
        assertEquals(0x9000,cmd.sendRawSecure(0x6c,16,0,SEED).getSw());
    }
    @Test void outerTrailingByteRejectsBeforeAnyInnerCommand()throws Exception{
        setup();APDUCommand request=cmd.encrypt(0x6c,16,0,SEED);byte[] body=Arrays.copyOf(request.getData(),request.getData().length+1);
        assertEquals(0x6700,cmd.replay(new APDUCommand(0xb0,0x82,0,0,body)).getSw());assertEquals(0,status()[9]);clean(true);channelErased();
    }
    @Test void outerP1RejectedAndInnerCounterCannotBeReplayed()throws Exception{
        setup();APDUCommand request=cmd.encrypt(0x6c,16,0,SEED);
        assertEquals(0x9c0f,cmd.replay(new APDUCommand(0xb0,0x82,1,0,request.getData())).getSw());assertEquals(0,status()[9]);clean(true);channelErased();
    }
    @Test void innerLengthMismatchRejectedAfterAuthenticating()throws Exception{
        setup();assertEquals(0x6700,cmd.sendRawSecureBytes(new byte[]{(byte)0xb0,0x44,0,0,4,1,2,3}).getSw());clean(true);channelErased();
    }
    @Test void wrongFreshReviewPinRevokesAccountAndChannel()throws Exception{
        open();monero(0x10,EMPTY);monero(0x1c,new byte[43]);assertEquals(0x63c4,cmd.sendRawSecure(0x42,0,0,new byte[]{0,0,0,0}).getSw());
        assertFalse(backend.active);clean(true);channelErased();
    }
    @Test void nativeSeedWriteFailureClearsBothRootsAndNeverSetsFlag()throws Exception{
        setup();KeyFault m=keyFault("master",null,0),c=keyFault("chain","setKey",1);
        assertNotEquals(0x9000,cmd.sendRawSecure(0x6c,16,0,SEED).getSw());assertFalse((Boolean)get("seeded"));assertFalse(m.initialized());assertFalse(c.initialized());assertTrue(m.clears>=2);assertTrue(c.clears>=2);clean(true);
    }
    @Test void rootCleanupAttemptsBothKeysWhenFirstClearThrows()throws Exception{
        setup();KeyFault m=keyFault("master","clearKey",2),c=keyFault("chain","setKey",1);
        assertNotEquals(0x9000,cmd.sendRawSecure(0x6c,16,0,SEED).getSw());assertFalse((Boolean)get("seeded"));assertTrue(m.clears>=2);assertTrue(c.clears>=2);assertFalse(c.initialized());clean(true);channelErased();
        // Native master may remain initialized: authority is revoked and actual reset is required.
    }
    @Test void digestResetFailureAfterRootWritesRevokesBothRoots()throws Exception{
        setup();DigestFault digest=digestFault(3,0);assertNotEquals(0x9000,cmd.sendRawSecure(0x6c,16,0,SEED).getSw());
        assertTrue(digest.resets>=3);assertFalse((Boolean)get("seeded"));assertFalse((Boolean)get("master").getClass().getMethod("isInitialized").invoke(get("master")));assertFalse((Boolean)get("chain").getClass().getMethod("isInitialized").invoke(get("chain")));clean(true);channelErased();
    }
    @Test void shortNativeHmacResultCannotBecomeRoot()throws Exception{
        setup();digestFault(0,1);assertEquals(0x9c0f,cmd.sendRawSecure(0x6c,16,0,SEED).getSw());assertFalse((Boolean)get("seeded"));clean(true);
    }
    @Test void seedErasureRevokesFlagEvenWhenNativeClearFails()throws Exception{
        seeded();KeyFault m=keyFault("master","clearKey",1),c=keyFault("chain",null,0);
        assertNotEquals(0x9000,cmd.sendRawSecure(0x77,0,0,EMPTY).getSw());assertFalse((Boolean)get("seeded"));assertEquals(1,c.clears);assertFalse(c.initialized());clean(true);
    }
    @Test void channelClearFailureOnDeselectStillLatchesTerminalAndErasesMac()throws Exception{
        setup();Object sc=get("channel");Field f=field(sc.getClass(),"sc_sessionkey");Object real=f.get(sc);KeyFault fault=new KeyFault(real,"clearKey",1);f.set(sc,Proxy.newProxyInstance(real.getClass().getClassLoader(),new Class<?>[]{f.getType()},fault));
        Method deselect=applet.getClass().getMethod("deselect");assertThrows(InvocationTargetException.class,()->deselect.invoke(applet));clean(true);channelErased();
    }
    @Test void realDeselectAllowsFreshPinButKeepsOwnRoot()throws Exception{
        seeded();assertEquals(0x63c4,cmd.sendRawSecure(0x42,0,0,new byte[]{0,0,0,0}).getSw());clean(true);deselectAndReconnect();verify();assertEquals(1,status()[9]);assertEquals(5,status()[4]);
    }
    @Test void wrongRecoveryCodeCountsOnceAndCannotChangePin()throws Exception{
        seeded();assertEquals(0x63c4,cmd.sendRawSecure(0x46,0,0,setupBody(new byte[8],new byte[]{4,3,2,1})).getSw());assertEquals(4,status()[5]);clean(true);deselectAndReconnect();verify();assertEquals(1,status()[9]);
    }
    @Test void pinChangeTransactionCommitsAndRequiresNewVerification()throws Exception{
        seeded();byte[] next={'4','3','2','1'};assertEquals(0x9000,cmd.sendRawSecure(0x44,0,0,next).getSw());assertEquals((byte)0,engine.getClass().getMethod("getTransactionDepth").invoke(engine));
        assertFalse((Boolean)get("pin").getClass().getMethod("isValidated").invoke(get("pin")));assertEquals(0x9000,cmd.sendRawSecure(0x42,0,0,next).getSw());assertEquals(1,status()[9]);
    }
    @Test void setupTransactionAbortLeavesNoPartialCallableSetup()throws Exception{
        FaultPin failed=makeFaultPin(true);set("puk",failed);
        assertNotEquals(0x9000,cmd.sendRawSecure(0x2a,0,0,setupBody(PIN,PUK)).getSw());assertFalse((Boolean)get("setup"));assertEquals((byte)0,engine.getClass().getMethod("getTransactionDepth").invoke(engine));clean(true);
        assertEquals((byte)2,get("initialization"));assertEquals(1,allocations());Object account=get("account"),journal=get("ringJournal");
        failed.fail=false;deselectAndReconnect();setup();
        assertSame(account,get("account"));assertSame(journal,get("ringJournal"));assertEquals(1,allocations());
    }
    @Test void recoveryUpdateFailureDoesNotResetPukAuthenticationCounter()throws Exception{
        setup();FaultPin failed=makeFaultPin(false);failed.update(PIN,(short)0,(byte)PIN.length);failed.fail=true;set("pin",failed);
        assertNotEquals(0x9000,cmd.sendRawSecure(0x46,0,0,setupBody(PUK,new byte[]{4,3,2,1})).getSw());assertEquals((byte)0,engine.getClass().getMethod("getTransactionDepth").invoke(engine));clean(true);
        assertTrue(failed.check(PIN,(short)0,(byte)PIN.length)); // failure was before update, no new PIN committed
    }
    FaultPin makeFaultPin(boolean fail)throws Exception{try(AutoCloseable scope=(AutoCloseable)engine.getClass().getMethod("asCurrent").invoke(engine)){return new FaultPin(fail);}}
    static class FaultPin extends javacard.framework.OwnerPIN {
        boolean fail;FaultPin(boolean fail){super((byte)5,(byte)16);this.fail=fail;}
        public void update(byte[] input,short offset,byte length){if(fail)javacard.framework.SystemException.throwIt(javacard.framework.SystemException.NO_RESOURCE);super.update(input,offset,length);}
    }
    KeyFault keyFault(String name,String operation,int at)throws Exception{
        Object real=get(name);KeyFault hook=new KeyFault(real,operation,at);Field f=field(applet.getClass(),name);set(name,Proxy.newProxyInstance(real.getClass().getClassLoader(),new Class<?>[]{f.getType()},hook));return hook;
    }
    static class KeyFault implements InvocationHandler {
        final Object real;final String operation;final int at;int hits,clears;
        KeyFault(Object real,String operation,int at){this.real=real;this.operation=operation;this.at=at;}
        boolean initialized()throws Exception{return(Boolean)real.getClass().getMethod("isInitialized").invoke(real);}
        public Object invoke(Object ignored,Method method,Object[] args)throws Throwable{
            if(method.getName().equals("clearKey"))clears++;
            if(method.getName().equals(operation)&&++hits==at)throw new IllegalStateException("fixed native failure before operation");
            try{return method.invoke(real,args);}catch(InvocationTargetException ex){throw ex.getCause();}
        }
    }
    DigestFault digestFault(int reset,int finish)throws Exception{
        Class<?> type=Class.forName("org.satochip.applet.HmacSha512",true,applet.getClass().getClassLoader());Field f=field(type,"sha512");DigestFault d=new DigestFault((javacard.security.MessageDigest)f.get(null),reset,finish);f.set(null,d);return d;
    }
    static class DigestFault extends javacard.security.MessageDigest {
        final javacard.security.MessageDigest delegate;final int resetAt,shortAt;int resets,finishes;
        DigestFault(javacard.security.MessageDigest delegate,int reset,int finish){this.delegate=delegate;resetAt=reset;shortAt=finish;}
        public byte getAlgorithm(){return delegate.getAlgorithm();}public byte getLength(){return delegate.getLength();}
        public void update(byte[] in,short off,short len){delegate.update(in,off,len);}
        public short doFinal(byte[] in,short off,short len,byte[] out,short at){short n=delegate.doFinal(in,off,len,out,at);return ++finishes==shortAt?(short)0:n;}
        public void reset(){if(++resets==resetAt)throw new IllegalStateException("native digest reset before erasure");delegate.reset();}
    }
    class Backend implements InvocationHandler {
        Object pin;boolean active,scanning,failStart,observedCommittedJournal;int phase,openings,starts;
        public Object invoke(Object proxy,Method method,Object[] args)throws Throwable{
            switch(method.getName()){
            case "bindOwnerPIN":pin=args[0];return null;
            case "close":active=false;scanning=false;phase=0;pin.getClass().getMethod("reset").invoke(pin);return null;
            case "beginScan":assertTrue(active);assertFalse(scanning);scanning=true;
                Arrays.fill((byte[])args[0],(Short)args[1],(Short)args[1]+16,(byte)0x51);return(short)16;
            case "endScan":assertTrue(scanning);scanning=false;return null;
            case "isActive":return active;case "isTerminal":return false;case "isSigning":return phase!=0;
            case "acceptsFreshPin":return phase==2;
            case "permitsWithoutPin":int op=((Byte)args[0])&255;return phase!=0&&(op==2||(op==0x1d&&(phase==2||phase==3))||((op==0x1f||op==0x27)&&phase==3)||((op==0x28||op==0x29)&&phase==4));
            case "openFromBip32Child":
                DeterministicKey expected=HDKeyDerivation.createMasterPrivateKey(SEED);
                for(ChildNumber c:new ChildNumber[]{new ChildNumber(44,true),new ChildNumber(128,true),new ChildNumber(0,true),ChildNumber.ZERO,ChildNumber.ZERO})expected=HDKeyDerivation.deriveChildKey(expected,c);
                byte[] child=(byte[])args[0];int offset=(Short)args[1];assertArrayEquals(expected.getPrivKeyBytes(),Arrays.copyOfRange(child,offset,offset+32));Arrays.fill(child,offset,offset+32,(byte)0);active=true;openings++;return null;
            case "copyPublic":Arrays.fill((byte[])args[0],(Short)args[1],(Short)args[1]+64,(byte)0x42);return(short)64;
            case "signerCommand":
                int operation=((Byte)args[0])&255;int length=0;
                if(operation==0x10){phase=1;length=16;}
                else if(operation==0x12)length=104;
                else if(operation==0x19||operation==0x1a||operation==0x25||operation==0x26)length=0;
                else if(operation==0x1b)length=16;
                else if(operation==0x1c){phase=2;pin.getClass().getMethod("reset").invoke(pin);}
                else if(operation==0x1d)length=72;
                else if(operation==0x15)length=128;
                else if(operation==0x1e){assertEquals(2,phase);assertTrue((Boolean)pin.getClass().getMethod("isValidated").invoke(pin));phase=3;pin.getClass().getMethod("reset").invoke(pin);}
                else if(operation==0x1f||operation==0x27){observedCommittedJournal=journalRows()[0]==1;assertTrue(observedCommittedJournal);if(failStart)throw new IllegalStateException("fixed failure after journal commit");starts++;phase=4;length=operation==0x27?96:0;}
                else if(operation==0x28){assertEquals(4,phase);length=32;}
                else if(operation==0x29){assertEquals(4,phase);length=64;phase=5;}
                else throw new AssertionError(operation);
                Arrays.fill((byte[])args[4],(Short)args[5],(Short)args[5]+length,(byte)0x55);return(short)length;
            default:throw new AssertionError(method.getName());
            }
        }
    }
}
