/* SPDX-License-Identifier: MIT
 * Same-applet resource owner for the reviewed Monero account/scanner core.
 * This class has no APDU dispatcher, seed import or private-key output API.
 */
package org.satochip.applet;

import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.SystemException;
import javacard.security.KeyAgreement;
import javacard.security.RandomData;
import javacard.security.MessageDigest;
import javacard.security.CryptoException;
import javacardx.crypto.Cipher;

final class MoneroEngine implements MoneroAccountBackend {
    private static final short INVALID=(short)0x6a80;
    private final byte[] sharedRecord,nativeInput,nativeOutput;
    private final MoneroEdwards25519 points;
    private final MoneroKeccak256 hash;
    private final MoneroScalarOps scalar;
    private final MoneroScanner scanner;
    private final MoneroWorkspace workspace;
    private final MoneroSigningSession signingGuard;
    private final MoneroClsagSigner signer;
    private final MoneroReview review;
    private final RandomData random;
    private final boolean qualificationDiagnostics;

    /** Construct once at installation, before setup creates the OwnerPIN.
     * All injected engines belong to this applet with externalAccess=false.
     * Existing Satochip tmpBuffer and Biginteger buffers may be reused only
     * when they are CLEAR_ON_DESELECT; there is no persistent/reset fallback.
     * The dispatcher serializes every operation and revokes the Monero session
     * before unrelated BIP32/signing work. Native primitives are initialized
     * per operation; Biginteger restores its public squaring key on every entry.
     * No native secp private-key object is borrowed or reconfigured here.
     */
    MoneroEngine(byte[] sharedRecord,byte[] nativeInput,byte[] nativeOutput,
                 RandomData random,KeyAgreement plainXY,Cipher rsa){
        this(sharedRecord,nativeInput,nativeOutput,random,plainXY,rsa,null,null);
    }
    /** Optional full graph; not a signer APDU enablement. The two extra engines
     * are existing same-applet AES/SHA512 objects under the exclusive lease. */
    MoneroEngine(byte[] sharedRecord,byte[] nativeInput,byte[] nativeOutput,
                 RandomData random,KeyAgreement plainXY,Cipher rsa,
                 MessageDigest borrowedSha512,Cipher borrowedAes){
        this(sharedRecord,nativeInput,nativeOutput,random,plainXY,rsa,
            borrowedSha512,borrowedAes,false);
    }
    /** Qualification-only constructor and failure diagnostics. The ordinary factory and
     * test callers use the overload above. One immutable configuration field is
     * retained; no array or native resource is added. Fixed failure categories
     * are emitted only after cleanup, without private values. */
    MoneroEngine(byte[] sharedRecord,byte[] nativeInput,byte[] nativeOutput,
                 RandomData random,KeyAgreement plainXY,Cipher rsa,
                 MessageDigest borrowedSha512,Cipher borrowedAes,boolean installDiagnostics){
        this(sharedRecord,nativeInput,nativeOutput,random,plainXY,rsa,
            borrowedSha512,borrowedAes,installDiagnostics,false);
    }
    /** Fixed owner-selected mode. Compact assisted graphs omit only legacy
     * PUBLIC caches/results; no private scratch changes storage class. */
    MoneroEngine(byte[] sharedRecord,byte[] nativeInput,byte[] nativeOutput,
                 RandomData random,KeyAgreement plainXY,Cipher rsa,
                 MessageDigest borrowedSha512,Cipher borrowedAes,boolean installDiagnostics,boolean assistedOnly){
        qualificationDiagnostics=installDiagnostics;
        short installationStage=0;
        try{
        requireScratch(sharedRecord,borrowedSha512==null?(short)146:(short)224);
        requireScratch(nativeInput,(short)66);requireScratch(nativeOutput,(short)65);
        if(sharedRecord==nativeInput||sharedRecord==nativeOutput||nativeInput==nativeOutput
            ||random==null||plainXY==null||rsa==null||(borrowedSha512==null)!=(borrowedAes==null))ISOException.throwIt(INVALID);
        this.sharedRecord=sharedRecord;this.nativeInput=nativeInput;this.nativeOutput=nativeOutput;
        this.random=random;
        if(installDiagnostics)installationStage=1;
        points=new MoneroEdwards25519(sharedRecord,nativeInput,nativeOutput,random,plainXY,rsa);
        if(installDiagnostics)installationStage=2;
        hash=points.createHashLease();scalar=points.createScalarLease();
        if(installDiagnostics)installationStage=3;
        workspace=new MoneroWorkspace(borrowedSha512!=null,installDiagnostics);
        scanner=new MoneroScanner(points,hash,scalar,random,null,workspace);
        if(workspace.signing){
            if(installDiagnostics)installationStage=4;
            signingGuard=new MoneroSigningSession();
            if(installDiagnostics){installationStage=6;sharedRecord[0]=6;}
            signer=new MoneroClsagSigner(points,signingGuard,sharedRecord,borrowedSha512,
                scalar,hash,random,workspace,borrowedAes,!assistedOnly,installDiagnostics);
            if(installDiagnostics)sharedRecord[0]=0;
            if(installDiagnostics)installationStage=5;
            review=new MoneroReview(signer,signingGuard,null,random,sharedRecord,workspace);
        }else{signingGuard=null;signer=null;review=null;}
        }catch(SystemException failure){
            if(installDiagnostics){
                if(installationStage==6){installationStage=(short)(sharedRecord[0]&255);sharedRecord[0]=0;}
                short reason=failure.getReason();
                if(reason<1||reason>15)reason=0;
                ISOException.throwIt((short)(0x6600|(installationStage<<4)|reason));
            }
            throw failure;
        }
    }

    private static void requireScratch(byte[] value,short minimum){
        if(value==null||value.length<minimum||JCSystem.isTransient(value)!=JCSystem.CLEAR_ON_DESELECT)
            ISOException.throwIt(INVALID);
    }
    private boolean nativeAlias(byte[] value){return value==nativeInput||value==nativeOutput;}
    private void failClosed(){
        scanner.markTerminal();close();
    }
    /** Fixed exception categories only, after private cleanup. No exception
     * message, stack, arithmetic intermediate or caller bytes are returned.
     * Ordinary builds and the default constructor preserve the original error.
     * These status hints are not authenticated success responses. */
    private void diagnosticFailure(RuntimeException failure){
        if(!qualificationDiagnostics||failure instanceof ISOException)return;
        short base=0,reason=0;
        if(failure instanceof CryptoException){base=(short)0x6d10;reason=((CryptoException)failure).getReason();}
        else if(failure instanceof SystemException){base=(short)0x6d20;reason=((SystemException)failure).getReason();}
        else if(failure instanceof ArrayIndexOutOfBoundsException)base=(short)0x6d31;
        else if(failure instanceof ArithmeticException)base=(short)0x6d32;
        else if(failure instanceof NullPointerException)base=(short)0x6d33;
        else if(failure instanceof SecurityException)base=(short)0x6d34;
        else base=(short)0x6d3f;
        if(reason<1||reason>15)reason=0;
        ISOException.throwIt((short)(base|reason));
    }
    private void reject(){failClosed();ISOException.throwIt(INVALID);}
    private void rejectAlias(byte[] value){if(nativeAlias(value))reject();}
    private void requireScanPhase(){if(scanner.isSigningPhase())reject();}
    /** The authenticated owner may hand the existing account to the signer
     * only outside any live scan. Signing wire methods route EVERY exception
     * through failClosed(), retain this
     * phase until result consumption/close and allow PIN verification only at
     * the immutable-review phase. There is no transfer back to a live scan. */
    void beginTransaction(){
        try{
            requireScanPhase();if(signer==null)reject();
            scanner.enterSigningPhase();signer.adoptSharedAccount();
        }catch(RuntimeException failure){failClosed();throw failure;}
    }

    public void bindOwnerPIN(OwnerPIN pin){
        try{scanner.bindOwnerPIN(pin);if(review!=null)review.bindOwnerPIN(pin);}
        catch(RuntimeException failure){failClosed();throw failure;}
    }

    /** The authenticated dispatcher is the only caller. It must derive the
     * fixed on-card path and enforce seeded/channel/PIN/feature/2FA policy.
     * The core additionally verifies its bound OwnerPIN and terminal state.
     * Child32 is consumed and wiped in place, including on native failure.
     */
    public void openFromBip32Child(byte[] child,short offset){
        try{requireScanPhase();rejectAlias(child);scanner.initializeFromBip32Child(true,true,child,offset);}
        catch(RuntimeException failure){failClosed();throw failure;}
    }
    public short copyPublic(byte[] output,short offset){
        try{requireScanPhase();rejectAlias(output);return scanner.copyAccountPublic(true,output,offset);}
        catch(RuntimeException failure){failClosed();throw failure;}
    }
    private void requireFrame(byte[] frame){
        if(frame==sharedRecord||nativeAlias(frame))reject();
    }
    public short beginScan(byte[] output,short offset){
        try{requireScanPhase();rejectAlias(output);return scanner.beginScan(output,offset);}
        catch(RuntimeException failure){failClosed();throw failure;}
    }
    public void bindTransaction(byte[] frame,short offset,short length){
        try{requireScanPhase();requireFrame(frame);scanner.bindTransaction(frame,offset,length);}
        catch(RuntimeException failure){failClosed();throw failure;}
    }
    public short scanOutput(byte[] frame,short offset,short length,byte[] output,short outputOffset){
        try{requireScanPhase();requireFrame(frame);rejectAlias(output);return scanner.scanOutput(frame,offset,length,output,outputOffset);}
        catch(RuntimeException failure){failClosed();throw failure;}
    }
    public void endScan(byte[] frame,short offset,short length){
        try{requireScanPhase();requireFrame(frame);scanner.endScan(frame,offset,length);}
        catch(RuntimeException failure){failClosed();throw failure;}
    }
    public void prepareLegacy(byte[] frame,short offset,short length){
        try{requireScanPhase();requireFrame(frame);scanner.prepareLegacy(frame,offset,length);}
        catch(RuntimeException failure){failClosed();throw failure;}
    }
    public boolean isActive(){return scanner.isActive();}
    public boolean isTerminal(){return scanner.isTerminal();}
    public boolean isSigning(){return scanner.isSigningPhase()&&!scanner.isTerminal();}
    public boolean acceptsFreshPin(){return isSigning()&&review!=null&&review.acceptsFreshPin();}
    public boolean permitsWithoutPin(byte operation){
        if(!isSigning()||review==null)return false;
        return operation==2||review.permitsWithoutPin(operation)
            ||((operation==(byte)0x22||operation==(byte)0x23)&&signer.resultReady());
    }
    private static boolean range(byte[] value,short offset,short count){
        return value!=null&&offset>=0&&count>=0&&value.length>=count&&offset<=(short)(value.length-count);
    }
    private static short word(byte[] value,short offset){return(short)(((value[offset]&255)<<8)|(value[(short)(offset+1)]&255));}
    private static void copy(byte[] source,short from,byte[] target,short at,short length){
        // Bounded memmove: result chunks may be staged in the shared record at
        // a nonzero output offset. Indices and direction are public metadata.
        if(source==target&&at>from){for(short i=length;i>0;i--)target[(short)(at+i-1)]=source[(short)(from+i-1)];}
        else for(short i=0;i<length;i++)target[(short)(at+i)]=source[(short)(from+i)];
    }
    private boolean ownedTransport(byte[] value){
        return points.ownsTransportBuffer(value)||value==workspace.scanState||value==workspace.scanSession
            ||(signer!=null&&signer.ownsBuffer(value))||(review!=null&&review.ownsBuffer(value));
    }
    private short replyLength(byte op){
        switch(op){
        case 0x10:return 16;case 0x11:return 0;case 0x12:return 104;
        case 0x13:return 32;case 0x14:return 0;case 0x15:return 128;case 0x16:return 18;
        case 0x17:return 32;case 0x18:return 72;case 0x19:case 0x1a:return 0;
        case 0x1b:return 16;case 0x1c:return 0;case 0x1d:return 72;
        case 0x1e:case 0x1f:return 0;case 0x20:return 1;case 0x21:return 0;
        case 0x22:return 128;case 0x23:case 0x27:return 96;
        case 0x25:case 0x26:return 0;case 0x28:return 32;case 0x29:return 64;
        default:reject();return 0;
        }
    }
    private void bodyLength(byte op,short length){
        short expected=18;
        switch(op){
        case 0x10:expected=0;break;case 0x11:expected=117;break;
        case 0x12:if(length!=26&&length!=82)reject();return;
        case 0x14:expected=91;break;
        case 0x15:case 0x16:case 0x17:case 0x19:case 0x22:case 0x25:expected=19;break;
        case 0x1a:case 0x26:case 0x28:expected=83;break;case 0x1b:expected=146;break;
        case 0x1c:if(length<43||length>138)reject();return;
        case 0x1e:expected=66;break;
        }
        if(length!=expected)reject();
    }
    private void transportHeader(byte[] frame,short offset){
        short difference=0;for(short i=0;i<16;i++)difference|=(short)(frame[(short)(offset+i)]^workspace.scanSession[i]);
        short sequence=word(frame,(short)(offset+16)),expected=word(workspace.scanState,(short)1);
        if(difference!=0||sequence<0||sequence>32766||sequence!=expected)reject();
        expected++;workspace.scanState[1]=(byte)(expected>>8);workspace.scanState[2]=(byte)expected;
    }
    /** Authenticated dispatcher only: no host-selected private input, path or
     * arithmetic primitive. Every failure revokes the whole shared account.
     * The dispatcher binds seeded/policy/no2FA and the SAME secure channel for
     * this complete lifecycle, and wipes request/response storage after use. */
    public short signerCommand(byte operation,byte[] frame,short offset,short length,byte[] output,short outputOffset){
        try{
            if(signer==null||review==null||scanner.isTerminal())reject();
            short answer=replyLength(operation);bodyLength(operation,length);
            if(!range(frame,offset,length)||JCSystem.isTransient(frame)!=JCSystem.CLEAR_ON_DESELECT
                ||frame==sharedRecord||ownedTransport(frame)||frame==output
                ||!range(output,outputOffset,answer)||JCSystem.isTransient(output)!=JCSystem.CLEAR_ON_DESELECT
                ||(output!=sharedRecord&&ownedTransport(output)))reject();
            if(operation==(byte)0x10){
                beginTransaction();random.generateData(workspace.scanSession,(short)0,(short)16);
                short bits=0;for(short i=0;i<16;i++)bits|=(short)(workspace.scanSession[i]&255);
                if(bits==0)reject();copy(workspace.scanSession,(short)0,output,outputOffset,(short)16);return 16;
            }
            if(!isSigning()||(!scanner.ownerPinValidated()&&!permitsWithoutPin(operation)))reject();
            if(signer.inputPending()&&operation!=(byte)0x12)reject();
            transportHeader(frame,offset);short body=(short)(offset+18);
            switch(operation){
            case 0x11:signer.prepareOwnedInputFrame(frame,body);break;
            case 0x12:
                signer.finishOwnedInputFrame(frame,body,(short)(length-18));signer.copyInputSummary(sharedRecord);
                copy(sharedRecord,(short)0,output,outputOffset,(short)104);break;
            case 0x13:signer.beginOutputs();signer.copyTxPublicKeyFrame(output,outputOffset);break;
            case 0x14:signer.createOutputFrame(frame,body);break;
            case 0x15:case 0x16:
                if(!signer.readyForMetadata())reject();
                signer.copyOutputRecord((short)(frame[body]&255),sharedRecord);
                copy(sharedRecord,operation==(byte)0x15?(short)0:(short)128,output,outputOffset,answer);break;
            case 0x17:signer.copyProofMaskFrame((short)(frame[body]&255),output,outputOffset);break;
            case 0x18:signer.copyConstructionSummary(output,outputOffset);break;
            case 0x19:signer.beginRing((short)(frame[body]&255));break;
            case 0x1a:signer.loadRingMemberFrame(frame,body);break;
            case 0x1b:review.beginFrame(true,frame,body);review.copySessionTagFrame(output,outputOffset);break;
            case 0x1c:review.chunkFrame(true,frame,body,(short)(length-18));break;
            case 0x1d:review.copyReviewToSharedRecord();copy(sharedRecord,(short)0,output,outputOffset,(short)72);break;
            case 0x1e:review.approveFrame(true,frame,body);break;
            case 0x1f:review.startSigning(true);break;
            case 0x20:output[outputOffset]=(byte)(review.signStep(true)?1:0);break;
            case 0x21:review.prepareSigningResult(true);break;
            case 0x22:
                short index=(short)(frame[body]&255);if(index>3)reject();
                signer.copyCompletedSignatureChunk(index,(short)(index*128),output,outputOffset,(short)128);break;
            case 0x23:signer.copyCompletedSignatureChunk((short)4,(short)512,output,outputOffset,(short)96);break;
            case 0x25:signer.beginAssistedRing((short)(frame[body]&255));break;
            case 0x26:signer.loadAssistedRingMemberFrame(frame,body);break;
            case 0x27:review.startAssisted(true,output,outputOffset);break;
            case 0x28:review.assistedRound(true,frame,body,output,outputOffset);break;
            case 0x29:review.finishAssisted(true,output,outputOffset);break;
            default:reject();
            }
            return answer;
        }catch(RuntimeException failure){
            // Erase any partially staged response before native cleanup can
            // fail. No error returns a proof mask or partial signature chunk.
            if(output!=null&&JCSystem.isTransient(output)==JCSystem.CLEAR_ON_DESELECT)MoneroField25519.zero(output);
            failClosed();diagnosticFailure(failure);throw failure;
        }
    }
    public void close(){
        // Revoke account/authority before native cleanup. The scanner latches
        // terminal failures; the borrowed workspace is erased even if it throws.
        boolean cleaned=false;scanner.erasePrivateState();
        try{
            try{if(review!=null)review.abort();}
            finally{
                try{if(signer!=null)signer.clearAccount();}
                finally{scanner.close();}
            }
            cleaned=true;
        }
        finally{
            if(!cleaned)scanner.markTerminal();
            MoneroField25519.zero(sharedRecord);
            MoneroField25519.zero(nativeInput);MoneroField25519.zero(nativeOutput);
        }
    }
}
