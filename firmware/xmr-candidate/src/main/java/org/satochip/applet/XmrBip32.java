/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Fixed-path same-applet derivation adapted from Satochip's Monero bridge.
 * No host-selected path, private-key export, allocation or cross-context lease.
 */
package org.satochip.applet;

import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.ECPrivateKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;

final class XmrBip32 {
    private static final short BAD=(short)0x6a80;
    private static final short DERIVATION_FAILED=(short)0x9c0e;
    static final short CHILD_OFFSET=33, CHILD_LENGTH=32;
    private static final short CHAIN=0, SEPARATOR=32, INDEX=65;
    // Before HMAC, [65,130) stages the public point and [98,102) its index.
    // HmacSha512 absorbs that complete message into disjoint tmp before
    // writing [97,161). Only then may addModCT reuse [65,97). Parent key and
    // chain remain disjoint throughout. No secret changes storage class.
    private static final short NEXT_KEY=97, NEXT_CHAIN=129, PUBLIC=65, PUBLIC_Y=98, END=161;
    private static final byte[] PATH={
        (byte)0x80,0,0,44, (byte)0x80,0,0,(byte)0x80,
        (byte)0x80,0,0,0, 0,0,0,0, 0,0,0,0
    };
    private XmrBip32(){}
    private static void require(boolean condition,short status){if(!condition)ISOException.throwIt(status);}
    private static boolean scratch(byte[] value,short minimum){
        return value!=null&&value.length>=minimum&&JCSystem.isTransient(value)==JCSystem.CLEAR_ON_DESELECT;
    }
    private static void wipe(byte[] value){
        if(value!=null&&JCSystem.isTransient(value)==JCSystem.CLEAR_ON_DESELECT)
            Util.arrayFillNonAtomic(value,(short)0,(short)value.length,(byte)0);
    }
    /** The authenticated owner enforces its own setup, root, PIN and channel
     * state before entry. It has initialized HmacSha512 with exactly tmp, and
     * owns every injected object in this distinct applet context. No engine or
     * scratch may be shared through a Shareable interface or concurrent call.
     *
     * Success leaves only the fixed-path child at recv[33..65); the owner must
     * pass that slice directly to MoneroEngine and erase recv in its finally.
     * Every other Java scratch byte and native private S is cleared BEFORE the
     * return. Any derivation or native-cleanup failure erases the child too and
     * must terminate the owner's authenticated session. The fixed path is never
     * incremented after the rare invalid-child condition described by BIP32.
     */
    static short derive(AESKey masterKey,AESKey masterChain,ECPrivateKey scratchKey,
                        KeyAgreement xy,byte[] recv,byte[] tmp){
        boolean borrowed=false,success=false;
        try{
            require(scratch(recv,END)&&scratch(tmp,(short)192)&&recv!=tmp,BAD);
            require(masterKey!=null&&masterChain!=null&&masterKey!=masterChain
                &&masterKey.getSize()==256&&masterChain.getSize()==256
                &&masterKey.isInitialized()&&masterChain.isInitialized(),BAD);
            require(scratchKey!=null&&scratchKey.getType()==KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT
                &&scratchKey.getSize()==256&&xy!=null&&xy.getAlgorithm()==6,BAD);
            borrowed=true;wipe(recv);wipe(tmp);scratchKey.clearKey();
            require(masterChain.getKey(recv,CHAIN)==32&&masterKey.getKey(recv,CHILD_OFFSET)==32,BAD);
            require(Biginteger.lessThanCT(recv,CHILD_OFFSET,Secp256k1.SECP256K1,
                Secp256k1.OFFSET_SECP256K1_R,CHILD_LENGTH)
                &&!Biginteger.isZeroCT(recv,CHILD_OFFSET,CHILD_LENGTH),DERIVATION_FAILED);
            for(short path=0;path<20;path+=4){
                short message;
                if(path<12){
                    recv[SEPARATOR]=0;message=SEPARATOR;
                    Util.arrayCopyNonAtomic(PATH,path,recv,INDEX,(short)4);
                }else{
                    // Never assume the ephemeral key retained secp parameters.
                    Secp256k1.setCommonCurveParameters(scratchKey);
                    scratchKey.setS(recv,CHILD_OFFSET,CHILD_LENGTH);xy.init(scratchKey);
                    short size=xy.generateSecret(Secp256k1.SECP256K1,Secp256k1.OFFSET_SECP256K1_G,
                        (short)65,recv,PUBLIC);
                    require(size==65&&recv[PUBLIC]==4,DERIVATION_FAILED);
                    recv[PUBLIC]=(byte)(2|(recv[(short)(PUBLIC_Y+31)]&1));message=PUBLIC;
                    Util.arrayCopyNonAtomic(PATH,path,recv,PUBLIC_Y,(short)4);
                }
                require(HmacSha512.computeHmacSha512(recv,CHAIN,CHILD_LENGTH,recv,message,
                    (short)37,recv,NEXT_KEY)==64,DERIVATION_FAILED);
                require(Biginteger.lessThanCT(recv,NEXT_KEY,Secp256k1.SECP256K1,
                    Secp256k1.OFFSET_SECP256K1_R,CHILD_LENGTH),DERIVATION_FAILED);
                Biginteger.addModCT(recv,NEXT_KEY,recv,CHILD_OFFSET,Secp256k1.SECP256K1,
                    Secp256k1.OFFSET_SECP256K1_R,CHILD_LENGTH,recv,INDEX);
                require(!Biginteger.isZeroCT(recv,NEXT_KEY,CHILD_LENGTH),DERIVATION_FAILED);
                Util.arrayCopyNonAtomic(recv,NEXT_CHAIN,recv,CHAIN,CHILD_LENGTH);
                Util.arrayCopyNonAtomic(recv,NEXT_KEY,recv,CHILD_OFFSET,CHILD_LENGTH);
            }
            success=true;return CHILD_OFFSET;
        }finally{
            // Erase all Java data before attempting fallible native cleanup.
            wipe(tmp);
            if(success){
                Util.arrayFillNonAtomic(recv,(short)0,CHILD_OFFSET,(byte)0);
                Util.arrayFillNonAtomic(recv,(short)(CHILD_OFFSET+CHILD_LENGTH),
                    (short)(recv.length-CHILD_OFFSET-CHILD_LENGTH),(byte)0);
            }else wipe(recv);
            boolean cleaned=false;
            try{
                if(borrowed){
                    try{HmacSha512.clear();}
                    catch(RuntimeException failure){wipe(recv);throw failure;}
                    finally{scratchKey.clearKey();}
                }
                cleaned=true;
            }finally{if(!success||!cleaned)wipe(recv);}
        }
    }
}
