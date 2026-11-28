/* SPDX-License-Identifier: MIT
 * One transient arena for mutually exclusive Monero scan/sign phases.
 * Byte-array references are package-private trusted owner access, never APDUs.
 */
package org.satochip.applet;
import javacard.framework.JCSystem;
import javacard.framework.ISOException;
import javacard.framework.SystemException;
final class MoneroWorkspace {
    final boolean signing;
    final byte[] scanState,scanSession;
    final byte[] spend,view,publicA,publicB;
    // Scan cache aliases the signer's as-yet unused owned-input public fields.
    final byte[] inputP,inputC,inputAmount;
    final byte[] w0,w1,p0,p1,p2,digest;
    final byte[] indexEncoding;
    final byte[] signState,inputX,inputMask,image,txR,txPublic,maskSum,pseudo,nativeD;
    final byte[] outputMask0,outputMask1,message,review,rawD,realH,w2,w3,w4,p3,p4;
    MoneroWorkspace(boolean signing){this(signing,false);}
    /** Qualification installs identify a failed allocation without retaining
     * diagnostic state or changing resource order/size. Ordinary builds keep
     * the original exception. Only a fixed public slot/reason may escape. */
    MoneroWorkspace(boolean signing,boolean installDiagnostics){
        this.signing=signing;
        short slot=0;
        try{
        slot=1;scanState=ram((short)3);slot=2;scanSession=ram((short)16);
        slot=3;spend=word();slot=4;view=word();slot=5;publicA=word();slot=6;publicB=word();
        slot=7;inputP=word();slot=8;inputC=word();slot=9;inputAmount=ram((short)8);
        slot=10;w0=word();slot=11;w1=word();slot=12;p0=word();slot=13;p1=word();slot=14;p2=word();slot=15;digest=word();
        slot=16;indexEncoding=ram((short)3);
        if(signing){
            slot=17;signState=ram((short)10);slot=18;inputX=word();slot=19;inputMask=word();slot=20;image=word();
            slot=21;txR=word();slot=22;txPublic=word();slot=23;maskSum=word();slot=24;pseudo=word();slot=25;nativeD=ram((short)65);
            slot=26;outputMask0=word();slot=27;outputMask1=word();slot=28;message=word();slot=29;review=word();slot=30;rawD=word();
            // H(inputP) is reconstructed at signing start; never retained
            // between operations. p2 is idle during each use of that point.
            realH=p2;
            // p2 holds construction/scan points or a review hash; w2 is used
            // only after that review is sealed, for signing scalars.
            // w4 stages a public ring commitment while p4 is otherwise dead;
            // p4 holds an output address or signing point in separate phases.
            // Ring-key staging and the saved signing challenge (w3) never
            // overlap construction/initial-nonce point work (p0).
            w2=p2;w3=p0;slot=31;p3=word();slot=32;p4=word();w4=p4;
        }else{
            signState=null;inputX=null;inputMask=null;image=null;txR=null;txPublic=null;maskSum=null;pseudo=null;nativeD=null;
            outputMask0=null;outputMask1=null;message=null;review=null;rawD=null;realH=null;w2=null;w3=null;w4=null;p3=null;p4=null;
        }
        }catch(SystemException failure){
            if(installDiagnostics){
                short reason=failure.getReason();if(reason<1||reason>3)reason=0;
                ISOException.throwIt((short)(0x6700|(slot<<2)|reason));
            }
            throw failure;
        }
    }
    private static byte[] ram(short n){return JCSystem.makeTransientByteArray(n,JCSystem.CLEAR_ON_DESELECT);}
    private static byte[] word(){return ram((short)32);}
}
