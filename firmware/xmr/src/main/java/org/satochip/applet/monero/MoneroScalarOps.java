/* Production port of the reviewed Vault research source.
 * SPDX-License-Identifier: MIT
 * Provenance and resource ownership: monero/PORT.md.
 * Same applet context only; no standalone applet or hardware installer.
 */
/* SPDX-License-Identifier: MIT
 * Isolated candidate adapter; does not replace the frozen Monero signer.
 * Uses the independently reviewed fixed-schedule MoneroScalar25519 Barrett core.
 * Canonical-input, alias and cleanup contracts match vault.monero.MoneroScalarOps.
 */
package org.satochip.applet;
import javacard.framework.JCSystem;
import javacard.framework.ISOException;
public final class MoneroScalarOps {
    private static final byte[] ORDER = {
        (byte)0xed,(byte)0xd3,(byte)0xf5,(byte)0x5c,(byte)0x1a,(byte)0x63,(byte)0x12,(byte)0x58,
        (byte)0xd6,(byte)0x9c,(byte)0xf7,(byte)0xa2,(byte)0xde,(byte)0xf9,(byte)0xde,(byte)0x14,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,(byte)0x10
    };
    private final MoneroScalar25519 core;
    private final byte[] result,temporary;
    public MoneroScalarOps(){core=new MoneroScalar25519();result=ram();temporary=ram();}
    /** Borrow dead point temporaries and native I/O. No scalar operation calls
     * the point engine; the same-applet owner serializes their complete calls.
     * Neither borrowed buffer may be passed as a caller operand or result. */
    MoneroScalarOps(byte[] product,byte[] wide,byte[] result,byte[] temporary){
        require32(result);require32(temporary);
        if(result==temporary||result==product||result==wide||temporary==product||temporary==wide
            ||JCSystem.isTransient(result)!=JCSystem.CLEAR_ON_DESELECT
            ||JCSystem.isTransient(temporary)!=JCSystem.CLEAR_ON_DESELECT)
            ISOException.throwIt((short)0x6a80);
        core=new MoneroScalar25519(product,wide);this.result=result;this.temporary=temporary;
    }
    private static byte[] ram(){return JCSystem.makeTransientByteArray((short)32,JCSystem.CLEAR_ON_DESELECT);}
    private static void require32(byte[] a){if(a==null||a.length!=32)ISOException.throwIt((short)0x6a80);}
    private static void wipe(byte[] a){MoneroField25519.zeroRange(a,(short)0,(short)32);}
    private static void copy(byte[] out,byte[] in){MoneroField25519.copy(out,in);}
    public static boolean canonical(byte[] a){
        if(a==null||a.length!=32)return false;
        short borrow=0;for(short i=0;i<32;i++)borrow=(short)(((short)((a[i]&255)-(ORDER[i]&255)-borrow)>>15)&1);
        return borrow==1;
    }
    public static boolean zero(byte[] a){require32(a);short bits=0;for(short i=0;i<32;i++)bits|=(short)(a[i]&255);return bits==0;}
    private void requireExternal(byte[] a){if(a==result||a==temporary)ISOException.throwIt((short)0x6a80);}
    private void requireResult(byte[] a){require32(a);requireExternal(a);}
    private void requireScalar(byte[] a){requireExternal(a);if(!canonical(a))ISOException.throwIt((short)0x6a80);}
    public void reduce(byte[] out,byte[] in){
        reduce(out,in,(short)0,in==null?(short)0:(short)in.length);
    }
    /** Exclusive transient-record slice; staging still permits out==input.
     * Core range/alias checks run before any arithmetic or caller output. */
    void reduce(byte[] out,byte[] in,short offset,short length){
        try{
            requireResult(out);requireExternal(in);if(in==null||(length!=32&&length!=64))ISOException.throwIt((short)0x6a80);
            // Private staging preserves the existing out==input contract while
            // the reviewed core deliberately rejects caller-array aliasing.
            core.reduce(result,(short)0,in,offset,length);copy(out,result);
        }finally{clear();}
    }
    public void add(byte[] out,byte[] a,byte[] b){
        try{
            requireResult(out);requireScalar(a);requireScalar(b);short carry=0,borrow=0;
            for(short i=0;i<32;i++){
                short value=(short)((a[i]&255)+(b[i]&255)+carry);result[i]=(byte)value;carry=(short)(value>>>8);
            }
            // a+b < 2*l < 2^254, hence one masked subtraction suffices.
            for(short i=0;i<32;i++){
                short value=(short)((result[i]&255)-(ORDER[i]&255)-borrow);temporary[i]=(byte)value;borrow=(short)((value>>15)&1);
            }
            short mask=(short)-borrow;
            for(short i=0;i<32;i++)result[i]=(byte)(temporary[i]^(mask&(temporary[i]^result[i])));
            copy(out,result);
        }finally{clear();}
    }
    public void subtract(byte[] out,byte[] a,byte[] b){
        try{
            requireResult(out);requireScalar(a);requireScalar(b);short borrow=0;
            for(short i=0;i<32;i++){
                short value=(short)((a[i]&255)-(b[i]&255)-borrow);result[i]=(byte)value;borrow=(short)((value>>15)&1);
            }
            short mask=(short)-borrow,carry=0;
            for(short i=0;i<32;i++){
                short value=(short)((result[i]&255)+((ORDER[i]&255)&mask)+carry);result[i]=(byte)value;carry=(short)(value>>>8);
            }
            copy(out,result);
        }finally{clear();}
    }
    public void multiply(byte[] out,byte[] a,byte[] b){
        try{
            requireResult(out);requireScalar(a);requireScalar(b);wipe(temporary);
            core.mulAdd(result,(short)0,a,(short)0,b,(short)0,temporary,(short)0);copy(out,result);
        }finally{clear();}
    }
    public void clear(){wipe(result);wipe(temporary);core.clear();}
}
