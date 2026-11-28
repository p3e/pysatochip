/* Production port of the reviewed Vault research source.
 * SPDX-License-Identifier: MIT
 * Provenance and resource ownership: monero/PORT.md.
 * Same applet context only; no standalone applet or hardware installer.
 */
/* Isolated research draft. No applet, card access or production integration.
 * Barrett reduction modulo Ed25519 order, radix256, k=32.
 * Fixed schedules remove source-level scalar-dependent branches/indexes.
 * This is NOT proof of VM timing, native leakage, power or fault resistance.
 */
package org.satochip.applet;
import javacard.framework.JCSystem;
import javacard.security.CryptoException;
public final class MoneroScalar25519 {
    private static final byte[] ORDER={(byte)0xed,(byte)0xd3,(byte)0xf5,(byte)0x5c,(byte)0x1a,(byte)0x63,(byte)0x12,(byte)0x58,(byte)0xd6,(byte)0x9c,(byte)0xf7,(byte)0xa2,(byte)0xde,(byte)0xf9,(byte)0xde,(byte)0x14,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x00,(byte)0x10};
    private static final byte[] MU={(byte)0x1b,(byte)0x13,(byte)0x2c,(byte)0x0a,(byte)0xa3,(byte)0xe5,(byte)0x9c,(byte)0xed,(byte)0xa7,(byte)0x29,(byte)0x63,(byte)0x08,(byte)0x5d,(byte)0x21,(byte)0x06,(byte)0x21,(byte)0xeb,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0x0f};
    private final byte[] q=ram((short)33), product;
    private final byte[] remainder=ram((short)33), minus=ram((short)33), wide;
    public MoneroScalar25519(){this(ram((short)66),ram((short)64));}
    /** Same-applet, non-overlapping lease of otherwise idle native point I/O.
     * Both arrays are erased completely on every return, including errors. */
    MoneroScalar25519(byte[] product,byte[] wide){
        requireRange(product,(short)0,(short)66);requireRange(wide,(short)0,(short)64);
        if(product==wide||JCSystem.isTransient(product)!=JCSystem.CLEAR_ON_DESELECT
            ||JCSystem.isTransient(wide)!=JCSystem.CLEAR_ON_DESELECT)
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        this.product=product;this.wide=wide;
    }
    private static byte[] ram(short length) { return JCSystem.makeTransientByteArray(length,JCSystem.CLEAR_ON_DESELECT); }
    private static void zero(byte[] value) { MoneroField25519.zero(value); }
    private static void requireRange(byte[] value,short offset,short length) {
        if(value==null || offset<0 || length<0 || (short)value.length<length || offset>(short)((short)value.length-length))
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
    }
    public void clear() { zero(q);zero(product);zero(remainder);zero(minus);zero(wide); }
    private void requireExternal(byte[] value){
        if(value==q||value==product||value==remainder||value==minus||value==wide)
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
    }

    // Rowwise little-endian multiplication, optionally truncated to a PUBLIC
    // result length. out must not alias x or y. All bounds/indexes are public.
    private static void multiply(byte[] out,short resultLength,byte[] x,short xOffset,short xLength,
                                 byte[] y,short yOffset,short yLength) {
        zero(out);
        for(short i=0;i<xLength;i+=2){
            int carry=0,a=x[(short)(xOffset+i)]&255;
            if((short)(i+1)<xLength)a|=(x[(short)(xOffset+i+1)]&255)<<8;
            short j;
            for(j=0;j<yLength && (short)(i+j)<resultLength;j+=2){
                short offset=(short)(i+j);
                int b=y[(short)(yOffset+j)]&255,value=out[offset]&255;
                if((short)(j+1)<yLength)b|=(y[(short)(yOffset+j+1)]&255)<<8;
                if((short)(offset+1)<resultLength)value|=(out[(short)(offset+1)]&255)<<8;
                int product=a*b,low=(product&65535)+value+carry;
                out[offset]=(byte)low;
                if((short)(offset+1)<resultLength)out[(short)(offset+1)]=(byte)(low>>>8);
                carry=(product>>>16)+(low>>>16);
            }
            if((short)(i+j)<resultLength){
                out[(short)(i+j)]=(byte)carry;
                if((short)(i+j+1)<resultLength)out[(short)(i+j+1)]=(byte)(carry>>>8);
            }
        }
    }
    private void subtractOrder() {
        short borrow=0;
        for(short i=0;i<33;i++) {
            short modulus=i<32?(short)(ORDER[i]&255):0;
            short difference=(short)((remainder[i]&255)-modulus-borrow);
            minus[i]=(byte)difference;borrow=(short)((difference>>15)&1);
        }
        short mask=(short)-borrow;
        for(short i=0;i<33;i++)remainder[i]=(byte)(minus[i]^(mask&(minus[i]^remainder[i])));
    }
    private void reduceInternal(byte[] out,short outOffset,byte[] input,short inputOffset,short length) {
        if(length==32){
            // l=2^252+c, 0<c<2^125. For x=q*2^252+t, q is the
            // top nibble and 0<=t<2^252. Thus -l<x-q*l<l, and a
            // single masked addition of l gives the canonical residue.
            // Only PUBLIC length selects this path. q changes no address,
            // branch, loop count or native operation. No extra scratch.
            short quotient=(short)((input[(short)(inputOffset+31)]&255)>>>4);
            short carry=0,borrow=0;
            for(short i=0;i<32;i++){
                short value=(short)(quotient*(ORDER[i]&255)+carry);
                carry=(short)(value>>>8);
                short difference=(short)((input[(short)(inputOffset+i)]&255)-(value&255)-borrow);
                remainder[i]=(byte)difference;borrow=(short)((difference>>15)&1);
            }
            short mask=(short)-borrow;carry=0;
            for(short i=0;i<32;i++){
                short value=(short)((remainder[i]&255)+((ORDER[i]&255)&mask)+carry);
                out[(short)(outOffset+i)]=(byte)value;carry=(short)(value>>>8);
            }
            return;
        }
        // q1=floor(x/b^(k-1)), mu=floor(b^(2k)/l), q3=floor(q1*mu/b^(k+1)).
        for(short i=0;i<33;i++) {
            short index=(short)(31+i);
            q[i]=index<length?input[(short)(inputOffset+index)]:0;
        }
        multiply(product,(short)66,q,(short)0,(short)33,MU,(short)0,(short)33);
        for(short i=0;i<33;i++)q[i]=product[(short)(33+i)];
        multiply(product,(short)33,q,(short)0,(short)33,ORDER,(short)0,(short)32);
        // r=(x mod b^(k+1) - (q3*l mod b^(k+1))) mod b^(k+1).
        short borrow=0;
        for(short i=0;i<33;i++) {
            short value=i<length?(short)(input[(short)(inputOffset+i)]&255):0;
            short difference=(short)(value-(product[i]&255)-borrow);
            remainder[i]=(byte)difference;borrow=(short)((difference>>15)&1);
        }
        // Barrett bound: q-2 <= q3 <= q, hence 0<=r<3*l<b^(k+1).
        // Exactly two masked corrections canonicalize every valid64-byte x.
        subtractOrder();subtractOrder();
        for(short i=0;i<32;i++)out[(short)(outOffset+i)]=remainder[i];
    }
    public void reduce(byte[] out,short outOffset,byte[] input,short inputOffset,short length) {
        try {
            if(length!=32 && length!=64)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            requireRange(out,outOffset,(short)32);requireRange(input,inputOffset,length);
            requireExternal(out);requireExternal(input);
            if(out==input)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            reduceInternal(out,outOffset,input,inputOffset,length);
        } finally { clear(); }
    }
    // Accepts any three unsigned256-bit operands, canonical or not.
    // (2^256-1)^2+(2^256-1) = 2^512-2^256, so64 bytes always suffice.
    public void mulAdd(byte[] out,short outOffset,byte[] x,short xOffset,byte[] y,short yOffset,byte[] z,short zOffset) {
        try {
            requireRange(out,outOffset,(short)32);requireRange(x,xOffset,(short)32);
            requireRange(y,yOffset,(short)32);requireRange(z,zOffset,(short)32);
            requireExternal(out);requireExternal(x);requireExternal(y);requireExternal(z);
            if(out==x || out==y || out==z)CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            multiply(wide,(short)64,x,xOffset,(short)32,y,yOffset,(short)32);
            short carry=0;
            for(short i=0;i<64;i++) {
                short addend=i<32?(short)(z[(short)(zOffset+i)]&255):0;
                short value=(short)((wide[i]&255)+addend+carry);
                wide[i]=(byte)value;carry=(short)(value>>8);
            }
            reduceInternal(out,outOffset,wide,(short)0,(short)64);
        } finally { clear(); }
    }
}
