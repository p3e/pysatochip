/* Production port of the reviewed Vault research source.
 * SPDX-License-Identifier: MIT
 * Provenance and resource ownership: monero/PORT.md.
 * Same applet context only; no standalone applet or hardware installer.
 */
/* SPDX-License-Identifier: MIT
 * Isolated OPTIONAL-INT field arithmetic prototype. Not integrated or enabled.
 * Derived from the independently reviewed Vault radix256 no-int research core.
 * Fixed radix65536 loops use Java-defined uint32 wrap plus logical shifts.
 * Source schedule alone does not prove native/VM operand-independent timing.
 */
package org.satochip.applet;
import javacard.framework.JCSystem;
final class MoneroField25519 {
    static final byte[] P={(byte)237,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,
        (byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,
        (byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,
        (byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,(byte)255,127};
    private final short[] product=JCSystem.makeTransientShortArray((short)32,JCSystem.CLEAR_ON_DESELECT);
    private final short[] words=JCSystem.makeTransientShortArray((short)16,JCSystem.CLEAR_ON_DESELECT);
    /** Exclusive scratch between complete point/field calls. No field state
     * survives a point return; the hash retains only its own sponge state. */
    MoneroKeccak256 createHashLease(){return new MoneroKeccak256(product);}
    static byte[] ram(short n){return JCSystem.makeTransientByteArray(n,JCSystem.CLEAR_ON_DESELECT);}
    static void zeroRange(byte[] x,short offset,short length){
        if(offset<0 || length<0 || offset>(short)(x.length-length))javacard.security.CryptoException.throwIt(javacard.security.CryptoException.ILLEGAL_VALUE);
        try{
            if(javacard.framework.Util.arrayFillNonAtomic(x,offset,length,(byte)0)==(short)(offset+length))return;
        }catch(RuntimeException unavailable){ /* Complete erasure below, including partial native writes. */ }
        for(short i=0;i<length;i++)x[(short)(offset+i)]=0;
    }
    static void copyRange(byte[] from,short offset,byte[] to,short target,short count){
        if(from==to){for(short i=0;i<count;i++)to[(short)(target+i)]=from[(short)(offset+i)];}
        else if(javacard.framework.Util.arrayCopyNonAtomic(from,offset,to,target,count)!=(short)(target+count))
            javacard.security.CryptoException.throwIt(javacard.security.CryptoException.ILLEGAL_VALUE);
    }
    static void zero(byte[] x){zeroRange(x,(short)0,(short)x.length);}
    static void one(byte[] x){zero(x);x[0]=1;}
    static void copy(byte[] out,byte[] in){copyRange(in,(short)0,out,(short)0,(short)32);}
    static short nonzero(byte[] x){short bits=0;for(short i=0;i<32;i++)bits|=(short)(x[i]&255);return(short)(((short)(bits|(short)-bits)>>15)&1);}
    static short equal(byte[] x,byte[] y){short bits=0;for(short i=0;i<32;i++)bits|=(short)((x[i]^y[i])&255);return(short)(1^(((short)(bits|(short)-bits)>>15)&1));}
    static short canonical(byte[] x){short borrow=0;for(short i=0;i<32;i++)borrow=(short)(((short)((x[i]&255)-(P[i]&255)-borrow)>>15)&1);return borrow;}
    static void select(byte[] out,byte[] x,byte[] y,short bit){short mask=(short)-bit;for(short i=0;i<32;i++)out[i]=(byte)(x[i]^(mask&(x[i]^y[i])));}
    void normalize(byte[] x){
        // x=h*2^255+l; t=l+19*h+19 lies in [19,2^255+37].
        // Return low255(t) if its high bit is set, otherwise t-19.
        // Both passes have fixed bounds; only existing transient words are used.
        short i,offset,borrow;int value,carry=19+19*((x[31]&255)>>>7);
        x[31]&=127;
        for(i=0;i<16;i++){
            offset=(short)(i*2);
            value=((x[offset]&255)|((x[(short)(offset+1)]&255)<<8))+carry;
            words[i]=(short)value;carry=value>>>16;
        }
        borrow=(short)(19*(1-((words[15]&65535)>>>15)));words[15]&=32767;
        for(i=0;i<16;i++){
            value=(words[i]&65535)-borrow;borrow=(short)(value>>>31);
            offset=(short)(i*2);x[offset]=(byte)value;x[(short)(offset+1)]=(byte)(value>>>8);
        }
    }
    // x,y are canonical: x+y+19<2^256. Its bit255 selects subtraction
    // of p without any secret-dependent branch or intermediate byte writes.
    void add(byte[] out,byte[] x,byte[] y){
        short i,offset;int value,carry=19;
        for(i=0;i<16;i++){offset=(short)(2*i);value=(x[offset]&255)+((x[(short)(offset+1)]&255)<<8)+(y[offset]&255)+((y[(short)(offset+1)]&255)<<8)+carry;words[i]=(short)value;carry=value>>>16;}
        int borrow=19*(1-((words[15]&65535)>>>15));words[15]&=32767;
        for(i=0;i<16;i++){value=(words[i]&65535)-borrow;borrow=value>>>31;offset=(short)(2*i);out[offset]=(byte)value;out[(short)(offset+1)]=(byte)(value>>>8);}
    }
    // Negative x-y is stored mod2^256. Subtract19 then clear bit255 to
    // add p; nonnegative x-y is already below p and needs neither change.
    void sub(byte[] out,byte[] x,byte[] y){
        short i,offset;int value,borrow=0;
        for(i=0;i<16;i++){offset=(short)(2*i);value=(x[offset]&255)+((x[(short)(offset+1)]&255)<<8)-(y[offset]&255)-((y[(short)(offset+1)]&255)<<8)-borrow;words[i]=(short)value;borrow=value>>>31;}
        borrow*=19;
        for(i=0;i<16;i++){value=(words[i]&65535)-borrow;borrow=value>>>31;offset=(short)(2*i);out[offset]=(byte)value;out[(short)(offset+1)]=(byte)(value>>>8);}
        out[31]&=127;
    }
    // Preconditions match the original internal field core: x,y,out are
    //32-byte arrays, x/y canonical. Output may alias either input. No other
    //caller can hold a reference to product or words. This is not an APDU API.
    private static int word(byte[] value,short index){
        short offset=(short)(index*2);
        return (value[offset]&255)|((value[(short)(offset+1)]&255)<<8);
    }
    private static void putWord(byte[] value,short index,int number){
        short offset=(short)(index*2);value[offset]=(byte)number;value[(short)(offset+1)]=(byte)(number>>>8);
    }
    private void zeroProduct(){product[0]=0;product[1]=0;product[2]=0;product[3]=0;product[4]=0;product[5]=0;product[6]=0;product[7]=0;product[8]=0;product[9]=0;product[10]=0;product[11]=0;product[12]=0;product[13]=0;product[14]=0;product[15]=0;product[16]=0;product[17]=0;product[18]=0;product[19]=0;product[20]=0;product[21]=0;product[22]=0;product[23]=0;product[24]=0;product[25]=0;product[26]=0;product[27]=0;product[28]=0;product[29]=0;product[30]=0;product[31]=0;}
    void mul(byte[] out,byte[] x,byte[] y){
        int value,carry=0;
        short x0=(short)(((((x[0]&255))|((x[1]&255)<<8))>>>0)&8191);
        short x1=(short)(((((x[1]&255))|((x[2]&255)<<8)|((x[3]&255)<<16))>>>5)&8191);
        short x2=(short)(((((x[3]&255))|((x[4]&255)<<8))>>>2)&8191);
        short x3=(short)(((((x[4]&255))|((x[5]&255)<<8)|((x[6]&255)<<16))>>>7)&8191);
        short x4=(short)(((((x[6]&255))|((x[7]&255)<<8)|((x[8]&255)<<16))>>>4)&8191);
        short x5=(short)(((((x[8]&255))|((x[9]&255)<<8))>>>1)&8191);
        short x6=(short)(((((x[9]&255))|((x[10]&255)<<8)|((x[11]&255)<<16))>>>6)&8191);
        short x7=(short)(((((x[11]&255))|((x[12]&255)<<8))>>>3)&8191);
        short x8=(short)(((((x[13]&255))|((x[14]&255)<<8))>>>0)&8191);
        short x9=(short)(((((x[14]&255))|((x[15]&255)<<8)|((x[16]&255)<<16))>>>5)&8191);
        short x10=(short)(((((x[16]&255))|((x[17]&255)<<8))>>>2)&8191);
        short x11=(short)(((((x[17]&255))|((x[18]&255)<<8)|((x[19]&255)<<16))>>>7)&8191);
        short x12=(short)(((((x[19]&255))|((x[20]&255)<<8)|((x[21]&255)<<16))>>>4)&8191);
        short x13=(short)(((((x[21]&255))|((x[22]&255)<<8))>>>1)&8191);
        short x14=(short)(((((x[22]&255))|((x[23]&255)<<8)|((x[24]&255)<<16))>>>6)&8191);
        short x15=(short)(((((x[24]&255))|((x[25]&255)<<8))>>>3)&8191);
        short x16=(short)(((((x[26]&255))|((x[27]&255)<<8))>>>0)&8191);
        short x17=(short)(((((x[27]&255))|((x[28]&255)<<8)|((x[29]&255)<<16))>>>5)&8191);
        short x18=(short)(((((x[29]&255))|((x[30]&255)<<8))>>>2)&8191);
        short x19=(short)(((((x[30]&255))|((x[31]&255)<<8))>>>7)&8191);
        if(x==y){
            value=carry+(int)x0*x0;product[0]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x1*2;product[1]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x2*2+(int)x1*x1;product[2]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x3*2+(int)x1*x2*2;product[3]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x4*2+(int)x1*x3*2+(int)x2*x2;product[4]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x5*2+(int)x1*x4*2+(int)x2*x3*2;product[5]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x6*2+(int)x1*x5*2+(int)x2*x4*2+(int)x3*x3;product[6]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x7*2+(int)x1*x6*2+(int)x2*x5*2+(int)x3*x4*2;product[7]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x8*2+(int)x1*x7*2+(int)x2*x6*2+(int)x3*x5*2+(int)x4*x4;product[8]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x9*2+(int)x1*x8*2+(int)x2*x7*2+(int)x3*x6*2+(int)x4*x5*2;product[9]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x10*2+(int)x1*x9*2+(int)x2*x8*2+(int)x3*x7*2+(int)x4*x6*2+(int)x5*x5;product[10]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x11*2+(int)x1*x10*2+(int)x2*x9*2+(int)x3*x8*2+(int)x4*x7*2+(int)x5*x6*2;product[11]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x12*2+(int)x1*x11*2+(int)x2*x10*2+(int)x3*x9*2+(int)x4*x8*2+(int)x5*x7*2+(int)x6*x6;product[12]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x13*2+(int)x1*x12*2+(int)x2*x11*2+(int)x3*x10*2+(int)x4*x9*2+(int)x5*x8*2+(int)x6*x7*2;product[13]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x14*2+(int)x1*x13*2+(int)x2*x12*2+(int)x3*x11*2+(int)x4*x10*2+(int)x5*x9*2+(int)x6*x8*2+(int)x7*x7;product[14]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x15*2+(int)x1*x14*2+(int)x2*x13*2+(int)x3*x12*2+(int)x4*x11*2+(int)x5*x10*2+(int)x6*x9*2+(int)x7*x8*2;product[15]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x16*2+(int)x1*x15*2+(int)x2*x14*2+(int)x3*x13*2+(int)x4*x12*2+(int)x5*x11*2+(int)x6*x10*2+(int)x7*x9*2+(int)x8*x8;product[16]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x17*2+(int)x1*x16*2+(int)x2*x15*2+(int)x3*x14*2+(int)x4*x13*2+(int)x5*x12*2+(int)x6*x11*2+(int)x7*x10*2+(int)x8*x9*2;product[17]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x18*2+(int)x1*x17*2+(int)x2*x16*2+(int)x3*x15*2+(int)x4*x14*2+(int)x5*x13*2+(int)x6*x12*2+(int)x7*x11*2+(int)x8*x10*2+(int)x9*x9;product[18]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*x19*2+(int)x1*x18*2+(int)x2*x17*2+(int)x3*x16*2+(int)x4*x15*2+(int)x5*x14*2+(int)x6*x13*2+(int)x7*x12*2+(int)x8*x11*2+(int)x9*x10*2;product[19]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x1*x19*2+(int)x2*x18*2+(int)x3*x17*2+(int)x4*x16*2+(int)x5*x15*2+(int)x6*x14*2+(int)x7*x13*2+(int)x8*x12*2+(int)x9*x11*2+(int)x10*x10;product[20]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x2*x19*2+(int)x3*x18*2+(int)x4*x17*2+(int)x5*x16*2+(int)x6*x15*2+(int)x7*x14*2+(int)x8*x13*2+(int)x9*x12*2+(int)x10*x11*2;product[21]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x3*x19*2+(int)x4*x18*2+(int)x5*x17*2+(int)x6*x16*2+(int)x7*x15*2+(int)x8*x14*2+(int)x9*x13*2+(int)x10*x12*2+(int)x11*x11;product[22]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x4*x19*2+(int)x5*x18*2+(int)x6*x17*2+(int)x7*x16*2+(int)x8*x15*2+(int)x9*x14*2+(int)x10*x13*2+(int)x11*x12*2;product[23]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x5*x19*2+(int)x6*x18*2+(int)x7*x17*2+(int)x8*x16*2+(int)x9*x15*2+(int)x10*x14*2+(int)x11*x13*2+(int)x12*x12;product[24]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x6*x19*2+(int)x7*x18*2+(int)x8*x17*2+(int)x9*x16*2+(int)x10*x15*2+(int)x11*x14*2+(int)x12*x13*2;product[25]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x7*x19*2+(int)x8*x18*2+(int)x9*x17*2+(int)x10*x16*2+(int)x11*x15*2+(int)x12*x14*2+(int)x13*x13;product[26]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x8*x19*2+(int)x9*x18*2+(int)x10*x17*2+(int)x11*x16*2+(int)x12*x15*2+(int)x13*x14*2;product[27]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x9*x19*2+(int)x10*x18*2+(int)x11*x17*2+(int)x12*x16*2+(int)x13*x15*2+(int)x14*x14;product[28]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x10*x19*2+(int)x11*x18*2+(int)x12*x17*2+(int)x13*x16*2+(int)x14*x15*2;product[29]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x11*x19*2+(int)x12*x18*2+(int)x13*x17*2+(int)x14*x16*2+(int)x15*x15;product[30]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x12*x19*2+(int)x13*x18*2+(int)x14*x17*2+(int)x15*x16*2;product[31]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x13*x19*2+(int)x14*x18*2+(int)x15*x17*2+(int)x16*x16;words[0]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x14*x19*2+(int)x15*x18*2+(int)x16*x17*2;words[1]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x15*x19*2+(int)x16*x18*2+(int)x17*x17;words[2]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x16*x19*2+(int)x17*x18*2;words[3]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x17*x19*2+(int)x18*x18;words[4]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x18*x19*2;words[5]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x19*x19;words[6]=(short)(value&8191);carry=value>>>13;
        }else{
            short y0=(short)(((((y[0]&255))|((y[1]&255)<<8))>>>0)&8191);
            short y1=(short)(((((y[1]&255))|((y[2]&255)<<8)|((y[3]&255)<<16))>>>5)&8191);
            short y2=(short)(((((y[3]&255))|((y[4]&255)<<8))>>>2)&8191);
            short y3=(short)(((((y[4]&255))|((y[5]&255)<<8)|((y[6]&255)<<16))>>>7)&8191);
            short y4=(short)(((((y[6]&255))|((y[7]&255)<<8)|((y[8]&255)<<16))>>>4)&8191);
            short y5=(short)(((((y[8]&255))|((y[9]&255)<<8))>>>1)&8191);
            short y6=(short)(((((y[9]&255))|((y[10]&255)<<8)|((y[11]&255)<<16))>>>6)&8191);
            short y7=(short)(((((y[11]&255))|((y[12]&255)<<8))>>>3)&8191);
            short y8=(short)(((((y[13]&255))|((y[14]&255)<<8))>>>0)&8191);
            short y9=(short)(((((y[14]&255))|((y[15]&255)<<8)|((y[16]&255)<<16))>>>5)&8191);
            short y10=(short)(((((y[16]&255))|((y[17]&255)<<8))>>>2)&8191);
            short y11=(short)(((((y[17]&255))|((y[18]&255)<<8)|((y[19]&255)<<16))>>>7)&8191);
            short y12=(short)(((((y[19]&255))|((y[20]&255)<<8)|((y[21]&255)<<16))>>>4)&8191);
            short y13=(short)(((((y[21]&255))|((y[22]&255)<<8))>>>1)&8191);
            short y14=(short)(((((y[22]&255))|((y[23]&255)<<8)|((y[24]&255)<<16))>>>6)&8191);
            short y15=(short)(((((y[24]&255))|((y[25]&255)<<8))>>>3)&8191);
            short y16=(short)(((((y[26]&255))|((y[27]&255)<<8))>>>0)&8191);
            short y17=(short)(((((y[27]&255))|((y[28]&255)<<8)|((y[29]&255)<<16))>>>5)&8191);
            short y18=(short)(((((y[29]&255))|((y[30]&255)<<8))>>>2)&8191);
            short y19=(short)(((((y[30]&255))|((y[31]&255)<<8))>>>7)&8191);
            value=carry+(int)x0*y0;product[0]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y1+(int)x1*y0;product[1]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y2+(int)x1*y1+(int)x2*y0;product[2]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y3+(int)x1*y2+(int)x2*y1+(int)x3*y0;product[3]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y4+(int)x1*y3+(int)x2*y2+(int)x3*y1+(int)x4*y0;product[4]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y5+(int)x1*y4+(int)x2*y3+(int)x3*y2+(int)x4*y1+(int)x5*y0;product[5]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y6+(int)x1*y5+(int)x2*y4+(int)x3*y3+(int)x4*y2+(int)x5*y1+(int)x6*y0;product[6]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y7+(int)x1*y6+(int)x2*y5+(int)x3*y4+(int)x4*y3+(int)x5*y2+(int)x6*y1+(int)x7*y0;product[7]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y8+(int)x1*y7+(int)x2*y6+(int)x3*y5+(int)x4*y4+(int)x5*y3+(int)x6*y2+(int)x7*y1+(int)x8*y0;product[8]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y9+(int)x1*y8+(int)x2*y7+(int)x3*y6+(int)x4*y5+(int)x5*y4+(int)x6*y3+(int)x7*y2+(int)x8*y1+(int)x9*y0;product[9]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y10+(int)x1*y9+(int)x2*y8+(int)x3*y7+(int)x4*y6+(int)x5*y5+(int)x6*y4+(int)x7*y3+(int)x8*y2+(int)x9*y1+(int)x10*y0;product[10]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y11+(int)x1*y10+(int)x2*y9+(int)x3*y8+(int)x4*y7+(int)x5*y6+(int)x6*y5+(int)x7*y4+(int)x8*y3+(int)x9*y2+(int)x10*y1+(int)x11*y0;product[11]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y12+(int)x1*y11+(int)x2*y10+(int)x3*y9+(int)x4*y8+(int)x5*y7+(int)x6*y6+(int)x7*y5+(int)x8*y4+(int)x9*y3+(int)x10*y2+(int)x11*y1+(int)x12*y0;product[12]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y13+(int)x1*y12+(int)x2*y11+(int)x3*y10+(int)x4*y9+(int)x5*y8+(int)x6*y7+(int)x7*y6+(int)x8*y5+(int)x9*y4+(int)x10*y3+(int)x11*y2+(int)x12*y1+(int)x13*y0;product[13]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y14+(int)x1*y13+(int)x2*y12+(int)x3*y11+(int)x4*y10+(int)x5*y9+(int)x6*y8+(int)x7*y7+(int)x8*y6+(int)x9*y5+(int)x10*y4+(int)x11*y3+(int)x12*y2+(int)x13*y1+(int)x14*y0;product[14]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y15+(int)x1*y14+(int)x2*y13+(int)x3*y12+(int)x4*y11+(int)x5*y10+(int)x6*y9+(int)x7*y8+(int)x8*y7+(int)x9*y6+(int)x10*y5+(int)x11*y4+(int)x12*y3+(int)x13*y2+(int)x14*y1+(int)x15*y0;product[15]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y16+(int)x1*y15+(int)x2*y14+(int)x3*y13+(int)x4*y12+(int)x5*y11+(int)x6*y10+(int)x7*y9+(int)x8*y8+(int)x9*y7+(int)x10*y6+(int)x11*y5+(int)x12*y4+(int)x13*y3+(int)x14*y2+(int)x15*y1+(int)x16*y0;product[16]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y17+(int)x1*y16+(int)x2*y15+(int)x3*y14+(int)x4*y13+(int)x5*y12+(int)x6*y11+(int)x7*y10+(int)x8*y9+(int)x9*y8+(int)x10*y7+(int)x11*y6+(int)x12*y5+(int)x13*y4+(int)x14*y3+(int)x15*y2+(int)x16*y1+(int)x17*y0;product[17]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y18+(int)x1*y17+(int)x2*y16+(int)x3*y15+(int)x4*y14+(int)x5*y13+(int)x6*y12+(int)x7*y11+(int)x8*y10+(int)x9*y9+(int)x10*y8+(int)x11*y7+(int)x12*y6+(int)x13*y5+(int)x14*y4+(int)x15*y3+(int)x16*y2+(int)x17*y1+(int)x18*y0;product[18]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x0*y19+(int)x1*y18+(int)x2*y17+(int)x3*y16+(int)x4*y15+(int)x5*y14+(int)x6*y13+(int)x7*y12+(int)x8*y11+(int)x9*y10+(int)x10*y9+(int)x11*y8+(int)x12*y7+(int)x13*y6+(int)x14*y5+(int)x15*y4+(int)x16*y3+(int)x17*y2+(int)x18*y1+(int)x19*y0;product[19]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x1*y19+(int)x2*y18+(int)x3*y17+(int)x4*y16+(int)x5*y15+(int)x6*y14+(int)x7*y13+(int)x8*y12+(int)x9*y11+(int)x10*y10+(int)x11*y9+(int)x12*y8+(int)x13*y7+(int)x14*y6+(int)x15*y5+(int)x16*y4+(int)x17*y3+(int)x18*y2+(int)x19*y1;product[20]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x2*y19+(int)x3*y18+(int)x4*y17+(int)x5*y16+(int)x6*y15+(int)x7*y14+(int)x8*y13+(int)x9*y12+(int)x10*y11+(int)x11*y10+(int)x12*y9+(int)x13*y8+(int)x14*y7+(int)x15*y6+(int)x16*y5+(int)x17*y4+(int)x18*y3+(int)x19*y2;product[21]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x3*y19+(int)x4*y18+(int)x5*y17+(int)x6*y16+(int)x7*y15+(int)x8*y14+(int)x9*y13+(int)x10*y12+(int)x11*y11+(int)x12*y10+(int)x13*y9+(int)x14*y8+(int)x15*y7+(int)x16*y6+(int)x17*y5+(int)x18*y4+(int)x19*y3;product[22]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x4*y19+(int)x5*y18+(int)x6*y17+(int)x7*y16+(int)x8*y15+(int)x9*y14+(int)x10*y13+(int)x11*y12+(int)x12*y11+(int)x13*y10+(int)x14*y9+(int)x15*y8+(int)x16*y7+(int)x17*y6+(int)x18*y5+(int)x19*y4;product[23]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x5*y19+(int)x6*y18+(int)x7*y17+(int)x8*y16+(int)x9*y15+(int)x10*y14+(int)x11*y13+(int)x12*y12+(int)x13*y11+(int)x14*y10+(int)x15*y9+(int)x16*y8+(int)x17*y7+(int)x18*y6+(int)x19*y5;product[24]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x6*y19+(int)x7*y18+(int)x8*y17+(int)x9*y16+(int)x10*y15+(int)x11*y14+(int)x12*y13+(int)x13*y12+(int)x14*y11+(int)x15*y10+(int)x16*y9+(int)x17*y8+(int)x18*y7+(int)x19*y6;product[25]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x7*y19+(int)x8*y18+(int)x9*y17+(int)x10*y16+(int)x11*y15+(int)x12*y14+(int)x13*y13+(int)x14*y12+(int)x15*y11+(int)x16*y10+(int)x17*y9+(int)x18*y8+(int)x19*y7;product[26]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x8*y19+(int)x9*y18+(int)x10*y17+(int)x11*y16+(int)x12*y15+(int)x13*y14+(int)x14*y13+(int)x15*y12+(int)x16*y11+(int)x17*y10+(int)x18*y9+(int)x19*y8;product[27]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x9*y19+(int)x10*y18+(int)x11*y17+(int)x12*y16+(int)x13*y15+(int)x14*y14+(int)x15*y13+(int)x16*y12+(int)x17*y11+(int)x18*y10+(int)x19*y9;product[28]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x10*y19+(int)x11*y18+(int)x12*y17+(int)x13*y16+(int)x14*y15+(int)x15*y14+(int)x16*y13+(int)x17*y12+(int)x18*y11+(int)x19*y10;product[29]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x11*y19+(int)x12*y18+(int)x13*y17+(int)x14*y16+(int)x15*y15+(int)x16*y14+(int)x17*y13+(int)x18*y12+(int)x19*y11;product[30]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x12*y19+(int)x13*y18+(int)x14*y17+(int)x15*y16+(int)x16*y15+(int)x17*y14+(int)x18*y13+(int)x19*y12;product[31]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x13*y19+(int)x14*y18+(int)x15*y17+(int)x16*y16+(int)x17*y15+(int)x18*y14+(int)x19*y13;words[0]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x14*y19+(int)x15*y18+(int)x16*y17+(int)x17*y16+(int)x18*y15+(int)x19*y14;words[1]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x15*y19+(int)x16*y18+(int)x17*y17+(int)x18*y16+(int)x19*y15;words[2]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x16*y19+(int)x17*y18+(int)x18*y17+(int)x19*y16;words[3]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x17*y19+(int)x18*y18+(int)x19*y17;words[4]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x18*y19+(int)x19*y18;words[5]=(short)(value&8191);carry=value>>>13;
            value=carry+(int)x19*y19;words[6]=(short)(value&8191);carry=value>>>13;
        }
        words[7]=(short)carry;carry=0;
        value=product[0]+19*((product[19]>>>8)|((product[20]&255)<<5))+carry;product[0]=(short)(value&8191);carry=value>>>13;
        value=product[1]+19*((product[20]>>>8)|((product[21]&255)<<5))+carry;product[1]=(short)(value&8191);carry=value>>>13;
        value=product[2]+19*((product[21]>>>8)|((product[22]&255)<<5))+carry;product[2]=(short)(value&8191);carry=value>>>13;
        value=product[3]+19*((product[22]>>>8)|((product[23]&255)<<5))+carry;product[3]=(short)(value&8191);carry=value>>>13;
        value=product[4]+19*((product[23]>>>8)|((product[24]&255)<<5))+carry;product[4]=(short)(value&8191);carry=value>>>13;
        value=product[5]+19*((product[24]>>>8)|((product[25]&255)<<5))+carry;product[5]=(short)(value&8191);carry=value>>>13;
        value=product[6]+19*((product[25]>>>8)|((product[26]&255)<<5))+carry;product[6]=(short)(value&8191);carry=value>>>13;
        value=product[7]+19*((product[26]>>>8)|((product[27]&255)<<5))+carry;product[7]=(short)(value&8191);carry=value>>>13;
        value=product[8]+19*((product[27]>>>8)|((product[28]&255)<<5))+carry;product[8]=(short)(value&8191);carry=value>>>13;
        value=product[9]+19*((product[28]>>>8)|((product[29]&255)<<5))+carry;product[9]=(short)(value&8191);carry=value>>>13;
        value=product[10]+19*((product[29]>>>8)|((product[30]&255)<<5))+carry;product[10]=(short)(value&8191);carry=value>>>13;
        value=product[11]+19*((product[30]>>>8)|((product[31]&255)<<5))+carry;product[11]=(short)(value&8191);carry=value>>>13;
        value=product[12]+19*((product[31]>>>8)|((words[0]&255)<<5))+carry;product[12]=(short)(value&8191);carry=value>>>13;
        value=product[13]+19*((words[0]>>>8)|((words[1]&255)<<5))+carry;product[13]=(short)(value&8191);carry=value>>>13;
        value=product[14]+19*((words[1]>>>8)|((words[2]&255)<<5))+carry;product[14]=(short)(value&8191);carry=value>>>13;
        value=product[15]+19*((words[2]>>>8)|((words[3]&255)<<5))+carry;product[15]=(short)(value&8191);carry=value>>>13;
        value=product[16]+19*((words[3]>>>8)|((words[4]&255)<<5))+carry;product[16]=(short)(value&8191);carry=value>>>13;
        value=product[17]+19*((words[4]>>>8)|((words[5]&255)<<5))+carry;product[17]=(short)(value&8191);carry=value>>>13;
        value=product[18]+19*((words[5]>>>8)|((words[6]&255)<<5))+carry;product[18]=(short)(value&8191);carry=value>>>13;
        value=(product[19]&255)+19*((words[6]>>>8)|((words[7]&255)<<5))+carry;product[19]=(short)(value&8191);carry=value>>>13;
        // t+19 < 2^255+19*77. Bit255 selects subtraction of p.
        carry=19+19*((product[19]>>>8)+(carry<<5));product[19]&=255;
        for(short i=0;i<20;i++){value=product[i]+carry;product[i]=(short)(value&8191);carry=value>>>13;}
        carry=19*(1-(product[19]>>>8));product[19]&=255;
        for(short i=0;i<20;i++){value=product[i]-carry;carry=value>>>31;product[i]=(short)(value&8191);}
        // Pack each output word once, after all input reads have ended.
        value=(product[0]>>>0)|(product[1]<<13);out[0]=(byte)value;out[1]=(byte)(value>>>8);
        value=(product[1]>>>3)|(product[2]<<10);out[2]=(byte)value;out[3]=(byte)(value>>>8);
        value=(product[2]>>>6)|(product[3]<<7);out[4]=(byte)value;out[5]=(byte)(value>>>8);
        value=(product[3]>>>9)|(product[4]<<4);out[6]=(byte)value;out[7]=(byte)(value>>>8);
        value=(product[4]>>>12)|(product[5]<<1)|(product[6]<<14);out[8]=(byte)value;out[9]=(byte)(value>>>8);
        value=(product[6]>>>2)|(product[7]<<11);out[10]=(byte)value;out[11]=(byte)(value>>>8);
        value=(product[7]>>>5)|(product[8]<<8);out[12]=(byte)value;out[13]=(byte)(value>>>8);
        value=(product[8]>>>8)|(product[9]<<5);out[14]=(byte)value;out[15]=(byte)(value>>>8);
        value=(product[9]>>>11)|(product[10]<<2)|(product[11]<<15);out[16]=(byte)value;out[17]=(byte)(value>>>8);
        value=(product[11]>>>1)|(product[12]<<12);out[18]=(byte)value;out[19]=(byte)(value>>>8);
        value=(product[12]>>>4)|(product[13]<<9);out[20]=(byte)value;out[21]=(byte)(value>>>8);
        value=(product[13]>>>7)|(product[14]<<6);out[22]=(byte)value;out[23]=(byte)(value>>>8);
        value=(product[14]>>>10)|(product[15]<<3);out[24]=(byte)value;out[25]=(byte)(value>>>8);
        value=(product[16]>>>0)|(product[17]<<13);out[26]=(byte)value;out[27]=(byte)(value>>>8);
        value=(product[17]>>>3)|(product[18]<<10);out[28]=(byte)value;out[29]=(byte)(value>>>8);
        value=(product[18]>>>6)|(product[19]<<7);out[30]=(byte)value;out[31]=(byte)(value>>>8);
    }
    // 486662=7*65536+27910. Per-word accumulator is <2^31.
    // Canonical/full-uint256 inputs and either output alias are safe.
    void mulMontgomeryA(byte[] out,byte[] x){
        int carry=0,previous=0,value;short i,offset;
        for(i=0;i<16;i++){
            offset=(short)(2*i);int current=(x[offset]&255)|((x[(short)(offset+1)]&255)<<8);
            value=current*27910+previous*7+carry;words[i]=(short)value;carry=value>>>16;previous=current;
        }
        carry=19+19*((words[15]&65535)>>>15)+38*(carry+7*previous);words[15]&=32767;
        for(i=0;i<16;i++){value=(words[i]&65535)+carry;words[i]=(short)value;carry=value>>>16;}
        int borrow=19*(1-((words[15]&65535)>>>15));words[15]&=32767;
        for(i=0;i<16;i++){value=(words[i]&65535)-borrow;borrow=value>>>31;offset=(short)(2*i);out[offset]=(byte)value;out[(short)(offset+1)]=(byte)(value>>>8);}
    }
    void clear(){zeroProduct();words[0]=0;words[1]=0;words[2]=0;words[3]=0;words[4]=0;words[5]=0;words[6]=0;words[7]=0;words[8]=0;words[9]=0;words[10]=0;words[11]=0;words[12]=0;words[13]=0;words[14]=0;words[15]=0;}
}
