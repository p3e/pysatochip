/* Production port of the reviewed Vault research source.
 * SPDX-License-Identifier: MIT
 * Provenance and resource ownership: monero/PORT.md.
 * Same applet context only; no standalone applet or hardware installer.
 */
/*
 * Vault Monero research prototype, 2026. SPDX-License-Identifier: MIT
 * Keccak-f[1600], 1088-bit rate, original Keccak domain suffix 0x01.
 * NOT FIPS SHA3-256 (whose suffix is 0x06).
 *
 * Generated unrolled candidate; regenerate using generate.py.
 * Independently written from the Keccak specification. Fixed 24 rounds,
 * fixed indices/rotations; permutation control flow is data-independent.
 * This is not a physical side-channel certification.
 *
 * Each 64-bit lane is four little-endian 16-bit words. No long API; optional int locals,
 * no allocation after construction. All arrays and the cursor are allocated
 * as CLEAR_ON_DESELECT transient storage. Scratch can lease idle field work.
 * Caller wipes on abort; only sponge state survives between method calls.
 */
package org.satochip.applet;

import javacard.framework.JCSystem;
import javacard.framework.ISOException;

public final class MoneroKeccak256 {
    public static final short STATE_WORDS = (short) 101;
    private static final short CURSOR = (short) 100;
    public static final short SCRATCH_WORDS = (short) 20;
    public static final short LANE_WORDS = (short) 4;
    public static final short RATE = (short) 136;
    private final short[] state;
    private final short[] scratch;

    // Keccak round constants, four little-endian short words per lane.
    private static final short[] RC = {
        (short)0x0001,0,0,0, (short)0x8082,0,0,0,
        (short)0x808a,0,0,(short)0x8000, (short)0x8000,(short)0x8000,0,(short)0x8000,
        (short)0x808b,0,0,0, (short)0x0001,(short)0x8000,0,0,
        (short)0x8081,(short)0x8000,0,(short)0x8000, (short)0x8009,0,0,(short)0x8000,
        (short)0x008a,0,0,0, (short)0x0088,0,0,0,
        (short)0x8009,(short)0x8000,0,0, (short)0x000a,(short)0x8000,0,0,
        (short)0x808b,(short)0x8000,0,0, (short)0x008b,0,0,(short)0x8000,
        (short)0x8089,0,0,(short)0x8000, (short)0x8003,0,0,(short)0x8000,
        (short)0x8002,0,0,(short)0x8000, (short)0x0080,0,0,(short)0x8000,
        (short)0x800a,0,0,0, (short)0x000a,(short)0x8000,0,(short)0x8000,
        (short)0x8081,(short)0x8000,0,(short)0x8000, (short)0x8080,0,0,(short)0x8000,
        (short)0x0001,(short)0x8000,0,0, (short)0x8008,(short)0x8000,0,(short)0x8000
    };

    public MoneroKeccak256() {
        this(JCSystem.makeTransientShortArray((short)(SCRATCH_WORDS+LANE_WORDS),JCSystem.CLEAR_ON_DESELECT));
    }

    /** Borrow idle field-product scratch; the last four words are the rho/pi
     * lane. No scratch value survives permute(), while sponge state remains
     * independent across intervening complete point/scalar operations. */
    MoneroKeccak256(short[] sharedScratch){
        if(sharedScratch==null||sharedScratch.length<(short)(SCRATCH_WORDS+LANE_WORDS)
            ||JCSystem.isTransient(sharedScratch)!=JCSystem.CLEAR_ON_DESELECT)ISOException.throwIt((short)0x6a80);
        state=JCSystem.makeTransientShortArray(STATE_WORDS,JCSystem.CLEAR_ON_DESELECT);
        scratch=sharedScratch;reset();
    }

    public void reset() {
        for(short i=0;i<96;i+=8){state[(short)(i+0)]=0;state[(short)(i+1)]=0;state[(short)(i+2)]=0;state[(short)(i+3)]=0;state[(short)(i+4)]=0;state[(short)(i+5)]=0;state[(short)(i+6)]=0;state[(short)(i+7)]=0;}
        state[96]=0;state[97]=0;state[98]=0;state[99]=0;state[100]=0;
        for (short i=(short)0;i<(short)scratch.length;i++) scratch[i]=(short)0;
    }

    /* Trusted same-package public transcript optimization. Only the fixed
     * CLSAG domain/ring/pseudo-output prefix may be saved to persistent storage.
     * The owner never accepts these bytes from an APDU and freezes the source
     * records before restoring this snapshot. No secret-key hash state is saved.
     * A complete-block boundary needs exactly 200 bytes, with cursor fixed at0.
     */
    boolean savePublicBlockState(byte[] output) {
        if(output==null || output.length!=200 || state[CURSOR]!=0) { reset();return false; }
        for(short i=0;i<100;i++) {
            output[(short)(2*i)]=(byte)state[i];
            output[(short)(2*i+1)]=(byte)(state[i]>>8);
        }
        return true;
    }
    boolean restorePublicBlockState(byte[] input) {
        reset();if(input==null || input.length!=200)return false;
        for(short i=0;i<100;i++)state[i]=(short)((input[(short)(2*i)]&255)|((input[(short)(2*i+1)]&255)<<8));
        return true;
    }

    private void xorByte(short position, byte value) {
        short word = (short) (position >> 1);
        short shift = (short) ((position & 1) << 3);
        state[word] ^= (short) ((value & 0xff) << shift);
    }

    public boolean update(byte[] input, short offset, short length) {
        short end = (short) (offset + length);
        if (input == null || offset < 0 || length < 0 || end < offset || end > input.length) {
            reset(); return false;
        }
        short i=offset,cursor=state[CURSOR];
        if(i<end && (cursor&1)!=0){
            state[(short)(cursor>>1)]^=(short)((input[i++]&255)<<8);cursor++;
            if(cursor==RATE){permute();cursor=0;}
        }
        for(;i<(short)(end-1);i+=2){
            state[(short)(cursor>>1)]^=(short)((input[i]&255)|((input[(short)(i+1)]&255)<<8));cursor+=2;
            if(cursor==RATE){permute();cursor=0;}
        }
        if(i<end){state[(short)(cursor>>1)]^=(short)(input[i]&255);cursor++;}
        state[CURSOR]=cursor;
        return true;
    }

    public boolean finish(byte[] output, short offset) {
        short end=(short)(offset+32);
        if(output == null || offset < 0 || end < offset || end > output.length) {
            reset(); return false;
        }
        xorByte(state[CURSOR],(byte)0x01);
        xorByte((short)(RATE-1),(byte)0x80);
        permute();
        for(short i=0;i<16;i++){
            output[(short)(offset+2*i)]=(byte)state[i];output[(short)(offset+2*i+1)]=(byte)(state[i]>>8);
        }
        reset();
        return true;
    }

    private void permute() {
        int a0_0=((state[0]&65535)|(state[1]<<16));
        int a0_1=((state[2]&65535)|(state[3]<<16));
        int a1_0=((state[4]&65535)|(state[5]<<16));
        int a1_1=((state[6]&65535)|(state[7]<<16));
        int a2_0=((state[8]&65535)|(state[9]<<16));
        int a2_1=((state[10]&65535)|(state[11]<<16));
        int a3_0=((state[12]&65535)|(state[13]<<16));
        int a3_1=((state[14]&65535)|(state[15]<<16));
        int a4_0=((state[16]&65535)|(state[17]<<16));
        int a4_1=((state[18]&65535)|(state[19]<<16));
        int a5_0=((state[20]&65535)|(state[21]<<16));
        int a5_1=((state[22]&65535)|(state[23]<<16));
        int a6_0=((state[24]&65535)|(state[25]<<16));
        int a6_1=((state[26]&65535)|(state[27]<<16));
        int a7_0=((state[28]&65535)|(state[29]<<16));
        int a7_1=((state[30]&65535)|(state[31]<<16));
        int a8_0=((state[32]&65535)|(state[33]<<16));
        int a8_1=((state[34]&65535)|(state[35]<<16));
        int a9_0=((state[36]&65535)|(state[37]<<16));
        int a9_1=((state[38]&65535)|(state[39]<<16));
        int a10_0=((state[40]&65535)|(state[41]<<16));
        int a10_1=((state[42]&65535)|(state[43]<<16));
        int a11_0=((state[44]&65535)|(state[45]<<16));
        int a11_1=((state[46]&65535)|(state[47]<<16));
        int a12_0=((state[48]&65535)|(state[49]<<16));
        int a12_1=((state[50]&65535)|(state[51]<<16));
        int a13_0=((state[52]&65535)|(state[53]<<16));
        int a13_1=((state[54]&65535)|(state[55]<<16));
        int a14_0=((state[56]&65535)|(state[57]<<16));
        int a14_1=((state[58]&65535)|(state[59]<<16));
        int a15_0=((state[60]&65535)|(state[61]<<16));
        int a15_1=((state[62]&65535)|(state[63]<<16));
        int a16_0=((state[64]&65535)|(state[65]<<16));
        int a16_1=((state[66]&65535)|(state[67]<<16));
        int a17_0=((state[68]&65535)|(state[69]<<16));
        int a17_1=((state[70]&65535)|(state[71]<<16));
        int a18_0=((state[72]&65535)|(state[73]<<16));
        int a18_1=((state[74]&65535)|(state[75]<<16));
        int a19_0=((state[76]&65535)|(state[77]<<16));
        int a19_1=((state[78]&65535)|(state[79]<<16));
        int a20_0=((state[80]&65535)|(state[81]<<16));
        int a20_1=((state[82]&65535)|(state[83]<<16));
        int a21_0=((state[84]&65535)|(state[85]<<16));
        int a21_1=((state[86]&65535)|(state[87]<<16));
        int a22_0=((state[88]&65535)|(state[89]<<16));
        int a22_1=((state[90]&65535)|(state[91]<<16));
        int a23_0=((state[92]&65535)|(state[93]<<16));
        int a23_1=((state[94]&65535)|(state[95]<<16));
        int a24_0=((state[96]&65535)|(state[97]<<16));
        int a24_1=((state[98]&65535)|(state[99]<<16));
        a1_0=~a1_0;a1_1=~a1_1;
        a2_0=~a2_0;a2_1=~a2_1;
        a8_0=~a8_0;a8_1=~a8_1;
        a12_0=~a12_0;a12_1=~a12_1;
        a17_0=~a17_0;a17_1=~a17_1;
        a20_0=~a20_0;a20_1=~a20_1;
        int tl,th,c0,c1,c2,c3,c4;
        for(short round=0;round<24;round++){
        c0=a0_0^a5_0^a10_0^a15_0^a20_0;tl=a0_1^a5_1^a10_1^a15_1^a20_1;scratch[0]=(short)tl;scratch[1]=(short)(tl>>>16);
        c1=a1_0^a6_0^a11_0^a16_0^a21_0;tl=a1_1^a6_1^a11_1^a16_1^a21_1;scratch[2]=(short)tl;scratch[3]=(short)(tl>>>16);
        c2=a2_0^a7_0^a12_0^a17_0^a22_0;tl=a2_1^a7_1^a12_1^a17_1^a22_1;scratch[4]=(short)tl;scratch[5]=(short)(tl>>>16);
        c3=a3_0^a8_0^a13_0^a18_0^a23_0;tl=a3_1^a8_1^a13_1^a18_1^a23_1;scratch[6]=(short)tl;scratch[7]=(short)(tl>>>16);
        c4=a4_0^a9_0^a14_0^a19_0^a24_0;tl=a4_1^a9_1^a14_1^a19_1^a24_1;scratch[8]=(short)tl;scratch[9]=(short)(tl>>>16);
        tl=c4^((c1<<1)|((scratch[3]&65535)>>>15));
        th=((scratch[8]&65535)|(scratch[9]<<16))^((((scratch[2]&65535)|(scratch[3]<<16))<<1)|(c1>>>31));
        a0_0^=tl;a0_1^=th;
        a5_0^=tl;a5_1^=th;
        a10_0^=tl;a10_1^=th;
        a15_0^=tl;a15_1^=th;
        a20_0^=tl;a20_1^=th;
        tl=c0^((c2<<1)|((scratch[5]&65535)>>>15));
        th=((scratch[0]&65535)|(scratch[1]<<16))^((((scratch[4]&65535)|(scratch[5]<<16))<<1)|(c2>>>31));
        a1_0^=tl;a1_1^=th;
        a6_0^=tl;a6_1^=th;
        a11_0^=tl;a11_1^=th;
        a16_0^=tl;a16_1^=th;
        a21_0^=tl;a21_1^=th;
        tl=c1^((c3<<1)|((scratch[7]&65535)>>>15));
        th=((scratch[2]&65535)|(scratch[3]<<16))^((((scratch[6]&65535)|(scratch[7]<<16))<<1)|(c3>>>31));
        a2_0^=tl;a2_1^=th;
        a7_0^=tl;a7_1^=th;
        a12_0^=tl;a12_1^=th;
        a17_0^=tl;a17_1^=th;
        a22_0^=tl;a22_1^=th;
        tl=c2^((c4<<1)|((scratch[9]&65535)>>>15));
        th=((scratch[4]&65535)|(scratch[5]<<16))^((((scratch[8]&65535)|(scratch[9]<<16))<<1)|(c4>>>31));
        a3_0^=tl;a3_1^=th;
        a8_0^=tl;a8_1^=th;
        a13_0^=tl;a13_1^=th;
        a18_0^=tl;a18_1^=th;
        a23_0^=tl;a23_1^=th;
        tl=c3^((c0<<1)|((scratch[1]&65535)>>>15));
        th=((scratch[6]&65535)|(scratch[7]<<16))^((((scratch[0]&65535)|(scratch[1]<<16))<<1)|(c0>>>31));
        a4_0^=tl;a4_1^=th;
        a9_0^=tl;a9_1^=th;
        a14_0^=tl;a14_1^=th;
        a19_0^=tl;a19_1^=th;
        a24_0^=tl;a24_1^=th;
        tl=a1_0;th=a1_1;
        a1_0=(a6_1<<12)|(a6_0>>>20);a1_1=(a6_0<<12)|(a6_1>>>20);
        a6_0=(a9_0<<20)|(a9_1>>>12);a6_1=(a9_1<<20)|(a9_0>>>12);
        a9_0=(a22_1<<29)|(a22_0>>>3);a9_1=(a22_0<<29)|(a22_1>>>3);
        a22_0=(a14_1<<7)|(a14_0>>>25);a22_1=(a14_0<<7)|(a14_1>>>25);
        a14_0=(a20_0<<18)|(a20_1>>>14);a14_1=(a20_1<<18)|(a20_0>>>14);
        a20_0=(a2_1<<30)|(a2_0>>>2);a20_1=(a2_0<<30)|(a2_1>>>2);
        a2_0=(a12_1<<11)|(a12_0>>>21);a2_1=(a12_0<<11)|(a12_1>>>21);
        a12_0=(a13_0<<25)|(a13_1>>>7);a12_1=(a13_1<<25)|(a13_0>>>7);
        a13_0=(a19_0<<8)|(a19_1>>>24);a13_1=(a19_1<<8)|(a19_0>>>24);
        a19_0=(a23_1<<24)|(a23_0>>>8);a19_1=(a23_0<<24)|(a23_1>>>8);
        a23_0=(a15_1<<9)|(a15_0>>>23);a23_1=(a15_0<<9)|(a15_1>>>23);
        a15_0=(a4_0<<27)|(a4_1>>>5);a15_1=(a4_1<<27)|(a4_0>>>5);
        a4_0=(a24_0<<14)|(a24_1>>>18);a4_1=(a24_1<<14)|(a24_0>>>18);
        a24_0=(a21_0<<2)|(a21_1>>>30);a24_1=(a21_1<<2)|(a21_0>>>30);
        a21_0=(a8_1<<23)|(a8_0>>>9);a21_1=(a8_0<<23)|(a8_1>>>9);
        a8_0=(a16_1<<13)|(a16_0>>>19);a8_1=(a16_0<<13)|(a16_1>>>19);
        a16_0=(a5_1<<4)|(a5_0>>>28);a16_1=(a5_0<<4)|(a5_1>>>28);
        a5_0=(a3_0<<28)|(a3_1>>>4);a5_1=(a3_1<<28)|(a3_0>>>4);
        a3_0=(a18_0<<21)|(a18_1>>>11);a3_1=(a18_1<<21)|(a18_0>>>11);
        a18_0=(a17_0<<15)|(a17_1>>>17);a18_1=(a17_1<<15)|(a17_0>>>17);
        a17_0=(a11_0<<10)|(a11_1>>>22);a17_1=(a11_1<<10)|(a11_0>>>22);
        a11_0=(a7_0<<6)|(a7_1>>>26);a11_1=(a7_1<<6)|(a7_0>>>26);
        a7_0=(a10_0<<3)|(a10_1>>>29);a7_1=(a10_1<<3)|(a10_0>>>29);
        a10_0=(tl<<1)|(th>>>31);a10_1=(th<<1)|(tl>>>31);
        tl=a0_0;th=a1_0;
        a0_0^=(a1_0)|(a2_0);
        a1_0^=(~a2_0)|(a3_0);
        a2_0^=(a3_0)&(a4_0);
        a3_0^=(a4_0)|(tl);
        a4_0^=(tl)&(th);
        tl=a0_1;th=a1_1;
        a0_1^=(a1_1)|(a2_1);
        a1_1^=(~a2_1)|(a3_1);
        a2_1^=(a3_1)&(a4_1);
        a3_1^=(a4_1)|(tl);
        a4_1^=(tl)&(th);
        tl=a5_0;th=a6_0;
        a5_0^=(a6_0)|(a7_0);
        a6_0^=(a7_0)&(a8_0);
        a7_0^=(a8_0)|(~a9_0);
        a8_0^=(a9_0)|(tl);
        a9_0^=(tl)&(th);
        tl=a5_1;th=a6_1;
        a5_1^=(a6_1)|(a7_1);
        a6_1^=(a7_1)&(a8_1);
        a7_1^=(a8_1)|(~a9_1);
        a8_1^=(a9_1)|(tl);
        a9_1^=(tl)&(th);
        tl=a10_0;th=a11_0;
        a10_0^=(a11_0)|(a12_0);
        a11_0^=(a12_0)&(a13_0);
        a13_0=~a13_0;
        a12_0^=(a13_0)&(a14_0);
        a13_0^=(a14_0)|(tl);
        a14_0^=(tl)&(th);
        tl=a10_1;th=a11_1;
        a10_1^=(a11_1)|(a12_1);
        a11_1^=(a12_1)&(a13_1);
        a13_1=~a13_1;
        a12_1^=(a13_1)&(a14_1);
        a13_1^=(a14_1)|(tl);
        a14_1^=(tl)&(th);
        tl=a15_0;th=a16_0;
        a15_0^=(a16_0)&(a17_0);
        a16_0^=(a17_0)|(a18_0);
        a18_0=~a18_0;
        a17_0^=(a18_0)|(a19_0);
        a18_0^=(a19_0)&(tl);
        a19_0^=(tl)|(th);
        tl=a15_1;th=a16_1;
        a15_1^=(a16_1)&(a17_1);
        a16_1^=(a17_1)|(a18_1);
        a18_1=~a18_1;
        a17_1^=(a18_1)|(a19_1);
        a18_1^=(a19_1)&(tl);
        a19_1^=(tl)|(th);
        tl=a20_0;th=a21_0;
        a21_0=~a21_0;
        a20_0^=(a21_0)&(a22_0);
        a21_0^=(a22_0)|(a23_0);
        a22_0^=(a23_0)&(a24_0);
        a23_0^=(a24_0)|(tl);
        a24_0^=(tl)&(th);
        tl=a20_1;th=a21_1;
        a21_1=~a21_1;
        a20_1^=(a21_1)&(a22_1);
        a21_1^=(a22_1)|(a23_1);
        a22_1^=(a23_1)&(a24_1);
        a23_1^=(a24_1)|(tl);
        a24_1^=(tl)&(th);
        a0_0^=(RC[(short)(4*round)]&65535)|(RC[(short)(4*round+1)]<<16);
        a0_1^=(RC[(short)(4*round+2)]&65535)|(RC[(short)(4*round+3)]<<16);
        }
        a1_0=~a1_0;a1_1=~a1_1;
        a2_0=~a2_0;a2_1=~a2_1;
        a8_0=~a8_0;a8_1=~a8_1;
        a12_0=~a12_0;a12_1=~a12_1;
        a17_0=~a17_0;a17_1=~a17_1;
        a20_0=~a20_0;a20_1=~a20_1;
        state[0]=(short)a0_0;state[1]=(short)(a0_0>>>16);
        state[2]=(short)a0_1;state[3]=(short)(a0_1>>>16);
        state[4]=(short)a1_0;state[5]=(short)(a1_0>>>16);
        state[6]=(short)a1_1;state[7]=(short)(a1_1>>>16);
        state[8]=(short)a2_0;state[9]=(short)(a2_0>>>16);
        state[10]=(short)a2_1;state[11]=(short)(a2_1>>>16);
        state[12]=(short)a3_0;state[13]=(short)(a3_0>>>16);
        state[14]=(short)a3_1;state[15]=(short)(a3_1>>>16);
        state[16]=(short)a4_0;state[17]=(short)(a4_0>>>16);
        state[18]=(short)a4_1;state[19]=(short)(a4_1>>>16);
        state[20]=(short)a5_0;state[21]=(short)(a5_0>>>16);
        state[22]=(short)a5_1;state[23]=(short)(a5_1>>>16);
        state[24]=(short)a6_0;state[25]=(short)(a6_0>>>16);
        state[26]=(short)a6_1;state[27]=(short)(a6_1>>>16);
        state[28]=(short)a7_0;state[29]=(short)(a7_0>>>16);
        state[30]=(short)a7_1;state[31]=(short)(a7_1>>>16);
        state[32]=(short)a8_0;state[33]=(short)(a8_0>>>16);
        state[34]=(short)a8_1;state[35]=(short)(a8_1>>>16);
        state[36]=(short)a9_0;state[37]=(short)(a9_0>>>16);
        state[38]=(short)a9_1;state[39]=(short)(a9_1>>>16);
        state[40]=(short)a10_0;state[41]=(short)(a10_0>>>16);
        state[42]=(short)a10_1;state[43]=(short)(a10_1>>>16);
        state[44]=(short)a11_0;state[45]=(short)(a11_0>>>16);
        state[46]=(short)a11_1;state[47]=(short)(a11_1>>>16);
        state[48]=(short)a12_0;state[49]=(short)(a12_0>>>16);
        state[50]=(short)a12_1;state[51]=(short)(a12_1>>>16);
        state[52]=(short)a13_0;state[53]=(short)(a13_0>>>16);
        state[54]=(short)a13_1;state[55]=(short)(a13_1>>>16);
        state[56]=(short)a14_0;state[57]=(short)(a14_0>>>16);
        state[58]=(short)a14_1;state[59]=(short)(a14_1>>>16);
        state[60]=(short)a15_0;state[61]=(short)(a15_0>>>16);
        state[62]=(short)a15_1;state[63]=(short)(a15_1>>>16);
        state[64]=(short)a16_0;state[65]=(short)(a16_0>>>16);
        state[66]=(short)a16_1;state[67]=(short)(a16_1>>>16);
        state[68]=(short)a17_0;state[69]=(short)(a17_0>>>16);
        state[70]=(short)a17_1;state[71]=(short)(a17_1>>>16);
        state[72]=(short)a18_0;state[73]=(short)(a18_0>>>16);
        state[74]=(short)a18_1;state[75]=(short)(a18_1>>>16);
        state[76]=(short)a19_0;state[77]=(short)(a19_0>>>16);
        state[78]=(short)a19_1;state[79]=(short)(a19_1>>>16);
        state[80]=(short)a20_0;state[81]=(short)(a20_0>>>16);
        state[82]=(short)a20_1;state[83]=(short)(a20_1>>>16);
        state[84]=(short)a21_0;state[85]=(short)(a21_0>>>16);
        state[86]=(short)a21_1;state[87]=(short)(a21_1>>>16);
        state[88]=(short)a22_0;state[89]=(short)(a22_0>>>16);
        state[90]=(short)a22_1;state[91]=(short)(a22_1>>>16);
        state[92]=(short)a23_0;state[93]=(short)(a23_0>>>16);
        state[94]=(short)a23_1;state[95]=(short)(a23_1>>>16);
        state[96]=(short)a24_0;state[97]=(short)(a24_0>>>16);
        state[98]=(short)a24_1;state[99]=(short)(a24_1>>>16);
        for(short i=0;i<(short)scratch.length;i++)scratch[i]=0;
    }
}
