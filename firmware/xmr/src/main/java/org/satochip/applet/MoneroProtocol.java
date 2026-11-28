/* SPDX-License-Identifier: AGPL-3.0-or-later
 * The signing capability remains unadvertised pending full qualification.
 * Authenticated B1 transport bounds; all semantic authorization stays in the
 * dispatcher and phase owner. No arrays, fields, native engines or allocation.
 */
package org.satochip.applet;

final class MoneroProtocol {
    private MoneroProtocol() { }
    static boolean isSigner(byte operation) {
        return (operation >= (byte)0x10 && operation <= (byte)0x23)||isAssisted(operation);
    }
    static boolean isAssisted(byte operation){return operation>=(byte)0x25&&operation<=(byte)0x29;}
    static short replyLength(byte operation) {
        switch (operation) {
        case 0: return 12;
        case 1: case (byte)0x18: case (byte)0x1d: return 72;
        case 3: case (byte)0x10: case (byte)0x1b: return 16;
        case 5: return 73;
        case (byte)0x12: return 104;
        case (byte)0x13: case (byte)0x17: return 32;
        case (byte)0x15: case (byte)0x22: return 128;
        case (byte)0x16: return 18;
        case (byte)0x20: return 1;
        case (byte)0x23: case (byte)0x27: return 96;
        case (byte)0x28: return 32;
        case (byte)0x29: return 64;
        case 2: case 4: case 6: case 7: case (byte)0x11:
        case (byte)0x14: case (byte)0x19: case (byte)0x1a:
        case (byte)0x1c: case (byte)0x1e: case (byte)0x1f:
        case (byte)0x21: case (byte)0x25: case (byte)0x26: return 0;
        default: return -1;
        }
    }
    static boolean validLength(byte operation, short length) {
        switch (operation) {
        case 0: case 1: case 2: case 3: case (byte)0x10: return length == 0;
        case 4: return length == 50;
        case 5: return length == 119 || length == 127;
        case 6: case (byte)0x13: case (byte)0x18: case (byte)0x1d:
        case (byte)0x1f: case (byte)0x20: case (byte)0x21:
        case (byte)0x23: case (byte)0x27: case (byte)0x29: return length == 18;
        case 7: return length == 82;
        case (byte)0x11: return length == 117;
        case (byte)0x12: return length == 26 || length == 82;
        case (byte)0x14: return length == 91;
        case (byte)0x15: case (byte)0x16: case (byte)0x17:
        case (byte)0x19: case (byte)0x22: case (byte)0x25: return length == 19;
        case (byte)0x1a: case (byte)0x26: case (byte)0x28: return length == 83;
        case (byte)0x1b: return length == 146;
        case (byte)0x1c: return length >= 43 && length <= 138;
        case (byte)0x1e: return length == 66;
        default: return false;
        }
    }
}
