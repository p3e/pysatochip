/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Same-applet Monero account boundary. There is deliberately no APDU accepting
 * a seed, child private key, arbitrary derivation path or exported private key.
 */
package org.satochip.applet;

import javacard.framework.OwnerPIN;

interface MoneroAccountBackend {
    void bindOwnerPIN(OwnerPIN owner);

    /** Consume and erase exactly 32 bytes of an internally derived child in a
     * CLEAR_ON_DESELECT array. The authenticated dispatcher enforces the fixed
     * path, seed, policy and secure-channel gates before calling this method.
     */
    void openFromBip32Child(byte[] child, short offset);

    /** Copy exactly 64 public bytes: view point A followed by spend point B.
     * The caller must protect the reply with the current secure channel.
     */
    short copyPublic(byte[] output, short offset);
    short beginScan(byte[] output, short offset);
    void bindTransaction(byte[] frame, short offset, short length);
    short scanOutput(byte[] frame, short offset, short length, byte[] output, short outputOffset);
    void endScan(byte[] frame, short offset, short length);
    void prepareLegacy(byte[] frame, short offset, short length);
    /** Fixed v1 signing protocol, P1=0x10..0x23. The trusted dispatcher supplies
     * disjoint CLEAR_ON_DESELECT receive/output buffers only after actual
     * secure unwrap and policy authorization. The owner validates exact phase,
     * fresh session tag, ordered sequence and immutable review itself. */
    short signerCommand(byte operation, byte[] frame, short offset, short length,
                        byte[] output, short outputOffset);
    boolean isSigning();
    /** True only for sealed immutable REVIEW with its original PIN reset.
     * No other state may permit a VERIFY_PIN through the exclusive lease. */
    boolean acceptsFreshPin();
    /** Pure phase query for intentional PIN resets at sealed review/approval.
     * The actual command must revalidate its own phase/session and guard. */
    boolean permitsWithoutPin(byte operation);
    boolean isActive();
    boolean isTerminal();

    /** Erase account authority before fallible native cleanup. A cleanup
     * failure must remain terminal until an actual deselect or card reset.
     */
    void close();
}
