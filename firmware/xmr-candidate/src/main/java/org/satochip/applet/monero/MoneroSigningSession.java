/* Production port, SPDX-License-Identifier: MIT.
 * Provenance and exclusive resource ownership: monero/PORT.md.
 * No APDU is wired to this signer before combined resource qualification.
 */
/*
 * Vault Monero research prototype, 2026.
 * SPDX-License-Identifier: MIT
 *
 * A transaction lifecycle guard, NOT a Monero signer or an APDU dispatcher.
 * All methods are called by a future trusted card implementation, never
 * directly with host-asserted 'validated' hashes. See protocol.json.
 *
 * No private key, nonce, or secret handle is exported or accepted here.
 * Every lifecycle byte is allocated internally as CLEAR_ON_DESELECT storage.
 * The owning applet must wipe its crypto scratch/nonce on any non-OK result,
 * disconnect/deselect, secure-channel loss, or reset.
 */
package org.satochip.applet;

import javacard.framework.JCSystem;

public final class MoneroSigningSession {
    public static final short OK = (short) 0x9000;
    public static final short DENIED = (short) 0x6985;
    public static final short BAD_DATA = (short) 0x6A80;
    public static final short MAX_INPUTS = (short) 8;
    public static final short MAX_OUTPUTS = (short) 16;
    public static final short RING_SIZE = (short) 16;
    public static final short STORAGE_SIZE = (short) 118;
    private static final short STATE_PHASE = (short) 112;
    private static final short STATE_INPUTS = (short) 113;
    private static final short STATE_OUTPUTS = (short) 114;
    private static final short STATE_CHECKED_INPUTS = (short) 115;
    private static final short STATE_CHECKED_OUTPUTS = (short) 116;
    private static final short STATE_NEXT_INPUT = (short) 117;

    private static final byte IDLE = (byte) 0;
    private static final byte COLLECTING = (byte) 1;
    private static final byte PREFIX = (byte) 2;
    private static final byte PREHASH = (byte) 3;
    private static final byte REVIEW = (byte) 4;
    private static final byte APPROVED = (byte) 5;
    private static final byte PREPARED = (byte) 6;
    private static final byte CONSUMED = (byte) 7;

    // Session tag [0,16), reviewed digest [16,48), prefix [48,80),
    // prehash [80,112). Public commitments only; no signing secrets.
    private final byte[] storage;

    public MoneroSigningSession() {
        storage = JCSystem.makeTransientByteArray(STORAGE_SIZE, JCSystem.CLEAR_ON_DESELECT);
        reset();
    }

    public void reset() {
        for (short i = (short) 0; i < STORAGE_SIZE; i++) storage[i] = (byte) 0;
    }

    private short fail(short code) {
        reset();
        return code;
    }

    private boolean equal(byte[] value, short offset, short size) {
        if (value == null || value.length != size) return false;
        short diff = (short) 0;
        for (short i = (short) 0; i < size; i++)
            diff |= (short) (storage[(short) (offset + i)] ^ value[i]);
        return diff == (short) 0;
    }

    private void copy(byte[] value, short offset, short size) {
        for (short i = (short) 0; i < size; i++)
            storage[(short) (offset + i)] = value[i];
    }

    // The caller supplies a fresh CARD-RNG tag, not a value from an APDU.
    // Version/network/ring-size are deliberately one fixed protocol profile.
    public short begin(boolean pinValidated, boolean authenticatedChannel,
                       byte protocolVersion, byte mainnet, short ringSize,
                       short inputCount, short outputCount, byte[] freshTag) {
        if (storage[STATE_PHASE] != IDLE || !pinValidated || !authenticatedChannel)
            return fail(DENIED);
        if (protocolVersion != (byte) 1 || mainnet != (byte) 0 || ringSize != RING_SIZE
                || inputCount < (short) 1 || inputCount > MAX_INPUTS
                || outputCount < (short) 2 || outputCount > MAX_OUTPUTS
                || freshTag == null || freshTag.length != 16)
            return fail(BAD_DATA);
        short nonzero = (short) 0;
        for (short i = (short) 0; i < 16; i++) nonzero |= freshTag[i];
        if (nonzero == (short) 0) return fail(BAD_DATA);
        storage[STATE_INPUTS] = (byte) inputCount;
        storage[STATE_OUTPUTS] = (byte) outputCount;
        copy(freshTag, (short) 0, (short) 16);
        storage[STATE_PHASE] = COLLECTING;
        return OK;
    }

    // Only after card verifies ownership, input amount/mask and ring data.
    public short validatedInput(short index) {
        if (storage[STATE_PHASE] != COLLECTING || index != storage[STATE_CHECKED_INPUTS] || storage[STATE_CHECKED_INPUTS] >= storage[STATE_INPUTS])
            return fail(DENIED);
        storage[STATE_CHECKED_INPUTS]++;
        return OK;
    }

    // Only after deriving/binding destination keys, change and amount on-card.
    public short validatedOutput(short index) {
        if (storage[STATE_PHASE] != COLLECTING || storage[STATE_CHECKED_INPUTS] != storage[STATE_INPUTS]
                || index != storage[STATE_CHECKED_OUTPUTS] || storage[STATE_CHECKED_OUTPUTS] >= storage[STATE_OUTPUTS])
            return fail(DENIED);
        storage[STATE_CHECKED_OUTPUTS]++;
        return OK;
    }

    public short validatedPrefix(byte[] prefixHash) {
        if (storage[STATE_PHASE] != COLLECTING || storage[STATE_CHECKED_INPUTS] != storage[STATE_INPUTS] || storage[STATE_CHECKED_OUTPUTS] != storage[STATE_OUTPUTS])
            return fail(DENIED);
        if (prefixHash == null || prefixHash.length != 32) return fail(BAD_DATA);
        copy(prefixHash, (short) 48, (short) 32);
        storage[STATE_PHASE] = PREFIX;
        return OK;
    }

    public short validatedPrehash(byte[] prefixHash, byte[] prehash) {
        if (storage[STATE_PHASE] != PREFIX || !equal(prefixHash, (short) 48, (short) 32))
            return fail(DENIED);
        if (prehash == null || prehash.length != 32) return fail(BAD_DATA);
        copy(prehash, (short) 80, (short) 32);
        storage[STATE_PHASE] = PREHASH;
        return OK;
    }

    // reviewDigest is computed ON CARD from canonical parsed fields and both
    // hashes. Host-supplied digest approval alone is insufficient.
    public short sealReview(byte[] prehash, byte[] reviewDigest) {
        if (storage[STATE_PHASE] != PREHASH || !equal(prehash, (short) 80, (short) 32))
            return fail(DENIED);
        if (reviewDigest == null || reviewDigest.length != 32) return fail(BAD_DATA);
        copy(reviewDigest, (short) 16, (short) 32);
        storage[STATE_PHASE] = REVIEW;
        return OK;
    }

    // This PIN authorizes the immutable review; it is not trusted-display
    // confirmation (the J3R180 has no display).
    public short approve(boolean pinValidated, boolean authenticatedChannel,
                         byte[] sessionTag, byte[] reviewDigest) {
        if (storage[STATE_PHASE] != REVIEW || !pinValidated || !authenticatedChannel
                || !equal(sessionTag, (short) 0, (short) 16)
                || !equal(reviewDigest, (short) 16, (short) 32))
            return fail(DENIED);
        storage[STATE_PHASE] = APPROVED;
        return OK;
    }

    // Call before generating a fresh on-card scalar nonce for this input.
    // Nonce must stay in card transient storage; no encrypted host handles.
    public short beginInput(short index, byte[] sessionTag) {
        if (storage[STATE_PHASE] != APPROVED || index != storage[STATE_NEXT_INPUT] || index >= storage[STATE_INPUTS]
                || !equal(sessionTag, (short) 0, (short) 16))
            return fail(DENIED);
        storage[STATE_PHASE] = PREPARED;
        return OK;
    }

    // Consume BEFORE the crypto routine is called. A lost reply/failure must
    // never allow the same nonce to sign another challenge.
    public short consumeInput(short index, byte[] sessionTag,
                              byte[] reviewDigest, byte[] prehash) {
        if (storage[STATE_PHASE] != PREPARED || index != storage[STATE_NEXT_INPUT]
                || !equal(sessionTag, (short) 0, (short) 16)
                || !equal(reviewDigest, (short) 16, (short) 32)
                || !equal(prehash, (short) 80, (short) 32))
            return fail(DENIED);
        storage[STATE_PHASE] = CONSUMED;
        return OK;
    }

    // Call only after successful signing AND nonce wipe. A throw/lost
    // transport cannot return to PREPARED, even before applet cleanup.
    public short finishInput(boolean success) {
        if (storage[STATE_PHASE] != CONSUMED || !success) return fail(DENIED);
        storage[STATE_NEXT_INPUT]++;
        if (storage[STATE_NEXT_INPUT] == storage[STATE_INPUTS]) reset();
        else storage[STATE_PHASE] = APPROVED;
        return OK;
    }

    public boolean isIdle() { return storage[STATE_PHASE] == IDLE; }
}
