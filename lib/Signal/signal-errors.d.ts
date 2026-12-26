/**
 * Why a message failed to decrypt, as far as the receive path cares (Socket/messages-recv: receipt or retry, our keys
 * in the first retry receipt or not). libsignal 7 reports the cause in `SignalError.code`; its message carries the
 * core's text, which may change between releases, so nothing is read from it.
 */
export type DecryptFailure = 
/** the message key was used already: the message was decrypted before, 1:1 or group (WA Web errDuplicateMsg) */
'duplicate'
/** a 1:1 message from a sender we hold no session with */
 | 'no-session'
/** a group message from a sender whose sender key we lack, or lack for the message's key id */
 | 'no-sender-key'
/**
 * no session decrypts it: a bad MAC, a malformed message, a bad signature, a counter too far ahead; also a stored
 * sender-key record the core cannot read (INVALID_MESSAGE, "invalid state in load_sender_key / migrate_sender_key"),
 * which the sender's next SKDM replaces
 */
 | 'bad-message'
/** a pkmsg names a one-time or signed pre-key we do not hold */
 | 'missing-pre-key'
/** a key or a pre-key bundle with the wrong length or format, or a signature that does not verify */
 | 'invalid-key'
/**
 * the stored session cannot be used: a native row is unreadable or the message is for a closed receiving chain (the
 * core reports both as INVALID_SESSION), or a 6.x row holds more skipped keys than the core imports. A sender-key
 * record without the state an operation needs is INVALID_SESSION too; an unreadable one is 'bad-message'
 */
 | 'invalid-session'
/** anything else, errors from outside libsignal included */
 | 'other';
/**
 * The cause of a failed decrypt. `cipher` names the decrypt that threw: libsignal 7 reports a missing 1:1 session and a
 * missing sender key with the same code (NO_SESSION)
 */
export declare const classifyDecryptError: (error: unknown, cipher: "pairwise" | "group") => DecryptFailure;
//# sourceMappingURL=signal-errors.d.ts.map