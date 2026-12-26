import { isSignalError } from 'libsignal';
const FAILURE_BY_CODE = {
    DUPLICATE_MESSAGE: 'duplicate',
    NO_SESSION: 'no-session',
    INVALID_MESSAGE: 'bad-message',
    MISSING_PRE_KEY: 'missing-pre-key',
    INVALID_KEY: 'invalid-key',
    INVALID_BUNDLE: 'invalid-key',
    INVALID_SESSION: 'invalid-session',
    LEGACY_SESSION_IMPORT_LIMIT: 'invalid-session',
    UNTRUSTED_IDENTITY: 'other',
    // a sender-key failure the core's text does not classify (a store callback failing, say); a missing sender key is
    // NO_SESSION
    SENDER_KEY_ERROR: 'other',
    LEGACY_FORMAT_UNREPRESENTABLE: 'other',
    PROTOCOL_ERROR: 'other'
};
/**
 * The cause of a failed decrypt. `cipher` names the decrypt that threw: libsignal 7 reports a missing 1:1 session and a
 * missing sender key with the same code (NO_SESSION)
 */
export const classifyDecryptError = (error, cipher) => {
    if (!isSignalError(error)) {
        return 'other';
    }
    if (cipher === 'group' && error.code === 'NO_SESSION') {
        return 'no-sender-key';
    }
    return FAILURE_BY_CODE[error.code];
};
//# sourceMappingURL=signal-errors.js.map