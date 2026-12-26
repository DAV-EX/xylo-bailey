export * from './Auth.js';
export * from './GroupMetadata.js';
export * from './Chat.js';
export * from './Contact.js';
export * from './State.js';
export * from './Message.js';
export * from './Interactive.js';
export * from './Socket.js';
export * from './Events.js';
export * from './Product.js';
export * from './Call.js';
export * from './Signal.js';
export * from './Newsletter.js';
import type { AuthenticationState } from './Auth.js';
import type { SocketConfig } from './Socket.js';
export type UserFacingSocketConfig = Partial<SocketConfig> & {
    auth: AuthenticationState;
};
export type BrowsersMap = {
    ubuntu(browser: string): [string, string, string];
    macOS(browser: string): [string, string, string];
    baileys(browser: string): [string, string, string];
    windows(browser: string): [string, string, string];
    android(browser: string): [string, string, string];
    smba(browser: string): [string, string, string];
    appropriate(browser: string): [string, string, string];
};
/**
 * Why a connection closed: the Boom `output.statusCode` of `connection.update.lastDisconnect.error`.
 *
 * A `<stream:error>` maps like WA Web WAWebHandleStreamError (`getErrorCodeFromStreamError`): `<conflict
 * type="replaced">` → connectionReplaced, any other `<conflict>` or code 516 → loggedOut, code 515 →
 * restartRequired, anything else (codes 401/403/406/409/5xx, `<ack>`, `<xml-not-well-formed>`) → connectionLost,
 * a reconnect, with the server's code in the Boom `data.code`. A `<failure reason>` keeps its reason as the status
 * code.
 */
export declare enum DisconnectReason {
    /** the socket closed without a stream error */
    connectionClosed = 428,
    /** reconnect: the connection dropped, or a stream error WA Web only reconnects on (server code in `data.code`) */
    connectionLost = 408,
    /** another client took over the session (`<conflict type="replaced">`): don't reconnect, don't log out */
    connectionReplaced = 440,
    timedOut = 408,
    /** the device was unlinked (`<failure reason=401>`, a `<conflict>` other than replaced, stream error code 516) */
    loggedOut = 401,
    /**
     * Account temporarily banned — the server reports an expiry. Not a logout: the
     * credentials stay valid, so do NOT wipe them, but retrying is pointless until it
     * lapses. Mirrors whatsmeow ConnectFailureTempBanned / Beeper's TemporaryBan.
     */
    temporaryBan = 402,
    /**
     * Account banned. WA Web labels this "BANNED"; whatsmeow treats it as a logout
     * (ConnectFailureUnknownLogout, covered by IsLoggedOut) — credentials are dead and
     * the device must be re-paired.
     */
    banned = 406,
    /** a `<failure reason=500>`. Stream errors and undecodable frames no longer produce it: they are connectionLost */
    badSession = 500,
    /** stream error code 515: reconnect (the server asks for it right after pairing) */
    restartRequired = 515,
    multideviceMismatch = 411,
    forbidden = 403,
    unavailableService = 503,
    /**
     * @deprecated no longer produced: stream error code 516 is a logout in WA Web (WAWebHandleStreamError
     * `startLogout`), reported as `loggedOut`
     */
    sessionInvalidated = 516
}
export type WAInitResponse = {
    ref: string;
    ttl: number;
    status: 200;
};
export type WABusinessHoursConfig = {
    day_of_week: string;
    mode: string;
    open_time?: number;
    close_time?: number;
};
export type WABusinessProfile = {
    description: string;
    email: string | undefined;
    business_hours: {
        timezone?: string;
        config?: WABusinessHoursConfig[];
        business_config?: WABusinessHoursConfig[];
    };
    website: string[];
    category?: string;
    wid?: string;
    address?: string;
};
export type CurveKeyPair = {
    private: Uint8Array;
    public: Uint8Array;
};
//# sourceMappingURL=index.d.ts.map