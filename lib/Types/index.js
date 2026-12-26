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
/**
 * Why a connection closed: the Boom `output.statusCode` of `connection.update.lastDisconnect.error`.
 *
 * A `<stream:error>` maps like WA Web WAWebHandleStreamError (`getErrorCodeFromStreamError`): `<conflict
 * type="replaced">` → connectionReplaced, any other `<conflict>` or code 516 → loggedOut, code 515 →
 * restartRequired, anything else (codes 401/403/406/409/5xx, `<ack>`, `<xml-not-well-formed>`) → connectionLost,
 * a reconnect, with the server's code in the Boom `data.code`. A `<failure reason>` keeps its reason as the status
 * code.
 */
export var DisconnectReason;
(function (DisconnectReason) {
    /** the socket closed without a stream error */
    DisconnectReason[DisconnectReason["connectionClosed"] = 428] = "connectionClosed";
    /** reconnect: the connection dropped, or a stream error WA Web only reconnects on (server code in `data.code`) */
    DisconnectReason[DisconnectReason["connectionLost"] = 408] = "connectionLost";
    /** another client took over the session (`<conflict type="replaced">`): don't reconnect, don't log out */
    DisconnectReason[DisconnectReason["connectionReplaced"] = 440] = "connectionReplaced";
    DisconnectReason[DisconnectReason["timedOut"] = 408] = "timedOut";
    /** the device was unlinked (`<failure reason=401>`, a `<conflict>` other than replaced, stream error code 516) */
    DisconnectReason[DisconnectReason["loggedOut"] = 401] = "loggedOut";
    /**
     * Account temporarily banned — the server reports an expiry. Not a logout: the
     * credentials stay valid, so do NOT wipe them, but retrying is pointless until it
     * lapses. Mirrors whatsmeow ConnectFailureTempBanned / Beeper's TemporaryBan.
     */
    DisconnectReason[DisconnectReason["temporaryBan"] = 402] = "temporaryBan";
    /**
     * Account banned. WA Web labels this "BANNED"; whatsmeow treats it as a logout
     * (ConnectFailureUnknownLogout, covered by IsLoggedOut) — credentials are dead and
     * the device must be re-paired.
     */
    DisconnectReason[DisconnectReason["banned"] = 406] = "banned";
    /** a `<failure reason=500>`. Stream errors and undecodable frames no longer produce it: they are connectionLost */
    DisconnectReason[DisconnectReason["badSession"] = 500] = "badSession";
    /** stream error code 515: reconnect (the server asks for it right after pairing) */
    DisconnectReason[DisconnectReason["restartRequired"] = 515] = "restartRequired";
    DisconnectReason[DisconnectReason["multideviceMismatch"] = 411] = "multideviceMismatch";
    DisconnectReason[DisconnectReason["forbidden"] = 403] = "forbidden";
    DisconnectReason[DisconnectReason["unavailableService"] = 503] = "unavailableService";
    /**
     * @deprecated no longer produced: stream error code 516 is a logout in WA Web (WAWebHandleStreamError
     * `startLogout`), reported as `loggedOut`
     */
    DisconnectReason[DisconnectReason["sessionInvalidated"] = 516] = "sessionInvalidated";
})(DisconnectReason || (DisconnectReason = {}));
//# sourceMappingURL=index.js.map