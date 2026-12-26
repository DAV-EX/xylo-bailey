import { LRUCache } from 'lru-cache';
import { STATUS_EXPIRY_SECONDS } from '../Defaults/index.js';
import { isJidStatusBroadcast, jidDecode, jidNormalizedUser } from '../WABinary/index.js';
/**
 * Default number of sent messages kept in memory for retry receipts (upstream Baileys c80a60661c, whatsmeow's
 * `recentMessagesSize` ring). There is no time limit: messages only leave when newer ones push them out.
 */
export const DEFAULT_RECENT_MESSAGES_SIZE = 256;
/** Number of sent statuses kept for retry receipts, apart from the other messages */
const RECENT_STATUSES_SIZE = 200;
/** upstream Baileys #2576 (M12): bookkeeping keyed by peer jid or message id is bounded */
const RETRY_BOOKKEEPING_SIZE = 10000;
const MESSAGE_KEY_SEPARATOR = '\u0000';
/** a fan-out to more devices than this keeps no receipt record (and gets no recipient check): bounds a cached entry */
const MAX_RECORDED_RECIPIENT_DEVICES = 10000;
/** chats whose last receipt record is kept for reuse by the next message with the same recipients */
const RECIPIENT_RECORDS_REUSED = 64;
/** Timeout for session recreation - 1 hour */
const RECREATE_SESSION_TIMEOUT = 60 * 60 * 1000; // 1 hour in milliseconds
const PHONE_REQUEST_DELAY = 3000;
/**
 * WA Web WAWebApiMessageInfoStore.getRetryEligibilityWithMetadata: a retry is answered only for a device in its user's
 * receipt record. `requester` is the requesting device, then the same device in its other addressing (PN / LID):
 * like WAWebProcessRetryKeyBundle the alternate is tried only when the first has no record. `userLevel` checks the
 * user only (a group: see messages-recv sendMessagesAgain)
 */
export const getRetryEligibility = (recipients, requester, { userLevel = false } = {}) => {
    for (const jid of requester) {
        const devices = jidDecode(jid)?.user ? recipients.get(jidNormalizedUser(jid)) : undefined;
        if (devices) {
            return userLevel || devices.includes(jidDecode(jid).device || 0) ? 'eligible' : 'delivered';
        }
    }
    return 'not-recipient';
};
/** the receipt record of a fan-out to these devices; none for an empty or oversized one */
const recipientRecordOf = (devices) => {
    if (!devices.length || devices.length > MAX_RECORDED_RECIPIENT_DEVICES) {
        return undefined;
    }
    const record = new Map();
    for (const jid of devices) {
        const decoded = jidDecode(jid);
        if (!decoded?.user) {
            continue;
        }
        const user = jidNormalizedUser(jid);
        const device = decoded.device || 0;
        const known = record.get(user);
        if (!known) {
            record.set(user, [device]);
        }
        else if (!known.includes(device)) {
            known.push(device);
        }
    }
    for (const known of record.values()) {
        known.sort((a, b) => a - b);
    }
    return record.size ? record : undefined;
};
const sameRecipientRecord = (a, b) => {
    if (a.size !== b.size) {
        return false;
    }
    for (const [user, devices] of a) {
        const other = b.get(user);
        if (!other || other.length !== devices.length || other.some((device, i) => device !== devices[i])) {
            return false;
        }
    }
    return true;
};
/**
 * Sent statuses by id. A viewer may ask for a status again at any point of its life (WA Web keeps it 24 h,
 * WAWebStatusModel), long after the general cache dropped it. One cache can serve every socket of an account, so a
 * reconnect keeps it. Expiry is checked on read: ttlAutopurge arms a timer per entry, and a day-long timer would
 * keep a closed socket's cache in memory.
 */
export const makeRecentStatusCache = () => new LRUCache({ max: RECENT_STATUSES_SIZE, ttl: STATUS_EXPIRY_SECONDS * 1000 });
/**
 * Sent messages by chat and id, the only messages a retry receipt is answered with (WA Web WAWebProcessRetryKeyBundle
 * looks the message up as `fromMe`). `max` messages (default 256), the least recently used dropped first, no time
 * limit (upstream Baileys c80a60661c). One cache can serve every socket of an account, so a reconnect keeps it.
 */
export const makeRecentMessageCache = (max = DEFAULT_RECENT_MESSAGES_SIZE) => new LRUCache({
    max: Number.isFinite(max) && max >= 1 ? Math.floor(max) : DEFAULT_RECENT_MESSAGES_SIZE
});
// Retry reason codes matching WhatsApp Web's Signal error codes.
export var RetryReason;
(function (RetryReason) {
    RetryReason[RetryReason["UnknownError"] = 0] = "UnknownError";
    RetryReason[RetryReason["SignalErrorNoSession"] = 1] = "SignalErrorNoSession";
    RetryReason[RetryReason["SignalErrorInvalidKey"] = 2] = "SignalErrorInvalidKey";
    RetryReason[RetryReason["SignalErrorInvalidKeyId"] = 3] = "SignalErrorInvalidKeyId";
    /** MAC verification failed - most common cause of decryption failures */
    RetryReason[RetryReason["SignalErrorInvalidMessage"] = 4] = "SignalErrorInvalidMessage";
    RetryReason[RetryReason["SignalErrorInvalidSignature"] = 5] = "SignalErrorInvalidSignature";
    RetryReason[RetryReason["SignalErrorFutureMessage"] = 6] = "SignalErrorFutureMessage";
    /** Explicit MAC failure - session is definitely out of sync */
    RetryReason[RetryReason["SignalErrorBadMac"] = 7] = "SignalErrorBadMac";
    RetryReason[RetryReason["SignalErrorInvalidSession"] = 8] = "SignalErrorInvalidSession";
    RetryReason[RetryReason["SignalErrorInvalidMsgKey"] = 9] = "SignalErrorInvalidMsgKey";
    RetryReason[RetryReason["BadBroadcastEphemeralSetting"] = 10] = "BadBroadcastEphemeralSetting";
    RetryReason[RetryReason["UnknownCompanionNoPrekey"] = 11] = "UnknownCompanionNoPrekey";
    RetryReason[RetryReason["AdvFailure"] = 12] = "AdvFailure";
    RetryReason[RetryReason["StatusRevokeDelay"] = 13] = "StatusRevokeDelay";
})(RetryReason || (RetryReason = {}));
/** Error codes that indicate a MAC failure and require immediate session recreation */
const MAC_ERROR_CODES = new Set([RetryReason.SignalErrorInvalidMessage, RetryReason.SignalErrorBadMac]);
export class MessageRetryManager {
    constructor(logger, maxMsgRetryCount, recentStatuses = makeRecentStatusCache(), recentMessagesMap = makeRecentMessageCache()) {
        this.logger = logger;
        this.recentStatuses = recentStatuses;
        this.recentMessagesMap = recentMessagesMap;
        this.sessionRecreateHistory = new LRUCache({
            max: RETRY_BOOKKEEPING_SIZE,
            ttl: RECREATE_SESSION_TIMEOUT * 2,
            ttlAutopurge: true
        });
        this.retryCounters = new LRUCache({
            max: RETRY_BOOKKEEPING_SIZE,
            ttl: 15 * 60 * 1000,
            ttlAutopurge: true,
            updateAgeOnGet: true
        }); // 15 minutes TTL
        this.baseKeys = new LRUCache({
            max: 1024,
            ttl: 15 * 60 * 1000,
            ttlAutopurge: true
        });
        /** the last receipt record per chat, reused while the recipients stay the same (a group's members) */
        this.lastRecipientRecords = new LRUCache({ max: RECIPIENT_RECORDS_REUSED });
        this.pendingPhoneRequests = {};
        this.maxMsgRetryCount = 5;
        this.statistics = {
            totalRetries: 0,
            successfulRetries: 0,
            failedRetries: 0,
            mediaRetries: 0,
            sessionRecreations: 0,
            phoneRequests: 0
        };
        this.maxMsgRetryCount = maxMsgRetryCount;
    }
    /**
     * Add a message we sent to the cache for retry handling. Only messages we sent belong here: a retry receipt is
     * answered by sending the cached message again under our identity (upstream Baileys bff9c116ad). A retry that
     * finds it leaves it for the next device that asks.
     */
    addRecentMessage(to, id, message, kind, extra) {
        const key = { to, id };
        const keyStr = this.keyToString(key);
        const recipients = extra?.recipients && this.reuseRecipientRecord(to, recipientRecordOf(extra.recipients));
        this.recentMessagesMap.set(keyStr, {
            message,
            timestamp: Date.now(),
            ...(kind ? { kind } : {}),
            ...(extra?.groupStatus ? { groupStatus: extra.groupStatus } : {}),
            ...(recipients ? { recipients } : {}),
            ...(extra?.biz ? { biz: extra.biz } : {})
        });
        this.logger.debug(`Added message to retry cache: ${to}/${id}`);
    }
    /**
     * WA Web WAWebMessageReceiptBatcher: a device that reported delivery of messages we sent to its user leaves their
     * receipt records (deviceNotDelivered), so its retry of them is refused. Returns the ids with no cached message under
     * the device's user (the caller may try its other addressing). The cache order is left alone.
     */
    markDelivered(ids, device) {
        const decoded = jidDecode(device);
        if (!decoded?.user) {
            return [...ids];
        }
        const user = jidNormalizedUser(device);
        const deviceId = decoded.device || 0;
        const missing = [];
        for (const id of ids) {
            const entry = this.recentMessagesMap.peek(this.keyToString({ to: user, id }));
            if (!entry) {
                missing.push(id);
                continue;
            }
            const devices = entry.recipients?.get(user);
            if (devices?.includes(deviceId)) {
                entry.recipients = new Map(entry.recipients).set(user, devices.filter(known => known !== deviceId));
            }
        }
        return missing;
    }
    /**
     * Add a sent status, with the users it went to, to the status cache. A successful or failed retry of one viewer
     * (markRetrySuccess / markRetryFailed) leaves it for the next viewer.
     */
    addRecentStatus(id, message, audience) {
        this.recentStatuses.set(id, { message, timestamp: Date.now(), audience, kind: 'status' });
        this.logger.debug(`Added status to retry cache: ${id} (${audience.length} users)`);
    }
    /**
     * Get a recent message from the cache (a status from the status cache first)
     */
    getRecentMessage(to, id) {
        const status = isJidStatusBroadcast(to) ? this.recentStatuses.get(id) : undefined;
        if (status) {
            return status;
        }
        const key = { to, id };
        const keyStr = this.keyToString(key);
        return this.recentMessagesMap.get(keyStr);
    }
    /**
     * Check if a session should be recreated based on retry count, history, and error code.
     * MAC errors (codes 4 and 7) trigger immediate session recreation regardless of timeout.
     */
    shouldRecreateSession(jid, hasSession, errorCode) {
        // If we don't have a session, always recreate
        if (!hasSession) {
            this.sessionRecreateHistory.set(jid, Date.now());
            this.statistics.sessionRecreations++;
            return {
                reason: "we don't have a Signal session with them",
                recreate: true
            };
        }
        // IMMEDIATE recreation for MAC errors - session is definitely out of sync
        if (errorCode !== undefined && MAC_ERROR_CODES.has(errorCode)) {
            this.sessionRecreateHistory.set(jid, Date.now());
            this.statistics.sessionRecreations++;
            this.logger.warn({ jid, errorCode: RetryReason[errorCode] }, 'MAC error detected, forcing immediate session recreation');
            return {
                reason: `MAC error (code ${errorCode}: ${RetryReason[errorCode]}), immediate session recreation`,
                recreate: true
            };
        }
        const now = Date.now();
        const prevTime = this.sessionRecreateHistory.get(jid);
        // If no previous recreation or it's been more than an hour
        if (!prevTime || now - prevTime > RECREATE_SESSION_TIMEOUT) {
            this.sessionRecreateHistory.set(jid, now);
            this.statistics.sessionRecreations++;
            return {
                reason: 'retry count > 1 and over an hour since last recreation',
                recreate: true
            };
        }
        return { reason: '', recreate: false };
    }
    /**
     * Parse error code from retry receipt's retry node.
     * Returns undefined if no error code is present.
     */
    parseRetryErrorCode(errorAttr) {
        if (errorAttr === undefined || errorAttr === '') {
            return undefined;
        }
        const code = parseInt(errorAttr, 10);
        if (Number.isNaN(code)) {
            return undefined;
        }
        // Validate it's a known RetryReason
        if (code >= RetryReason.UnknownError && code <= RetryReason.StatusRevokeDelay) {
            return code;
        }
        return RetryReason.UnknownError;
    }
    /**
     * Check if an error code indicates a MAC failure
     */
    isMacError(errorCode) {
        return errorCode !== undefined && MAC_ERROR_CODES.has(errorCode);
    }
    /**
     * Increment retry counter for a message
     */
    incrementRetryCount(messageId) {
        this.retryCounters.set(messageId, (this.retryCounters.get(messageId) || 0) + 1);
        this.statistics.totalRetries++;
        return this.retryCounters.get(messageId);
    }
    /**
     * Get retry count for a message
     */
    getRetryCount(messageId) {
        return this.retryCounters.get(messageId) || 0;
    }
    /**
     * Check if message has exceeded maximum retry attempts
     */
    hasExceededMaxRetries(messageId) {
        return this.getRetryCount(messageId) >= this.maxMsgRetryCount;
    }
    /**
     * Mark retry as successful. The sent message stays cached: another device of the chat may ask for it too.
     */
    markRetrySuccess(messageId) {
        this.statistics.successfulRetries++;
        // Clean up retry counter for successful message
        this.retryCounters.delete(messageId);
        this.cancelPendingPhoneRequest(messageId);
    }
    /**
     * Mark retry as failed (our retry requests for a received message ran out); the sent-message cache is not touched
     */
    markRetryFailed(messageId) {
        this.statistics.failedRetries++;
        this.retryCounters.delete(messageId);
        this.cancelPendingPhoneRequest(messageId);
    }
    /**
     * Schedule a phone request with delay
     */
    schedulePhoneRequest(messageId, callback, delay = PHONE_REQUEST_DELAY) {
        // Cancel any existing request for this message
        this.cancelPendingPhoneRequest(messageId);
        this.pendingPhoneRequests[messageId] = setTimeout(() => {
            delete this.pendingPhoneRequests[messageId];
            this.statistics.phoneRequests++;
            callback();
        }, delay);
        this.logger.debug(`Scheduled phone request for message ${messageId} with ${delay}ms delay`);
    }
    /**
     * Cancel pending phone request
     */
    cancelPendingPhoneRequest(messageId) {
        const timeout = this.pendingPhoneRequests[messageId];
        if (timeout) {
            clearTimeout(timeout);
            delete this.pendingPhoneRequests[messageId];
            this.logger.debug(`Cancelled pending phone request for message ${messageId}`);
        }
    }
    saveBaseKey(addr, msgId, baseKey) {
        this.baseKeys.set(`${addr}:${msgId}`, baseKey);
    }
    hasSameBaseKey(addr, msgId, baseKey) {
        const stored = this.baseKeys.get(`${addr}:${msgId}`);
        if (!stored || stored.length !== baseKey.length) {
            return false;
        }
        for (let i = 0; i < stored.length; i++) {
            if (stored[i] !== baseKey[i])
                return false;
        }
        return true;
    }
    deleteBaseKey(addr, msgId) {
        this.baseKeys.delete(`${addr}:${msgId}`);
    }
    /** the record kept for the chat's previous message when it lists the same recipients, else this one */
    reuseRecipientRecord(to, record) {
        if (!record) {
            return undefined;
        }
        const last = this.lastRecipientRecords.get(to);
        if (last && sameRecipientRecord(last, record)) {
            return last;
        }
        this.lastRecipientRecords.set(to, record);
        return record;
    }
    keyToString(key) {
        return `${key.to}${MESSAGE_KEY_SEPARATOR}${key.id}`;
    }
}
//# sourceMappingURL=message-retry-manager.js.map