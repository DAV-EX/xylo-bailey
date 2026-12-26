import { LRUCache } from 'lru-cache';
import type { proto } from '../../WAProto/index.js';
import { type BinaryNode } from '../WABinary/index.js';
import type { ILogger } from './logger.js';
/**
 * Default number of sent messages kept in memory for retry receipts (upstream Baileys c80a60661c, whatsmeow's
 * `recentMessagesSize` ring). There is no time limit: messages only leave when newer ones push them out.
 */
export declare const DEFAULT_RECENT_MESSAGES_SIZE = 256;
export interface RecentMessageKey {
    to: string;
    id: string;
}
/**
 * How a cached message was sent, for the retry that asks for it again: a plain message (`message`, also when unset),
 * a status post (`status`) or a group history bundle (`group-history`), which must not be resent through the group
 * resend path
 */
export type RecentMessageKind = 'message' | 'status' | 'group-history';
export interface RecentMessage {
    message: proto.IMessage;
    timestamp: number;
    /** a status: the users it was sent to */
    audience?: string[];
    /** how it was sent; unset for a plain message */
    kind?: RecentMessageKind;
    /**
     * it was sent with <meta is_group_status="true"> (an add-on to a group status, or a post in the `'meta'` shape, which
     * was typed by its content): a resend names it again (WA Web WAWebAddonRetryRequestUtils)
     */
    groupStatus?: {
        typedByContent: boolean;
    };
    /**
     * the receipt record: each user the message went to, with its devices that have not reported delivery (WA Web
     * WAWebApiMessageInfoStore, receiverUserJid -> deviceNotDelivered). Unset when not recorded. Never changed in
     * place: messages sent to the same recipients share one, a delivery replaces it
     */
    recipients?: RecentMessageRecipients;
    /**
     * the caller's own <biz> node of the send: a resend, which passes no additionalNodes, carries it instead of the one
     * relayMessage derives from the content (kept as long as the message, bounded by the cache)
     */
    biz?: BinaryNode;
}
/** user jid -> the devices (0 = the phone) that have not reported delivery */
export type RecentMessageRecipients = ReadonlyMap<string, readonly number[]>;
/**
 * WA Web WAWebApiMessageInfoStore.RetryEligibilityResult: `eligible`; `not-recipient` (no record for the user,
 * INELIGIBLE_RECORD_MISSING); `delivered` (the user's record does not list the device: it reported delivery or the
 * message never went to it, INELIGIBLE_ALREADY_DELIVERED)
 */
export type RetryEligibility = 'eligible' | 'not-recipient' | 'delivered';
/**
 * WA Web WAWebApiMessageInfoStore.getRetryEligibilityWithMetadata: a retry is answered only for a device in its user's
 * receipt record. `requester` is the requesting device, then the same device in its other addressing (PN / LID):
 * like WAWebProcessRetryKeyBundle the alternate is tried only when the first has no record. `userLevel` checks the
 * user only (a group: see messages-recv sendMessagesAgain)
 */
export declare const getRetryEligibility: (recipients: RecentMessageRecipients, requester: readonly string[], { userLevel }?: {
    userLevel?: boolean;
}) => RetryEligibility;
export type RecentStatusCache = LRUCache<string, RecentMessage>;
export type RecentMessageCache = LRUCache<string, RecentMessage>;
/**
 * Sent statuses by id. A viewer may ask for a status again at any point of its life (WA Web keeps it 24 h,
 * WAWebStatusModel), long after the general cache dropped it. One cache can serve every socket of an account, so a
 * reconnect keeps it. Expiry is checked on read: ttlAutopurge arms a timer per entry, and a day-long timer would
 * keep a closed socket's cache in memory.
 */
export declare const makeRecentStatusCache: () => RecentStatusCache;
/**
 * Sent messages by chat and id, the only messages a retry receipt is answered with (WA Web WAWebProcessRetryKeyBundle
 * looks the message up as `fromMe`). `max` messages (default 256), the least recently used dropped first, no time
 * limit (upstream Baileys c80a60661c). One cache can serve every socket of an account, so a reconnect keeps it.
 */
export declare const makeRecentMessageCache: (max?: number) => RecentMessageCache;
export interface SessionRecreateHistory {
    [jid: string]: number;
}
export interface RetryCounter {
    [messageId: string]: number;
}
export type PendingPhoneRequest = Record<string, ReturnType<typeof setTimeout>>;
export interface RetryStatistics {
    totalRetries: number;
    successfulRetries: number;
    failedRetries: number;
    mediaRetries: number;
    sessionRecreations: number;
    phoneRequests: number;
}
export declare enum RetryReason {
    UnknownError = 0,
    SignalErrorNoSession = 1,
    SignalErrorInvalidKey = 2,
    SignalErrorInvalidKeyId = 3,
    /** MAC verification failed - most common cause of decryption failures */
    SignalErrorInvalidMessage = 4,
    SignalErrorInvalidSignature = 5,
    SignalErrorFutureMessage = 6,
    /** Explicit MAC failure - session is definitely out of sync */
    SignalErrorBadMac = 7,
    SignalErrorInvalidSession = 8,
    SignalErrorInvalidMsgKey = 9,
    BadBroadcastEphemeralSetting = 10,
    UnknownCompanionNoPrekey = 11,
    AdvFailure = 12,
    StatusRevokeDelay = 13
}
export declare class MessageRetryManager {
    private logger;
    private recentStatuses;
    private recentMessagesMap;
    private sessionRecreateHistory;
    private retryCounters;
    private baseKeys;
    /** the last receipt record per chat, reused while the recipients stay the same (a group's members) */
    private lastRecipientRecords;
    private pendingPhoneRequests;
    private readonly maxMsgRetryCount;
    private statistics;
    constructor(logger: ILogger, maxMsgRetryCount: number, recentStatuses?: RecentStatusCache, recentMessagesMap?: RecentMessageCache);
    /**
     * Add a message we sent to the cache for retry handling. Only messages we sent belong here: a retry receipt is
     * answered by sending the cached message again under our identity (upstream Baileys bff9c116ad). A retry that
     * finds it leaves it for the next device that asks.
     */
    addRecentMessage(to: string, id: string, message: proto.IMessage, kind?: RecentMessageKind, extra?: Pick<RecentMessage, 'groupStatus' | 'biz'> & {
        /** the devices the message went to (WA Web createOrMergeReceiptRecords), for the retry check */
        recipients?: readonly string[];
    }): void;
    /**
     * WA Web WAWebMessageReceiptBatcher: a device that reported delivery of messages we sent to its user leaves their
     * receipt records (deviceNotDelivered), so its retry of them is refused. Returns the ids with no cached message under
     * the device's user (the caller may try its other addressing). The cache order is left alone.
     */
    markDelivered(ids: readonly string[], device: string): string[];
    /**
     * Add a sent status, with the users it went to, to the status cache. A successful or failed retry of one viewer
     * (markRetrySuccess / markRetryFailed) leaves it for the next viewer.
     */
    addRecentStatus(id: string, message: proto.IMessage, audience: string[]): void;
    /**
     * Get a recent message from the cache (a status from the status cache first)
     */
    getRecentMessage(to: string, id: string): RecentMessage | undefined;
    /**
     * Check if a session should be recreated based on retry count, history, and error code.
     * MAC errors (codes 4 and 7) trigger immediate session recreation regardless of timeout.
     */
    shouldRecreateSession(jid: string, hasSession: boolean, errorCode?: RetryReason): {
        reason: string;
        recreate: boolean;
    };
    /**
     * Parse error code from retry receipt's retry node.
     * Returns undefined if no error code is present.
     */
    parseRetryErrorCode(errorAttr: string | undefined): RetryReason | undefined;
    /**
     * Check if an error code indicates a MAC failure
     */
    isMacError(errorCode: RetryReason | undefined): boolean;
    /**
     * Increment retry counter for a message
     */
    incrementRetryCount(messageId: string): number;
    /**
     * Get retry count for a message
     */
    getRetryCount(messageId: string): number;
    /**
     * Check if message has exceeded maximum retry attempts
     */
    hasExceededMaxRetries(messageId: string): boolean;
    /**
     * Mark retry as successful. The sent message stays cached: another device of the chat may ask for it too.
     */
    markRetrySuccess(messageId: string): void;
    /**
     * Mark retry as failed (our retry requests for a received message ran out); the sent-message cache is not touched
     */
    markRetryFailed(messageId: string): void;
    /**
     * Schedule a phone request with delay
     */
    schedulePhoneRequest(messageId: string, callback: () => void, delay?: number): void;
    /**
     * Cancel pending phone request
     */
    cancelPendingPhoneRequest(messageId: string): void;
    saveBaseKey(addr: string, msgId: string, baseKey: Uint8Array): void;
    hasSameBaseKey(addr: string, msgId: string, baseKey: Uint8Array): boolean;
    deleteBaseKey(addr: string, msgId: string): void;
    /** the record kept for the chat's previous message when it lists the same recipients, else this one */
    private reuseRecipientRecord;
    private keyToString;
}
//# sourceMappingURL=message-retry-manager.d.ts.map