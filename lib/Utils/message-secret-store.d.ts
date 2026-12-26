import { LRUCache } from 'lru-cache';
import { proto } from '../../WAProto/index.js';
import type { ChatMutation, MessageSecretRecord, SignalKeyStore, WAMessage, WAMessageKey } from '../Types/index.js';
import type { ILogger } from './logger.js';
/** a looked-up parent: the secret and, when known, the parent's send time (for the edit window) */
export type MessageSecretParent = {
    messageSecret: Buffer;
    timestampS?: number;
};
/** the LID/PN lookups the store uses to try a key's alternate form */
export type MessageSecretLidMapping = {
    getLIDForPN(pn: string): Promise<string | null | undefined>;
    getPNForLID(lid: string): Promise<string | null | undefined>;
    /**
     * the LIDs known locally for these PNs (LIDMappingStore: cache and key store, never a USync); used instead of
     * getLIDForPN when present
     */
    getKnownLIDsForPNs?(pns: string[]): Promise<{
        pn: string;
        lid: string;
    }[]>;
};
type KeysWithExit = SignalKeyStore & {
    exitTransaction?: <T>(work: () => Promise<T>) => Promise<T>;
};
/**
 * Key store id of a `message-secret` record: chat, sender and message id, each escaped, joined with `_`. Chat and
 * sender are user JIDs without device (as received: PN or LID); the sender of a message we sent is `me`. A lookup tries
 * the LID/PN alternate of the chat or sender too
 */
export declare const getMessageSecretRecordId: (chat: string, sender: string, id: string) => string;
/** the `messageSecret` of a message: its own messageContextInfo, or the one inside a futureproof/ephemeral wrapper */
export declare const getMessageSecret: (message: proto.IMessage | null | undefined) => Buffer | undefined;
/**
 * The messages whose add-ons have no time limit, so their secret is kept in the key store: polls (votes, poll edits,
 * added options) and events (responses, event edits). Edits of other messages are refused 20 min after the message
 * (WA Web WAWebMessageEditUtils), Meta AI answers come at once: those secrets are kept in memory only
 */
export declare const isLongLivedAddonTarget: (message: proto.IMessage | null | undefined) => boolean;
/**
 * Whether a chat's messages are reaction targets whose secret is needed at any time: a community announcement group
 * (WA Web groupMetadata.isCag, the `<default_sub_group>` child; WAWebIsCagGroupCache) takes reactions as
 * encReactionMessage sealed with the post's secret (WAWebReactionsMsgActionUtils, WAWebReactionEncryptMsgData).
 * `undefined` when it cannot tell. `history`: the records it decides are history-synced (`remember` with
 * `longLivedOnly`), and the answer should come from what is already known, without asking anyone
 */
export type LongLivedChatCheck = (chatJid: string, context?: {
    history?: boolean;
}) => boolean | undefined | Promise<boolean | undefined>;
/**
 * The in-memory secrets of an account (keyed by its `creds` object), shared by its sockets like the retry cache: a
 * reconnect keeps them, so an edit or a Meta AI reply that lands right after one still finds its parent
 */
export declare const recentMessageSecretsOf: (creds: object) => LRUCache<string, MessageSecretRecord, unknown>;
type MessageSecretStoreOptions = {
    keys: KeysWithExit;
    /** our own account (creds.me): id (PN) and lid */
    getMe: () => {
        id?: string;
        lid?: string;
    } | undefined;
    lidMapping?: MessageSecretLidMapping;
    logger?: ILogger;
    /** false: memory only, nothing is written to the key store (SocketConfig.storeMessageSecrets) */
    persist?: boolean;
    /** the in-memory secrets (`recentMessageSecretsOf`); a store of its own by default */
    recent?: LRUCache<string, MessageSecretRecord>;
};
/**
 * Keeps message secrets so add-ons decrypt without the app's `getMessage` (upstream Baileys #2978/#3030, reworked):
 *
 * - every message with a 32-byte secret, sent or received (not channels), is kept in memory (the most recent ones);
 * - polls and events are also written to the key store (`message-secret`), with a per-chat list of them
 *   (`message-secret-index`), updated under a per-chat lock, so a cleared or deleted chat can drop them — `SignalKeyStore`
 *   cannot list; so are the other messages of a group the long-lived chat check confirms (`setLongLivedChatCheck`: the
 *   socket names community announcement groups, whose reactions are sealed with the post's secret);
 * - a chat keeps at most 1000 of them in the key store (`MAX_STORED_PER_CHAT`): past that the oldest by send time are
 *   deleted in the same write (an older one's add-ons then need `getMessage`);
 * - a stored secret is never replaced by different bytes;
 * - like WA Web, which keeps the secret on the message and loses it with the message, a secret goes when its message is
 *   revoked by its author or deleted for me, when its chat is cleared or deleted (up to the action's range), and when
 *   the message expires (disappearing messages, statuses after 24 h): on the next lookup, and whenever its chat's list
 *   is read.
 *
 * Key store writes are batched on the next tick, outside any transaction; failures are logged, never thrown.
 */
export declare class MessageSecretStore {
    private readonly keys;
    private readonly getMe;
    private readonly lidMapping?;
    private readonly logger?;
    private readonly persist;
    private readonly recent;
    /** records waiting for the next flush, by record id, with the chat (as stored) they belong to */
    private pending;
    /** records kept for their chat's sake, waiting for its long-lived chat check: they go to `pending` if it confirms */
    private held;
    /** the running long-lived chat checks, one per chat (as stored), each settled within the timeout */
    private readonly chatChecks;
    /**
     * the records the running flush took and has not written yet: a delete takes them out, and the flush writes only
     * those still here (a flush writes one chat after another; a revoke of a later chat's record would come back)
     */
    private inFlight;
    /** which chats keep all their messages' secrets in the key store (setLongLivedChatCheck) */
    private longLivedChatCheck?;
    private flushScheduled;
    /** flushes run one after another */
    private flushing;
    /** a chat's records and list are read and written under its lock (a leaf lock: nothing is taken inside) */
    private readonly chatLocks;
    /** bumped on every delete: a key store read that raced one is not cached */
    private deletes;
    constructor(options: MessageSecretStoreOptions);
    /**
     * Which chats keep every message's secret in the key store, not only polls' and events': the socket names community
     * announcement groups, whose reactions are sealed with the post's secret long after the memory forgot it. Asked about
     * a group when one of its messages with a secret is kept, one check per group at a time (the records that come in
     * meanwhile share it), with `history` for history-synced records; outside any lock and the write queue, so a slow
     * check holds no other write. A chat it does not confirm within 2 s (false, undefined, a throw, no answer) keeps those
     * records' secrets in memory as before. `undefined` removes it
     */
    setLongLivedChatCheck(check: LongLivedChatCheck | undefined): void;
    /**
     * Keep the secret of one message, if it has one. With `longLivedOnly` (history sync), only a poll's or an event's,
     * or one of a chat the long-lived chat check confirms: old messages are past their edit window, and would push the
     * recent ones out of memory. Never throws
     */
    remember(msg: Pick<WAMessage, 'key' | 'message' | 'messageTimestamp' | 'ephemeralDuration'>, { longLivedOnly }?: {
        longLivedOnly?: boolean;
    }): void;
    /** Keep the secrets of received or synced messages (see `remember`). Never throws */
    rememberMessages(messages: Iterable<WAMessage>, options?: {
        longLivedOnly?: boolean;
    }): void;
    /**
     * The secret of the message with this key (from our perspective: `fromMe` = we sent it), from memory or the key
     * store, under the key's chat/sender or their LID/PN alternate. Never throws
     */
    get(key: WAMessageKey): Promise<MessageSecretParent | undefined>;
    /**
     * The keys (from our perspective) of the messages with this id whose secret is kept in this chat, under any sender,
     * from memory and the chat's list in the key store; expired ones are left out. An edit names its parent by a key its
     * sender writes: the parent's author is the one in the record. Never throws
     */
    findKeys(chatJid: string, msgId: string): Promise<WAMessageKey[]>;
    /**
     * Write the queued records now (they are written on the next tick anyway), and those waiting for their chat's
     * long-lived chat check once it has answered or timed out. Never throws
     */
    flush(): Promise<void>;
    /**
     * Drop the secret of a message (any sender, both forms of a 1:1 chat): WA Web drops it with the message when it is
     * deleted for me. For a received or sent REVOKE use `applyRevoke`, which drops only the author's. Never throws
     */
    forget(chatJid: string, msgId: string): Promise<void>;
    /**
     * Drop the secret of the message a REVOKE names, as WA Web drops it with the message (WAWebDBProcessRevokeMsgs keeps
     * no secret on the tombstone): only the record of the author the revoke's key names from our side, and only when the
     * revoke comes from that author (WAWebDBProcessRevokeMsgs:553-573: the revoked key's chat, participant and fromMe
     * equal the revoke's own; LID and PN forms alike). An admin revoke of another member's message, which this side does
     * not authorise, leaves it. Not a REVOKE: nothing. Never throws
     */
    applyRevoke({ key, message }: Pick<WAMessage, 'key' | 'message'>): Promise<void>;
    /**
     * Drop the secrets of a chat, as WA Web does when the chat is cleared or deleted: with `untilS`, only those of
     * messages sent at or before it (the action's message range); records without a send time go too. Never throws
     */
    forgetChat(chatJid: string, untilS?: number): Promise<void>;
    /**
     * The app-state actions that delete messages: delete for me, clear chat, delete chat (a REMOVE is a no-op, WA Web
     * R19). Others are ignored. Never throws
     */
    applySyncAction({ syncAction, index, operation }: ChatMutation): Promise<void>;
    /** the chat (as stored) and sender of a key's record; undefined when the key cannot name them */
    private recordParts;
    /**
     * a JID and its LID/PN alternate, without device; ours from creds, others from what the mapping store knows locally:
     * the store's lookups run on every revoke, app-state delete and add-on, and must not query the server (USync)
     */
    private forms;
    /** the forms a chat may be stored under: a 1:1 chat as PN or LID, a group or broadcast as is */
    private chatForms;
    /** the record ids a key may be stored under, the key as given first */
    private candidateIds;
    private scheduleFlush;
    /** the queued records, written one flush after another (the checks are not waited for: they queue when confirmed) */
    private flushQueued;
    /**
     * keep a record for its chat's sake if the long-lived chat check confirms the chat: one check per chat at a time, run
     * outside the write queue (a slow one holds no other write); the records that come in meanwhile share its answer
     */
    private holdForChatCheck;
    /** whether the long-lived chat check confirms a chat within LONG_LIVED_CHAT_CHECK_TIMEOUT_MS. Never throws */
    private confirmChat;
    /**
     * Key store work runs outside the caller's transaction: a write queued inside one (relayMessage runs in the
     * meId transaction) would land in a context that has already committed and be lost
     */
    private detached;
    /** a record waiting for a flush (or for its chat's check) or taken by the running one */
    private queued;
    private flushPending;
    /** one chat's new records (those of the running flush a delete has not taken out) and its list, under its lock */
    private writeChat;
    /** drop the records of a chat (both forms of a 1:1 chat) that `match`, from memory and the key store */
    private dropFromChat;
    /**
     * Under the chat's lock, drop the key store records of one chat (as stored) that `match` and the expired ones, rows
     * and list in one write
     */
    private dropStored;
}
export {};
//# sourceMappingURL=message-secret-store.d.ts.map