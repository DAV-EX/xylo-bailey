import type { EventEmitter } from 'events';
import { proto } from '../../WAProto/index.js';
import type { AuthenticationCreds, BaileysEventEmitter, GroupMetadata, MessageRelayOptions, SignalKeyStoreWithTransaction, WAMediaUploadFunction, WAMessage, WAMessageKey } from '../Types/index.js';
import type { ILogger } from '../Utils/logger.js';
import type { MessageRetryManager } from '../Utils/message-retry-manager.js';
import type { MessageSecretStore } from '../Utils/message-secret-store.js';
import type { MediaHostsProvider } from '../Utils/messages-media.js';
import { type BinaryNode } from '../WABinary/index.js';
/** received bundles waiting for their auto-import, besides the one importing (fork bound; WA Web sets none) */
export declare const GROUP_HISTORY_AUTO_IMPORT_QUEUE_LIMIT = 16;
export type SendGroupHistoryOptions = {
    /** at most 100 messages (WA Web group_history_message_count_limit), the default */
    limit?: number;
    /** a shorter window than WA Web's 30 days; a longer one is cut to 30 days */
    timeLimitSeconds?: number;
    /**
     * the messages pinned in the group, most recently pinned first: the latest one, when it is older than the window
     * and not media, goes along as an out-of-window pin (WA Web WAWebRetrieveOutOfWindowPinsForBundle)
     */
    pinnedMessages?: WAMessage[];
    /** send the MessageHistoryNotice to the group after the bundle (default true, as WA Web) */
    sendNotice?: boolean;
    /** upload timeout of the bundle */
    mediaUploadTimeoutMs?: number;
};
export type SendGroupHistoryResult = {
    /** the MessageHistoryBundle message, sent to the receivers and our own devices */
    bundle: WAMessage;
    /** the MessageHistoryNotice sent to the group after the bundle was acked, unless `sendNotice` is false */
    notice?: WAMessage;
    /** the keys of the bundled messages */
    sharedMessageKeys: WAMessageKey[];
};
type GroupHistorySenderDeps = {
    authState: {
        creds: AuthenticationCreds;
        keys: SignalKeyStoreWithTransaction;
    };
    logger: ILogger;
    groupMetadata: (jid: string) => Promise<GroupMetadata>;
    cachedGroupMetadata?: (jid: string) => Promise<GroupMetadata | undefined>;
    getUSyncDevices: (jids: string[], useCache: boolean, ignoreZeroDevices: boolean) => Promise<{
        jid: string;
    }[]>;
    assertSessions: (jids: string[], force?: boolean) => Promise<boolean>;
    createParticipantNodes: (recipientJids: string[], message: proto.IMessage, extraAttrs?: BinaryNode['attrs']) => Promise<{
        nodes: BinaryNode[];
        shouldIncludeDeviceIdentity: boolean;
    }>;
    isOwnDevice: (jid: string) => boolean;
    sendNode: (node: BinaryNode) => Promise<void>;
    /** the socket's websocket: its `frame` events carry the bundle's ack (watchBundleAck), its `close` ends the wait */
    ws: Pick<EventEmitter, 'on' | 'off'>;
    /** the socket's events: a `connection.update` close ends the wait too (a local end() drops the ws listeners first) */
    ev?: Pick<BaileysEventEmitter, 'on' | 'off'>;
    /** SocketConfig.defaultQueryTimeoutMs: bounds the bundle's ack wait (60 s when unset) */
    defaultQueryTimeoutMs?: number;
    upload: WAMediaUploadFunction;
    relayMessage: (jid: string, message: proto.IMessage, options: MessageRelayOptions) => Promise<string>;
    messageRetryManager: MessageRetryManager | null;
    /** emitOwnEvents: upserts our own sends */
    emitOwnMessage: (msg: WAMessage) => void;
};
/**
 * The server's ack of the bundle stanza `id` sent to `to` (`<ack class="message" id from=group>`), watched on the
 * socket's `frame` event as frames arrive, before the stanza queue (like the channel and parent acks: messages-send
 * sendNewsletterStanza, makeMessageAckTracker). Nothing is taken off the queue: the ack still reaches the CB:ack handler
 * (an error's ERROR update, the 479 sender-key reset), which a wait by tag (waitForMessage) kept from it. Rejects 408
 * after `timeoutMs`, 428 when the websocket or the connection closes, and when `signal` aborts; it leaves no listener
 * behind either way
 */
export declare const watchBundleAck: (ws: Pick<EventEmitter, "on" | "off">, ev: Pick<BaileysEventEmitter, "on" | "off"> | undefined, { id, to, timeoutMs, signal }: {
    id: string;
    to: string;
    timeoutMs: number;
    signal?: AbortSignal;
}) => Promise<BinaryNode>;
/**
 * `sendGroupHistory` (WA Web WAWebSendHistoryBundleAction, upstream Baileys 6e92d22ab7): recent messages of a group,
 * picked like WA Web (WAWebRetrieveMessagesForBundle: the last 30 days, at most 100, supported types), packed in a
 * `GroupHistory` (WAWebSerializeGroupHistoryMessages: messages + out-of-window pins, zlib), encrypted and uploaded as
 * media type `group-history`, sent as a MessageHistoryBundle by a group-direct fanout (WAWebSendMsgCreateFanoutStanza:
 * `<message to=group type=media>` with one pairwise `<enc mediatype=group_history>` per device of the receivers and of
 * our own account, our devices getting a deviceSentMessage, plus an empty `<enc type=skmsg mediatype=group_history/>`,
 * WAWebGroupHistorySendGroupMsgJobUtils: receivers that are members, and our own LID or PN as the group addresses
 * us), with a `<reporting>` token per bundled message (WAWebGroupHistoryReportingTokenGenerator). Once the server acks
 * it, a MessageHistoryNotice goes to the group (`<meta appdata="group_history">`). The bundle is cached for retries as
 * kind `group-history`: a retry resends it to the device that asked only (one of its receivers or our own), never as a
 * group message. Nothing is sent unless the app calls this (WA Web AB group_history_send defaults off).
 */
export declare const makeGroupHistorySender: (deps: GroupHistorySenderDeps) => (groupJid: string, receivers: string[], messages: WAMessage[], options?: SendGroupHistoryOptions) => Promise<SendGroupHistoryResult>;
/** whether a retry requester may get a bundle again: our own device, or one of its receivers in either addressing */
export declare const isGroupHistoryRetryAllowed: (bundle: proto.Message.IMessageHistoryBundle, requester: string, me: {
    id: string;
    lid?: string;
}, alternateOf: (jid: string) => Promise<string | null | undefined>) => Promise<boolean>;
type GroupHistoryImporterDeps = {
    getMe: () => {
        id: string;
        lid?: string;
    };
    ev: BaileysEventEmitter;
    logger: ILogger;
    mediaHosts?: MediaHostsProvider;
    options?: RequestInit;
    messageSecretStore?: Pick<MessageSecretStore, 'rememberMessages'>;
};
/**
 * The import of a received bundle (WA Web WAWebGroupHistoryBundleProcessor, WAWebDownloadHistoryBundleAction, upstream
 * Baileys 1374b07142). `importGroupHistoryBundle(msg)` takes a bundle WA Web would process
 * (WAWebGroupHistoryUtils.isValidHistoryBundleToProcess: from someone else in a group, naming us in historyReceivers,
 * at most 14 days old), downloads and decodes it and emits its messages in `messaging-history.set` (no syncType: no
 * history-sync chunk), each with `groupHistoryIndividualMessageInfo.bundleMessageKey`. `maybeAutoImport` does that
 * once per bundle when SocketConfig.autoImportGroupHistory is on (WA Web AB group_history_receive, default off), one
 * bundle at a time, at most GROUP_HISTORY_AUTO_IMPORT_QUEUE_LIMIT waiting (more are dropped with a warning).
 * `noteBundleStanza` keeps the `<reporting>` of each bundle stanza this socket receives, so the import checks the
 * bundled messages' reporting tokens (checkReportingTokens).
 */
export declare const makeGroupHistoryImporter: (deps: GroupHistoryImporterDeps) => {
    importGroupHistoryBundle: (message: WAMessage) => Promise<WAMessage[]>;
    maybeAutoImport: (message: WAMessage) => void;
    noteBundleStanza: (message: WAMessage, stanza: BinaryNode) => void;
};
export {};
//# sourceMappingURL=group-history.d.ts.map