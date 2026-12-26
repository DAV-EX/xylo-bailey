import { proto } from '../../WAProto/index.js';
import type { WAMessage, WAMessageKey } from '../Types/index.js';
import { type BinaryNode } from '../WABinary/index.js';
import { type MediaDownloadOptions } from './messages-media.js';
/** mimetype of the encrypted bundle (WA Web WAWebMessageHistoryValidation, upstream Baileys faac341da8) */
export declare const GROUP_HISTORY_MIMETYPE = "application/protobuf";
/** WA Web AB group_history_message_count_limit (18405), default 100 */
export declare const GROUP_HISTORY_MESSAGE_COUNT_LIMIT = 100;
/** WA Web AB group_history_messages_time_limit_secs (18406): a sender shares the last 30 days */
export declare const GROUP_HISTORY_TIME_LIMIT_SECONDS: number;
/**
 * WA Web AB group_history_messages_time_limit_receiver_enforcement_secs (21313, 45 days): a receiver drops a message
 * with `t + 2 * limit < now` (WAWebGroupHistoryBundleProcessor), pinned messages out of the window excepted
 */
export declare const GROUP_HISTORY_RECEIVER_TIME_LIMIT_SECONDS: number;
/** WA Web AB group_history_bundle_time_limit_receiver_enforcement_secs (25910): a bundle is imported within 14 days */
export declare const GROUP_HISTORY_BUNDLE_TIME_LIMIT_SECONDS: number;
/** largest encrypted bundle a receiver downloads, and inflated bundle it decodes (fork bounds; WA Web sets none) */
export declare const GROUP_HISTORY_MAX_DOWNLOAD_BYTES: number;
export declare const GROUP_HISTORY_MAX_INFLATED_BYTES: number;
/** most records a receiver decodes from one bundle (a sender bundles at most 100 messages and a pin) */
export declare const GROUP_HISTORY_MAX_RECORDS = 5000;
export type GroupHistoryAssociatedMessageList = {
    messages: proto.IWebMessageInfo[];
    parentMessage?: proto.IMessageKey | null;
    associationType?: number | null;
};
/**
 * The plaintext of a bundle: WA Web `GroupHistory` (WAWebProtobufsGroupHistory.pb), not in WAProto: messages = 1,
 * uncountedAssociatedMessageLists = 2 (messages 1, parentMessage 2, associationType 3), commentMessages = 3,
 * outOfWindowPinnedMessages = 4, themeMessage = 5
 */
export type GroupHistory = {
    /** the messages in the window, newest first */
    messages: proto.IWebMessageInfo[];
    uncountedAssociatedMessageLists?: GroupHistoryAssociatedMessageList[];
    commentMessages?: proto.IWebMessageInfo[];
    /** pinned messages older than the window */
    outOfWindowPinnedMessages?: proto.IWebMessageInfo[];
    themeMessage?: proto.IWebMessageInfo;
};
/** the encoded `GroupHistory` (before compression) */
export declare const encodeGroupHistory: (history: GroupHistory) => Uint8Array;
/** a decoded `GroupHistory` (after decompression); unknown fields are skipped, at most GROUP_HISTORY_MAX_RECORDS */
export declare const decodeGroupHistory: (bytes: Uint8Array) => GroupHistory;
/** zlib (RFC 1950), as WA Web's fflate.zlibSync (WAWebSerializeGroupHistoryMessages) */
export declare const compressGroupHistory: (bytes: Uint8Array) => Buffer<ArrayBufferLike>;
export declare const decompressGroupHistory: (bytes: Uint8Array, maxOutputLength?: number) => Buffer<ArrayBufferLike>;
/** decompressGroupHistory off the event loop (zlib's thread pool), same limit: what a received bundle goes through */
export declare const decompressGroupHistoryAsync: (bytes: Uint8Array, maxOutputLength?: number) => Promise<Buffer>;
/** whether a disappearing message has expired by `now` (seconds); a kept-for-all one never does */
export declare const isExpiredDisappearingMessage: (msg: Pick<WAMessage, "message" | "messageTimestamp" | "ephemeralDuration" | "ephemeralStartTimestamp" | "keepInChat">, now: number) => boolean;
/** what a bundled message shows: the latest content of an edited message (either form), else its content */
export declare const groupHistoryContentOf: (message: proto.IMessage | null | undefined) => proto.IMessage | undefined;
/** whether a message goes into a bundle we send: what WA Web's sender bundles (isSentContent) */
export declare const isGroupHistoryShareableMessage: (msg: Pick<WAMessage, "message" | "messageStubType"> & {
    key?: WAMessageKey | null;
}) => boolean;
/** whether a message of a received bundle is imported: what WA Web's receiver takes (isImportedContent) */
export declare const isGroupHistoryImportableMessage: (msg: Pick<WAMessage, "message" | "messageStubType"> & {
    key?: WAMessageKey | null;
}) => boolean;
export type SelectGroupHistoryOptions = {
    /** seconds, defaults to now */
    now?: number;
    /** at most 100 (default) */
    limit?: number;
    /** at most 30 days (default) */
    timeLimitSeconds?: number;
};
/**
 * The messages WA Web would bundle (WAWebRetrieveMessagesForBundle): of the group, shareable, within the window, not
 * failed, not an expired disappearing message, newest first, at most `limit`. (WA Web also skips its own messages that
 * still wait for the server ack; stores keep Baileys' sends PENDING, so only failed ones are skipped.)
 */
export declare const selectGroupHistoryMessages: (groupJid: string, messages: WAMessage[], { now, limit, timeLimitSeconds }?: SelectGroupHistoryOptions) => WAMessage[];
/**
 * A stored message as WA Web puts it in a bundle (WAWebMessagePluginGenerateWebMessageInfo): the key from the
 * sender's view, the message (with its messageSecret, so add-ons to it decrypt), the timestamp and the add-on state;
 * receipts and other local state stay out. A revoked message goes as its REVOKE or ADMIN_REVOKE stub alone (WA Web
 * WAWebGenerateRevokeWebMessageInfo): a store that kept what it said (an anti-delete bot) must not hand it to new
 * members, so neither its content nor its secret, votes or event responses are bundled. An edited message goes in
 * WA Web's form (toWAWebEditedMessage)
 */
export declare const toGroupHistoryWebMessageInfo: (msg: WAMessage) => proto.IWebMessageInfo;
/** WA Web WAWebGroupsMexNotificationHandlers: the MEX notification of a change of who may share the history */
export declare const GROUP_SHARE_HISTORY_MODE_MEX_OP = "NotificationGroupMemberShareGroupHistoryModePropertyUpdate";
/** a group's share-mode change, as WA Web WAWebMexGroupPropertyUpdateNotificationHandler reads it */
export type GroupShareHistoryModeChange = {
    groupJid: string;
    /** WAWebGroupHistoryShareMode.getMemberShareGroupHistoryModeFromMexType: ALL_MEMBER_SHARE, anything else admin_share */
    mode: 'admin_share' | 'all_member_share';
    /** updated_by.id, and its phone number (updated_by.pn) */
    author?: string;
    authorPn?: string;
    /** seconds (update_time is in milliseconds) */
    timestamp?: number;
    /** lid_migration_state.addressing_mode: LID when it is LID or missing */
    addressingMode: 'lid' | 'pn';
};
/**
 * The `data` of a NotificationGroupMemberShareGroupHistoryModePropertyUpdate (WA Web
 * WAWebMexGroupPropertyUpdateNotificationHandler: `xwa2_notify_group_on_prop_change` { id, lid_migration_state,
 * properties { member_share_group_history_mode }, update_time, updated_by { id, notify_name, pn } }); undefined when it
 * names no group or has no properties (WA Web's handler throws on those, and the notification is nacked)
 */
export declare const parseGroupShareHistoryModeChange: (data: unknown) => GroupShareHistoryModeChange | undefined;
/** WA Web WAWebMessageHistoryValidation (bundles and notices): metadata with receivers, a window start, a count */
export declare const validateMessageHistoryMetadata: (metadata: proto.Message.IMessageHistoryMetadata | null | undefined) => void;
/** WA Web WAWebMessageHistoryValidation.validateMessageHistoryBundle; a 400 Boom when invalid */
export declare const validateMessageHistoryBundle: (bundle: proto.Message.IMessageHistoryBundle) => void;
/** whether one of our ids is among a bundle's or notice's historyReceivers */
export declare const isGroupHistoryReceiver: (metadata: proto.Message.IMessageHistoryMetadata | null | undefined, meIds: (string | null | undefined)[]) => boolean;
/** download, decrypt (media type group-history), check and inflate a bundle: the encoded GroupHistory */
export declare const downloadGroupHistoryBundleBytes: (bundle: proto.Message.IMessageHistoryBundle, opts?: MediaDownloadOptions) => Promise<Buffer>;
/** download, decrypt (media type group-history), check, inflate and decode a bundle */
export declare const downloadGroupHistoryBundle: (bundle: proto.Message.IMessageHistoryBundle, opts?: MediaDownloadOptions) => Promise<GroupHistory>;
/**
 * The bytes of each in-window message of an encoded GroupHistory, in the order decodeGroupHistory gives the messages
 * (WA Web GroupHistoryWithMessageBytesSpec: a reporting token is checked over the message's bytes as they were bundled,
 * not re-encoded); undefined for a message without content
 */
export declare const decodeGroupHistoryMessageBytes: (bytes: Uint8Array) => (Uint8Array | undefined)[];
/** one `<message>` of a bundle stanza's `<reporting>` */
export type GroupHistoryReportingInfo = {
    /** the bundled message's id (a revoked message's: its revoke's) */
    stanzaId: string;
    /** with the version it was computed for; none when the sender named the message without a token */
    reportingToken?: Uint8Array;
    version?: number;
    reportingTag?: Uint8Array;
};
/**
 * The `<reporting>` of a received bundle stanza (WA Web WAWebHandleMsgParser parseGHSReportingMetadata, read when the
 * stanza has an `<enc mediatype="group_history">`): a `<message id>` per bundled message with its `<reporting_token v>`
 * and `<reporting_tag>`. Undefined for any other stanza or when it names no message
 */
export declare const parseGroupHistoryReportingNode: (stanza: BinaryNode) => GroupHistoryReportingInfo[] | undefined;
/**
 * What a bundled message's reporting token says (WA Web WAWebWamEnumReportingTokenValidationFailureReason):
 * `missing` GROUP_HISTORY_MESSAGE_MISSING_FROM_PUBLIC_STANZA, `missing-secret` MISSING_MESSAGE_SECRET, `mismatch`
 * MISMATCH_REPORTING_TOKEN, `empty-content` EMPTY_REPORTING_TOKEN_CONTENT (a token for a message with no reporting
 * content), `unsupported-version` (a version other than 2: the fork computes the version 2 content only)
 */
export type GroupHistoryReportingCheck = 'valid' | 'missing' | 'missing-secret' | 'mismatch' | 'empty-content' | 'unsupported-version';
/**
 * Checks the reporting tokens of a received bundle's in-window messages like WA Web WAWebGroupHistoryReportingTokenValidator
 * (validateAndBuildReportingInfoRow): a message is looked up under its id (a revoked one under its revoke's, the stub's
 * parameter: WAWebGenerateGroupHistoryBundleMsgData originalStanzaIdMapping); its token is the HMAC of its reporting
 * content as bundled (`messageBytes`, aligned with `messages`), keyed from the bundle's secret, that id, the bundle
 * sender and the group (WAWebGroupHistoryReportingTokenGenerator), and matches when any token the stanza names for it
 * does. A message with no content matches when the stanza names it without a token. `senderJids` are the bundle
 * sender's addresses (its LID and phone number): a token keyed with either matches
 */
export declare const validateGroupHistoryReportingTokens: ({ messages, messageBytes, reporting, bundleSecret, senderJids, groupJid }: {
    messages: proto.IWebMessageInfo[];
    messageBytes: (Uint8Array | undefined)[];
    reporting: GroupHistoryReportingInfo[];
    bundleSecret: Uint8Array | null | undefined;
    senderJids: string[];
    groupJid: string;
}) => {
    index: number;
    stanzaId: string;
    check: GroupHistoryReportingCheck;
}[];
/**
 * A decoded bundle as messages of the group, the way WA Web WAWebGroupHistoryBundleProcessor imports one: the
 * messages, the pinned messages out of the window and the poll added options (the uncounted lists of association
 * POLL_ADD_OPTION); comments and the theme are not read (WA Web reads neither). A message the bundle sender sent
 * (`fromMe` in the bundle) is the sender's; another keeps its participant and is ours when it names us. Messages of
 * another chat, expired disappearing ones and those older than twice the receiver window (pins excepted) are dropped,
 * as are the types WA Web does not import (other stubs than REVOKE, view-once…). Each message is built anew from its
 * key, content, timestamp and the bundle fields WA Web keeps (a revoke without content), and gets
 * `groupHistoryIndividualMessageInfo.bundleMessageKey` = the bundle's key. Newest first.
 */
export declare const processGroupHistoryBundle: (bundleMessage: Pick<WAMessage, "key" | "participant">, history: GroupHistory, { meId, meLid, now }: {
    meId: string;
    meLid?: string;
    now?: number;
}) => WAMessage[];
/**
 * The `<reporting>` of a bundle (WA Web WAWebGroupHistoryReportingTokenGenerator,
 * WAWebGroupHistoryReportingTokenUtils.buildGroupHistoryReportingMessageStanza): one `<message id>` per bundled message
 * (messages, uncounted lists, comments, pins, in that order), with a `<reporting_token v>` keyed from the bundle's
 * messageSecret, the bundled message's id, our sender jid and the group, when the message has reporting content
 */
export declare const buildGroupHistoryReportingNode: (history: GroupHistory, bundleSecret: Uint8Array, senderJid: string, groupJid: string) => BinaryNode | undefined;
//# sourceMappingURL=group-history.d.ts.map