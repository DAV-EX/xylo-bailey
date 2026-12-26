import { Boom } from '@hapi/boom';
import { createHash } from 'crypto';
import $protobuf from 'protobufjs/minimal.js';
import { promisify } from 'util';
import { deflateSync, inflate, inflateSync } from 'zlib';
import { proto } from '../../WAProto/index.js';
import { areJidsSameUser, getBinaryNodeChild, getBinaryNodeChildren, isJidGroup, jidNormalizedUser } from '../WABinary/index.js';
import { toNumber } from './generics.js';
import { normalizeMessageContent } from './messages.js';
import { downloadContentFromMessage } from './messages-media.js';
import { getBundledMessageReportingToken } from './reporting-utils.js';
/** mimetype of the encrypted bundle (WA Web WAWebMessageHistoryValidation, upstream Baileys faac341da8) */
export const GROUP_HISTORY_MIMETYPE = 'application/protobuf';
/** WA Web AB group_history_message_count_limit (18405), default 100 */
export const GROUP_HISTORY_MESSAGE_COUNT_LIMIT = 100;
/** WA Web AB group_history_messages_time_limit_secs (18406): a sender shares the last 30 days */
export const GROUP_HISTORY_TIME_LIMIT_SECONDS = 30 * 24 * 60 * 60;
/**
 * WA Web AB group_history_messages_time_limit_receiver_enforcement_secs (21313, 45 days): a receiver drops a message
 * with `t + 2 * limit < now` (WAWebGroupHistoryBundleProcessor), pinned messages out of the window excepted
 */
export const GROUP_HISTORY_RECEIVER_TIME_LIMIT_SECONDS = 45 * 24 * 60 * 60;
/** WA Web AB group_history_bundle_time_limit_receiver_enforcement_secs (25910): a bundle is imported within 14 days */
export const GROUP_HISTORY_BUNDLE_TIME_LIMIT_SECONDS = 14 * 24 * 60 * 60;
/** largest encrypted bundle a receiver downloads, and inflated bundle it decodes (fork bounds; WA Web sets none) */
export const GROUP_HISTORY_MAX_DOWNLOAD_BYTES = 16 * 1024 * 1024;
export const GROUP_HISTORY_MAX_INFLATED_BYTES = 64 * 1024 * 1024;
/** most records a receiver decodes from one bundle (a sender bundles at most 100 messages and a pin) */
export const GROUP_HISTORY_MAX_RECORDS = 5000;
/** MessageAssociation.AssociationType.POLL_ADD_OPTION: the only uncounted list WA Web reads */
const POLL_ADD_OPTION_ASSOCIATION = proto.MessageAssociation.AssociationType.POLL_ADD_OPTION;
const LENGTH_DELIMITED = 2;
const tagOf = (field, wireType) => (field << 3) | wireType;
const writeInfo = (writer, field, info) => proto.WebMessageInfo.encode(info, writer.uint32(tagOf(field, LENGTH_DELIMITED)).fork()).ldelim();
/** the encoded `GroupHistory` (before compression) */
export const encodeGroupHistory = (history) => {
    const writer = $protobuf.Writer.create();
    for (const msg of history.messages) {
        writeInfo(writer, 1, msg);
    }
    for (const list of history.uncountedAssociatedMessageLists || []) {
        writer.uint32(tagOf(2, LENGTH_DELIMITED)).fork();
        for (const msg of list.messages) {
            writeInfo(writer, 1, msg);
        }
        if (list.parentMessage) {
            proto.MessageKey.encode(list.parentMessage, writer.uint32(tagOf(2, LENGTH_DELIMITED)).fork()).ldelim();
        }
        if (typeof list.associationType === 'number') {
            writer.uint32(tagOf(3, 0)).int32(list.associationType);
        }
        writer.ldelim();
    }
    for (const msg of history.commentMessages || []) {
        writeInfo(writer, 3, msg);
    }
    for (const msg of history.outOfWindowPinnedMessages || []) {
        writeInfo(writer, 4, msg);
    }
    if (history.themeMessage) {
        writeInfo(writer, 5, history.themeMessage);
    }
    return writer.finish();
};
/** a decoded `GroupHistory` (after decompression); unknown fields are skipped, at most GROUP_HISTORY_MAX_RECORDS */
export const decodeGroupHistory = (bytes) => {
    const history = { messages: [] };
    let records = 0;
    const count = () => {
        if (++records > GROUP_HISTORY_MAX_RECORDS) {
            throw new Boom('group history bundle has too many records', { statusCode: 413 });
        }
    };
    const reader = $protobuf.Reader.create(bytes);
    while (reader.pos < reader.len) {
        const tag = reader.uint32();
        const field = tag >>> 3;
        if ((tag & 7) !== LENGTH_DELIMITED || field < 1 || field > 5) {
            reader.skipType(tag & 7);
            continue;
        }
        count();
        const length = reader.uint32();
        if (field === 2) {
            const end = reader.pos + length;
            const list = { messages: [] };
            while (reader.pos < end) {
                const innerTag = reader.uint32();
                const inner = innerTag >>> 3;
                if (inner === 1 && (innerTag & 7) === LENGTH_DELIMITED) {
                    count();
                    list.messages.push(proto.WebMessageInfo.decode(reader, reader.uint32()));
                }
                else if (inner === 2 && (innerTag & 7) === LENGTH_DELIMITED) {
                    list.parentMessage = proto.MessageKey.decode(reader, reader.uint32());
                }
                else if (inner === 3 && (innerTag & 7) === 0) {
                    list.associationType = reader.int32();
                }
                else {
                    reader.skipType(innerTag & 7);
                }
            }
            ;
            (history.uncountedAssociatedMessageLists ?? (history.uncountedAssociatedMessageLists = [])).push(list);
            continue;
        }
        const info = proto.WebMessageInfo.decode(reader, length);
        if (field === 1) {
            history.messages.push(info);
        }
        else if (field === 3) {
            ;
            (history.commentMessages ?? (history.commentMessages = [])).push(info);
        }
        else if (field === 4) {
            ;
            (history.outOfWindowPinnedMessages ?? (history.outOfWindowPinnedMessages = [])).push(info);
        }
        else {
            history.themeMessage = info;
        }
    }
    return history;
};
/** zlib (RFC 1950), as WA Web's fflate.zlibSync (WAWebSerializeGroupHistoryMessages) */
export const compressGroupHistory = (bytes) => deflateSync(bytes);
const inflateError = (err) => err.code === 'ERR_BUFFER_TOO_LARGE'
    ? new Boom('group history bundle inflates beyond the size limit', { statusCode: 413 })
    : err;
export const decompressGroupHistory = (bytes, maxOutputLength = GROUP_HISTORY_MAX_INFLATED_BYTES) => {
    try {
        return inflateSync(bytes, { maxOutputLength });
    }
    catch (err) {
        throw inflateError(err);
    }
};
const inflateAsync = promisify(inflate);
/** decompressGroupHistory off the event loop (zlib's thread pool), same limit: what a received bundle goes through */
export const decompressGroupHistoryAsync = async (bytes, maxOutputLength = GROUP_HISTORY_MAX_INFLATED_BYTES) => {
    try {
        return await inflateAsync(bytes, { maxOutputLength });
    }
    catch (err) {
        throw inflateError(err);
    }
};
const contextInfoExpiration = (message) => {
    const content = normalizeMessageContent(message);
    for (const value of Object.values(content || {})) {
        const expiration = value?.contextInfo?.expiration;
        if (expiration) {
            return expiration;
        }
    }
    return undefined;
};
/** whether a disappearing message has expired by `now` (seconds); a kept-for-all one never does */
export const isExpiredDisappearingMessage = (msg, now) => {
    if (msg.keepInChat?.keepType === proto.KeepType.KEEP_FOR_ALL) {
        return false;
    }
    const duration = msg.ephemeralDuration || contextInfoExpiration(msg.message);
    const start = toNumber(msg.ephemeralStartTimestamp) || toNumber(msg.messageTimestamp);
    return !!duration && !!start && start + duration <= now;
};
const isViewOnce = (message) => {
    if (!message) {
        return false;
    }
    if (message.viewOnceMessage || message.viewOnceMessageV2 || message.viewOnceMessageV2Extension) {
        return true;
    }
    const inner = message.ephemeralMessage?.message || message.deviceSentMessage?.message;
    if (inner && isViewOnce(inner)) {
        return true;
    }
    const content = normalizeMessageContent(message);
    return !!(content?.imageMessage?.viewOnce || content?.videoMessage?.viewOnce || content?.audioMessage?.viewOnce);
};
const { REVOKE, ADMIN_REVOKE } = proto.WebMessageInfo.StubType;
const { MESSAGE_EDIT } = proto.Message.ProtocolMessage.Type;
/** a revoked message: by its sender (REVOKE) or by an admin (ADMIN_REVOKE), WA Web type `revoked` either way */
const isRevokeStub = (msg) => msg.messageStubType === REVOKE || msg.messageStubType === ADMIN_REVOKE;
/**
 * The edit of an edited message as WA Web holds it in a WebMessageInfo (WAWebGenerateWebMessageInfo, history sync):
 * `editedMessage { message { protocolMessage { key, type MESSAGE_EDIT, timestampMs, editedMessage } } }`. A receiver
 * needs the key and the edited content (WAWebParseHistorySyncProtocolMessageEditProto), so one without is none
 */
const waWebEditOf = (message) => {
    const protocol = message?.editedMessage?.message?.protocolMessage;
    return protocol?.type === MESSAGE_EDIT && protocol.key?.id && protocol.editedMessage ? protocol : undefined;
};
/** what a bundled message shows: the latest content of an edited message (either form), else its content */
export const groupHistoryContentOf = (message) => normalizeMessageContent(waWebEditOf(message)?.editedMessage ?? message);
/**
 * The content types WA Web's sender bundles (WAWebMessagePluginGenerateWebMessageInfoRegistry, a generator for): chat,
 * image, audio, ptt, ptv, video, vcard, multi_vcard, location, document, sticker, poll creation, event creation, album
 */
const isSentContent = (content) => !!(content &&
    (content.conversation ||
        content.extendedTextMessage ||
        content.imageMessage ||
        content.audioMessage ||
        content.ptvMessage ||
        content.videoMessage ||
        content.contactMessage ||
        content.contactsArrayMessage ||
        content.locationMessage ||
        content.documentMessage ||
        content.stickerMessage ||
        content.pollCreationMessage ||
        content.pollCreationMessageV2 ||
        content.pollCreationMessageV3 ||
        content.pollCreationMessageV5 ||
        content.pollCreationMessageV6 ||
        content.eventMessage ||
        content.albumMessage));
/**
 * The content types WA Web's receiver takes from a bundle (WAWebGroupHistorySupportedMessageTypesUtil): those, plus
 * groups_v4_invite, poll update, poll added option and event response, which its sender never bundles (the registry
 * has no generator for them)
 */
const isImportedContent = (content) => isSentContent(content) ||
    !!(content &&
        (content.groupInviteMessage ||
            content.pollUpdateMessage ||
            content.pollAddOptionMessage ||
            content.encEventResponseMessage));
/**
 * A message of the chat history at all: a revoked message (the REVOKE or ADMIN_REVOKE stub) is, without its content;
 * other stubs are system messages (WA Web types gp2, notification…: in neither list). An edited message is what its
 * latest content is. View-once media (sent to the members of then) and group statuses (fork: `groupStatusMessageV2` is
 * never opened, CUSTOMIZATIONS §6) are not
 */
const isGroupHistoryMessageOf = (isContent) => (msg) => {
    if (msg.key?.isGroupStatus) {
        return false;
    }
    if (isRevokeStub(msg)) {
        return true;
    }
    if (msg.messageStubType || isViewOnce(msg.message)) {
        return false;
    }
    return isContent(groupHistoryContentOf(msg.message));
};
/** whether a message goes into a bundle we send: what WA Web's sender bundles (isSentContent) */
export const isGroupHistoryShareableMessage = isGroupHistoryMessageOf(isSentContent);
/** whether a message of a received bundle is imported: what WA Web's receiver takes (isImportedContent) */
export const isGroupHistoryImportableMessage = isGroupHistoryMessageOf(isImportedContent);
/**
 * The messages WA Web would bundle (WAWebRetrieveMessagesForBundle): of the group, shareable, within the window, not
 * failed, not an expired disappearing message, newest first, at most `limit`. (WA Web also skips its own messages that
 * still wait for the server ack; stores keep Baileys' sends PENDING, so only failed ones are skipped.)
 */
export const selectGroupHistoryMessages = (groupJid, messages, { now = Math.floor(Date.now() / 1000), limit = GROUP_HISTORY_MESSAGE_COUNT_LIMIT, timeLimitSeconds = GROUP_HISTORY_TIME_LIMIT_SECONDS } = {}) => {
    const group = jidNormalizedUser(groupJid);
    const oldest = now - Math.min(timeLimitSeconds, GROUP_HISTORY_TIME_LIMIT_SECONDS);
    const seen = new Set();
    return messages
        .filter(msg => {
        const t = toNumber(msg.messageTimestamp);
        const dedupe = `${msg.key?.id}:${msg.key?.fromMe ? 'me' : msg.key?.participant || ''}`;
        if (!msg.key?.id ||
            !msg.key.remoteJid ||
            jidNormalizedUser(msg.key.remoteJid) !== group ||
            !t ||
            t < oldest ||
            t > now ||
            msg.status === proto.WebMessageInfo.Status.ERROR ||
            isExpiredDisappearingMessage(msg, now) ||
            !isGroupHistoryShareableMessage(msg) ||
            seen.has(dedupe)) {
            return false;
        }
        seen.add(dedupe);
        return true;
    })
        .sort((a, b) => toNumber(b.messageTimestamp) - toNumber(a.messageTimestamp))
        .slice(0, Math.max(0, Math.min(limit, GROUP_HISTORY_MESSAGE_COUNT_LIMIT)));
};
/**
 * The WebMessageInfo fields a bundled message carries besides its key, participant, timestamp, content and the REVOKE
 * stub: what WA Web writes (WAWebMessagePluginGenerateWebMessageInfo, WAWebGroupHistorySerializationUtils: the
 * disappearing timers, the revoke time, reactions, votes, the pin, event responses, keep-in-chat) and reads back
 * (WAWebParseWebMessageInfoApi), plus the fork's top-level messageSecret. Anything else in a received bundle is the
 * bundle sender's word only (a push name, receipts, stub parameters, labels…) and is not imported
 */
const GROUP_HISTORY_INFO_FIELDS = [
    'ephemeralStartTimestamp',
    'ephemeralDuration',
    'revokeMessageTimestamp',
    'reactions',
    'pollUpdates',
    'pinInChat',
    'eventResponses',
    'keepInChat',
    'messageSecret'
];
/** what a revoked message keeps of those: nothing that tells what it said (WA Web WAWebGenerateRevokeWebMessageInfo) */
const GROUP_HISTORY_REVOKED_INFO_FIELDS = [
    'ephemeralStartTimestamp',
    'ephemeralDuration',
    'revokeMessageTimestamp',
    'reactions',
    'pinInChat',
    'keepInChat'
];
/** the bundle fields of `msg` that hold a value (an empty list is none); a revoked message keeps no content */
const pickGroupHistoryInfoFields = (msg) => {
    const picked = {};
    for (const field of isRevokeStub(msg) ? GROUP_HISTORY_REVOKED_INFO_FIELDS : GROUP_HISTORY_INFO_FIELDS) {
        const value = msg[field];
        if (value !== undefined && value !== null && !(Array.isArray(value) && !value.length)) {
            ;
            picked[field] = value;
        }
    }
    return picked;
};
/**
 * A stored message as WA Web puts it in a bundle (WAWebMessagePluginGenerateWebMessageInfo): the key from the
 * sender's view, the message (with its messageSecret, so add-ons to it decrypt), the timestamp and the add-on state;
 * receipts and other local state stay out. A revoked message goes as its REVOKE or ADMIN_REVOKE stub alone (WA Web
 * WAWebGenerateRevokeWebMessageInfo): a store that kept what it said (an anti-delete bot) must not hand it to new
 * members, so neither its content nor its secret, votes or event responses are bundled. An edited message goes in
 * WA Web's form (toWAWebEditedMessage)
 */
export const toGroupHistoryWebMessageInfo = (msg) => {
    const participant = msg.key.fromMe ? undefined : msg.key.participant || msg.participant || undefined;
    const revoked = isRevokeStub(msg);
    const key = {
        remoteJid: msg.key.remoteJid,
        fromMe: !!msg.key.fromMe,
        id: msg.key.id,
        ...(participant && { participant })
    };
    return {
        key,
        ...(!revoked && { message: toWAWebEditedMessage(msg.message, key, msg.messageTimestamp) }),
        messageTimestamp: msg.messageTimestamp,
        status: proto.WebMessageInfo.Status.PENDING,
        ...(participant && { participant }),
        ...pickGroupHistoryInfoFields(msg),
        ...(revoked && { messageStubType: msg.messageStubType })
    };
};
/**
 * An edited message in WA Web's form (WAWebGenerateWebMessageInfo: the edit's protocolMessage names the message's own
 * key, the edit time and the latest content, whose messageSecret moves to the top-level messageContextInfo). The fork
 * reports an edit as `messages.update` `message: { editedMessage: { message: <latest content> } }`, so a store that
 * applied it holds that: it goes in WA Web's form, dated by the message's timestamp (the update's, the edit time). One
 * already in WA Web's form (history sync), and any other message, goes as it is
 */
const toWAWebEditedMessage = (message, key, timestamp) => {
    const latest = message?.editedMessage?.message;
    if (!latest || latest.protocolMessage) {
        return message;
    }
    const { messageContextInfo: latestContext, ...latestContent } = latest;
    const { messageSecret: latestSecret, ...context } = latestContext || {};
    const messageSecret = message.messageContextInfo?.messageSecret || latestSecret;
    const seconds = toNumber(timestamp);
    return {
        editedMessage: {
            message: {
                protocolMessage: {
                    key,
                    type: MESSAGE_EDIT,
                    ...(seconds > 0 && { timestampMs: seconds * 1000 }),
                    editedMessage: { ...latestContent, ...(Object.keys(context).length && { messageContextInfo: context }) }
                }
            }
        },
        ...(messageSecret && { messageContextInfo: { messageSecret } })
    };
};
/** WA Web WAWebGroupsMexNotificationHandlers: the MEX notification of a change of who may share the history */
export const GROUP_SHARE_HISTORY_MODE_MEX_OP = 'NotificationGroupMemberShareGroupHistoryModePropertyUpdate';
/** a JID without device; undefined for anything that does not decode as one (jidNormalizedUser gives '' for it) */
const jidOrUndefined = (value) => typeof value === 'string' && value ? jidNormalizedUser(value) || undefined : undefined;
/**
 * The `data` of a NotificationGroupMemberShareGroupHistoryModePropertyUpdate (WA Web
 * WAWebMexGroupPropertyUpdateNotificationHandler: `xwa2_notify_group_on_prop_change` { id, lid_migration_state,
 * properties { member_share_group_history_mode }, update_time, updated_by { id, notify_name, pn } }); undefined when it
 * names no group or has no properties (WA Web's handler throws on those, and the notification is nacked)
 */
export const parseGroupShareHistoryModeChange = (data) => {
    const change = data
        ?.xwa2_notify_group_on_prop_change;
    const groupJid = jidOrUndefined(change?.id);
    const properties = change?.properties;
    if (!groupJid || !isJidGroup(groupJid) || !properties || typeof properties !== 'object') {
        return undefined;
    }
    const updateTime = Number(change.update_time);
    const addressingMode = change.lid_migration_state?.addressing_mode;
    return {
        groupJid,
        mode: properties.member_share_group_history_mode === 'ALL_MEMBER_SHARE' ? 'all_member_share' : 'admin_share',
        author: jidOrUndefined(change.updated_by?.id),
        authorPn: jidOrUndefined(change.updated_by?.pn),
        timestamp: updateTime > 0 ? Math.floor(updateTime / 1000) : undefined,
        addressingMode: addressingMode === undefined || addressingMode === null || addressingMode === 'LID' ? 'lid' : 'pn'
    };
};
/** WA Web WAWebMessageHistoryValidation (bundles and notices): metadata with receivers, a window start, a count */
export const validateMessageHistoryMetadata = (metadata) => {
    if (!metadata?.historyReceivers?.length ||
        metadata.oldestMessageTimestampInWindow === null ||
        metadata.oldestMessageTimestampInWindow === undefined ||
        !(toNumber(metadata.messageCount) > 0)) {
        throw new Boom('invalid message history metadata', { statusCode: 400 });
    }
};
/** WA Web WAWebMessageHistoryValidation.validateMessageHistoryBundle; a 400 Boom when invalid */
export const validateMessageHistoryBundle = (bundle) => {
    if (bundle.mimetype !== GROUP_HISTORY_MIMETYPE ||
        bundle.fileSha256?.length !== 32 ||
        bundle.mediaKey?.length !== 32 ||
        bundle.fileEncSha256?.length !== 32) {
        throw new Boom('invalid message history bundle', { statusCode: 400 });
    }
    validateMessageHistoryMetadata(bundle.messageHistoryMetadata);
};
/** whether one of our ids is among a bundle's or notice's historyReceivers */
export const isGroupHistoryReceiver = (metadata, meIds) => !!metadata?.historyReceivers?.some(jid => meIds.some(me => !!me && areJidsSameUser(jid, me)));
/** download, decrypt (media type group-history), check and inflate a bundle: the encoded GroupHistory */
export const downloadGroupHistoryBundleBytes = async (bundle, opts = {}) => {
    validateMessageHistoryBundle(bundle);
    const stream = await downloadContentFromMessage(bundle, 'group-history', opts);
    const chunks = [];
    let size = 0;
    for await (const chunk of stream) {
        size += chunk.length;
        if (size > GROUP_HISTORY_MAX_DOWNLOAD_BYTES) {
            stream.destroy();
            throw new Boom('group history bundle exceeds the download size limit', { statusCode: 413 });
        }
        chunks.push(chunk);
    }
    const compressed = Buffer.concat(chunks);
    if (!createHash('sha256').update(compressed).digest().equals(Buffer.from(bundle.fileSha256))) {
        throw new Boom('group history bundle fileSha256 mismatch', { statusCode: 400 });
    }
    return decompressGroupHistoryAsync(compressed);
};
/** download, decrypt (media type group-history), check, inflate and decode a bundle */
export const downloadGroupHistoryBundle = async (bundle, opts = {}) => decodeGroupHistory(await downloadGroupHistoryBundleBytes(bundle, opts));
/** the `message` field (2) of an encoded WebMessageInfo, as its bytes */
const messageBytesOf = (info) => {
    let message;
    const reader = $protobuf.Reader.create(info);
    while (reader.pos < reader.len) {
        const tag = reader.uint32();
        if (tag >>> 3 === 2 && (tag & 7) === LENGTH_DELIMITED) {
            message = reader.bytes();
        }
        else {
            reader.skipType(tag & 7);
        }
    }
    return message;
};
/**
 * The bytes of each in-window message of an encoded GroupHistory, in the order decodeGroupHistory gives the messages
 * (WA Web GroupHistoryWithMessageBytesSpec: a reporting token is checked over the message's bytes as they were bundled,
 * not re-encoded); undefined for a message without content
 */
export const decodeGroupHistoryMessageBytes = (bytes) => {
    const result = [];
    const reader = $protobuf.Reader.create(bytes);
    while (reader.pos < reader.len) {
        const tag = reader.uint32();
        if (tag >>> 3 !== 1 || (tag & 7) !== LENGTH_DELIMITED) {
            reader.skipType(tag & 7);
            continue;
        }
        if (result.length >= GROUP_HISTORY_MAX_RECORDS) {
            throw new Boom('group history bundle has too many records', { statusCode: 413 });
        }
        result.push(messageBytesOf(reader.bytes()));
    }
    return result;
};
/** the enc mediatype of a bundle (WA Web WAWebBackendJobsCommon: EncMediaType.GroupHistory) */
const GROUP_HISTORY_ENC_MEDIA_TYPE = 'group_history';
/** the token version WA Web sends and checks by default (AB rt_sender_reporting_token_version), the one computed here */
const GROUP_HISTORY_REPORTING_TOKEN_VERSION = 2;
/**
 * The `<reporting>` of a received bundle stanza (WA Web WAWebHandleMsgParser parseGHSReportingMetadata, read when the
 * stanza has an `<enc mediatype="group_history">`): a `<message id>` per bundled message with its `<reporting_token v>`
 * and `<reporting_tag>`. Undefined for any other stanza or when it names no message
 */
export const parseGroupHistoryReportingNode = (stanza) => {
    if (!getBinaryNodeChildren(stanza, 'enc').some(enc => enc.attrs.mediatype === GROUP_HISTORY_ENC_MEDIA_TYPE)) {
        return undefined;
    }
    const infos = [];
    for (const node of getBinaryNodeChildren(getBinaryNodeChild(stanza, 'reporting'), 'message')) {
        if (!node.attrs.id) {
            continue;
        }
        const token = getBinaryNodeChild(node, 'reporting_token');
        const version = token?.attrs.v === undefined ? NaN : parseInt(token.attrs.v, 10);
        const tag = getBinaryNodeChild(node, 'reporting_tag')?.content;
        infos.push({
            stanzaId: node.attrs.id,
            ...(token?.content instanceof Uint8Array && !Number.isNaN(version) && { reportingToken: token.content, version }),
            ...(tag instanceof Uint8Array && { reportingTag: tag })
        });
    }
    return infos.length ? infos : undefined;
};
/**
 * Checks the reporting tokens of a received bundle's in-window messages like WA Web WAWebGroupHistoryReportingTokenValidator
 * (validateAndBuildReportingInfoRow): a message is looked up under its id (a revoked one under its revoke's, the stub's
 * parameter: WAWebGenerateGroupHistoryBundleMsgData originalStanzaIdMapping); its token is the HMAC of its reporting
 * content as bundled (`messageBytes`, aligned with `messages`), keyed from the bundle's secret, that id, the bundle
 * sender and the group (WAWebGroupHistoryReportingTokenGenerator), and matches when any token the stanza names for it
 * does. A message with no content matches when the stanza names it without a token. `senderJids` are the bundle
 * sender's addresses (its LID and phone number): a token keyed with either matches
 */
export const validateGroupHistoryReportingTokens = ({ messages, messageBytes, reporting, bundleSecret, senderJids, groupJid }) => {
    const named = new Map();
    for (const info of reporting) {
        named.set(info.stanzaId, [...(named.get(info.stanzaId) || []), info]);
    }
    const check = (index, stanzaId) => {
        const received = named.get(stanzaId);
        if (!received?.length) {
            return 'missing';
        }
        if (!bundleSecret?.length) {
            return 'missing-secret';
        }
        const tokens = received.flatMap(info => (info.reportingToken ? [Buffer.from(info.reportingToken)] : []));
        if (!tokens.length) {
            return 'valid';
        }
        const version = received.find(info => info.version !== undefined)?.version ?? GROUP_HISTORY_REPORTING_TOKEN_VERSION;
        if (version !== GROUP_HISTORY_REPORTING_TOKEN_VERSION) {
            return 'unsupported-version';
        }
        const bytes = messageBytes[index];
        const computed = bytes
            ? senderJids.flatMap(sender => {
                const token = getBundledMessageReportingToken(bytes, bundleSecret, stanzaId, sender, groupJid)?.content;
                return token instanceof Uint8Array ? [Buffer.from(token)] : [];
            })
            : [];
        if (!computed.length) {
            return received.some(info => !info.reportingToken) ? 'valid' : 'empty-content';
        }
        return tokens.some(token => computed.some(mine => mine.equals(token))) ? 'valid' : 'mismatch';
    };
    return messages.flatMap((info, index) => {
        const stanzaId = (isRevokeStub(info) && info.messageStubParameters?.[0]) || info.key?.id;
        return stanzaId ? [{ index, stanzaId, check: check(index, stanzaId) }] : [];
    });
};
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
export const processGroupHistoryBundle = (bundleMessage, history, { meId, meLid, now = Math.floor(Date.now() / 1000) }) => {
    const groupJid = bundleMessage.key.remoteJid;
    const bundleSender = bundleMessage.key.participant || bundleMessage.participant;
    if (!groupJid || !isJidGroup(groupJid) || !bundleSender) {
        throw new Boom('group history bundle is not from a group member', { statusCode: 400 });
    }
    const bundleKey = {
        remoteJid: groupJid,
        fromMe: false,
        id: bundleMessage.key.id,
        participant: bundleSender
    };
    const isMe = (jid) => areJidsSameUser(jid, meId) || (!!meLid && areJidsSameUser(jid, meLid));
    /** a key from the bundle sender's view, from ours */
    const translateKey = (key, fallbackAuthor) => {
        if (!key?.id) {
            return undefined;
        }
        const author = key.fromMe ? bundleSender : key.participant || fallbackAuthor || undefined;
        return author ? { remoteJid: groupJid, fromMe: isMe(author), id: key.id, participant: author } : undefined;
    };
    const pollLists = (history.uncountedAssociatedMessageLists || []).filter(list => Number(list.associationType) === POLL_ADD_OPTION_ASSOCIATION);
    const records = [
        ...history.messages.map(info => ({ info, pinned: false })),
        ...(history.outOfWindowPinnedMessages || []).map(info => ({ info, pinned: true })),
        ...pollLists.flatMap(list => list.messages.filter(info => !!info.message?.pollAddOptionMessage).map(info => ({ info, pinned: false })))
    ];
    const seen = new Set();
    const result = [];
    for (const { info, pinned } of records) {
        const key = translateKey(info.key, info.participant || undefined);
        const t = toNumber(info.messageTimestamp);
        if (!key ||
            (info.key?.remoteJid && !areJidsSameUser(info.key.remoteJid, groupJid)) ||
            !isGroupHistoryImportableMessage(info) ||
            isExpiredDisappearingMessage(info, now) ||
            (!pinned && (!(t > 0) || t + 2 * GROUP_HISTORY_RECEIVER_TIME_LIMIT_SECONDS < now)) ||
            seen.has(`${key.id}:${key.participant}`)) {
            continue;
        }
        seen.add(`${key.id}:${key.participant}`);
        // built from the fields WA Web keeps (WAWebGroupHistoryBundleProcessor scrubs what the bundle sender cannot vouch
        // for): a revoke (REVOKE or ADMIN_REVOKE) is imported as the bare stub, whatever content came with it; a secret is
        // 32 bytes or none (WAWebParseWebMessageInfoApi)
        const { messageSecret, ...fields } = pickGroupHistoryInfoFields(info);
        const msg = {
            key,
            ...(isRevokeStub(info) ? { messageStubType: info.messageStubType } : { message: info.message }),
            messageTimestamp: info.messageTimestamp,
            ...fields,
            ...(messageSecret?.length === 32 && { messageSecret })
        };
        // keys inside the message are from the bundle sender's view too: an edit's, votes, poll keys, event keys,
        // associations (WAWebGroupHistoryBundleProcessor turns editedMessage.message.protocolMessage.key, then the rest)
        const content = normalizeMessageContent(msg.message);
        const author = key.participant || undefined;
        const rewrite = (target) => translateKey(target, author) || target;
        const edit = waWebEditOf(msg.message);
        if (edit) {
            edit.key = rewrite(edit.key);
        }
        if (content?.pollUpdateMessage?.pollCreationMessageKey) {
            content.pollUpdateMessage.pollCreationMessageKey = rewrite(content.pollUpdateMessage.pollCreationMessageKey);
        }
        if (content?.pollAddOptionMessage?.pollCreationMessageKey) {
            content.pollAddOptionMessage.pollCreationMessageKey = rewrite(content.pollAddOptionMessage.pollCreationMessageKey);
        }
        if (content?.encEventResponseMessage?.eventCreationMessageKey) {
            content.encEventResponseMessage.eventCreationMessageKey = rewrite(content.encEventResponseMessage.eventCreationMessageKey);
        }
        const association = msg.message?.messageContextInfo?.messageAssociation;
        if (association?.parentMessageKey) {
            association.parentMessageKey = rewrite(association.parentMessageKey);
        }
        for (const update of msg.pollUpdates || []) {
            update.pollUpdateMessageKey = rewrite(update.pollUpdateMessageKey);
        }
        for (const reaction of msg.reactions || []) {
            reaction.key = rewrite(reaction.key);
        }
        for (const response of msg.eventResponses || []) {
            response.eventResponseMessageKey = rewrite(response.eventResponseMessageKey);
        }
        if (msg.pinInChat?.key) {
            msg.pinInChat.key = rewrite(msg.pinInChat.key);
        }
        msg.participant = key.participant;
        msg.status = key.fromMe ? proto.WebMessageInfo.Status.SERVER_ACK : proto.WebMessageInfo.Status.READ;
        msg.groupHistoryIndividualMessageInfo = { bundleMessageKey: bundleKey, editedAfterReceivedAsHistory: false };
        result.push(msg);
    }
    return result.sort((a, b) => toNumber(b.messageTimestamp) - toNumber(a.messageTimestamp));
};
/**
 * The `<reporting>` of a bundle (WA Web WAWebGroupHistoryReportingTokenGenerator,
 * WAWebGroupHistoryReportingTokenUtils.buildGroupHistoryReportingMessageStanza): one `<message id>` per bundled message
 * (messages, uncounted lists, comments, pins, in that order), with a `<reporting_token v>` keyed from the bundle's
 * messageSecret, the bundled message's id, our sender jid and the group, when the message has reporting content
 */
export const buildGroupHistoryReportingNode = (history, bundleSecret, senderJid, groupJid) => {
    const bundled = [
        ...history.messages,
        ...(history.uncountedAssociatedMessageLists || []).flatMap(list => list.messages),
        ...(history.commentMessages || []),
        ...(history.outOfWindowPinnedMessages || [])
    ];
    const nodes = [];
    for (const info of bundled) {
        const id = info.key?.id;
        if (!id) {
            continue;
        }
        const token = info.message
            ? getBundledMessageReportingToken(proto.Message.encode(info.message).finish(), bundleSecret, id, senderJid, groupJid)
            : undefined;
        nodes.push({ tag: 'message', attrs: { id }, ...(token && { content: [token] }) });
    }
    return nodes.length ? { tag: 'reporting', attrs: {}, content: nodes } : undefined;
};
//# sourceMappingURL=group-history.js.map