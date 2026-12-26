import { Boom } from '@hapi/boom';
import { randomBytes } from 'crypto';
import { proto } from '../../WAProto/index.js';
import { isJidGroup, isLidUser, isPnUser } from '../WABinary/index.js';
/*
 * Group statuses and status mentions on send (upstream Baileys c2e1842894, ce1818d228, a4cac811e3, 3ef9e96947,
 * b98d672e8d). WA Web never posts a group status (AB 42424 is declared and never read) and has no status-mention send
 * path, so no reference shows a stanza a phone is known to accept: every shape here is unverified.
 */
/**
 * Most targets one status names in `<mentioned_users>` (WASmaxStatusPublishPostBroadcastStatusRPC,
 * `REPEATED_CHILD(..., 1, 5)`)
 */
export const MAX_STATUS_MENTIONS = 5;
/**
 * Content that refers to another message instead of being a post: a reaction, a revoke, a vote, a comment, a pin...
 * WA Web sends these to a group status as group messages with `<meta is_group_status="true">` (WAWebAddonSendProcess),
 * never wrapped in groupStatusMessageV2 (upstream Baileys c2e1842894, a4cac811e3)
 */
const UNWRAPPED_GROUP_STATUS_KEYS = new Set([
    'reactionMessage',
    'encReactionMessage',
    'protocolMessage',
    'pollUpdateMessage',
    'encCommentMessage',
    'commentMessage',
    'encEventResponseMessage',
    'secretEncryptedMessage',
    'keepInChatMessage',
    'pinInChatMessage',
    'senderKeyDistributionMessage',
    'groupStatusMessageV2',
    'groupStatusMessage'
]);
/** fields whose value is a FutureProofMessage around the real content */
const FUTURE_PROOF_KEYS = new Set([
    'ephemeralMessage',
    'viewOnceMessage',
    'viewOnceMessageV2',
    'viewOnceMessageV2Extension',
    'documentWithCaptionMessage'
]);
/**
 * Whether the message is an add-on (or protocol message) to a group status rather than a post; looks inside
 * future-proof wrappers (upstream Baileys 3ef9e96947). A post already wrapped counts too: it is not wrapped again
 */
export const isGroupStatusAddon = (message) => Object.keys(message).some(key => {
    const content = message[key];
    if (!content) {
        return false;
    }
    if (UNWRAPPED_GROUP_STATUS_KEYS.has(key)) {
        return true;
    }
    const inner = FUTURE_PROOF_KEYS.has(key) ? content.message : undefined;
    return !!inner && isGroupStatusAddon(inner);
});
/** a copy of `message` with `contextInfo.isGroupStatus` on its first content, through future-proof wrappers */
const markGroupStatusContent = (message) => {
    for (const key of Object.keys(message)) {
        const content = message[key];
        if (key === 'conversation' || !content || typeof content !== 'object') {
            continue;
        }
        if (FUTURE_PROOF_KEYS.has(key)) {
            const wrapper = content;
            if (wrapper.message) {
                return { ...message, [key]: { ...wrapper, message: markGroupStatusContent(wrapper.message) } };
            }
            continue;
        }
        const withContext = content;
        return {
            ...message,
            [key]: { ...withContext, contextInfo: { ...(withContext.contextInfo || {}), isGroupStatus: true } }
        };
    }
    return message;
};
/**
 * The content wrapped as a group-status post (`groupStatusMessageV2`, WAE2E field 103, which WA Web's receiver opens:
 * WAWebE2EProtoParser), in the `'meta'` shape unless asked otherwise. An add-on, or a post already wrapped, comes back
 * as it is. The caller's objects are not changed
 */
export const wrapGroupStatusMessage = (message, { shape = 'meta', messageSecret } = {}) => {
    if (isGroupStatusAddon(message)) {
        return message;
    }
    const { messageContextInfo, ...content } = message;
    const secret = messageSecret ?? messageContextInfo?.messageSecret ?? randomBytes(32);
    if (shape === 'meta') {
        let inner = content;
        if (typeof inner.conversation === 'string') {
            const { conversation, ...rest } = inner;
            inner = { ...rest, extendedTextMessage: { text: conversation } };
        }
        return {
            groupStatusMessageV2: { message: markGroupStatusContent(inner) },
            messageContextInfo: { ...messageContextInfo, messageSecret: secret }
        };
    }
    return {
        messageContextInfo: { messageSecret: secret },
        groupStatusMessageV2: { message: { ...content, messageContextInfo: { messageSecret: secret } } }
    };
};
/** whether the message carries a group-status post wrapper */
export const hasGroupStatusWrapper = (message) => !!message?.groupStatusMessageV2?.message || !!message?.groupStatusMessage?.message;
/** the users or groups a status may mention: user (PN or LID) and group JIDs, at most MAX_STATUS_MENTIONS */
export const assertStatusMentions = (targets) => {
    const invalid = targets.filter(target => !isJidGroup(target) && !isPnUser(target) && !isLidUser(target));
    if (invalid.length) {
        throw new Boom(`Status mentions must be user or group JIDs: ${invalid.join(', ')}`, { statusCode: 400 });
    }
    if (targets.length > MAX_STATUS_MENTIONS) {
        throw new Boom(`A status can mention at most ${MAX_STATUS_MENTIONS} users or groups`, { statusCode: 400 });
    }
};
/**
 * The `<meta>` child naming the mentioned users of a status (WASmaxStatusPublishPostBroadcastStatusRPC:
 * `<meta><mentioned_users><to jid/>...</mentioned_users></meta>`); unverified on a `<message>` post
 */
export const getStatusMentionedUsersNode = (targets) => ({
    tag: 'meta',
    attrs: {},
    content: [{ tag: 'mentioned_users', attrs: {}, content: targets.map(jid => ({ tag: 'to', attrs: { jid } })) }]
});
/**
 * The notice a target mentioned in a status gets: a group `groupStatusMentionMessage` (field 92), a user
 * `statusMentionMessage` (field 87), both around `protocolMessage { key, type: STATUS_MENTION_MESSAGE }`
 * (WA Web WAWebParseProtocolStatusGroupMentionMessageProto reads the status id from `protocolMessage.key.id`)
 */
export const generateStatusMentionMessage = (statusKey, target) => {
    if (!statusKey.id) {
        throw new Boom('A status mention needs the status message id', { statusCode: 400 });
    }
    const inner = {
        message: {
            protocolMessage: {
                key: { remoteJid: statusKey.remoteJid, fromMe: statusKey.fromMe, id: statusKey.id },
                type: proto.Message.ProtocolMessage.Type.STATUS_MENTION_MESSAGE
            }
        }
    };
    return isJidGroup(target) ? { groupStatusMentionMessage: inner } : { statusMentionMessage: inner };
};
/**
 * The `<meta>` of a status mention notice: WASmaxInMessageDeliverStatusMentionMessageMixin `is_status_mention`,
 * WASmaxInMessageDeliverGroupStatusMentionMessageMixin `is_group_status_mention`
 */
export const getStatusMentionMetaAttrs = (target) => isJidGroup(target) ? { is_group_status_mention: 'true' } : { is_status_mention: 'true' };
/**
 * Reads a status mention notice: the mentioned status and whether a group was mentioned, or `undefined` for any other
 * message. A status that names us arrives with `isMentionedInStatus` (`<meta status_mentioned>`, CUSTOMIZATIONS §8)
 */
export const getStatusMention = (message) => {
    const group = message?.groupStatusMentionMessage?.message?.protocolMessage;
    const user = message?.statusMentionMessage?.message?.protocolMessage;
    const protocol = group || user;
    if (protocol?.type !== proto.Message.ProtocolMessage.Type.STATUS_MENTION_MESSAGE) {
        return undefined;
    }
    return {
        statusId: protocol.key?.id ?? undefined,
        statusKey: protocol.key ?? undefined,
        isGroupMention: !!group
    };
};
//# sourceMappingURL=group-status.js.map