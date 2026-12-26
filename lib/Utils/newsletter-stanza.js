import { Boom } from '@hapi/boom';
import { proto } from '../../WAProto/index.js';
import { getBinaryNodeChild, getBinaryNodeChildren } from '../WABinary/index.js';
import { getContentType, normalizeMessageContent } from './messages.js';
/**
 * A revoke or edit protocol message addressed to a channel as the channel op WA Web sends for it
 * (WAWebNewsletterRevokeMsgAction, WAWebNewsletterSendMsgAction.sendNewsletterEditMsg); anything else publishes as is.
 * A revoke without the post's id, or an edit without it or the edited message, throws (Boom 400): published as is, it
 * would go out as a post of its own
 */
export const newsletterMutationOf = (message) => {
    const protocol = normalizeMessageContent(message)?.protocolMessage;
    const { REVOKE, MESSAGE_EDIT } = proto.Message.ProtocolMessage.Type;
    if (!protocol || (protocol.type !== REVOKE && protocol.type !== MESSAGE_EDIT)) {
        return undefined;
    }
    const kind = protocol.type === REVOKE ? 'revoke' : 'edit';
    const id = protocol.key?.id;
    if (!id) {
        throw new Boom(`A channel ${kind} needs the post's id (protocolMessage.key.id)`, { statusCode: 400 });
    }
    if (kind === 'revoke') {
        return { kind, id };
    }
    if (!protocol.editedMessage) {
        throw new Boom('A channel edit needs the edited message (protocolMessage.editedMessage)', { statusCode: 400 });
    }
    return { kind, id, payload: protocol.editedMessage };
};
/** WA Web WAWebBackendJobsCommon.mediaTypeFromProtobuf opens these envelopes before it looks at the content */
const openEnvelopes = (message) => {
    let content = normalizeMessageContent(message);
    for (let i = 0; i < 5 && content; i++) {
        const inner = content.deviceSentMessage?.message ||
            content.spoilerMessage?.message ||
            content.groupMentionedMessage?.message ||
            content.botInvokeMessage?.message ||
            content.associatedChildMessage?.message ||
            content.pollCreationOptionImageMessage?.message ||
            content.questionMessage?.message ||
            content.questionReplyMessage?.message ||
            content.newsletterAdminProfileMessage?.message;
        if (!inner) {
            break;
        }
        content = normalizeMessageContent(inner);
    }
    return content;
};
/**
 * The media payload of a channel post (the `imageMessage`, `stickerMessage`... object), found the way
 * newsletterMediaTypeOf finds what it classifies: inside the envelopes WA Web opens, and inside a lottie or audio
 * sticker, an envelope (FutureProofMessage) around its sticker. A group-status post is never opened (CUSTOMIZATIONS §6).
 * The object itself, not a copy: undefined when there is none
 */
export const newsletterMediaPayloadOf = (message) => {
    let content = message && openEnvelopes(message);
    const sticker = content?.lottieStickerMessage?.message || content?.audioStickerMessage?.message;
    if (sticker) {
        content = normalizeMessageContent(sticker);
    }
    const key = content && getContentType(content);
    const payload = key && content[key];
    return payload && typeof payload === 'object' ? payload : undefined;
};
/**
 * The `<plaintext mediatype>` of a channel post: WA Web WAWebNewsletterSendMessageJob.v over
 * WAWebBackendJobsCommon.mediaTypeFromProtobuf (audio, document, gif, image, ptt, sticker, sticker_pack, url, vcard,
 * video; a link preview is `url`). Not a channel media type: undefined. `ptv` is accepted by the delivery schema
 * (WASmaxInMessageDeliverNewsletterMediaMixin) and has an upload path (newsletter-ptv), but WA Web's own job does
 * not publish it (it throws "Unsupported media type"): the fork sends it, unverified.
 */
export const newsletterMediaTypeOf = (message) => {
    const content = message && openEnvelopes(message);
    if (!content) {
        return undefined;
    }
    if (content.imageMessage) {
        return 'image';
    }
    if (content.stickerMessage || content.lottieStickerMessage || content.audioStickerMessage) {
        return 'sticker';
    }
    if (content.stickerPackMessage || content.audioStickerPackMessage) {
        return 'sticker_pack';
    }
    if (content.contactMessage) {
        return 'vcard';
    }
    if (content.documentMessage) {
        return 'document';
    }
    if (content.audioMessage) {
        return content.audioMessage.ptt ? 'ptt' : 'audio';
    }
    if (content.videoMessage) {
        return content.videoMessage.gifPlayback ? 'gif' : 'video';
    }
    if (content.ptvMessage) {
        return 'ptv';
    }
    if (content.groupInviteMessage || content.eventInviteMessage || content.extendedTextMessage?.matchedText?.trim()) {
        return 'url';
    }
    return undefined;
};
/**
 * Type, mediatype and `<meta>` of a channel op (WASmaxOutMessagePublishNewsletter*Mixin): media `type=media`
 * (+ `message_association_type="media_poll"` for a poll option image, the only association WA Web publishes:
 * WAWebNewsletterSendMessageJob.b), a poll `type=poll` + `polltype="creation"` and `contenttype`, a result snapshot
 * `polltype="result_snapshot"`, everything else text; an edit is text or media, a revoke text; a subscriber-only op
 * `is_wamo_sub="true"` (WASmaxOutMessagePublishWAMOSubMixin)
 */
export const newsletterStanzaShape = (message, mutation, subscriberOnly) => {
    const meta = {};
    let type = 'text';
    let mediatype;
    if (mutation !== 'revoke' && message) {
        const content = normalizeMessageContent(message);
        mediatype = newsletterMediaTypeOf(message);
        const poll = content?.pollCreationMessage ||
            content?.pollCreationMessageV2 ||
            content?.pollCreationMessageV3 ||
            content?.pollCreationMessageV5;
        if (mediatype) {
            type = 'media';
            const association = message.messageContextInfo?.messageAssociation?.associationType;
            if (!mutation && association === proto.MessageAssociation.AssociationType.MEDIA_POLL) {
                meta.message_association_type = 'media_poll';
            }
        }
        else if (!mutation && poll) {
            type = 'poll';
            meta.polltype = 'creation';
            meta.contenttype = poll.pollContentType === proto.Message.PollContentType.IMAGE ? 'image' : 'text';
        }
        else if (!mutation && (content?.pollResultSnapshotMessage || content?.pollResultSnapshotMessageV3)) {
            type = 'poll';
            meta.polltype = 'result_snapshot';
        }
    }
    if (subscriberOnly) {
        meta.is_wamo_sub = 'true';
    }
    return { type, mediatype, meta };
};
/**
 * The channel publish stanza (WASmaxOutMessagePublishNewsletterRequest + ClientIDMixin): `to`, the client `id`,
 * `type`, `media_id` (the upload handle; publishes only), `edit` 3 / 8, the caller's attrs. WASmaxMixins.mergeStanzas
 * puts a mixin's children first, so `<meta>` comes before `<plaintext>`, except in an edit, whose `<plaintext>` is
 * merged in last. A revoke has an empty `<plaintext/>`.
 */
export const buildNewsletterStanza = ({ jid, id, shape, payload, mutation, mediaHandle, nodes = [], additionalAttributes }) => {
    const plaintext = {
        tag: 'plaintext',
        attrs: shape.mediatype ? { mediatype: shape.mediatype } : {},
        ...(payload ? { content: payload } : {})
    };
    const meta = nodes.filter(node => node.tag === 'meta');
    const others = nodes.filter(node => node.tag !== 'meta');
    return {
        tag: 'message',
        attrs: {
            to: jid,
            id,
            type: shape.type,
            ...(mediaHandle && !mutation && shape.type === 'media' ? { media_id: mediaHandle } : {}),
            ...additionalAttributes,
            // WASmaxOutMessagePublishAdminEditMixin / AdminRevokeMixin
            ...(mutation ? { edit: mutation === 'edit' ? '3' : '8' } : {})
        },
        content: mutation === 'edit' ? [plaintext, ...meta, ...others] : [...meta, plaintext, ...others]
    };
};
/**
 * The channel acks a send waiting for them took (messages-send sendNewsletterStanza). The send watches frames as they
 * arrive without taking them off the stanza queue, so an ack it took still reaches the CB:ack handler, which leaves it
 * to the send instead of reporting it a second time as a late ack (messages-recv handleBadAck)
 */
const claimedAcks = new WeakSet();
/** marks `ack` as taken by the send that waited for it */
export const claimNewsletterAck = (ack) => {
    claimedAcks.add(ack);
};
/** whether a send took `ack` as the answer it waited for */
export const isClaimedNewsletterAck = (ack) => claimedAcks.has(ack);
const toInt = (value) => {
    const parsed = value === undefined ? NaN : parseInt(value, 10);
    return isNaN(parsed) ? undefined : parsed;
};
/**
 * The posts of `<live_updates><messages><message server_id id? t?>…` (WASmaxNewslettersLiveUpdatesNotificationRPC,
 * WASmaxInNewslettersNewsletterMessageHistoryWithAddOnsMixin): `<reactions><reaction code count/>`,
 * `<views_count count type?="views"/>` (WASmaxInNewslettersNewsletterViewsCountViewsOrDeprecatedMixinGroup),
 * `<forwards_count count/>`. Posts placed straight under `<live_updates>` are read too (whatsmeow 3be55acfe6).
 */
export const parseNewsletterLiveUpdates = (liveUpdates) => {
    const list = getBinaryNodeChild(liveUpdates, 'messages') ?? liveUpdates;
    const updates = [];
    for (const message of getBinaryNodeChildren(list, 'message')) {
        const serverId = message.attrs.server_id;
        if (!serverId) {
            continue;
        }
        const reactions = [];
        for (const reaction of getBinaryNodeChildren(getBinaryNodeChild(message, 'reactions'), 'reaction')) {
            const count = toInt(reaction.attrs.count);
            if (reaction.attrs.code !== undefined && count !== undefined) {
                reactions.push({ code: reaction.attrs.code, count });
            }
        }
        const viewNodes = getBinaryNodeChildren(message, 'views_count');
        const views = viewNodes.find(node => node.attrs.type === 'views') ?? viewNodes[0];
        const update = { server_id: serverId, reactions };
        if (message.attrs.id) {
            update.id = message.attrs.id;
        }
        const t = toInt(message.attrs.t);
        if (t !== undefined) {
            update.t = t;
        }
        const viewCount = toInt(views?.attrs.count);
        if (viewCount !== undefined) {
            update.views = viewCount;
        }
        const forwards = toInt(getBinaryNodeChild(message, 'forwards_count')?.attrs.count);
        if (forwards !== undefined) {
            update.forwards = forwards;
        }
        updates.push(update);
    }
    return updates;
};
//# sourceMappingURL=newsletter-stanza.js.map