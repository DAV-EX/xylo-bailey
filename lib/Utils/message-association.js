import { Boom } from '@hapi/boom';
import { proto } from '../../WAProto/index.js';
import { DisconnectReason } from '../Types/index.js';
import { isJidBroadcast, isJidNewsletter } from '../WABinary/index.js';
import { sha256 } from './crypto.js';
/*
 * Message associations on send (upstream Baileys 0a95efe0f1, 258df6639c, da0398977a, 7e5cce6360, e8fddc8dad,
 * ec897a3d60, 1c6b6baf9b; HD copies first came as 1e01a89caa): an HD copy of an image, the image of a poll option, an
 * album item. Only the association types WA Web sends itself are accepted.
 */
const { AssociationType } = proto.MessageAssociation;
/**
 * WA Web WAWebAssociationProtoUtils.convertAssociationTypeFromClientToProtoSupportedAssociationType: the types a client
 * sends (BOT_PLUGIN aside, a bot's); every other type throws "Invalid outgoing association type"
 */
const OUTGOING_ASSOCIATION_TYPES = {
    HD: AssociationType.HD_IMAGE_DUAL_UPLOAD,
    HD_IMAGE_DUAL_UPLOAD: AssociationType.HD_IMAGE_DUAL_UPLOAD,
    MEDIA_POLL: AssociationType.MEDIA_POLL,
    MEDIA_ALBUM: AssociationType.MEDIA_ALBUM
};
const keyOf = (parent) => ('key' in parent && parent.key && typeof parent.key === 'object' ? parent.key : parent);
/**
 * The association a `sendMessage` content asks for, validated like WA Web: an HD copy is a plain image
 * (WAWebSendHdImagePair: no view-once, an image) in a chat that can carry one (WAWebDualUploadsSendPolicy
 * .canChatCarryHdImagePair: no channel, no broadcast or status); an option image is an image; neither is an edit.
 * No association goes with a group status (`groupStatus`; fork-only: the legacy wrap keeps only the secret of the
 * context info, so an HD copy would go out as a second full post). `undefined` without one
 */
export const planMessageAssociation = (jid, content, options = {}) => {
    const association = 'association' in content ? content.association : undefined;
    if (!association) {
        return undefined;
    }
    if ('albumParentKey' in content && content.albumParentKey) {
        throw new Boom('Use either association or albumParentKey', { statusCode: 400 });
    }
    if (options.groupStatus) {
        throw new Boom('An association cannot be sent as a group status', { statusCode: 400 });
    }
    const { type } = association;
    if (!Object.prototype.hasOwnProperty.call(OUTGOING_ASSOCIATION_TYPES, type)) {
        throw new Boom(`Unsupported association type ${type}`, { statusCode: 400 });
    }
    const associationType = OUTGOING_ASSOCIATION_TYPES[type];
    const parent = association.parent ? keyOf(association.parent) : undefined;
    if (!parent?.id) {
        throw new Boom('An association needs the parent message or its key', { statusCode: 400 });
    }
    const isImage = 'image' in content && !!content.image;
    const isVideo = 'video' in content && !!content.video;
    if (associationType === AssociationType.MEDIA_ALBUM) {
        if (!isImage && !isVideo) {
            throw new Boom('An album item is an image or a video', { statusCode: 400 });
        }
    }
    else {
        if (!isImage) {
            throw new Boom(`Association type ${type} needs image content`, { statusCode: 400 });
        }
        if (('edit' in content && content.edit) || ('viewOnce' in content && content.viewOnce)) {
            throw new Boom(`Association type ${type} needs a plain image, not an edit or a view-once`, { statusCode: 400 });
        }
        if (associationType === AssociationType.HD_IMAGE_DUAL_UPLOAD &&
            (isJidNewsletter(jid) || isJidBroadcast(jid) || options.broadcast)) {
            throw new Boom('An HD copy cannot go to a channel, a broadcast list or a status', { statusCode: 400 });
        }
    }
    return {
        associationType,
        parentKey: {
            remoteJid: parent.remoteJid ?? jid,
            fromMe: parent.fromMe ?? true,
            id: parent.id,
            ...(parent.participant ? { participant: parent.participant } : {})
        },
        waitForParentAck: associationType !== AssociationType.MEDIA_ALBUM && parent.fromMe !== false
    };
};
/**
 * The child message as WA Web builds it (WAWebE2EProtoGenerator, getValidatedOutgoingMessageAssociationContextInfo):
 * `messageContextInfo.messageAssociation` names the type and the parent; an option image is wrapped in
 * `pollCreationOptionImageMessage` and an HD copy in `associatedChildMessage` (WA Web with
 * `wa_web_wrap_associated_child_message_enabled`, WAWebAssociationProtoUtils.shouldWrapAssociatedChildForType), so a
 * client that does not know the association skips it; the context info stays outside the wrapper. An album item keeps
 * its content as it is
 */
export const associateMessage = (message, plan) => {
    const { messageContextInfo, ...payload } = message;
    const context = {
        ...messageContextInfo,
        messageAssociation: { associationType: plan.associationType, parentMessageKey: plan.parentKey }
    };
    switch (plan.associationType) {
        case AssociationType.MEDIA_POLL:
            return { pollCreationOptionImageMessage: { message: payload }, messageContextInfo: context };
        case AssociationType.HD_IMAGE_DUAL_UPLOAD:
            return { associatedChildMessage: { message: payload }, messageContextInfo: context };
        default:
            return { ...payload, messageContextInfo: context };
    }
};
/**
 * WA Web WAWebPollOptionHashUtils.generatePollOptionHash: an image poll names each option by
 * hex(sha256(hex(sha256(option name)) + base64(sha256 of its image))), which is how a receiver finds the option of an
 * image sent with a MEDIA_POLL association (da0398977a)
 */
export const getPollOptionImageHash = (optionName, imageSha256) => {
    const nameHash = sha256(Buffer.from(optionName)).toString('hex');
    return sha256(Buffer.from(nameHash + Buffer.from(imageSha256).toString('base64'))).toString('hex');
};
/**
 * The server acks of the messages this socket sent, so a child can wait for its parent's. It watches every frame as it
 * arrives (the socket's `frame` event), before the serial stanza queue and without taking the ack from it: the ack
 * still reaches its CB:ack handler (error 463 recovery, 479 sender-key reset, the ERROR status update). A wait by tag
 * (`waitForMessage`) would consume it, and a wait on the queue could stall behind the handler that is sending.
 * A wait fails with 428 when the websocket closes, or, given the socket's `ev`, when the connection closes: a local
 * `end()` drops the websocket's listeners before it closes, and only its `connection.update` says so
 */
export const makeMessageAckTracker = (ws, retentionMs, ev) => {
    const pending = new Map();
    const settle = (id, result) => {
        const entry = pending.get(id);
        if (!entry) {
            return;
        }
        pending.delete(id);
        for (const waiter of entry.waiters) {
            waiter(result);
        }
    };
    // a base socket without frames to watch (a stand-in socket) tracks nothing: a child then never waits
    ws?.on('frame', (frame) => {
        const node = frame;
        if (node &&
            !(node instanceof Uint8Array) &&
            node.tag === 'ack' &&
            node.attrs?.class === 'message' &&
            node.attrs.id) {
            settle(node.attrs.id, node);
        }
    });
    const settleAllClosed = () => {
        const closed = new Boom('Connection Closed', { statusCode: DisconnectReason.connectionClosed });
        for (const id of [...pending.keys()]) {
            settle(id, closed);
        }
    };
    ws?.on('close', settleAllClosed);
    ev?.on('connection.update', ({ connection }) => {
        if (connection === 'close') {
            settleAllClosed();
        }
    });
    return {
        /** a message about to be sent: its ack is waited for if a child asks before it arrives */
        track(id) {
            if (!ws) {
                return;
            }
            const now = Date.now();
            // oldest first: entries whose ack never came (and no one waits for) leave after the retention
            for (const [oldId, entry] of pending) {
                if (now - entry.sentAt <= retentionMs) {
                    break;
                }
                if (!entry.waiters.size) {
                    pending.delete(oldId);
                }
            }
            // the same message relayed again keeps whoever already waits for its ack; it moves to the end, so the map
            // stays oldest first
            const waiters = pending.get(id)?.waiters ?? new Set();
            pending.delete(id);
            pending.set(id, { sentAt: now, waiters });
        },
        /**
         * resolves once the server acked message `id`, at once when it is not waiting for one (acked already, or not sent
         * by this socket); rejects when the ack carries an error, on a timeout (Boom 408) or when the socket closes
         */
        async waitForAck(id, timeoutMs) {
            const entry = pending.get(id);
            if (!entry) {
                return;
            }
            let waiter;
            let timer;
            try {
                const ack = await new Promise(resolve => {
                    waiter = resolve;
                    entry.waiters.add(resolve);
                    if (timeoutMs) {
                        timer = setTimeout(() => resolve(new Boom('Timed out waiting for the parent message to be acknowledged', {
                            statusCode: DisconnectReason.timedOut,
                            data: { id }
                        })), timeoutMs);
                    }
                });
                if (ack instanceof Error) {
                    throw ack;
                }
                if (ack.attrs.error) {
                    throw new Boom('The server rejected the parent message', {
                        statusCode: Number(ack.attrs.error) || 502,
                        data: { id, error: ack.attrs.error }
                    });
                }
            }
            finally {
                clearTimeout(timer);
                if (waiter) {
                    entry.waiters.delete(waiter);
                }
            }
        }
    };
};
//# sourceMappingURL=message-association.js.map