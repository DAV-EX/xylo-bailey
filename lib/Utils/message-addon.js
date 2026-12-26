import { randomBytes } from 'crypto';
import { proto } from '../../WAProto/index.js';
import { areJidsSameUser, isHostedLidUser, isHostedPnUser, isJidBroadcast, isJidGroup, isJidMetaAI, isLidUser, isPnUser, jidDecode, jidEncode, jidNormalizedUser } from '../WABinary/index.js';
import { aesDecryptGCM, aesEncryptGCM, hmacSign } from './crypto.js';
import { toNumber, unpadRandomMax16 } from './generics.js';
import { getMessageSecret } from './message-secret-store.js';
import { normalizeMessageContent } from './messages.js';
/** WA Web WAUseCaseSecret.UseCaseSecretModificationType (whatsmeow db672202fb for "Poll Add Option") */
export const MESSAGE_ADDON_USE_CASE = {
    pollVote: 'Poll Vote',
    encReaction: 'Enc Reaction',
    encComment: 'Enc Comment',
    eventResponse: 'Event Response',
    eventEdit: 'Event Edit',
    messageEdit: 'Message Edit',
    pollEdit: 'Poll Edit',
    pollAddOption: 'Poll Add Option'
};
/** WA Web WAWebMessageEditUtils: AB message_edit_window_duration_seconds, 1200 s when unset (channels: 30 days) */
export const MESSAGE_EDIT_WINDOW_SECONDS = 1200;
const EDIT_KINDS = new Set(['eventEdit', 'messageEdit', 'pollEdit']);
const SECRET_ENC_KINDS = {
    [proto.Message.SecretEncryptedMessage.SecretEncType.EVENT_EDIT]: 'eventEdit',
    [proto.Message.SecretEncryptedMessage.SecretEncType.MESSAGE_EDIT]: 'messageEdit',
    [proto.Message.SecretEncryptedMessage.SecretEncType.POLL_EDIT]: 'pollEdit',
    [proto.Message.SecretEncryptedMessage.SecretEncType.POLL_ADD_OPTION]: 'pollAddOption'
};
/** the add-on a message carries, if any (an unknown secretEncType is none) */
export const getMessageAddonEnvelope = (message) => {
    const content = normalizeMessageContent(message);
    if (content?.pollUpdateMessage?.vote) {
        const { pollCreationMessageKey, vote } = content.pollUpdateMessage;
        return { kind: 'pollVote', targetKey: pollCreationMessageKey, encPayload: vote.encPayload, encIv: vote.encIv };
    }
    if (content?.encReactionMessage) {
        const { targetMessageKey, encPayload, encIv } = content.encReactionMessage;
        return { kind: 'encReaction', targetKey: targetMessageKey, encPayload, encIv };
    }
    if (content?.encCommentMessage) {
        const { targetMessageKey, encPayload, encIv } = content.encCommentMessage;
        return { kind: 'encComment', targetKey: targetMessageKey, encPayload, encIv };
    }
    if (content?.encEventResponseMessage) {
        const { eventCreationMessageKey, encPayload, encIv } = content.encEventResponseMessage;
        return { kind: 'eventResponse', targetKey: eventCreationMessageKey, encPayload, encIv };
    }
    if (content?.secretEncryptedMessage) {
        const { targetMessageKey, encPayload, encIv, secretEncType } = content.secretEncryptedMessage;
        const kind = SECRET_ENC_KINDS[secretEncType ?? -1];
        return kind ? { kind, targetKey: targetMessageKey, encPayload, encIv } : undefined;
    }
    return undefined;
};
/** HKDF-SHA256 with an empty salt, 32 bytes (WA Web WACryptoHkdf.extractAndExpand) */
const hkdf32 = (key, info) => hmacSign(Buffer.concat([info, Buffer.from([1])]), hmacSign(key, Buffer.alloc(32)));
/**
 * WA Web WAUseCaseSecret.createUseCaseSecret: HKDF(messageSecret, parent id + parent sender + add-on sender + use case)
 */
export const deriveAddonKey = (messageSecret, parentId, originalSender, addonSender, kind) => hkdf32(messageSecret, Buffer.from(parentId + originalSender + addonSender + MESSAGE_ADDON_USE_CASE[kind]));
/** WA Web WAWebAddonEncryption: votes and event responses authenticate `parent id \0 add-on sender`, the rest nothing */
const addonAdditionalData = (kind, parentId, addonSender) => kind === 'pollVote' || kind === 'eventResponse' ? Buffer.from(`${parentId}\u0000${addonSender}`) : Buffer.alloc(0);
/** Seal an add-on payload like WA Web's encryptAddOn (the encoded protobuf of the add-on) */
export const encryptMessageAddon = (kind, plaintext, { messageSecret, parentId, originalSender, addonSender, iv }) => aesEncryptGCM(plaintext, deriveAddonKey(messageSecret, parentId, originalSender, addonSender, kind), iv, addonAdditionalData(kind, parentId, addonSender));
/**
 * WA Web WAWebCreateEncryptedMessageEditMsgData: the edits it seals are of a text or of the caption of an image, a video
 * or a document; any other edit goes as it is
 */
const isSealableEdit = (edited) => {
    const content = normalizeMessageContent(edited);
    return !!(content?.conversation ||
        content?.extendedTextMessage ||
        content?.imageMessage ||
        content?.videoMessage ||
        content?.documentMessage);
};
/**
 * A MESSAGE_EDIT protocol message sealed with its parent's messageSecret, as WA Web sends an edit of a message whose
 * secret it knows (WAWebSendMessageEditAction.addAndSendMessageEdit → WAWebCreateEncryptedMessageEditMsgData,
 * WAWebGenerateSecretMessageEditProto): `secretEncryptedMessage { targetMessageKey, encIv, encPayload, secretEncType:
 * MESSAGE_EDIT }` with the parent's secret in `messageContextInfo`. The payload is the encoded `{ protocolMessage }`
 * (WAWebAddonEncryption, use case "Message Edit", no AAD); WA Web names both senders by their LID when it knows it
 * (WAWebAddonEncryption.encryptAddOn), and a receiver tries the LID pair, the PN pair, then the pair as received.
 * `undefined` when `edit` is not a MESSAGE_EDIT protocol message of a text or a caption: send it as it is. The stanza
 * keeps `edit="1"` (WAWebSendMsgCommonApi)
 */
export const encryptMessageEdit = (edit, { messageSecret, originalSender, addonSender, iv = randomBytes(12) }) => {
    const protocolMessage = normalizeMessageContent(edit)?.protocolMessage;
    const parentKey = protocolMessage?.key;
    if (protocolMessage?.type !== proto.Message.ProtocolMessage.Type.MESSAGE_EDIT ||
        !parentKey?.id ||
        !isSealableEdit(protocolMessage.editedMessage)) {
        return undefined;
    }
    const targetMessageKey = {
        remoteJid: parentKey.remoteJid,
        fromMe: parentKey.fromMe,
        id: parentKey.id,
        ...(parentKey.participant ? { participant: parentKey.participant } : {})
    };
    const plaintext = proto.Message.encode({ protocolMessage }).finish();
    const encPayload = encryptMessageAddon('messageEdit', plaintext, {
        messageSecret,
        parentId: parentKey.id,
        originalSender: jidNormalizedUser(originalSender),
        addonSender: jidNormalizedUser(addonSender),
        iv
    });
    return {
        secretEncryptedMessage: {
            targetMessageKey,
            encIv: iv,
            encPayload,
            secretEncType: proto.Message.SecretEncryptedMessage.SecretEncType.MESSAGE_EDIT
        },
        messageContextInfo: { messageSecret }
    };
};
/**
 * WA Web WAWebAddonEncryption.decryptAddOn (zapo 0e921e3f): an addon (poll vote, event
 * response, …) may be sealed with either identity of the original author and the addon
 * sender — try both as LIDs, then both as PNs, then exactly as received.
 */
export const decryptAddonWithFallback = async (originalSender, addonSender, lidMapping, tryDecrypt) => {
    const original = jidNormalizedUser(originalSender);
    const addon = jidNormalizedUser(addonSender);
    // a failed lookup (e.g. a timed-out usync) only skips its rung; the pair as received is still tried
    const lookup = async (resolve) => {
        try {
            return await resolve();
        }
        catch {
            return undefined;
        }
    };
    const toLid = async (jid) => (isLidUser(jid) ? jid : await lookup(() => lidMapping.getLIDForPN(jid)));
    const toPn = async (jid) => (isLidUser(jid) ? await lookup(() => lidMapping.getPNForLID(jid)) : jid);
    const [originalLid, addonLid, originalPn, addonPn] = await Promise.all([
        toLid(original),
        toLid(addon),
        toPn(original),
        toPn(addon)
    ]);
    const attempts = [];
    if (originalLid && addonLid) {
        attempts.push([jidNormalizedUser(originalLid), jidNormalizedUser(addonLid)]);
    }
    if (originalPn && addonPn) {
        attempts.push([jidNormalizedUser(originalPn), jidNormalizedUser(addonPn)]);
    }
    attempts.push([original, addon]);
    let lastError;
    for (const [originalJid, addonJid] of attempts) {
        try {
            return await tryDecrypt(originalJid, addonJid);
        }
        catch (error) {
            lastError = error;
        }
    }
    throw lastError;
};
/** `widToUserJid`: no device or agent; hosted domains on their plain server */
const toUserJid = (jid) => {
    const decoded = jid ? jidDecode(jid) : undefined;
    if (!jid || !decoded?.user) {
        return '';
    }
    if (isHostedLidUser(jid)) {
        return jidEncode(decoded.user, 'lid');
    }
    if (isHostedPnUser(jid)) {
        return jidEncode(decoded.user, 's.whatsapp.net');
    }
    return jidNormalizedUser(jid);
};
/** the mapping store, answering for our own account from creds (the store rarely maps us) */
const withOwnMapping = ({ me, lidMapping }) => {
    const mePn = toUserJid(me.id);
    const meLid = toUserJid(me.lid);
    return {
        getLIDForPN: async (pn) => (meLid && toUserJid(pn) === mePn ? meLid : lidMapping.getLIDForPN(pn)),
        getPNForLID: async (lid) => (mePn && toUserJid(lid) === meLid ? mePn : lidMapping.getPNForLID(lid))
    };
};
/** a user JID and its LID/PN alternate */
const userForms = async (jid, mapping) => {
    const plain = toUserJid(jid);
    let alt;
    try {
        alt = isLidUser(plain)
            ? await mapping.getPNForLID(plain)
            : isPnUser(plain)
                ? await mapping.getLIDForPN(plain)
                : undefined;
    }
    catch {
        alt = undefined;
    }
    const altPlain = toUserJid(alt);
    return altPlain && altPlain !== plain ? [plain, altPlain] : [plain];
};
/**
 * Whether two authors are one user (WA Web toCommonAddressingMode + Wid.equals): 'unknown' when one is a LID and the
 * other a PN and no mapping joins them
 */
const compareUsers = async (a, b, mapping) => {
    const [formsA, formsB] = await Promise.all([userForms(a, mapping), userForms(b, mapping)]);
    if (formsA.some(form => formsB.includes(form))) {
        return 'same';
    }
    const sameMode = isLidUser(formsA[0]) === isLidUser(formsB[0]);
    return sameMode || formsA.length > 1 || formsB.length > 1 ? 'different' : 'unknown';
};
/**
 * The parent key an add-on names, turned to our perspective (on a copy; the message is left as received), like
 * cleanMessage does for reactions and votes: the sender wrote `fromMe` for itself
 */
export const normaliseAddonTargetKey = (targetKey, addonKey, me) => {
    const key = { ...targetKey };
    if (!addonKey.fromMe) {
        const author = key.participant || key.remoteJid;
        key.fromMe = !key.fromMe ? areJidsSameUser(author, me.id) || (!!me.lid && areJidsSameUser(author, me.lid)) : false;
        key.remoteJid = addonKey.remoteJid;
        key.participant = key.participant || addonKey.participant;
    }
    if (!isJidGroup(key.remoteJid) && !isJidBroadcast(key.remoteJid)) {
        key.participant = undefined;
    }
    return key;
};
/**
 * The parent's secret: the secrets Baileys kept (memory or key store, under the key or its LID/PN alternate), then the
 * app's `getMessage` under the key and its alternate (WA Web looks a parent up by key and alternate key)
 */
export const lookupParentSecret = async (targetKey, deps) => (await deps.store?.get(targetKey)) || lookupAppParentSecret(targetKey, deps);
/** the parent's secret from the app's `getMessage`, under the key and its alternate */
const lookupAppParentSecret = async (targetKey, deps) => {
    if (!deps.getMessage) {
        return undefined;
    }
    const fromApp = async (key) => {
        try {
            const secret = getMessageSecret(await deps.getMessage(key));
            return secret ? { messageSecret: secret } : undefined;
        }
        catch (err) {
            deps.logger?.warn({ err, key }, 'getMessage failed while looking up a message secret');
            return undefined;
        }
    };
    const found = await fromApp(targetKey);
    if (found || targetKey.fromMe) {
        return found;
    }
    const field = isJidGroup(targetKey.remoteJid) || isJidBroadcast(targetKey.remoteJid) ? 'participant' : 'remoteJid';
    const [, alt] = targetKey[field] ? await userForms(targetKey[field], withOwnMapping(deps)) : [];
    return alt ? fromApp({ ...targetKey, [field]: alt }) : undefined;
};
const decodeAddon = (kind, plaintext) => {
    switch (kind) {
        case 'pollVote':
            return { kind, message: proto.Message.PollVoteMessage.decode(plaintext) };
        case 'encReaction':
            return { kind, message: proto.Message.ReactionMessage.decode(plaintext) };
        case 'eventResponse':
            return { kind, message: proto.Message.EventResponseMessage.decode(plaintext) };
        default:
            return { kind, message: proto.Message.decode(plaintext) };
    }
};
/** WA Web's checks on a decrypted add-on; the reason it is refused, or undefined */
const invalidAddon = (decoded, targetKey) => {
    switch (decoded.kind) {
        case 'pollVote':
            return decoded.message.selectedOptions?.some(hash => hash.length !== 32);
        case 'encReaction':
            // WAWebReactionsEncryption: a reaction without senderTimestampMs is refused
            return decoded.message.senderTimestampMs === null || decoded.message.senderTimestampMs === undefined;
        case 'eventEdit':
        case 'messageEdit':
        case 'pollEdit': {
            const editedId = decoded.message.protocolMessage?.key?.id;
            return !!editedId && editedId !== targetKey.id;
        }
        case 'pollAddOption': {
            const addedTo = decoded.message.pollAddOptionMessage?.pollCreationMessageKey?.id;
            return !!addedTo && addedTo !== targetKey.id;
        }
        default:
            return false;
    }
};
/**
 * Decrypt an add-on sealed with its parent's messageSecret: poll votes, encrypted reactions and comments, event
 * responses, secret-encrypted message / event / poll edits and poll added options (WA Web WAWebAddonEncryption and the
 * WAWebProcessEncrypted*Msgs processors). The parent's secret comes from the store, then `getMessage`; the LID/PN
 * ladder of WA Web's decryptAddOn picks the sender pair. Edits must come from the parent's author (the one in the key
 * the sender wrote and, when the store keeps the message only under another sender, that one: no `getMessage` then),
 * and a message edit within 20 min of the parent when its send time is known. With only `getMessage` to go on, the
 * author check relies on it honouring `key.participant` and `key.fromMe`. The message is not changed.
 */
export async function decryptMessageAddon(msg, deps, options) {
    const envelope = getMessageAddonEnvelope(msg.message);
    if (!envelope) {
        return { ok: false, reason: 'not-addon' };
    }
    const { kind, encPayload, encIv } = envelope;
    if (!envelope.targetKey?.id || !msg.key.remoteJid || encIv?.length !== 12 || !encPayload?.length) {
        return { ok: false, reason: 'invalid-envelope', kind };
    }
    // cleanMessage already turned a vote's poll key to our perspective; the other add-on keys are as the sender wrote them
    const targetKey = options?.targetKeyIsOurs
        ? { ...envelope.targetKey }
        : normaliseAddonTargetKey(envelope.targetKey, msg.key, deps.me);
    const addonAuthor = msg.key.fromMe ? deps.me.id : msg.key.participant || msg.key.remoteJid;
    const originalAuthor = targetKey.fromMe ? deps.me.id : targetKey.participant || targetKey.remoteJid;
    if (!addonAuthor || !originalAuthor) {
        return { ok: false, reason: 'invalid-envelope', kind, targetKey };
    }
    const mapping = withOwnMapping(deps);
    const isEdit = EDIT_KINDS.has(kind);
    // WAWebProcessEncryptedMessageEditMsgs refuses an author it can tell apart; the poll / event edit processors refuse
    // one they cannot match
    const isOtherAuthor = async (author) => {
        const sameAuthor = await compareUsers(author, addonAuthor, mapping);
        return sameAuthor === 'different' || (sameAuthor === 'unknown' && kind !== 'messageEdit');
    };
    if (isEdit && (await isOtherAuthor(originalAuthor))) {
        return { ok: false, reason: 'sender-mismatch', kind, targetKey };
    }
    let parent = await deps.store?.get(targetKey);
    if (!parent && isEdit) {
        // WA Web checks an edit's sender against the parent it holds (WAWebProcessEncryptedMessageEditMsgs:36,111
        // getForAddon → getSender), not against the key the sender wrote: a member naming another's message as its own
        // (`fromMe`, no participant) passes the check above, and a getMessage keyed by chat + id would hand it the real
        // author's secret. A message kept under another author settles it
        for (const key of (await deps.store?.findKeys?.(targetKey.remoteJid, targetKey.id)) || []) {
            const author = key.fromMe ? deps.me.id : key.participant || key.remoteJid;
            if (author && (await isOtherAuthor(author))) {
                return { ok: false, reason: 'sender-mismatch', kind, targetKey };
            }
        }
    }
    parent || (parent = await lookupAppParentSecret(targetKey, deps));
    if (!parent) {
        return { ok: false, reason: 'secret-missing', kind, targetKey };
    }
    let plaintext;
    try {
        plaintext = await decryptAddonWithFallback(originalAuthor, addonAuthor, mapping, (original, addon) => aesDecryptGCM(encPayload, deriveAddonKey(parent.messageSecret, targetKey.id, original, addon, kind), encIv, addonAdditionalData(kind, targetKey.id, addon)));
    }
    catch (error) {
        return { ok: false, reason: 'decrypt-failed', kind, targetKey, error };
    }
    let decoded;
    try {
        decoded = decodeAddon(kind, plaintext);
    }
    catch (error) {
        return { ok: false, reason: 'invalid-payload', kind, targetKey, error };
    }
    if (invalidAddon(decoded, targetKey)) {
        return { ok: false, reason: 'invalid-payload', kind, targetKey };
    }
    // WA Web WAWebDBProcessEditProtocolMsgs: an edit is applied only while editTs < parentTs + window
    const editTs = toNumber(msg.messageTimestamp);
    if (kind === 'messageEdit' && parent.timestampS && editTs >= parent.timestampS + MESSAGE_EDIT_WINDOW_SECONDS) {
        return { ok: false, reason: 'outside-edit-window', kind, targetKey };
    }
    if (decoded.kind === 'encComment' && !decoded.message.messageContextInfo?.messageSecret) {
        // WAWebCommentUtils: the comment's own secret travels inside the payload; without one it keeps the envelope's
        const outer = getMessageSecret(msg.message);
        if (outer) {
            decoded.message.messageContextInfo = { ...decoded.message.messageContextInfo, messageSecret: outer };
        }
    }
    return { ok: true, ...decoded, targetKey, parentSecret: parent.messageSecret };
}
/**
 * Decrypt a Meta AI reply (`<enc type="msmsg">`, WA Web WAWebBotMessageSecret, upstream Baileys 88d32b96fc): it is
 * sealed with a key derived from the messageSecret of our message the bot answers. Bot key = HKDF(secret, "Bot
 * Message"); reply key = HKDF(bot key, reply id + target sender + bot); AES-GCM with `reply id \0 bot`. A @bot (fbid)
 * bot keys on our LID by default and, for an `inner` / `last` edit, on the edited reply's id first; other bots key on
 * our PN with the edited reply's id as the fallback. The other form of the target sender is tried last.
 */
export async function decryptBotReply(input, deps) {
    let envelope;
    try {
        envelope = proto.MessageSecretMessage.decode(input.ciphertext);
    }
    catch (error) {
        return { ok: false, reason: 'invalid-envelope', error };
    }
    const { encIv, encPayload } = envelope;
    const chat = input.targetChatJid || input.key.remoteJid;
    if (!input.targetId || !chat || !input.key.id || encIv?.length !== 12 || !encPayload || encPayload.length < 16) {
        return { ok: false, reason: 'invalid-envelope' };
    }
    const isFbidBot = isJidMetaAI(input.author);
    const isMe = (jid) => areJidsSameUser(jid, deps.me.id) || (!!deps.me.lid && areJidsSameUser(jid, deps.me.lid));
    const defaultSender = isFbidBot ? deps.me.lid || deps.me.id : deps.me.id;
    const targetSender = input.targetSenderJid || defaultSender;
    const isMultiParty = isJidGroup(chat) || isJidBroadcast(chat);
    const targetKey = {
        remoteJid: jidNormalizedUser(chat),
        id: input.targetId,
        fromMe: input.targetSenderJid ? isMe(input.targetSenderJid) : true,
        ...(isMultiParty && { participant: jidNormalizedUser(targetSender) })
    };
    const parent = await lookupParentSecret(targetKey, deps);
    if (!parent) {
        return { ok: false, reason: 'secret-missing', targetKey };
    }
    const botSecret = hkdf32(parent.messageSecret, Buffer.from('Bot Message'));
    const bot = toUserJid(input.author);
    const [primarySender, altSender] = await userForms(targetSender, withOwnMapping(deps));
    const editFirst = isFbidBot && !!input.editTargetId && (input.editType === 'inner' || input.editType === 'last');
    const stanzaIds = [
        ...new Set((editFirst ? [input.editTargetId, input.key.id] : [input.key.id, input.editTargetId]).filter(Boolean))
    ];
    const attempts = [];
    for (const sender of [primarySender, altSender]) {
        for (const stanzaId of stanzaIds) {
            if (sender) {
                attempts.push([stanzaId, sender]);
            }
        }
    }
    let plaintext;
    let lastError;
    for (const [stanzaId, sender] of attempts) {
        try {
            const key = hkdf32(botSecret, Buffer.from(stanzaId + sender + bot));
            plaintext = aesDecryptGCM(encPayload, key, encIv, Buffer.from(`${stanzaId}\u0000${bot}`));
            break;
        }
        catch (error) {
            lastError = error;
        }
    }
    if (!plaintext) {
        return { ok: false, reason: 'decrypt-failed', targetKey, error: lastError };
    }
    // the reply carries no random padding (upstream Baileys 88d32b96fc); a padded one is read too
    for (const bytes of [plaintext, () => unpadRandomMax16(plaintext)]) {
        try {
            return { ok: true, message: proto.Message.decode(typeof bytes === 'function' ? bytes() : bytes), targetKey };
        }
        catch (error) {
            lastError = error;
        }
    }
    return { ok: false, reason: 'invalid-payload', targetKey, error: lastError };
}
//# sourceMappingURL=message-addon.js.map