import { Boom } from '@hapi/boom';
import { proto } from '../../WAProto/index.js';
import { WAMessageStubType } from '../Types/index.js';
import { getContentType, normalizeMessageContent } from '../Utils/messages.js';
import { areJidsSameUser, isHostedLidUser, isHostedPnUser, isJidBroadcast, isJidGroup, isJidStatusBroadcast, isLidUser, jidDecode, jidEncode, jidNormalizedUser } from '../WABinary/index.js';
import { APP_STATE_LOCK_KEY } from './chat-utils.js';
import { aesDecryptGCM, hmacSign } from './crypto.js';
import { toNumber } from './generics.js';
import { downloadAndProcessHistorySyncNotification, shouldDeleteHistorySyncBlob } from './history.js';
import { decryptAddonWithFallback, decryptMessageAddon } from './message-addon.js';
export { decryptAddonWithFallback };
/**
 * The participants a group stub names: each parameter is the JSON the group notification handler writes
 * (messages-recv handleGroupNotification). A bare JID, as a number change got before or a stub from elsewhere may
 * carry, is taken as the participant's id: JSON.parse threw on it and took the rest of the notification down.
 */
const stubParticipants = (params) => (params || []).map(param => {
    try {
        const parsed = JSON.parse(param);
        if (parsed && typeof parsed === 'object' && typeof parsed.id === 'string') {
            return parsed;
        }
    }
    catch {
        // a bare JID
    }
    return { id: param };
});
/** the requester a join-request stub names: the JSON handleGroupNotification writes, or a bare LID */
const stubJoinRequester = (param) => {
    if (!param) {
        return undefined;
    }
    try {
        const parsed = JSON.parse(param);
        if (parsed && typeof parsed === 'object' && typeof parsed.lid === 'string') {
            return parsed;
        }
    }
    catch {
        // a bare JID
    }
    return { lid: param, pn: undefined };
};
const REAL_MSG_STUB_TYPES = new Set([
    WAMessageStubType.CALL_MISSED_GROUP_VIDEO,
    WAMessageStubType.CALL_MISSED_GROUP_VOICE,
    WAMessageStubType.CALL_MISSED_VIDEO,
    WAMessageStubType.CALL_MISSED_VOICE
]);
const REAL_MSG_REQ_ME_STUB_TYPES = new Set([WAMessageStubType.GROUP_PARTICIPANT_ADD]);
/** Cleans a received message to further processing */
export const cleanMessage = (message, meId, meLid) => {
    // ensure remoteJid and participant doesn't have device or agent in it
    if (isHostedPnUser(message.key.remoteJid) || isHostedLidUser(message.key.remoteJid)) {
        message.key.remoteJid = jidEncode(jidDecode(message.key?.remoteJid)?.user, isHostedPnUser(message.key.remoteJid) ? 's.whatsapp.net' : 'lid');
    }
    else {
        message.key.remoteJid = jidNormalizedUser(message.key.remoteJid);
    }
    if (isHostedPnUser(message.key.participant) || isHostedLidUser(message.key.participant)) {
        message.key.participant = jidEncode(jidDecode(message.key.participant)?.user, isHostedPnUser(message.key.participant) ? 's.whatsapp.net' : 'lid');
    }
    else {
        message.key.participant = jidNormalizedUser(message.key.participant);
    }
    const content = normalizeMessageContent(message.message);
    // if the message has a reaction, ensure fromMe & remoteJid are from our perspective
    if (content?.reactionMessage) {
        normaliseKey(content.reactionMessage.key);
    }
    if (content?.pollUpdateMessage) {
        normaliseKey(content.pollUpdateMessage.pollCreationMessageKey);
    }
    function normaliseKey(msgKey) {
        // if the reaction is from another user
        // we've to correctly map the key to this user's perspective
        if (!message.key.fromMe) {
            // if the sender believed the message being reacted to is not from them
            // we've to correct the key to be from them, or some other participant
            msgKey.fromMe = !msgKey.fromMe
                ? areJidsSameUser(msgKey.participant || msgKey.remoteJid, meId) ||
                    areJidsSameUser(msgKey.participant || msgKey.remoteJid, meLid)
                : // if the message being reacted to, was from them
                    // fromMe automatically becomes false
                    false;
            // set the remoteJid to being the same as the chat the message came from
            // TODO: investigate inconsistencies
            msgKey.remoteJid = message.key.remoteJid;
            // set participant of the message
            msgKey.participant = msgKey.participant || message.key.participant;
        }
    }
};
// TODO: target:audit AUDIT THIS FUNCTION AGAIN
export const isRealMessage = (message) => {
    const normalizedContent = normalizeMessageContent(message.message);
    const hasSomeContent = !!getContentType(normalizedContent);
    return ((!!normalizedContent ||
        REAL_MSG_STUB_TYPES.has(message.messageStubType) ||
        REAL_MSG_REQ_ME_STUB_TYPES.has(message.messageStubType)) &&
        hasSomeContent &&
        !normalizedContent?.protocolMessage &&
        !normalizedContent?.reactionMessage &&
        !normalizedContent?.pollUpdateMessage &&
        // an undecryptable secret envelope (e.g. an edit whose original we couldn't find)
        // must not surface as a phantom empty message
        !normalizedContent?.secretEncryptedMessage);
};
export const shouldIncrementChatUnread = (message) => !message.key.fromMe && !message.messageStubType;
/**
 * Get the ID of the chat from the given key.
 * Typically -- that'll be the remoteJid, but for broadcasts, it'll be the participant
 */
export const getChatId = ({ remoteJid, participant, fromMe }) => {
    if (!remoteJid) {
        throw new Boom('Cannot derive chat id: message key is missing remoteJid', {
            data: { remoteJid, participant, fromMe }
        });
    }
    if (isJidBroadcast(remoteJid) && !isJidStatusBroadcast(remoteJid) && !fromMe) {
        if (!participant) {
            throw new Boom('Cannot derive chat id: broadcast message key is missing participant', {
                data: { remoteJid, fromMe }
            });
        }
        return participant;
    }
    return remoteJid;
};
/**
 * Decrypt a poll vote
 * @param vote encrypted vote
 * @param ctx additional info about the poll required for decryption
 * @returns list of SHA256 options
 */
export function decryptPollVote({ encPayload, encIv }, { pollCreatorJid, pollMsgId, pollEncKey, voterJid }) {
    const sign = Buffer.concat([
        toBinary(pollMsgId),
        toBinary(pollCreatorJid),
        toBinary(voterJid),
        toBinary('Poll Vote'),
        new Uint8Array([1])
    ]);
    const key0 = hmacSign(pollEncKey, new Uint8Array(32), 'sha256');
    const decKey = hmacSign(sign, key0, 'sha256');
    const aad = toBinary(`${pollMsgId}\u0000${voterJid}`);
    const decrypted = aesDecryptGCM(encPayload, decKey, encIv, aad);
    return proto.Message.PollVoteMessage.decode(decrypted);
    function toBinary(txt) {
        return Buffer.from(txt);
    }
}
/**
 * Decrypt an event response
 * @param response encrypted event response
 * @param ctx additional info about the event required for decryption
 * @returns event response message
 */
export function decryptEventResponse({ encPayload, encIv }, { eventCreatorJid, eventMsgId, eventEncKey, responderJid }) {
    const sign = Buffer.concat([
        toBinary(eventMsgId),
        toBinary(eventCreatorJid),
        toBinary(responderJid),
        toBinary('Event Response'),
        new Uint8Array([1])
    ]);
    const key0 = hmacSign(eventEncKey, new Uint8Array(32), 'sha256');
    const decKey = hmacSign(sign, key0, 'sha256');
    const aad = toBinary(`${eventMsgId}\u0000${responderJid}`);
    const decrypted = aesDecryptGCM(encPayload, decKey, encIv, aad);
    return proto.Message.EventResponseMessage.decode(decrypted);
    function toBinary(txt) {
        return Buffer.from(txt);
    }
}
/**
 * Decrypt a SecretEncryptedMessage (MESSAGE_EDIT, EVENT_EDIT, POLL_EDIT, POLL_ADD_OPTION) into the underlying message
 * (decryptMessageAddon: the original's secret from the socket's store, then getMessage; edits only from the original's
 * author, a message edit within 20 min of the original when its send time is known).
 * Returns undefined (and logs) when the type is unsupported, the secret is unavailable or a check fails.
 */
export async function decryptSecretEncryptedMessage(secretMsg, { getMessage, signalRepository, meId, meLid, msgKey, logger, messageSecretStore, messageTimestamp }) {
    const deps = {
        me: { id: meId, lid: meLid },
        lidMapping: signalRepository.lidMapping,
        store: messageSecretStore,
        getMessage,
        logger
    };
    const result = await decryptMessageAddon({ key: msgKey, message: { secretEncryptedMessage: secretMsg }, messageTimestamp }, deps);
    if (!result.ok) {
        logger?.warn({ targetKey: secretMsg.targetMessageKey, secretEncType: secretMsg.secretEncType, reason: result.reason }, 'could not decrypt secret encrypted message');
        return undefined;
    }
    const decoded = result.message;
    // Edits (message + event) are always sealed with the ORIGINAL message's secret, keyed by the original id. Editing
    // an edit targets the same original again, so the secret must remain retrievable via getMessage(originalId) for the
    // whole chain. Consumer stores commonly overwrite the original's content on edit (losing the secret), so stamp it
    // back onto the decrypted payload — whatever gets persisted under the original id then still carries the secret
    if (!decoded.messageContextInfo?.messageSecret && result.kind !== 'pollAddOption') {
        decoded.messageContextInfo = { ...decoded.messageContextInfo, messageSecret: result.parentSecret };
    }
    return decoded;
}
/**
 * Rewrite a decrypted MESSAGE_EDIT payload into the plaintext `protocolMessage`
 * MESSAGE_EDIT shape, so it flows through the existing edit path and emits
 * `messages.update` (updating the original) instead of surfacing as a new message.
 * Non-edit payloads (e.g. EVENT_EDIT) and already-wrapped ones pass through unchanged.
 */
export const rewriteSecretEditToProtocolMessage = (decrypted, secretMsg) => {
    if (secretMsg.secretEncType !== proto.Message.SecretEncryptedMessage.SecretEncType.MESSAGE_EDIT ||
        decrypted.protocolMessage ||
        !secretMsg.targetMessageKey) {
        return decrypted;
    }
    const wrapped = proto.Message.fromObject({
        protocolMessage: {
            key: secretMsg.targetMessageKey,
            type: proto.Message.ProtocolMessage.Type.MESSAGE_EDIT,
            editedMessage: decrypted
        }
    });
    // keep the secret reachable on the wrapper too (stores that persist the whole
    // message object under the original id round-trip it for the next edit)
    if (decrypted.messageContextInfo && !wrapped.messageContextInfo) {
        wrapped.messageContextInfo = decrypted.messageContextInfo;
    }
    return wrapped;
};
/**
 * Votes, encrypted reactions and event responses update another message. Decrypted (decryptMessageAddon: the parent's
 * secret from the socket's store, then getMessage), each is emitted as the update of its parent — `messages.update`
 * with pollUpdates (upstream Baileys eec783f6db), `messages.reaction`, `messages.update` with eventResponses (the shape
 * this event always had). The add-on's own upsert is left as it was.
 */
async function processMessageAddon(message, deps, ev) {
    const content = normalizeMessageContent(message.message);
    // cleanMessage turned the vote's poll key to our perspective already
    const result = await decryptMessageAddon(message, deps, { targetKeyIsOurs: !!content?.pollUpdateMessage });
    if (!result.ok) {
        deps.logger?.[result.reason === 'secret-missing' ? 'debug' : 'warn']({ key: message.key, kind: result.kind, reason: result.reason, targetKey: result.targetKey, err: result.error }, 'could not decrypt message add-on');
        return;
    }
    switch (result.kind) {
        case 'pollVote':
            ev.emit('messages.update', [
                {
                    key: result.targetKey,
                    update: {
                        pollUpdates: [
                            {
                                pollUpdateMessageKey: message.key,
                                vote: result.message,
                                senderTimestampMs: toNumber(content?.pollUpdateMessage?.senderTimestampMs)
                            }
                        ]
                    }
                }
            ]);
            break;
        case 'eventResponse': {
            // the shape this event always had (not proto.IEventResponse)
            const eventResponse = {
                eventResponseMessageKey: message.key,
                senderTimestampMs: result.message.timestampMs,
                response: result.message
            };
            ev.emit('messages.update', [{ key: result.targetKey, update: { eventResponses: [eventResponse] } }]);
            break;
        }
        case 'encReaction':
            ev.emit('messages.reaction', [{ key: result.targetKey, reaction: { ...result.message, key: message.key } }]);
            break;
    }
}
const processMessage = async (message, { shouldProcessHistoryMsg, processHistoryStatuses, placeholderResendCache, ev, creds, signalRepository, keyStore, logger, options, mediaHosts, getMessage, onHistorySyncBlobProcessed, memberLabelTimestamps, messageSecretStore }) => {
    const meId = creds.me.id;
    const { accountSettings } = creds;
    const chat = { id: jidNormalizedUser(getChatId(message.key)) };
    const isRealMsg = isRealMessage(message);
    if (isRealMsg) {
        chat.messages = [{ message }];
        chat.conversationTimestamp = toNumber(message.messageTimestamp);
        // only increment unread count if not CIPHERTEXT and from another person
        if (shouldIncrementChatUnread(message)) {
            chat.unreadCount = (chat.unreadCount || 0) + 1;
        }
    }
    const content = normalizeMessageContent(message.message);
    // unarchive chat if it's a real message, or someone reacted to our message
    // and we've the unarchive chats setting on
    if ((isRealMsg || content?.reactionMessage?.key?.fromMe) && accountSettings?.unarchiveChats) {
        chat.archived = false;
        chat.readOnly = false;
    }
    const protocolMsg = content?.protocolMessage;
    if (protocolMsg) {
        // Mirror whatsmeow's `handleProtocolMessage` guard, but applied only to
        // the protocol message types that originate from our own device — an
        // attacker could otherwise spoof any of these to manipulate local state.
        //
        // Self-only types (drop if `!fromMe`):
        //   - HISTORY_SYNC_NOTIFICATION                 (our phone driving history sync)
        //   - APP_STATE_SYNC_KEY_SHARE                  (key share between our devices)
        //   - LID_MIGRATION_MAPPING_SYNC                (server-initiated via our phone)
        //   - PEER_DATA_OPERATION_REQUEST_RESPONSE_MESSAGE (response from our phone to our PDO request)
        //
        // Cross-user types (must NOT be dropped — legitimately arrive from others):
        //   - REVOKE
        //   - MESSAGE_EDIT
        //   - EPHEMERAL_SETTING
        //   - GROUP_MEMBER_LABEL_CHANGE
        //
        // See https://github.com/tulir/whatsmeow/blob/8d3700152a/message.go#L842-L845
        // for the reference architecture — whatsmeow's `handleProtocolMessage`
        // only contains self-only types because edits are unwrapped from
        // `EditedMessage` BEFORE this dispatch and revokes aren't routed here.
        const SELF_ONLY_TYPES = new Set([
            proto.Message.ProtocolMessage.Type.HISTORY_SYNC_NOTIFICATION,
            proto.Message.ProtocolMessage.Type.APP_STATE_SYNC_KEY_SHARE,
            proto.Message.ProtocolMessage.Type.LID_MIGRATION_MAPPING_SYNC,
            proto.Message.ProtocolMessage.Type.PEER_DATA_OPERATION_REQUEST_RESPONSE_MESSAGE
        ]);
        if (protocolMsg.type !== null &&
            protocolMsg.type !== undefined &&
            SELF_ONLY_TYPES.has(protocolMsg.type) &&
            !message.key.fromMe) {
            logger?.warn({ msgId: message.key.id, type: protocolMsg.type, from: message.key.participant || message.key.remoteJid }, 'dropping spoofed self-only protocolMessage from non-self origin');
            return;
        }
        switch (protocolMsg.type) {
            case proto.Message.ProtocolMessage.Type.HISTORY_SYNC_NOTIFICATION:
                const histNotification = protocolMsg.historySyncNotification;
                const process = shouldProcessHistoryMsg;
                const isLatest = !creds.processedHistoryMessages?.length;
                logger?.info({
                    histNotification,
                    process,
                    id: message.key.id,
                    isLatest
                }, 'got history notification');
                if (process) {
                    // TODO: investigate
                    if (histNotification.syncType !== proto.HistorySync.HistorySyncType.ON_DEMAND) {
                        ev.emit('creds.update', {
                            processedHistoryMessages: [
                                ...(creds.processedHistoryMessages || []),
                                { key: message.key, messageTimestamp: message.messageTimestamp }
                            ]
                        });
                    }
                    const data = await downloadAndProcessHistorySyncNotification(histNotification, options, logger, { includeStatuses: processHistoryStatuses }, mediaHosts);
                    logger?.info({ syncType: data.syncType, hasNctSalt: !!data.nctSalt?.length, chats: data.chats?.length }, 'processed history sync');
                    // Capture the account NCT salt from the bootstrap (WA Web storeNctSaltFromHistorySync).
                    // Persist only when it actually changes; it gates cstoken and the 463 reach-out lock.
                    const currentSalt = creds.nctSalt;
                    const saltChanged = !!data.nctSalt?.length &&
                        (!currentSalt?.length || Buffer.compare(Buffer.from(currentSalt), Buffer.from(data.nctSalt)) !== 0);
                    if (saltChanged) {
                        logger?.info({ saltLen: data.nctSalt.length }, 'captured NCT salt from history sync');
                        ev.emit('creds.update', { nctSalt: data.nctSalt });
                    }
                    // Capture the companion meta nonce from the bootstrap (whatsmeow storeCompanionMetaNonce).
                    // Persist only when it actually changes; it is sent as Companion_User_Secret on media delete.
                    if (data.companionMetaNonce && data.companionMetaNonce !== creds.companionMetaNonce) {
                        logger?.info('captured companion meta nonce from history sync');
                        ev.emit('creds.update', { companionMetaNonce: data.companionMetaNonce });
                    }
                    // polls and events from history keep their secret, so later votes and responses decrypt
                    messageSecretStore?.rememberMessages(data.messages, { longLivedOnly: true });
                    if (data.lidPnMappings?.length) {
                        logger?.debug({ count: data.lidPnMappings.length }, 'processing LID-PN mappings from history sync');
                        await signalRepository.lidMapping
                            .storeLIDPNMappings(data.lidPnMappings)
                            .catch(err => logger?.warn({ err }, 'failed to store LID-PN mappings from history sync'));
                    }
                    if (data.tcTokens?.length) {
                        logger?.debug({ count: data.tcTokens.length }, 'processing tcTokens from history sync');
                        for (const token of data.tcTokens) {
                            let storageJid = token.jid;
                            if (!isLidUser(storageJid)) {
                                const lid = await signalRepository.lidMapping.getLIDForPN(storageJid);
                                if (lid)
                                    storageJid = lid;
                            }
                            const existingTcData = await keyStore.get('tctoken', [storageJid]);
                            const existingEntry = existingTcData[storageJid];
                            const existingTs = existingEntry?.timestamp ? Number(existingEntry.timestamp) : 0;
                            const incomingTs = token.timestamp;
                            if (existingTs > 0 && incomingTs > 0 && existingTs > incomingTs) {
                                continue;
                            }
                            await keyStore.set({
                                tctoken: {
                                    [storageJid]: {
                                        ...existingEntry,
                                        token: Buffer.from(token.token),
                                        timestamp: token.timestamp.toString(),
                                        senderTimestamp: toNumber(token.senderTimestamp)
                                    }
                                }
                            });
                        }
                    }
                    ev.emit('messaging-history.set', {
                        ...data,
                        isLatest: histNotification.syncType !== proto.HistorySync.HistorySyncType.ON_DEMAND ? isLatest : undefined,
                        chunkOrder: histNotification.chunkOrder,
                        peerDataRequestSessionId: histNotification.peerDataRequestSessionId
                    });
                    if (shouldDeleteHistorySyncBlob(histNotification)) {
                        onHistorySyncBlobProcessed?.(histNotification);
                    }
                }
                break;
            case proto.Message.ProtocolMessage.Type.APP_STATE_SYNC_KEY_SHARE:
                const keys = protocolMsg.appStateSyncKeyShare.keys;
                if (keys?.length) {
                    let newAppStateSyncKeyId = '';
                    // the app-state lock the resync and appPatch take, so a share never lands mid-round (chat-utils)
                    await keyStore.transaction(async () => {
                        const newKeys = [];
                        const ids = keys.map(({ keyId }) => Buffer.from(keyId.keyId).toString('base64'));
                        const stored = await keyStore.get('app-state-sync-key', ids);
                        for (const [i, { keyData }] of keys.entries()) {
                            const strKeyId = ids[i];
                            newAppStateSyncKeyId = strKeyId;
                            // WA Web WAWebSyncdHandleKeyShare (whatsmeow 3ed67c04): a key id is never given other data
                            const existing = stored[strKeyId]?.keyData;
                            if (existing?.length) {
                                if (!Buffer.from(existing).equals(Buffer.from(keyData?.keyData || []))) {
                                    logger?.error({
                                        keyId: strKeyId,
                                        storedTimestamp: toNumber(stored[strKeyId].timestamp),
                                        newTimestamp: toNumber(keyData?.timestamp)
                                    }, 'got key share for existing key with different key data, keeping the stored key');
                                }
                                continue;
                            }
                            newKeys.push(strKeyId);
                            await keyStore.set({ 'app-state-sync-key': { [strKeyId]: keyData } });
                        }
                        logger?.info({ newAppStateSyncKeyId, newKeys }, 'injecting new app state sync keys');
                    }, APP_STATE_LOCK_KEY);
                    ev.emit('creds.update', { myAppStateKeyId: newAppStateSyncKeyId });
                }
                else {
                    logger?.info({ protocolMsg }, 'recv app state sync with 0 keys');
                }
                break;
            case proto.Message.ProtocolMessage.Type.REVOKE:
                // WA Web WAWebDBProcessRevokeMsgs: the revoked message's tombstone keeps no messageSecret (only the
                // author's record goes, and only when the author revokes)
                void messageSecretStore?.applyRevoke(message);
                ev.emit('messages.update', [
                    {
                        key: {
                            ...message.key,
                            id: protocolMsg.key.id
                        },
                        update: { message: null, messageStubType: WAMessageStubType.REVOKE, key: message.key }
                    }
                ]);
                break;
            case proto.Message.ProtocolMessage.Type.EPHEMERAL_SETTING:
                Object.assign(chat, {
                    ephemeralSettingTimestamp: toNumber(message.messageTimestamp),
                    ephemeralExpiration: protocolMsg.ephemeralExpiration || null
                });
                break;
            case proto.Message.ProtocolMessage.Type.PEER_DATA_OPERATION_REQUEST_RESPONSE_MESSAGE:
                const response = protocolMsg.peerDataOperationRequestResponseMessage;
                if (response) {
                    // TODO: IMPLEMENT HISTORY SYNC ETC (sticker uploads etc.).
                    const peerDataOperationResult = response.peerDataOperationResult || [];
                    for (const result of peerDataOperationResult) {
                        const retryResponse = result?.placeholderMessageResendResponse;
                        //eslint-disable-next-line max-depth
                        if (!retryResponse?.webMessageInfoBytes) {
                            continue;
                        }
                        //eslint-disable-next-line max-depth
                        try {
                            const webMessageInfo = proto.WebMessageInfo.decode(retryResponse.webMessageInfoBytes);
                            const msgId = webMessageInfo.key?.id;
                            // Retrieve cached original message data (preserves LID details,
                            // timestamps, etc. that the phone may omit in its PDO response)
                            const cachedData = msgId ? await placeholderResendCache?.get(msgId) : undefined;
                            //eslint-disable-next-line max-depth
                            if (msgId) {
                                await placeholderResendCache?.del(msgId);
                            }
                            let finalMsg;
                            //eslint-disable-next-line max-depth
                            if (cachedData && typeof cachedData === 'object') {
                                // Apply decoded message content onto cached metadata (preserves LID etc.)
                                cachedData.message = webMessageInfo.message;
                                //eslint-disable-next-line max-depth
                                if (webMessageInfo.messageTimestamp) {
                                    cachedData.messageTimestamp = webMessageInfo.messageTimestamp;
                                }
                                finalMsg = cachedData;
                            }
                            else {
                                finalMsg = webMessageInfo;
                            }
                            logger?.debug({ msgId, requestId: response.stanzaId }, 'received placeholder resend');
                            messageSecretStore?.remember(finalMsg);
                            ev.emit('messages.upsert', {
                                messages: [finalMsg],
                                type: 'notify',
                                requestId: response.stanzaId
                            });
                        }
                        catch (err) {
                            logger?.warn({ err, stanzaId: response.stanzaId }, 'failed to decode placeholder resend response');
                        }
                    }
                }
                break;
            case proto.Message.ProtocolMessage.Type.MESSAGE_EDIT:
                ev.emit('messages.update', [
                    {
                        // flip the sender / fromMe properties because they're in the perspective of the sender
                        key: { ...message.key, id: protocolMsg.key?.id },
                        update: {
                            message: {
                                editedMessage: {
                                    message: protocolMsg.editedMessage
                                }
                            },
                            messageTimestamp: protocolMsg.timestampMs
                                ? Math.floor(toNumber(protocolMsg.timestampMs) / 1000)
                                : message.messageTimestamp
                        }
                    }
                ]);
                break;
            case proto.Message.ProtocolMessage.Type.GROUP_MEMBER_LABEL_CHANGE: {
                // WA Web WAWebHandleMemberLabelChange (wa-rulings R22, upstream Baileys 4d294987f2): the label is
                // `label ?? ""` (empty = the member removed their tag); a change outside a group, without a member or
                // without labelTimestamp is dropped, and one older than the last seen for that member is ignored
                // (WAWebMemberLabelJob: stored lastEditTimestamp > new one)
                const labelAssociationMsg = protocolMsg.memberLabel;
                const participant = message.key.participant;
                const labelTimestamp = labelAssociationMsg?.labelTimestamp !== null && labelAssociationMsg?.labelTimestamp !== undefined
                    ? toNumber(labelAssociationMsg.labelTimestamp)
                    : undefined;
                if (!labelAssociationMsg || !isJidGroup(chat.id) || !participant || labelTimestamp === undefined) {
                    logger?.warn({ msgId: message.key.id, chat: chat.id, participant, labelTimestamp }, 'ignoring member tag change: not a group, no member or no labelTimestamp');
                    break;
                }
                // WA Web keys the member by LID
                const memberAlt = message.key.participantAlt;
                const member = jidNormalizedUser(isLidUser(participant) || !isLidUser(memberAlt) ? participant : memberAlt);
                const labelKey = `${chat.id}|${member}`;
                const lastTimestamp = memberLabelTimestamps?.get(labelKey);
                if (lastTimestamp !== undefined && lastTimestamp > labelTimestamp) {
                    logger?.debug({ msgId: message.key.id, labelTimestamp, lastTimestamp }, 'ignoring stale member tag change');
                    break;
                }
                memberLabelTimestamps?.set(labelKey, labelTimestamp);
                ev.emit('group.member-tag.update', {
                    groupId: chat.id,
                    label: labelAssociationMsg.label ?? '',
                    labelTimestamp,
                    participant,
                    participantAlt: message.key.participantAlt,
                    messageTimestamp: Number(message.messageTimestamp)
                });
                break;
            }
            case proto.Message.ProtocolMessage.Type.LID_MIGRATION_MAPPING_SYNC:
                // WA Web WAWebHandleMsgProcess (upstream Baileys f054cf06b2): the client-side LID migration is gone; the
                // sync is logged and ignored: no mapping or creds event, nothing stored, no session migrated
                logger?.info({
                    msgId: message.key.id,
                    payloadLength: protocolMsg.lidMigrationMappingSyncMessage?.encodedMappingPayload?.length
                }, 'client-to-LID migration is no longer supported');
                break;
        }
    }
    else if (content?.reactionMessage) {
        const reaction = {
            ...content.reactionMessage,
            key: message.key
        };
        ev.emit('messages.reaction', [
            {
                reaction,
                key: content.reactionMessage?.key
            }
        ]);
    }
    else if (content?.encEventResponseMessage || content?.encReactionMessage || content?.pollUpdateMessage?.vote) {
        await processMessageAddon(message, {
            me: { id: meId, lid: creds.me?.lid },
            lidMapping: signalRepository.lidMapping,
            store: messageSecretStore,
            getMessage,
            logger
        }, ev);
    }
    else if (message.messageStubType) {
        const jid = message.key?.remoteJid;
        //let actor = whatsappID (message.participant)
        let participants;
        const emitParticipantsUpdate = (action) => ev.emit('group-participants.update', {
            id: jid,
            author: message.key.participant,
            authorPn: message.key.participantAlt,
            authorUsername: message.key.participantUsername,
            participants,
            action
        });
        const emitGroupUpdate = (update) => {
            ev.emit('groups.update', [
                {
                    id: jid,
                    ...update,
                    author: message.key.participant ?? undefined,
                    authorPn: message.key.participantAlt,
                    authorUsername: message.key.participantUsername
                }
            ]);
        };
        const emitGroupRequestJoin = (participant, action, method) => {
            ev.emit('group.join-request', {
                id: jid,
                author: message.key.participant,
                authorPn: message.key.participantAlt,
                authorUsername: message.key.participantUsername,
                participant: participant.lid,
                participantPn: participant.pn,
                action,
                method: method
            });
        };
        const participantsIncludesMe = () => participants.find(jid => areJidsSameUser(meId, jid.phoneNumber)); // ADD SUPPORT FOR LID
        switch (message.messageStubType) {
            case WAMessageStubType.GROUP_PARTICIPANT_CHANGE_NUMBER:
                participants = stubParticipants(message.messageStubParameters);
                emitParticipantsUpdate('modify');
                break;
            case WAMessageStubType.GROUP_PARTICIPANT_LEAVE:
            case WAMessageStubType.GROUP_PARTICIPANT_REMOVE:
                participants = stubParticipants(message.messageStubParameters);
                emitParticipantsUpdate('remove');
                // mark the chat read only if you left the group
                if (participantsIncludesMe()) {
                    chat.readOnly = true;
                }
                break;
            case WAMessageStubType.GROUP_PARTICIPANT_ADD:
            case WAMessageStubType.GROUP_PARTICIPANT_INVITE:
            case WAMessageStubType.GROUP_PARTICIPANT_ADD_REQUEST_JOIN:
                participants = stubParticipants(message.messageStubParameters);
                if (participantsIncludesMe()) {
                    chat.readOnly = false;
                }
                emitParticipantsUpdate('add');
                break;
            case WAMessageStubType.GROUP_PARTICIPANT_DEMOTE:
                participants = stubParticipants(message.messageStubParameters);
                emitParticipantsUpdate('demote');
                break;
            case WAMessageStubType.GROUP_PARTICIPANT_PROMOTE:
                participants = stubParticipants(message.messageStubParameters);
                emitParticipantsUpdate('promote');
                break;
            case WAMessageStubType.GROUP_CHANGE_ANNOUNCE:
                const announceValue = message.messageStubParameters?.[0];
                emitGroupUpdate({ announce: announceValue === 'true' || announceValue === 'on' });
                break;
            case WAMessageStubType.GROUP_CHANGE_RESTRICT:
                const restrictValue = message.messageStubParameters?.[0];
                emitGroupUpdate({ restrict: restrictValue === 'true' || restrictValue === 'on' });
                break;
            case WAMessageStubType.GROUP_CHANGE_SUBJECT:
                const name = message.messageStubParameters?.[0];
                chat.name = name;
                emitGroupUpdate({ subject: name });
                break;
            case WAMessageStubType.GROUP_CHANGE_DESCRIPTION:
                const description = message.messageStubParameters?.[0];
                chat.description = description;
                emitGroupUpdate({ desc: description });
                break;
            case WAMessageStubType.GROUP_CHANGE_INVITE_LINK:
                const code = message.messageStubParameters?.[0];
                emitGroupUpdate({ inviteCode: code });
                break;
            case WAMessageStubType.GROUP_MEMBER_ADD_MODE:
                const memberAddValue = message.messageStubParameters?.[0];
                emitGroupUpdate({ memberAddMode: memberAddValue === 'all_member_add' });
                break;
            case WAMessageStubType.GROUP_MEMBER_SHARE_GROUP_HISTORY_MODE: {
                // WA Web WAWebUpdateDbForGroupActionApi: the group's memberShareGroupHistoryMode (from the MEX notification)
                const shareMode = message.messageStubParameters?.[0];
                if (shareMode === 'admin_share' ||
                    shareMode === 'all_member_share' ||
                    shareMode === 'all_member_share_toggle_on') {
                    emitGroupUpdate({ memberShareGroupHistoryMode: shareMode });
                }
                break;
            }
            case WAMessageStubType.GROUP_MEMBERSHIP_JOIN_APPROVAL_MODE:
                const approvalMode = message.messageStubParameters?.[0];
                emitGroupUpdate({ joinApprovalMode: approvalMode === 'on' });
                break;
            case WAMessageStubType.GROUP_MEMBERSHIP_JOIN_APPROVAL_REQUEST_NON_ADMIN_ADD: // TODO: Add other events
                const participant = stubJoinRequester(message.messageStubParameters?.[0]);
                const action = message.messageStubParameters?.[1];
                const method = message.messageStubParameters?.[2];
                if (participant) {
                    emitGroupRequestJoin(participant, action, method);
                }
                break;
        }
    } /*  else if(content?.pollUpdateMessage) {
        const creationMsgKey = content.pollUpdateMessage.pollCreationMessageKey!
        // we need to fetch the poll creation message to get the poll enc key
        // TODO: make standalone, remove getMessage reference
        // TODO: Remove entirely
        const pollMsg = await getMessage(creationMsgKey)
        if(pollMsg) {
            const meIdNormalised = jidNormalizedUser(meId)
            const pollCreatorJid = getKeyAuthor(creationMsgKey, meIdNormalised)
            const voterJid = getKeyAuthor(message.key, meIdNormalised)
            const pollEncKey = pollMsg.messageContextInfo?.messageSecret!

            try {
                const voteMsg = decryptPollVote(
                    content.pollUpdateMessage.vote!,
                    {
                        pollEncKey,
                        pollCreatorJid,
                        pollMsgId: creationMsgKey.id!,
                        voterJid,
                    }
                )
                ev.emit('messages.update', [
                    {
                        key: creationMsgKey,
                        update: {
                            pollUpdates: [
                                {
                                    pollUpdateMessageKey: message.key,
                                    vote: voteMsg,
                                    senderTimestampMs: (content.pollUpdateMessage.senderTimestampMs! as Long).toNumber(),
                                }
                            ]
                        }
                    }
                ])
            } catch(err) {
                logger?.warn(
                    { err, creationMsgKey },
                    'failed to decrypt poll vote'
                )
            }
        } else {
            logger?.warn(
                { creationMsgKey },
                'poll creation message not found, cannot decrypt update'
            )
        }
        } */
    if (Object.keys(chat).length > 1) {
        ev.emit('chats.update', [chat]);
    }
};
export default processMessage;
//# sourceMappingURL=process-message.js.map