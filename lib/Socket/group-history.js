import { Boom } from '@hapi/boom';
import { randomBytes } from 'crypto';
import { unlink } from 'fs/promises';
import { LRUCache } from 'lru-cache';
import { proto } from '../../WAProto/index.js';
import { DisconnectReason } from '../Types/index.js';
import { encodeSignedDeviceIdentity, encryptedStream, generateWAMessageFromContent, toNumber, unixTimestampSeconds } from '../Utils/index.js';
import { buildGroupHistoryReportingNode, compressGroupHistory, decodeGroupHistory, decodeGroupHistoryMessageBytes, downloadGroupHistoryBundleBytes, encodeGroupHistory, GROUP_HISTORY_BUNDLE_TIME_LIMIT_SECONDS, GROUP_HISTORY_MAX_DOWNLOAD_BYTES, GROUP_HISTORY_MIMETYPE, GROUP_HISTORY_TIME_LIMIT_SECONDS, groupHistoryContentOf, isExpiredDisappearingMessage, isGroupHistoryReceiver, isGroupHistoryShareableMessage, parseGroupHistoryReportingNode, processGroupHistoryBundle, selectGroupHistoryMessages, toGroupHistoryWebMessageInfo, validateGroupHistoryReportingTokens } from '../Utils/group-history.js';
import { normalizeMessageContent } from '../Utils/messages.js';
import { areJidsSameUser, isJidGroup, jidDecode, jidNormalizedUser } from '../WABinary/index.js';
/** the enc mediatype of a bundle (WA Web WAWebBackendJobsCommon: EncMediaType.GroupHistory) */
const GROUP_HISTORY_ENC_MEDIA_TYPE = 'group_history';
/** WA Web AB pinned_messages_m2_pin_max: the current pins WA Web looks at (WAWebRetrieveOutOfWindowPinsForBundle) */
const GROUP_HISTORY_PIN_LIMIT = 1;
/** how long the bundle waits for its ack when the app sets no query timeout (as the fork's channel and ack waits) */
const GROUP_HISTORY_ACK_TIMEOUT_MS = 60000;
/** received bundles waiting for their auto-import, besides the one importing (fork bound; WA Web sets none) */
export const GROUP_HISTORY_AUTO_IMPORT_QUEUE_LIMIT = 16;
/**
 * The server's ack of the bundle stanza `id` sent to `to` (`<ack class="message" id from=group>`), watched on the
 * socket's `frame` event as frames arrive, before the stanza queue (like the channel and parent acks: messages-send
 * sendNewsletterStanza, makeMessageAckTracker). Nothing is taken off the queue: the ack still reaches the CB:ack handler
 * (an error's ERROR update, the 479 sender-key reset), which a wait by tag (waitForMessage) kept from it. Rejects 408
 * after `timeoutMs`, 428 when the websocket or the connection closes, and when `signal` aborts; it leaves no listener
 * behind either way
 */
export const watchBundleAck = (ws, ev, { id, to, timeoutMs, signal }) => new Promise((resolve, reject) => {
    const onFrame = (frame) => {
        const node = frame;
        if (node &&
            !(node instanceof Uint8Array) &&
            node.tag === 'ack' &&
            node.attrs?.class === 'message' &&
            node.attrs.id === id &&
            (!node.attrs.from || node.attrs.from === to)) {
            done();
            resolve(node);
        }
    };
    const onClose = () => {
        done();
        reject(new Boom('Connection Closed', { statusCode: DisconnectReason.connectionClosed, data: { msgId: id } }));
    };
    const onConnectionUpdate = ({ connection }) => {
        if (connection === 'close') {
            onClose();
        }
    };
    const onAbort = () => {
        done();
        reject(new Boom('Query Cancelled', { data: { msgId: id } }));
    };
    const timer = setTimeout(() => {
        done();
        reject(new Boom(`Timed out waiting for the ack of group history bundle ${id}`, {
            statusCode: DisconnectReason.timedOut,
            data: { msgId: id, timeoutMs }
        }));
    }, timeoutMs);
    const done = () => {
        clearTimeout(timer);
        ws.off('frame', onFrame);
        ws.off('close', onClose);
        ev?.off('connection.update', onConnectionUpdate);
        signal?.removeEventListener('abort', onAbort);
    };
    if (signal?.aborted) {
        return onAbort();
    }
    ws.on('frame', onFrame);
    ws.on('close', onClose);
    ev?.on('connection.update', onConnectionUpdate);
    signal?.addEventListener('abort', onAbort, { once: true });
});
/** a receiver as the group names it: its participant id, matched by id, phone number or LID */
const resolveReceivers = (receivers, participants) => {
    const resolved = new Set();
    for (const receiver of receivers) {
        const match = participants.find(p => areJidsSameUser(p.id, receiver) ||
            (!!p.phoneNumber && areJidsSameUser(p.phoneNumber, receiver)) ||
            (!!p.lid && areJidsSameUser(p.lid, receiver)));
        if (match) {
            resolved.add(jidNormalizedUser(match.id));
        }
    }
    return [...resolved];
};
/** WA Web WAWebRetrieveOutOfWindowPinsForBundle: the latest pin when it is older than the window and not media */
const selectOutOfWindowPins = (groupJid, pinned, inWindow, now, window) => {
    const bundled = new Set(inWindow.map(msg => msg.key.id));
    return pinned.slice(0, GROUP_HISTORY_PIN_LIMIT).filter(msg => {
        const t = toNumber(msg.messageTimestamp);
        const content = groupHistoryContentOf(msg.message);
        const isMedia = !!(content?.imageMessage ||
            content?.videoMessage ||
            content?.audioMessage ||
            content?.ptvMessage ||
            content?.documentMessage ||
            content?.stickerMessage);
        return (!!msg.key?.id &&
            !bundled.has(msg.key.id) &&
            !!msg.key.remoteJid &&
            jidNormalizedUser(msg.key.remoteJid) === jidNormalizedUser(groupJid) &&
            !!t &&
            t < now - window &&
            !isMedia &&
            !isExpiredDisappearingMessage(msg, now) &&
            isGroupHistoryShareableMessage(msg));
    });
};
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
export const makeGroupHistorySender = (deps) => {
    const { authState, logger } = deps;
    /** the bundle's group-direct fanout; resolves once the server acked it (an error ack rejects) */
    const relayGroupDirect = async (groupJid, message, { messageId, receivers, addressingMode, reportingNode }) => {
        const { id: meId, lid: meLid } = authState.creds.me;
        const meUser = jidNormalizedUser(addressingMode === 'lid' && meLid ? meLid : meId);
        const devices = await deps.getUSyncDevices([...receivers, meUser], true, false);
        const ownDevices = [];
        const otherDevices = [];
        for (const { jid } of devices) {
            if (jid === meId || (!!meLid && jid === meLid) || jidDecode(jid)?.device === 99) {
                continue;
            }
            ;
            (deps.isOwnDevice(jid) ? ownDevices : otherDevices).push(jid);
        }
        const extraAttrs = { mediatype: GROUP_HISTORY_ENC_MEDIA_TYPE };
        // the ack is watched (watchBundleAck), not taken: from right before the stanza goes out (in meId, as relayMessage
        // sends), awaited only once meId is released, bounded even when the app turned query timeouts off. Its listeners go
        // on every way out: a failed encryption registers none, a failed send aborts the watch, and it ends on the ack, the
        // timeout or a closed connection
        const ackWait = new AbortController();
        let ack;
        const sent = authState.keys.transaction(async () => {
            await deps.assertSessions([...ownDevices, ...otherDevices]);
            const [own, others] = await Promise.all([
                deps.createParticipantNodes(ownDevices, { deviceSentMessage: { destinationJid: groupJid, message }, messageContextInfo: message.messageContextInfo }, extraAttrs),
                deps.createParticipantNodes(otherDevices, message, extraAttrs)
            ]);
            // every receiver must get the bundle: the bundle names them all
            const reached = new Set(others.nodes.map(node => jidDecode(node.attrs.jid)?.user));
            const missed = receivers.filter(receiver => !reached.has(jidDecode(receiver)?.user));
            if (missed.length) {
                throw new Boom('could not encrypt the group history bundle for every receiver', {
                    statusCode: 500,
                    data: { receivers: missed }
                });
            }
            const content = [
                { tag: 'participants', attrs: {}, content: [...own.nodes, ...others.nodes] },
                { tag: 'enc', attrs: { v: '2', type: 'skmsg', ...extraAttrs } }
            ];
            if (own.shouldIncludeDeviceIdentity || others.shouldIncludeDeviceIdentity) {
                content.push({
                    tag: 'device-identity',
                    attrs: {},
                    content: encodeSignedDeviceIdentity(authState.creds.account, true)
                });
            }
            if (reportingNode) {
                content.push(reportingNode);
            }
            ack = watchBundleAck(deps.ws, deps.ev, {
                id: messageId,
                to: groupJid,
                timeoutMs: deps.defaultQueryTimeoutMs || GROUP_HISTORY_ACK_TIMEOUT_MS,
                signal: ackWait.signal
            });
            ack.catch(() => { });
            await deps.sendNode({
                tag: 'message',
                attrs: { id: messageId, to: groupJid, type: 'media', addressing_mode: addressingMode },
                content
            });
        }, meId);
        await sent.catch(err => {
            ackWait.abort();
            throw err;
        });
        const ackNode = await ack;
        if (ackNode?.attrs?.error) {
            throw new Boom('the server refused the group history bundle', {
                statusCode: +ackNode.attrs.error,
                data: ackNode
            });
        }
    };
    return async (groupJid, receivers, messages, options = {}) => {
        if (!isJidGroup(groupJid)) {
            throw new Boom('group history can only be sent to a group', { statusCode: 400 });
        }
        if (!receivers.length) {
            throw new Boom('no history receivers given', { statusCode: 400 });
        }
        // WA Web names the receivers by their participant id (LIDs in a LID group); a cache from before a receiver joined
        // is read again from the server
        const cached = await deps.cachedGroupMetadata?.(groupJid);
        const isComplete = (meta) => !!meta?.participants && resolveReceivers(receivers, meta.participants).length === new Set(receivers).size;
        const meta = isComplete(cached) ? cached : await deps.groupMetadata(groupJid);
        const historyReceivers = resolveReceivers(receivers, meta.participants || []);
        if (!historyReceivers.length) {
            throw new Boom('none of the receivers is a participant of the group', { statusCode: 400 });
        }
        const now = unixTimestampSeconds();
        const window = Math.min(options.timeLimitSeconds ?? GROUP_HISTORY_TIME_LIMIT_SECONDS, GROUP_HISTORY_TIME_LIMIT_SECONDS);
        const selected = selectGroupHistoryMessages(groupJid, messages, {
            now,
            limit: options.limit,
            timeLimitSeconds: window
        });
        if (!selected.length) {
            throw new Boom('none of the messages can be shared as group history', { statusCode: 400 });
        }
        const pins = selectOutOfWindowPins(groupJid, options.pinnedMessages || [], selected, now, window);
        const history = {
            messages: selected.map(toGroupHistoryWebMessageInfo),
            ...(pins.length && { outOfWindowPinnedMessages: pins.map(toGroupHistoryWebMessageInfo) })
        };
        const compressed = compressGroupHistory(encodeGroupHistory(history));
        if (compressed.length + 26 > GROUP_HISTORY_MAX_DOWNLOAD_BYTES) {
            throw new Boom('group history bundle is too large', { statusCode: 413 });
        }
        const { mediaKey, encFilePath, fileSha256, fileEncSha256 } = await encryptedStream(compressed, 'group-history', {
            logger
        });
        let directPath;
        try {
            ;
            ({ directPath } = await deps.upload(encFilePath, {
                mediaType: 'group-history',
                fileEncSha256B64: fileEncSha256.toString('base64'),
                timeoutMs: options.mediaUploadTimeoutMs
            }));
        }
        finally {
            await unlink(encFilePath).catch(() => { });
        }
        if (!directPath) {
            throw new Boom('group history upload returned no direct path', { statusCode: 502 });
        }
        const { id: meId, lid: meLid } = authState.creds.me;
        const addressingMode = meta.addressingMode === 'pn' ? 'pn' : 'lid';
        // WA Web WAWebGenerateGroupHistoryBundleMsgData: the window starts at its oldest message, the bundle at the oldest
        // of that and the out-of-window pins; the count is the window's
        const oldestInWindow = toNumber(selected[selected.length - 1].messageTimestamp);
        const metadata = {
            historyReceivers,
            oldestMessageTimestampInWindow: oldestInWindow,
            messageCount: selected.length,
            oldestMessageTimestampInBundle: Math.min(oldestInWindow, ...pins.map(pin => toNumber(pin.messageTimestamp)))
        };
        // WA Web WAWebGenerateGroupHistoryBundleMsgData: the bundle is ours as our LID (getMeLidUserOrThrow), in a
        // PN-addressed group too, and its reporting tokens are keyed with it (senderJid: widToUserJid(meLid)); the stanza
        // keeps the group's addressing. Only a LID this account knows: no USync on the send path
        const bundleSender = jidNormalizedUser(meLid || meId);
        if (!meLid) {
            logger.warn({ group: groupJid }, 'our LID is not known: the group history bundle is keyed with our phone number');
        }
        const bundleSecret = randomBytes(32);
        const bundle = generateWAMessageFromContent(groupJid, {
            messageHistoryBundle: {
                mimetype: GROUP_HISTORY_MIMETYPE,
                fileSha256,
                fileEncSha256,
                mediaKey,
                directPath,
                mediaKeyTimestamp: now,
                messageHistoryMetadata: metadata
            },
            messageContextInfo: { messageSecret: bundleSecret }
        }, { userJid: bundleSender });
        await relayGroupDirect(groupJid, bundle.message, {
            messageId: bundle.key.id,
            receivers: historyReceivers,
            addressingMode,
            reportingNode: buildGroupHistoryReportingNode(history, bundleSecret, bundleSender, groupJid)
        });
        bundle.status = proto.WebMessageInfo.Status.SERVER_ACK;
        deps.messageRetryManager?.addRecentMessage(groupJid, bundle.key.id, bundle.message, 'group-history');
        deps.emitOwnMessage(bundle);
        logger.info({ group: groupJid, bundle: bundle.key.id, count: selected.length }, 'sent group history bundle');
        const result = { bundle, sharedMessageKeys: selected.map(msg => msg.key) };
        if (options.sendNotice === false) {
            return result;
        }
        // WA Web WAWebGenerateMessageHistoryNoticeProto: the notice names the count, the window start and the receivers
        const { historyReceivers: noticeReceivers, oldestMessageTimestampInWindow, messageCount } = metadata;
        const notice = generateWAMessageFromContent(groupJid, {
            messageHistoryNotice: {
                messageHistoryMetadata: { historyReceivers: noticeReceivers, oldestMessageTimestampInWindow, messageCount }
            }
        }, { userJid: meId });
        await deps.relayMessage(groupJid, notice.message, {
            messageId: notice.key.id,
            additionalNodes: [{ tag: 'meta', attrs: { appdata: 'group_history' } }]
        });
        deps.emitOwnMessage(notice);
        result.notice = notice;
        return result;
    };
};
/** whether a retry requester may get a bundle again: our own device, or one of its receivers in either addressing */
export const isGroupHistoryRetryAllowed = async (bundle, requester, me, alternateOf) => {
    if (areJidsSameUser(requester, me.id) || (!!me.lid && areJidsSameUser(requester, me.lid))) {
        return true;
    }
    const receivers = bundle.messageHistoryMetadata?.historyReceivers || [];
    const user = jidNormalizedUser(requester);
    if (receivers.some(receiver => areJidsSameUser(receiver, user))) {
        return true;
    }
    const alternate = await alternateOf(user).catch(() => undefined);
    return !!alternate && receivers.some(receiver => areJidsSameUser(receiver, alternate));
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
export const makeGroupHistoryImporter = (deps) => {
    /** bundles imported or being imported by this socket: a redelivered bundle is not imported twice */
    const imported = new LRUCache({ max: 256 });
    /**
     * the `<reporting>` of the bundle stanzas this socket received, by bundle (WA Web keeps them in a table,
     * WAWebGroupHistoryReportingTokenDBUtils; fork bound: the latest 256 bundles)
     */
    const reportings = new LRUCache({ max: 256 });
    const bundleKeyOf = (message) => `${message.key.remoteJid}:${message.key.id}`;
    /** a received bundle's stanza: its `<reporting>` is kept for the bundle's import */
    const noteBundleStanza = (message, stanza) => {
        if (message.key.fromMe || !message.key.id || !normalizeMessageContent(message.message)?.messageHistoryBundle) {
            return;
        }
        const reporting = parseGroupHistoryReportingNode(stanza);
        if (reporting) {
            reportings.set(bundleKeyOf(message), reporting);
        }
    };
    /**
     * WA Web WAWebGroupHistoryReportingTokenValidator, run on the in-window messages it imports: a message whose token
     * does not check out (or that the stanza does not name) is kept and logged, as WA Web does (it drops one missing from
     * the stanza only with AB ghs_drop_msg_missing_from_public_stanza, default off). A bundle whose stanza this socket did
     * not see is not checked (WA Web: no stored tokens, no validation)
     */
    const checkReportingTokens = (message, history, bytes, kept) => {
        const reporting = reportings.get(bundleKeyOf(message));
        if (!reporting) {
            deps.logger.debug({ bundle: message.key.id }, 'no <reporting> kept for the group history bundle, not checked');
            return;
        }
        const keptIds = new Set(kept.map(msg => msg.key.id));
        const senderJids = [message.key.participant, message.key.participantAlt, message.participant].flatMap(jid => jid ? [jidNormalizedUser(jid)] : []);
        const checks = validateGroupHistoryReportingTokens({
            messages: history.messages,
            messageBytes: decodeGroupHistoryMessageBytes(bytes),
            reporting,
            bundleSecret: message.message?.messageContextInfo?.messageSecret,
            senderJids: [...new Set(senderJids)],
            groupJid: message.key.remoteJid
        }).filter(({ index }) => keptIds.has(history.messages[index].key?.id));
        // as WA Web logs them: a count and the first 3 ids per reason. A version the fork cannot compute (not 2) is no
        // finding about the bundle: debug only
        const unchecked = checks.filter(({ check }) => check === 'unsupported-version').map(({ stanzaId }) => stanzaId);
        if (unchecked.length) {
            deps.logger.debug({ bundle: message.key.id, ids: unchecked }, 'group history reporting token version not checked');
        }
        const failures = {};
        for (const { stanzaId, check } of checks) {
            if (check !== 'valid' && check !== 'unsupported-version') {
                const failure = (failures[check] ?? (failures[check] = { count: 0, ids: [] }));
                failure.count++;
                if (failure.ids.length < 3) {
                    failure.ids.push(stanzaId);
                }
            }
        }
        if (Object.keys(failures).length) {
            deps.logger.warn({ bundle: message.key.id, group: message.key.remoteJid, failures }, 'group history reporting tokens did not validate; the messages are kept');
        }
    };
    const importGroupHistoryBundle = async (message) => {
        const bundle = normalizeMessageContent(message.message)?.messageHistoryBundle;
        const groupJid = message.key.remoteJid;
        if (!bundle || !groupJid || !isJidGroup(groupJid) || message.key.fromMe) {
            throw new Boom('not a group history bundle received from another member', { statusCode: 400 });
        }
        const me = deps.getMe();
        if (!isGroupHistoryReceiver(bundle.messageHistoryMetadata, [me.id, me.lid])) {
            throw new Boom('this group history bundle is not for us', { statusCode: 403 });
        }
        // WAWebGroupHistoryUtils: a bundle without a time counts as expired
        const sentAt = toNumber(message.messageTimestamp);
        if (!(sentAt > 0) || sentAt + GROUP_HISTORY_BUNDLE_TIME_LIMIT_SECONDS < unixTimestampSeconds()) {
            throw new Boom('group history bundle expired', { statusCode: 410 });
        }
        const bytes = await downloadGroupHistoryBundleBytes(bundle, {
            options: deps.options,
            ...(await deps.mediaHosts?.())
        });
        const history = decodeGroupHistory(bytes);
        const messages = processGroupHistoryBundle(message, history, { meId: me.id, meLid: me.lid });
        // (processGroupHistoryBundle turns keys inside the contents; the check reads the ids and the bytes as bundled)
        checkReportingTokens(message, history, bytes, messages);
        // polls and events of the history keep their secret, for the votes and responses to come
        deps.messageSecretStore?.rememberMessages(messages, { longLivedOnly: true });
        deps.logger.info({ bundle: message.key.id, group: groupJid, count: messages.length }, 'imported group history');
        if (messages.length) {
            deps.ev.emit('messaging-history.set', { chats: [], contacts: [], messages });
        }
        return messages;
    };
    /**
     * auto-imports run one at a time, each a download (≤ 16 MB) and an inflate (≤ 64 MB): a burst of bundles naming us
     * waits in a bounded queue instead of running at once (fork bound; WA Web sets none)
     */
    const autoImports = [];
    let draining = false;
    const drainAutoImports = async () => {
        if (draining) {
            return;
        }
        draining = true;
        try {
            for (let next = autoImports.shift(); next; next = autoImports.shift()) {
                const { message, dedupe, attempt } = next;
                await importGroupHistoryBundle(message).catch(err => {
                    if (imported.peek(dedupe) === attempt) {
                        imported.delete(dedupe);
                    }
                    deps.logger.warn({ err, bundle: message.key.id }, 'failed to import group history bundle');
                });
            }
        }
        finally {
            draining = false;
        }
    };
    const maybeAutoImport = (message) => {
        const bundle = normalizeMessageContent(message.message)?.messageHistoryBundle;
        const me = deps.getMe();
        const dedupe = `${message.key.remoteJid}:${message.key.id}`;
        if (!bundle ||
            message.key.fromMe ||
            !message.key.id ||
            !isGroupHistoryReceiver(bundle.messageHistoryMetadata, [me.id, me.lid]) ||
            imported.has(dedupe)) {
            return;
        }
        // a full queue drops the bundle unmarked: a redelivery, or importGroupHistoryBundle, can still import it
        if (autoImports.length >= GROUP_HISTORY_AUTO_IMPORT_QUEUE_LIMIT) {
            deps.logger.warn({ bundle: message.key.id, group: message.key.remoteJid, queued: autoImports.length }, 'group history import queue is full, bundle not imported');
            return;
        }
        // marked when queued, so a redelivery meanwhile is skipped; a failed attempt is unmarked for a retry
        const attempt = Symbol(dedupe);
        imported.set(dedupe, attempt);
        autoImports.push({ message, dedupe, attempt });
        void drainAutoImports();
    };
    return { importGroupHistoryBundle, maybeAutoImport, noteBundleStanza };
};
//# sourceMappingURL=group-history.js.map