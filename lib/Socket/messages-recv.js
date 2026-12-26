import NodeCache from '@cacheable/node-cache';
import { Boom } from '@hapi/boom';
import { randomBytes } from 'crypto';
import Long from 'long';
import { proto } from '../../WAProto/index.js';
import { DEFAULT_CACHE_TTLS, KEY_BUNDLE_TYPE, PLACEHOLDER_MAX_AGE_SECONDS, STATUS_EXPIRY_SECONDS } from '../Defaults/index.js';
import { ALL_WA_PATCH_NAMES, WAMessageAddressingMode, WAMessageStatus, WAMessageStubType } from '../Types/index.js';
import { aesDecryptCTR, aesEncryptGCM, buildAckStanza, cleanMessage, Curve, decodeMediaRetryNode, decodeMessageNode, decryptMessageNode, decryptSecretEncryptedMessage, delay, derivePairingCodeKey, encodeBigEndian, encodeSignedDeviceIdentity, extractAddressingContext, extractE2ESessionFromRetryReceipt, getCallStatusFromNode, getHistoryMsg, getNextPreKeys, getPlatformType, getStatusFromReceiptType, handleIdentityChange, hkdf, isSenderKeyCarrier, makeOfflineNodeProcessor, makeShortcakeFlow, NACK_REASONS, NO_MESSAGE_FOUND_ERROR_TEXT, normalizeUsername, promiseTimeout, rewriteSecretEditToProtocolMessage, SERVER_ERROR_CODES, toNumber, unixTimestampSeconds, xmppPreKey, xmppSignedPreKey } from '../Utils/index.js';
import { GROUP_SHARE_HISTORY_MODE_MEX_OP, parseGroupShareHistoryModeChange } from '../Utils/group-history.js';
import { makeMutex } from '../Utils/make-mutex.js';
import { decryptBotReply, decryptMessageAddon } from '../Utils/message-addon.js';
import { getRetryEligibility } from '../Utils/message-retry-manager.js';
import { normalizeMessageContent } from '../Utils/messages.js';
import { isClaimedNewsletterAck, parseNewsletterLiveUpdates } from '../Utils/newsletter-stanza.js';
import { buildMergedTcTokenIndexWrite, isTcTokenExpired, readTcTokenIndex, resolveIssuanceJid, resolveTcTokenJid } from '../Utils/tc-token-utils.js';
import { areJidsSameUser, binaryNodeToString, getAllBinaryNodeChildren, getBinaryNodeChild, getBinaryNodeChildBuffer, getBinaryNodeChildren, getBinaryNodeChildString, getBinaryNodeChildUInt, isHostedLidUser, isHostedPnUser, isJidBroadcast, isJidGroup, isJidNewsletter, isJidStatusBroadcast, isLidUser, isPnUser, jidDecode, jidEncode, jidNormalizedUser, S_WHATSAPP_NET } from '../WABinary/index.js';
import { isGroupHistoryRetryAllowed, makeGroupHistoryImporter } from './group-history.js';
import { extractGroupMetadata } from './groups.js';
import { makeMessagesSocket } from './messages-send.js';
/**
 * The decrypt failures (Signal/signal-errors) that point at a session or sender key out of step with the sender's: a
 * missing sender key, a message no session decrypts (a bad MAC), a missing pre-key. Their retry receipt carries our keys
 * from the first retry, as it did after libsignal 6's "No SenderKeyRecord found", "No session found" (sender key), "Bad
 * MAC", "InvalidMessageException" and pre-key errors; after the others from the second, like WA Web after every failure
 * (WAWebSendRetryReceiptJob)
 */
const SESSION_FAILURES = new Set(['no-sender-key', 'bad-message', 'missing-pre-key']);
/** the device id of a hosted (Coex) device, WA Web WAWebWid `v` */
const HOSTED_DEVICE_ID = 99;
/** the WAMessageKey fields with no MessageKey proto field: proto.WebMessageInfo.fromObject drops them */
const FORK_ONLY_KEY_FIELDS = [
    'remoteJidAlt',
    'remoteJidUsername',
    'participantAlt',
    'participantUsername',
    'server_id',
    'addressingMode',
    'isViewOnce',
    'isNewsletterStatus',
    'isGroupStatus'
];
/** WA Web WAWebAltDeviceLinkingApi: a primary_hello for a pairing code older than this is refused (E = 180 s) */
const PAIRING_CODE_MAX_AGE_MS = 180000;
/** WA Web WAWebAltDeviceLinkingApi: primary_hello attempts accepted per pairing code (k = 3) */
const MAX_PRIMARY_HELLO_ATTEMPTS = 3;
/** how long a call stanza handler has to decide when SocketConfig.callStanzaHandlerTimeoutMs is unset (fork bound) */
const DEFAULT_CALL_STANZA_HANDLER_TIMEOUT_MS = 5000;
/** the longest delay a Node timer takes: a longer one (Infinity too) fires after 1 ms */
const MAX_TIMER_DELAY_MS = 2147483647;
/**
 * the account (`user@server`, no device) a device JID belongs to. WA Web WAWebWid.isSameAccountAndAddressingMode: the
 * hosted device of an account is the same account on the hosted servers (`@hosted` for the phone number,
 * `@hosted.lid` for the LID)
 */
const toAccountJid = (jid) => {
    const decoded = jidDecode(jid);
    if (decoded?.device === HOSTED_DEVICE_ID && (decoded.server === 'hosted' || decoded.server === 'hosted.lid')) {
        return jidEncode(decoded.user, decoded.server === 'hosted' ? 's.whatsapp.net' : 'lid');
    }
    return jidNormalizedUser(jid);
};
/** WA Web WAWebHandleMsgReceiptParser RECEIPT_TYPES_TO_ACK: the receipt types it knows */
const RECEIPT_TYPES = new Set([
    'delivery',
    'read',
    'played',
    'inactive',
    'server-error',
    'sender',
    'read-self',
    'played-self',
    'peer_msg'
]);
/** the type of a <user> in a receipt grouped by message: none, `delivery` or one WA Web does not know is a delivery */
const receiptTypeOf = (type) => type && type !== 'delivery' && RECEIPT_TYPES.has(type) ? type : undefined;
/** where a direct chat receipt's time goes in its receipt update (upstream Baileys a9c44323cc) */
const DIRECT_RECEIPT_TIME_FIELDS = {
    [proto.WebMessageInfo.Status.DELIVERY_ACK]: 'receiptTimestamp',
    [proto.WebMessageInfo.Status.READ]: 'readTimestamp',
    [proto.WebMessageInfo.Status.PLAYED]: 'playedTimestamp'
};
export const makeMessagesRecvSocket = (config) => {
    const { logger, retryRequestDelayMs, maxMsgRetryCount, getMessage, shouldIgnoreJid, enableAutoSessionRecreation, ignoreOfflineMessages } = config;
    const sock = makeMessagesSocket(config);
    const { userDevicesCache, devicesMutex, ev, authState, ws, messageMutex, notificationMutex, receiptMutex, signalRepository, query, upsertMessage, resyncAppState, onUnexpectedError, assertSessions, getUSyncDevices, groupMetadata, sendNode, relayMessage, sendReceipt, refillPreKeys, sendPeerDataOperationMessage, messageRetryManager, getPrivacyTokens, disposables, offlineBatch, messageSecretStore } = sock;
    /** received group history bundles (WA Web WAWebGroupHistoryBundleProcessor): opt-in auto import, or on demand */
    const groupHistory = makeGroupHistoryImporter({
        getMe: () => authState.creds.me,
        ev,
        logger,
        mediaHosts: sock.getMediaDownloadHosts,
        options: config.options,
        messageSecretStore
    });
    /** what add-on decryption looks parents up with: the socket's kept secrets, then the app's getMessage */
    const addonDeps = () => ({
        me: { id: authState.creds.me.id, lid: authState.creds.me.lid },
        lidMapping: signalRepository.lidMapping,
        store: messageSecretStore,
        getMessage,
        logger
    });
    /** Shortcake passkey-linking flow, only when a `signPasskeyAssertion` is configured. */
    const shortcakeFlow = config.signPasskeyAssertion
        ? makeShortcakeFlow({
            logger,
            query,
            signAssertion: config.signPasskeyAssertion,
            getCreds: () => authState.creds,
            updateCreds: patch => ev.emit('creds.update', patch),
            deviceType: getPlatformType(config.browser[1]),
            emitVerificationCode: code => logger.debug({ code }, 'shortcake verification code')
        })
        : null;
    /** Serializes prologue -> continuation off the notification mutex, so the ack isn't blocked by the handshake. */
    const shortcakeMutex = makeMutex();
    /** Runs the forced-passkey handshake (detached); with no signer, surfaces `passkeyRequired` and warns. */
    const handleShortcakeNotification = (node) => {
        // only the server may drive the Shortcake handshake — a crafted peer
        // notification would otherwise trigger an ADV-secret rotation
        if (node.attrs.from !== S_WHATSAPP_NET) {
            logger.warn({ from: node.attrs.from, type: node.attrs.type }, 'ignoring shortcake notification from non-server JID');
            return;
        }
        if (node.attrs.type === 'passkey_prologue_request') {
            ev.emit('connection.update', { passkeyRequired: { hasSigner: !!shortcakeFlow } });
        }
        if (!shortcakeFlow) {
            if (node.attrs.type === 'passkey_prologue_request') {
                logger.warn({ id: node.attrs.id }, 'server requested passkey prologue but no signPasskeyAssertion configured');
            }
            return;
        }
        // run detached + serialized: the notification is acked immediately, and the
        // handshake (external signer + follow-up IQs) never blocks other notifications
        shortcakeMutex
            .mutex(() => shortcakeFlow.handleIncomingNotification(node))
            .catch(err => logger.error({ err, id: node.attrs.id }, 'shortcake handshake failed'));
    };
    const msgRetryCache = config.msgRetryCounterCache ||
        new NodeCache({
            stdTTL: DEFAULT_CACHE_TTLS.MSG_RETRY, // 1 hour
            useClones: false
        });
    let callStanzaHandler = config.callStanzaHandler;
    /**
     * Registers the handler that sees each `<call>` stanza on arrival and may take over its ack (`CallStanzaHandler`);
     * replaces the one set before; `undefined` removes it, and Baileys acks every call stanza again (upstream Baileys
     * d45f949541). The `call` event is emitted for every stanza either way
     */
    const setCallStanzaHandler = (handler) => {
        callStanzaHandler = handler;
    };
    /**
     * the handler's decision for a stanza processNode passed on: taken on arrival, so a live stanza never reaches the
     * handler ahead of an offline one still waiting in the offline queue (upstream Baileys 26213df647)
     */
    const callHandlerAcks = new WeakMap();
    /**
     * how long a call stanza handler has to decide. WA Web answers a call stanza as it handles it, with no wait of this
     * kind (WAWebHandleVoipCall: an offer's <receipt> before any other work); here stanzas are processed one at a time
     * (CUSTOMIZATIONS §1), so a handler that never settles would hold every later stanza, the offline queue and the
     * event buffer. 5 s leaves an asynchronous decision (an IPC or engine round trip) its time while keeping the stall
     * far below the 30 s keep-alive and event-buffer windows. `Infinity` sets no bound; a longer wait than a Node timer
     * takes (2^31 - 1 ms, which Node turns into 1 ms) is capped at it
     */
    const callStanzaHandlerTimeoutMs = config.callStanzaHandlerTimeoutMs !== undefined && config.callStanzaHandlerTimeoutMs >= 0
        ? Number.isFinite(config.callStanzaHandlerTimeoutMs)
            ? Math.min(config.callStanzaHandlerTimeoutMs, MAX_TIMER_DELAY_MS)
            : Infinity
        : DEFAULT_CALL_STANZA_HANDLER_TIMEOUT_MS;
    /**
     * runs the handler, if any: resolves true when the handler sends the ack itself. A decision that does not come within
     * callStanzaHandlerTimeoutMs is Baileys' ack; one that comes later is logged and ignored
     */
    const runCallStanzaHandler = (node) => {
        const handler = callStanzaHandler;
        if (!handler) {
            return undefined;
        }
        const handled = (decision) => !!decision && typeof decision === 'object' && decision.ack === 'handled';
        const failed = (err) => {
            logger.error({ err, node: binaryNodeToString(node) }, 'call stanza handler failed');
            return false;
        };
        let decision;
        try {
            decision = handler(node);
        }
        catch (err) {
            return Promise.resolve(failed(err));
        }
        if (!decision || typeof decision.then !== 'function') {
            return Promise.resolve(handled(decision));
        }
        return new Promise(resolve => {
            let timedOut = false;
            const timer = Number.isFinite(callStanzaHandlerTimeoutMs)
                ? setTimeout(() => {
                    timedOut = true;
                    logger.warn({ id: node.attrs.id, from: node.attrs.from, timeoutMs: callStanzaHandlerTimeoutMs }, 'call stanza handler did not decide in time: Baileys acks the stanza');
                    resolve(false);
                }, callStanzaHandlerTimeoutMs)
                : undefined;
            timer?.unref?.();
            // not awaited: the stanza waits on the promise above. `failed` turns a rejecting handler into Baileys' ack,
            // so nothing left in the chain rejects
            void Promise.resolve(decision)
                .then(handled, failed)
                .then(isHandled => {
                clearTimeout(timer);
                if (timedOut) {
                    logger.warn({ id: node.attrs.id, from: node.attrs.from, ack: isHandled ? 'handled' : 'baileys' }, 'call stanza handler decided after its time ran out: ignored');
                    return;
                }
                resolve(isHandled);
            });
        });
    };
    const callOfferCache = config.callOfferCache ||
        new NodeCache({
            stdTTL: DEFAULT_CACHE_TTLS.CALL_OFFER, // 5 mins
            useClones: false
        });
    const placeholderResendCache = config.placeholderResendCache ||
        new NodeCache({
            stdTTL: DEFAULT_CACHE_TTLS.MSG_RETRY, // 1 hour
            useClones: false
        });
    // Debounce identity-change session refreshes per JID to avoid bursts
    const identityAssertDebounce = new NodeCache({ stdTTL: 5, useClones: false });
    /**
     * ignoreOfflineMessages (fork, CUSTOMIZATIONS §2): ids of skipped offline messages that failed to decrypt and were
     * retried; the sender's resend arrives live with the same id and is skipped too. Per socket: closed when the socket
     * ends, as its expiry timer would otherwise keep it (and its ids) alive after the socket is gone
     */
    const skippedOfflineRetryIds = new NodeCache({ stdTTL: DEFAULT_CACHE_TTLS.MSG_RETRY, useClones: false });
    disposables.push(() => skippedOfflineRetryIds.close());
    let sendActiveReceipts = false;
    /**
     * zapo 408d48c: a `category="peer"` message from our own account (our phone number or LID user on the same
     * server, any device, our hosted device included) is protocol traffic between our devices (app-state key share,
     * history sync, PDO answers), not a chat message. Another account stamping `category="peer"` does not pass.
     */
    const isOwnDevicePeerMessage = (node) => {
        if (node.attrs.category !== 'peer') {
            return false;
        }
        return isOwnAccountJid(node.attrs.from);
    };
    /** a device of our own account, phone number or LID user, hosted device included (WA Web isMeAccount) */
    const isOwnAccountJid = (jid) => {
        const account = toAccountJid(jid);
        const { me } = authState.creds;
        return !!account && (account === jidNormalizedUser(me?.id) || account === jidNormalizedUser(me?.lid));
    };
    /**
     * WA Web WAWebProcessRetryKeyBundle resends only to a device the message went to. A cached status carries the
     * users it was sent to; the requester counts in either form (PN or LID, looked up locally, as this runs under
     * the receipt mutex), and our own devices always do.
     */
    const isInStatusAudience = async (requester, audience) => {
        if (isOwnAccountJid(requester)) {
            return true;
        }
        const user = jidNormalizedUser(requester);
        const sentTo = new Set(audience);
        if (sentTo.has(user)) {
            return true;
        }
        const alt = isLidUser(user)
            ? await signalRepository.lidMapping.getPNForLID(user)
            : (await signalRepository.lidMapping.getKnownLIDsForPNs([user]))[0]?.lid;
        return !!alt && sentTo.has(jidNormalizedUser(alt));
    };
    /**
     * A 1:1 message we sent, looked up for the retry of one of the peer's devices. The receipt comes from the device
     * (`user:2@…`), while the message was cached under the chat it went to: the user, or its LID when relayMessage
     * addressed it there. WA Web finds it by the chat (its message key). The alternate form is looked up locally, as this
     * runs under the receipt mutex.
     */
    const findSent1on1 = async (requester, id) => {
        if (!messageRetryManager || isJidGroup(requester) || isJidStatusBroadcast(requester)) {
            return undefined;
        }
        const user = jidNormalizedUser(requester);
        const alt = isLidUser(user)
            ? await signalRepository.lidMapping.getPNForLID(user)
            : (await signalRepository.lidMapping.getKnownLIDsForPNs([user]))[0]?.lid;
        for (const chat of [user, alt && jidNormalizedUser(alt)]) {
            const found = chat && chat !== requester ? messageRetryManager.getRecentMessage(chat, id) : undefined;
            if (found) {
                return found;
            }
        }
        return undefined;
    };
    /**
     * The device in its other addressing (PN <-> LID, WA Web WAWebApiContact.getAlternateDeviceWid): our own from the
     * creds, anyone else's looked up locally, as this runs under the receipt mutex
     */
    const alternateDeviceJid = async (jid) => {
        const decoded = jidDecode(jid);
        const user = jidNormalizedUser(jid);
        if (!decoded?.user || !user) {
            return undefined;
        }
        const { me } = authState.creds;
        const alt = isOwnAccountJid(jid)
            ? isLidUser(user)
                ? me?.id
                : me?.lid
            : isLidUser(user)
                ? await signalRepository.lidMapping.getPNForLID(user)
                : (await signalRepository.lidMapping.getKnownLIDsForPNs([user]))[0]?.lid;
        const altDecoded = alt ? jidDecode(alt) : undefined;
        return altDecoded?.user ? jidEncode(altDecoded.user, altDecoded.server, decoded.device) : undefined;
    };
    /**
     * WA Web WAWebMessageReceiptBatcher: a device reporting delivery (delivered, read, played, inactive) of 1:1 messages
     * we sent leaves their receipt records, so its retry of them is refused (INELIGIBLE_ALREADY_DELIVERED). A message
     * cached under the device's other addressing is found by it
     */
    const noteRetryRecordDelivery = async (ids, device) => {
        const missing = messageRetryManager?.markDelivered(ids, device);
        if (missing?.length) {
            const alt = await alternateDeviceJid(device);
            if (alt) {
                messageRetryManager.markDelivered(missing, alt);
            }
        }
    };
    /** WA Web WAWebResendStatusMsg: a PN device asking for a status is resent to as its LID device when we know it */
    const statusResendTarget = async (jid) => {
        if (!isPnUser(jid)) {
            return jid;
        }
        const [known] = await signalRepository.lidMapping.getKnownLIDsForPNs([jid]);
        return known?.lid || jid;
    };
    /**
     * WA Web WAWebHandleServerSyncNotification only marks the notified collections for sync
     * (WAWebSyncd.markCollectionsForSync) and acks at once; the sync runs in the background. Awaiting it in the
     * notification handler held the serial inbound queue for as long as the app-state fetch kept retrying. One sync runs
     * at a time; collections notified meanwhile are synced once more right after it, as their notification may announce
     * a version newer than the one the running fetch got. Socket end drops what is still queued
     */
    const serverSyncQueue = new Set();
    let serverSyncRunning = false;
    const scheduleServerSync = (collections) => {
        for (const name of collections) {
            serverSyncQueue.add(name);
        }
        if (serverSyncRunning || !serverSyncQueue.size) {
            return;
        }
        serverSyncRunning = true;
        void (async () => {
            try {
                while (serverSyncQueue.size) {
                    const batch = [...serverSyncQueue];
                    serverSyncQueue.clear();
                    try {
                        await resyncAppState(batch, false);
                    }
                    catch (error) {
                        logger.error({ error, collections: batch }, 'app state sync after a server_sync notification failed');
                    }
                }
            }
            finally {
                serverSyncRunning = false;
            }
        })();
    };
    disposables.push(() => serverSyncQueue.clear());
    // ── Tctoken lifecycle state ──
    /** Set of JIDs for which we have a stored tctoken — used for pruning */
    const tcTokenKnownJids = new Set();
    /** Debounce timer for persisting the tctoken index */
    let tcTokenIndexTimer;
    /** Last time we pruned expired tctokens (unix seconds) */
    let lastTcTokenPruneTimestamp = 0;
    /** Schedule a debounced save of the tctoken index to persistent storage */
    const scheduleTcTokenIndexSave = () => {
        if (tcTokenIndexTimer)
            clearTimeout(tcTokenIndexTimer);
        tcTokenIndexTimer = setTimeout(async () => {
            try {
                const indexWrite = await buildMergedTcTokenIndexWrite(authState.keys, tcTokenKnownJids);
                await authState.keys.set({ tctoken: indexWrite });
                logger.debug({ count: tcTokenKnownJids.size }, 'persisted tctoken index');
            }
            catch (err) {
                logger.warn({ err }, 'failed to persist tctoken index');
            }
        }, 5000);
    };
    /** Load tctoken index from persistent storage */
    const loadTcTokenIndex = async () => {
        try {
            const persisted = await readTcTokenIndex(authState.keys);
            for (const jid of persisted) {
                tcTokenKnownJids.add(jid);
            }
            if (persisted.length > 0) {
                logger.debug({ count: tcTokenKnownJids.size }, 'loaded tctoken index');
            }
        }
        catch (err) {
            logger.warn({ err }, 'failed to load tctoken index');
        }
    };
    /** Prune expired tctokens from persistent storage (at most once per 24h) */
    const pruneExpiredTcTokens = async () => {
        const now = Math.floor(Date.now() / 1000);
        const ONE_DAY = 24 * 60 * 60;
        if (now - lastTcTokenPruneTimestamp < ONE_DAY)
            return;
        lastTcTokenPruneTimestamp = now;
        try {
            const jids = [...tcTokenKnownJids];
            if (!jids.length)
                return;
            const tokenData = await authState.keys.get('tctoken', jids);
            const toRemove = [];
            for (const jid of jids) {
                const entry = tokenData[jid];
                if (!entry || isTcTokenExpired(entry.timestamp)) {
                    toRemove.push(jid);
                }
            }
            if (toRemove.length) {
                const setData = {};
                for (const jid of toRemove) {
                    setData[jid] = null;
                    tcTokenKnownJids.delete(jid);
                }
                await authState.keys.set({ tctoken: setData });
                scheduleTcTokenIndexSave();
                logger.info({ pruned: toRemove.length, remaining: tcTokenKnownJids.size }, 'pruned expired tctokens');
            }
        }
        catch (err) {
            logger.warn({ err }, 'failed to prune expired tctokens');
        }
    };
    // Load tctoken index on startup
    loadTcTokenIndex().catch(err => logger.warn({ err }, 'failed initial tctoken index load'));
    const fetchMessageHistory = async (count, oldestMsgKey, oldestMsgTimestamp) => {
        if (!authState.creds.me?.id) {
            throw new Boom('Not authenticated');
        }
        const pdoMessage = {
            historySyncOnDemandRequest: {
                chatJid: oldestMsgKey.remoteJid,
                oldestMsgFromMe: oldestMsgKey.fromMe,
                oldestMsgId: oldestMsgKey.id,
                oldestMsgTimestampMs: oldestMsgTimestamp,
                onDemandMsgCount: count
            },
            peerDataOperationRequestType: proto.Message.PeerDataOperationRequestType.HISTORY_SYNC_ON_DEMAND
        };
        return sendPeerDataOperationMessage(pdoMessage);
    };
    const requestPlaceholderResend = async (messageKey, msgData) => {
        if (!authState.creds.me?.id) {
            throw new Boom('Not authenticated');
        }
        if (await placeholderResendCache.get(messageKey?.id)) {
            logger.debug({ messageKey }, 'already requested resend');
            return;
        }
        else {
            // Store original message data so PDO response handler can preserve
            // metadata (LID details, timestamps, etc.) that the phone may omit
            await placeholderResendCache.set(messageKey?.id, msgData || true);
        }
        await delay(2000);
        if (!(await placeholderResendCache.get(messageKey?.id))) {
            logger.debug({ messageKey }, 'message received while resend requested');
            return 'RESOLVED';
        }
        const pdoMessage = {
            placeholderMessageResendRequest: [
                {
                    messageKey
                }
            ],
            peerDataOperationRequestType: proto.Message.PeerDataOperationRequestType.PLACEHOLDER_MESSAGE_RESEND
        };
        setTimeout(async () => {
            if (await placeholderResendCache.get(messageKey?.id)) {
                logger.debug({ messageKey }, 'PDO message without response after 8 seconds. Phone possibly offline');
                await placeholderResendCache.del(messageKey?.id);
            }
        }, 8000);
        return sendPeerDataOperationMessage(pdoMessage);
    };
    // Handles mex newsletter notifications
    const handleMexNewsletterNotification = async (node) => {
        const mexNode = getBinaryNodeChild(node, 'mex');
        const updateNode = mexNode?.content ? null : getBinaryNodeChild(node, 'update') || getAllBinaryNodeChildren(node)[0];
        const payloadNode = mexNode?.content ? mexNode : updateNode;
        if (!payloadNode?.content) {
            logger.warn({ node }, 'Invalid mex newsletter notification');
            return;
        }
        let data;
        try {
            const payloadContent = payloadNode.content;
            if (Array.isArray(payloadContent)) {
                logger.warn({ payloadNode }, 'Invalid mex newsletter notification payload format');
                return;
            }
            const contentBuf = typeof payloadContent === 'string' ? Buffer.from(payloadContent, 'binary') : Buffer.from(payloadContent);
            data = JSON.parse(contentBuf.toString());
        }
        catch (error) {
            logger.error({ err: error, node }, 'Failed to parse mex newsletter notification');
            return;
        }
        const operation = data?.operation ?? payloadNode?.attrs?.op_name;
        let updates = data?.updates;
        if (!updates) {
            const linkedProfiles = data?.data?.xwa2_notify_linked_profiles;
            // WA Web WAWebMexNewsletterMilestoneNotificationHandler (whatsmeow 3be55acfe6)
            const milestone = data?.data?.xwa2_notify_newsletter_milestone;
            if (linkedProfiles) {
                updates = [linkedProfiles];
            }
            else if (milestone) {
                updates = [milestone];
            }
        }
        if (!updates || !operation) {
            logger.warn({ data }, 'Invalid mex newsletter notification content');
            return;
        }
        logger.info({ operation, updates }, 'got mex newsletter notification');
        switch (operation) {
            case 'NotificationNewsletterUpdate':
                for (const update of updates) {
                    if (update.jid && update.settings && Object.keys(update.settings).length > 0) {
                        ev.emit('newsletter-settings.update', {
                            id: update.jid,
                            update: update.settings
                        });
                    }
                }
                break;
            case 'NotificationNewsletterAdminPromote':
                for (const update of updates) {
                    if (update.jid && update.user) {
                        ev.emit('newsletter-participants.update', {
                            id: update.jid,
                            author: node.attrs.from,
                            user: update.user,
                            new_role: 'ADMIN',
                            action: 'promote'
                        });
                    }
                }
                break;
            case 'NotificationLinkedProfilesUpdates':
                for (const update of updates) {
                    const lid = update?.jid;
                    const addedProfiles = Array.isArray(update?.added_profiles) ? update.added_profiles : [];
                    const mappings = [];
                    for (const profile of addedProfiles) {
                        const pn = typeof profile === 'string' ? profile : (profile?.pn ?? profile?.jid ?? null);
                        if (lid && pn) {
                            const mapping = { lid, pn };
                            ev.emit('lid-mapping.update', mapping);
                            mappings.push(mapping);
                        }
                    }
                    await signalRepository.lidMapping.storeLIDPNMappings(mappings);
                }
                break;
            case 'NotificationAccountReachoutTimelock':
                for (const update of updates) {
                    ev.emit('account-reachout-timelock.update', {
                        enforcement_type: update.enforcement_type,
                        is_active: update.is_active,
                        time_enforcement_ends: update.time_enforcement_ends
                    });
                }
                break;
            // a post reached a milestone: { newsletter_id, message_server_id, type, value, reaction_code }. A null server id
            // names no post; a value that is no number is left out, not NaN (or 0 for a null)
            case 'NotificationNewsletterMilestone':
                for (const update of updates) {
                    if (update?.newsletter_id && update.message_server_id !== undefined && update.message_server_id !== null) {
                        const { value } = update;
                        const count = typeof value === 'number' || (typeof value === 'string' && value.trim()) ? Number(value) : undefined;
                        ev.emit('newsletter.milestone', {
                            id: update.newsletter_id,
                            server_id: String(update.message_server_id),
                            type: update.type,
                            ...(count !== undefined && Number.isFinite(count) ? { value: count } : {}),
                            ...(update.reaction_code ? { reaction_code: update.reaction_code } : {})
                        });
                    }
                }
                break;
            default:
                logger.info({ operation, data }, 'Unhandled mex newsletter notification');
                break;
        }
    };
    /**
     * A group property changed through MEX (WA Web WAWebGroupsMexNotificationHandlers →
     * WAWebMexGroupPropertyUpdateNotificationHandler): of those, who may share the history with new members becomes the
     * group stub other setting changes get (WA Web makes a gp2 system message, subtype member_share_group_history_mode,
     * and updates the group's metadata), authored by `updated_by`, at `update_time`. Returns false for another op
     */
    const handleGroupPropertyMexNotification = (node, result) => {
        const update = getBinaryNodeChild(node, 'update');
        if (update?.attrs.op_name !== GROUP_SHARE_HISTORY_MODE_MEX_OP) {
            return false;
        }
        let payload;
        try {
            payload = JSON.parse(Buffer.from(update.content).toString());
        }
        catch (err) {
            logger.warn({ err, id: node.attrs.id }, 'unparsable group share history mode notification');
            return true;
        }
        const change = payload?.errors?.length ? undefined : parseGroupShareHistoryModeChange(payload?.data);
        if (!change) {
            logger.warn({ id: node.attrs.id, errors: payload?.errors }, 'invalid group share history mode notification');
            return true;
        }
        if (shouldIgnoreJid(change.groupJid)) {
            return true;
        }
        const { me } = authState.creds;
        const fromMe = !!change.author && (areJidsSameUser(change.author, me?.id) || areJidsSameUser(change.author, me?.lid));
        result.key = {
            remoteJid: change.groupJid,
            fromMe,
            participant: change.author,
            participantAlt: change.authorPn,
            addressingMode: change.addressingMode === 'lid' ? WAMessageAddressingMode.LID : WAMessageAddressingMode.PN
        };
        result.participant = change.author;
        result.messageStubType = WAMessageStubType.GROUP_MEMBER_SHARE_GROUP_HISTORY_MODE;
        result.messageStubParameters = [change.mode];
        if (change.timestamp) {
            result.messageTimestamp = change.timestamp;
        }
        return true;
    };
    // Handles newsletter notifications
    const handleNewsletterNotification = async (node) => {
        const from = node.attrs.from;
        const children = getAllBinaryNodeChildren(node);
        const author = node.attrs.participant;
        for (const child of children) {
            logger.debug({ from, child }, 'got newsletter notification');
            switch (child.tag) {
                case 'reaction': {
                    const reactionUpdate = {
                        id: from,
                        server_id: child.attrs.message_id,
                        reaction: {
                            code: getBinaryNodeChildString(child, 'reaction'),
                            count: 1
                        }
                    };
                    ev.emit('newsletter.reaction', reactionUpdate);
                    break;
                }
                case 'view': {
                    const viewUpdate = {
                        id: from,
                        server_id: child.attrs.message_id,
                        count: parseInt(child.content?.toString() || '0', 10)
                    };
                    ev.emit('newsletter.view', viewUpdate);
                    break;
                }
                case 'participant': {
                    const participantUpdate = {
                        id: from,
                        author,
                        user: child.attrs.jid,
                        action: child.attrs.action,
                        new_role: child.attrs.role
                    };
                    ev.emit('newsletter-participants.update', participantUpdate);
                    break;
                }
                case 'update': {
                    const settingsNode = getBinaryNodeChild(child, 'settings');
                    if (settingsNode) {
                        const update = {};
                        const nameNode = getBinaryNodeChild(settingsNode, 'name');
                        if (nameNode?.content)
                            update.name = nameNode.content.toString();
                        const descriptionNode = getBinaryNodeChild(settingsNode, 'description');
                        if (descriptionNode?.content)
                            update.description = descriptionNode.content.toString();
                        ev.emit('newsletter-settings.update', {
                            id: from,
                            update
                        });
                    }
                    break;
                }
                case 'message': {
                    // a channel post is a message: ignoreOfflineMessages (CUSTOMIZATIONS §2) skips its upsert when it comes
                    // in an offline notification, while the rest of the notification is still processed
                    if (ignoreOfflineMessages && node.attrs.offline) {
                        logger.debug({ from, id: child.attrs.message_id }, 'ignoreOfflineMessages: skipping offline newsletter post');
                        break;
                    }
                    const plaintextNode = getBinaryNodeChild(child, 'plaintext');
                    if (plaintextNode?.content) {
                        try {
                            const contentBuf = typeof plaintextNode.content === 'string'
                                ? Buffer.from(plaintextNode.content, 'binary')
                                : Buffer.from(plaintextNode.content);
                            const messageProto = proto.Message.decode(contentBuf).toJSON();
                            const fullMessage = proto.WebMessageInfo.fromObject({
                                key: {
                                    remoteJid: from,
                                    id: child.attrs.message_id || child.attrs.server_id,
                                    fromMe: false // TODO: is this really true though
                                },
                                message: messageProto,
                                messageTimestamp: +child.attrs.t
                            }).toJSON();
                            // the key's server_id is fork-only (no proto field): fromObject drops it. A delete names the post by it
                            // (WA Web WAWebNewsletterRevokeMsgAction), as on a post that came as a <message> (decode-wa-message)
                            if (child.attrs.server_id) {
                                fullMessage.key.server_id = child.attrs.server_id;
                            }
                            await upsertMessage(fullMessage, 'append');
                            logger.debug('Processed plaintext newsletter message');
                        }
                        catch (error) {
                            logger.error({ error }, 'Failed to decode plaintext newsletter message');
                        }
                    }
                    break;
                }
                // WA Web WASmaxNewslettersLiveUpdatesNotificationRPC (whatsmeow 3be55acfe6): the counters of posts the
                // channel's live-update subscription (subscribeNewsletterUpdates) watches, through the reaction / view events,
                // forwards as newsletter.forward. They are totals, marked `aggregate` (a <reaction> child reports one)
                case 'live_updates': {
                    for (const update of parseNewsletterLiveUpdates(child)) {
                        const { server_id } = update;
                        for (const reaction of update.reactions) {
                            ev.emit('newsletter.reaction', { id: from, server_id, reaction, aggregate: true });
                        }
                        if (update.views !== undefined) {
                            ev.emit('newsletter.view', { id: from, server_id, count: update.views, aggregate: true });
                        }
                        if (update.forwards !== undefined) {
                            ev.emit('newsletter.forward', { id: from, server_id, count: update.forwards, aggregate: true });
                        }
                    }
                    break;
                }
                default:
                    logger.warn({ node, child }, 'Unknown newsletter notification child');
                    break;
            }
        }
    };
    const sendMessageAck = async (node, errorCode) => {
        // creds.me is unset while pairing; notifications (e.g. companion_reg_refresh) still need their ack
        const stanza = buildAckStanza(node, errorCode, authState.creds.me?.id);
        logger.debug({ recv: { tag: node.tag, attrs: node.attrs }, sent: stanza.attrs }, 'sent ack');
        await sendNode(stanza);
    };
    const rejectCall = async (callId, callFrom) => {
        const rejectNode = {
            tag: 'reject',
            attrs: {
                'call-id': callId,
                'call-creator': callFrom,
                count: '0'
            },
            // whatsmeow 592721a0: call rejects carry no tctoken
            content: undefined
        };
        const stanza = {
            tag: 'call',
            attrs: {
                from: authState.creds.me.id,
                to: callFrom
            },
            content: [rejectNode]
        };
        await query(stanza);
    };
    const sendRetryRequest = async (node, forceIncludeKeys = false) => {
        const { fullMessage, author } = decodeMessageNode(node, authState.creds.me.id, authState.creds.me.lid || '');
        const { key: msgKey } = fullMessage;
        const msgId = msgKey.id;
        if (messageRetryManager) {
            // Check if we've exceeded max retries using the new system
            if (messageRetryManager.hasExceededMaxRetries(msgId)) {
                logger.debug({ msgId }, 'reached retry limit with new retry manager, clearing');
                messageRetryManager.markRetryFailed(msgId);
                return;
            }
            // Increment retry count using new system
            const retryCount = messageRetryManager.incrementRetryCount(msgId);
            // Use the new retry count for the rest of the logic
            const key = `${msgId}:${msgKey?.participant}`;
            await msgRetryCache.set(key, retryCount);
        }
        else {
            // Fallback to old system
            const key = `${msgId}:${msgKey?.participant}`;
            let retryCount = (await msgRetryCache.get(key)) || 0;
            if (retryCount >= maxMsgRetryCount) {
                logger.debug({ retryCount, msgId }, 'reached retry limit, clearing');
                await msgRetryCache.del(key);
                return;
            }
            retryCount += 1;
            await msgRetryCache.set(key, retryCount);
        }
        const key = `${msgId}:${msgKey?.participant}`;
        const retryCount = (await msgRetryCache.get(key)) || 1;
        const { account, signedPreKey, signedIdentityKey: identityKey } = authState.creds;
        // the session of the message is the author's: the sender in a 1:1 chat, the participant in a group or broadcast
        // (upstream Baileys #2904; it used to be looked up, and deleted, under the group JID)
        const fromJid = author;
        // Check if we should recreate the session
        let shouldRecreateSession = false;
        let recreateReason = '';
        // only the default 1:1 session can be recreated here, and only a message that came with a pairwise <enc>
        // (pkmsg/msg) outside the status scope used it: a sender-key (skmsg) failure says nothing about it, and a
        // status-scoped status has a session of its own (CUSTOMIZATIONS §6; WA Web deletes nothing on a failed decrypt)
        const usedDefaultSession = getBinaryNodeChildren(node, 'enc').some(enc => enc.attrs.type === 'pkmsg' || enc.attrs.type === 'msg') &&
            getBinaryNodeChild(node, 'meta')?.attrs.session_scope !== 'status';
        if (enableAutoSessionRecreation && messageRetryManager && retryCount > 1 && usedDefaultSession) {
            try {
                // Check if we have a session with this JID
                const sessionId = signalRepository.jidToSignalProtocolAddress(fromJid);
                const hasSession = await signalRepository.validateSession(fromJid);
                const errorCode = messageRetryManager.parseRetryErrorCode(node.attrs.error);
                const result = messageRetryManager.shouldRecreateSession(fromJid, hasSession.exists, errorCode);
                shouldRecreateSession = result.recreate;
                recreateReason = result.reason;
                if (shouldRecreateSession) {
                    logger.debug({ fromJid, retryCount, sessionId, reason: recreateReason }, 'recreating session for retry');
                    // delete the default-scope session to force recreation, through the repository so it takes the session
                    // locks and resolves the PN/LID address (a status-scoped session is left alone)
                    await signalRepository.deleteSession([fromJid], { scopes: ['default'] });
                    forceIncludeKeys = true;
                }
            }
            catch (error) {
                logger.warn({ error, fromJid }, 'failed to check session recreation');
            }
        }
        // the phone fallback only recovers the content of a message whose app-level processing ignoreOfflineMessages
        // skips; its answer would surface as a fresh 'notify' upsert
        if (retryCount <= 2 && !skippedOfflineRetryIds.get(msgId)) {
            // Use new retry manager for phone requests if available
            if (messageRetryManager) {
                // Schedule phone request with delay (like whatsmeow)
                messageRetryManager.schedulePhoneRequest(msgId, async () => {
                    try {
                        const requestId = await requestPlaceholderResend(msgKey);
                        logger.debug(`sendRetryRequest: requested placeholder resend (${requestId}) for message ${msgId} (scheduled)`);
                    }
                    catch (error) {
                        logger.warn({ error, msgId }, 'failed to send scheduled phone request');
                    }
                });
            }
            else {
                // Fallback to immediate request
                const msgId = await requestPlaceholderResend(msgKey);
                logger.debug(`sendRetryRequest: requested placeholder resend for message ${msgId}`);
            }
        }
        const deviceIdentity = encodeSignedDeviceIdentity(account, true);
        try {
            await delay(retryRequestDelayMs || 250);
            await authState.keys.transaction(async () => {
                const receipt = {
                    tag: 'receipt',
                    attrs: {
                        id: msgId,
                        type: 'retry',
                        to: node.attrs.from
                    },
                    content: [
                        {
                            tag: 'retry',
                            attrs: {
                                count: retryCount.toString(),
                                id: node.attrs.id,
                                t: node.attrs.t,
                                v: '1',
                                // ADD ERROR FIELD
                                error: '0'
                            }
                        },
                        {
                            tag: 'registration',
                            attrs: {},
                            content: encodeBigEndian(authState.creds.registrationId)
                        }
                    ]
                };
                // WA Web WAWebSendRetryReceiptJob (whatsmeow 'peer_msg' && IsFromMe): a peer message from our own account is
                // asked again with category="peer" and no recipient
                if (node.attrs.category === 'peer' && isOwnAccountJid(node.attrs.from)) {
                    receipt.attrs.category = 'peer';
                }
                else if (node.attrs.recipient) {
                    receipt.attrs.recipient = node.attrs.recipient;
                }
                if (node.attrs.participant) {
                    receipt.attrs.participant = node.attrs.participant;
                }
                if (retryCount > 1 || forceIncludeKeys || shouldRecreateSession) {
                    const { update, preKeys } = await getNextPreKeys(authState, 1);
                    const [keyId] = Object.keys(preKeys);
                    const key = preKeys[+keyId];
                    const content = receipt.content;
                    content.push({
                        tag: 'keys',
                        attrs: {},
                        content: [
                            { tag: 'type', attrs: {}, content: Buffer.from(KEY_BUNDLE_TYPE) },
                            { tag: 'identity', attrs: {}, content: identityKey.public },
                            xmppPreKey(key, +keyId),
                            xmppSignedPreKey(signedPreKey),
                            { tag: 'device-identity', attrs: {}, content: deviceIdentity }
                        ]
                    });
                    ev.emit('creds.update', update);
                }
                await sendNode(receipt);
                logger.info({ msgAttrs: node.attrs, retryCount }, 'sent retry receipt');
            }, authState?.creds?.me?.id || 'sendRetryRequest');
        }
        catch (txError) {
            logger.error({ msgId, error: txError }, 'sendRetryRequest failed');
            // Don't rethrow - allow message processing to continue
        }
    };
    /**
     * WA Web WAWebCommsHandleLoggedInStanza (:151-161, wa-rulings R27) dispatches an encrypt notification by its first
     * child: <count> or <pq_count> go to WAWebHandlePreKeyLow, an identity change to its own handler, anything else is
     * NACKed 488 (UnrecognizedStanza). Returns how the notification is acked
     */
    const handleEncryptNotification = async (node) => {
        const from = node.attrs.from;
        const [firstChild] = getAllBinaryNodeChildren(node);
        if (firstChild?.tag === 'count' || firstChild?.tag === 'pq_count') {
            // WAWebHandlePreKeyLow lowKeyParser asserts the server sent it: else a parse error (487)
            if (from !== S_WHATSAPP_NET) {
                logger.warn({ from }, 'pre-key count notification not from the server');
                return { errorCode: NACK_REASONS.ParsingError };
            }
            const countChild = getBinaryNodeChild(node, 'count');
            if (!countChild) {
                // a <pq_count> alone asks for post-quantum pre-keys, which the fork does not have: acked, nothing uploaded
                logger.debug({ node }, 'pq pre-key count, no PQ pre-keys to upload');
                return undefined;
            }
            // any <count> asks for a batch of 812, its value not read (upstream Baileys #3011, #3012). The refill runs
            // detached, so the stanzas behind this one don't wait for it, and this one is acked once the batch is
            // uploaded; a repeat while a refill runs is acked at once
            logger.debug({ count: countChild.attrs.value }, 'recv pre-key count, refilling pre-keys');
            const refill = refillPreKeys();
            return refill ? { after: refill } : undefined;
        }
        else if (!getBinaryNodeChild(node, 'identity')) {
            logger.warn({ from, child: firstChild?.tag }, 'unrecognized encrypt notification');
            return { errorCode: NACK_REASONS.UnrecognizedStanza };
        }
        else {
            const result = await handleIdentityChange(node, {
                meId: authState.creds.me?.id,
                meLid: authState.creds.me?.lid,
                validateSession: signalRepository.validateSession,
                assertSessions,
                debounceCache: identityAssertDebounce,
                logger
            });
            if (result.action === 'session_refreshed') {
                // Re-issue tctoken after identity change if we previously issued one
                // Matches WAWebSendTcTokenWhenDeviceIdentityChange
                try {
                    const normalizedJid = jidNormalizedUser(from);
                    const tcJid = await resolveTcTokenJid(normalizedJid, signalRepository.lidMapping.getLIDForPN.bind(signalRepository.lidMapping));
                    const tcTokenData = await authState.keys.get('tctoken', [tcJid]);
                    const senderTs = tcTokenData?.[tcJid]?.senderTimestamp;
                    // Only re-issue if we previously sent a token AND it's still valid
                    if (senderTs !== null && senderTs !== undefined && !isTcTokenExpired(senderTs)) {
                        logger.debug({ jid: normalizedJid, senderTimestamp: senderTs }, 'identity changed, re-issuing tctoken');
                        // AB prop 14303 controls whether the issuance target should be the LID or the PN.
                        const getLIDForPN = signalRepository.lidMapping.getLIDForPN.bind(signalRepository.lidMapping);
                        const getPNForLID = signalRepository.lidMapping.getPNForLID.bind(signalRepository.lidMapping);
                        const issueJid = await resolveIssuanceJid(normalizedJid, sock.serverProps.lidTrustedTokenIssueToLid, getLIDForPN, getPNForLID);
                        // Pass original senderTimestamp to match WA Web
                        getPrivacyTokens([issueJid], senderTs).catch(err => {
                            logger.debug({ jid: normalizedJid, issueJid, err: err?.message }, 'failed to re-issue tctoken after identity change');
                        });
                    }
                }
                catch (err) {
                    logger.warn({ from, err: err?.message }, 'error checking tctoken for re-issuance after identity change');
                }
            }
            else if (result.action === 'no_identity_node') {
                logger.info({ node }, 'unknown encrypt notification');
            }
        }
        return undefined;
    };
    const handleGroupNotification = (fullNode, child, msg) => {
        // TODO: Support PN/LID (Here is only LID now)
        const actingParticipantLid = fullNode.attrs.participant;
        const actingParticipantPn = fullNode.attrs.participant_pn;
        const actingParticipantUsername = fullNode.attrs.participant_username;
        const affectedParticipantLid = getBinaryNodeChild(child, 'participant')?.attrs?.jid || actingParticipantLid;
        const affectedParticipantPn = getBinaryNodeChild(child, 'participant')?.attrs?.phone_number || actingParticipantPn;
        /** the <participant>s of a change, as processMessage reads them back (WA Web parses modify like add or remove) */
        const participantsOf = (change) => getBinaryNodeChildren(change, 'participant').map(({ attrs }) => {
            // TODO: Store LID MAPPINGS
            return {
                id: attrs.jid,
                phoneNumber: isLidUser(attrs.jid) && isPnUser(attrs.phone_number) ? attrs.phone_number : undefined,
                lid: isPnUser(attrs.jid) && isLidUser(attrs.lid) ? attrs.lid : undefined,
                username: attrs.participant_username || attrs.username || undefined,
                admin: (attrs.type || null)
            };
        });
        switch (child?.tag) {
            case 'create':
                const metadata = extractGroupMetadata(child);
                // whatsmeow 1142895b: the <group> in a create notification may omit addressing_mode;
                // fall back to the one on the enclosing <notification>
                if (!getBinaryNodeChild(child, 'group')?.attrs.addressing_mode && fullNode.attrs.addressing_mode) {
                    metadata.addressingMode =
                        fullNode.attrs.addressing_mode === 'lid' ? WAMessageAddressingMode.LID : WAMessageAddressingMode.PN;
                }
                msg.messageStubType = WAMessageStubType.GROUP_CREATE;
                msg.messageStubParameters = [metadata.subject];
                msg.key = { participant: metadata.owner, participantAlt: metadata.ownerPn };
                ev.emit('chats.upsert', [
                    {
                        id: metadata.id,
                        name: metadata.subject,
                        conversationTimestamp: metadata.creation
                    }
                ]);
                ev.emit('groups.upsert', [
                    {
                        ...metadata,
                        author: actingParticipantLid,
                        authorPn: actingParticipantPn,
                        authorUsername: actingParticipantUsername
                    }
                ]);
                break;
            case 'ephemeral':
            case 'not_ephemeral':
                msg.message = {
                    protocolMessage: {
                        type: proto.Message.ProtocolMessage.Type.EPHEMERAL_SETTING,
                        ephemeralExpiration: +(child.attrs.expiration || 0)
                    }
                };
                break;
            case 'modify':
                // a number change: the acting participant is the old number, the listed one the new (WA Web
                // WAWebHandleGroupNotification parses it like add or remove; WAWebUpdateModelForGroupAction swaps them).
                // processMessage reads JSON participants back: bare JIDs made it throw
                msg.messageStubParameters = participantsOf(child).map(participant => JSON.stringify(participant));
                msg.messageStubType = WAMessageStubType.GROUP_PARTICIPANT_CHANGE_NUMBER;
                break;
            case 'promote':
            case 'demote':
            case 'remove':
            case 'add':
            case 'leave':
                const stubType = `GROUP_PARTICIPANT_${child.tag.toUpperCase()}`;
                msg.messageStubType = WAMessageStubType[stubType];
                const participants = participantsOf(child);
                if (participants.length === 1 &&
                    // if recv. "remove" message and sender removed themselves
                    // mark as left
                    (areJidsSameUser(participants[0].id, actingParticipantLid) ||
                        areJidsSameUser(participants[0].id, actingParticipantPn)) &&
                    child.tag === 'remove') {
                    msg.messageStubType = WAMessageStubType.GROUP_PARTICIPANT_LEAVE;
                }
                msg.messageStubParameters = participants.map(a => JSON.stringify(a));
                break;
            case 'subject':
                msg.messageStubType = WAMessageStubType.GROUP_CHANGE_SUBJECT;
                msg.messageStubParameters = [child.attrs.subject];
                break;
            case 'description':
                const description = getBinaryNodeChild(child, 'body')?.content?.toString();
                msg.messageStubType = WAMessageStubType.GROUP_CHANGE_DESCRIPTION;
                msg.messageStubParameters = description ? [description] : undefined;
                break;
            case 'announcement':
            case 'not_announcement':
                msg.messageStubType = WAMessageStubType.GROUP_CHANGE_ANNOUNCE;
                msg.messageStubParameters = [child.tag === 'announcement' ? 'on' : 'off'];
                break;
            case 'locked':
            case 'unlocked':
                msg.messageStubType = WAMessageStubType.GROUP_CHANGE_RESTRICT;
                msg.messageStubParameters = [child.tag === 'locked' ? 'on' : 'off'];
                break;
            case 'invite':
                msg.messageStubType = WAMessageStubType.GROUP_CHANGE_INVITE_LINK;
                msg.messageStubParameters = [child.attrs.code];
                break;
            case 'member_add_mode':
                const addMode = child.content;
                if (addMode) {
                    msg.messageStubType = WAMessageStubType.GROUP_MEMBER_ADD_MODE;
                    msg.messageStubParameters = [addMode.toString()];
                }
                break;
            case 'membership_approval_mode':
                const approvalMode = getBinaryNodeChild(child, 'group_join');
                if (approvalMode) {
                    msg.messageStubType = WAMessageStubType.GROUP_MEMBERSHIP_JOIN_APPROVAL_MODE;
                    msg.messageStubParameters = [approvalMode.attrs.state];
                }
                break;
            case 'created_membership_requests':
                msg.messageStubType = WAMessageStubType.GROUP_MEMBERSHIP_JOIN_APPROVAL_REQUEST_NON_ADMIN_ADD;
                msg.messageStubParameters = [
                    JSON.stringify({ lid: affectedParticipantLid, pn: affectedParticipantPn }),
                    'created',
                    child.attrs.request_method
                ];
                break;
            case 'revoked_membership_requests':
                const isDenied = areJidsSameUser(affectedParticipantLid, actingParticipantLid);
                // TODO: LIDMAPPING SUPPORT
                msg.messageStubType = WAMessageStubType.GROUP_MEMBERSHIP_JOIN_APPROVAL_REQUEST_NON_ADMIN_ADD;
                msg.messageStubParameters = [
                    JSON.stringify({ lid: affectedParticipantLid, pn: affectedParticipantPn }),
                    isDenied ? 'revoked' : 'rejected'
                ];
                break;
        }
    };
    const handleDevicesNotification = async (node) => {
        const [child] = getAllBinaryNodeChildren(node);
        const from = jidNormalizedUser(node.attrs.from);
        if (!child) {
            logger.debug({ from }, 'devices notification missing child, skipping');
            return;
        }
        const tag = child.tag;
        const deviceHash = child.attrs.device_hash;
        const devices = getBinaryNodeChildren(child, 'device');
        if (areJidsSameUser(from, authState.creds.me.id) || areJidsSameUser(from, authState.creds.me.lid)) {
            const deviceJids = devices.map(d => d.attrs.jid);
            logger.info({ deviceJids }, 'got my own devices');
        }
        if (!devices.length) {
            logger.debug({ from, tag }, 'no devices in notification, skipping');
            return;
        }
        const decoded = [];
        for (const d of devices) {
            const jid = d.attrs.jid;
            if (!jid)
                continue;
            const parts = jidDecode(jid);
            if (!parts) {
                logger.debug({ jid }, 'failed to decode device jid, skipping');
                continue;
            }
            decoded.push({ jid, user: parts.user, server: parts.server, device: parts.device });
        }
        if (!decoded.length)
            return;
        await devicesMutex.mutex(async () => {
            const byUser = new Map();
            for (const d of decoded) {
                const list = byUser.get(d.user) || [];
                list.push(d);
                byUser.set(d.user, list);
            }
            for (const [user, entries] of byUser) {
                if (tag === 'update') {
                    logger.debug({ user }, `${user}'s device list updated, dropping cached devices`);
                    await userDevicesCache?.del(user);
                    continue;
                }
                if (tag === 'remove') {
                    await signalRepository.deleteSession(entries.map(e => e.jid));
                }
                const existingCache = (await userDevicesCache?.get(user)) || [];
                if (!existingCache.length) {
                    // No baseline yet; skip applying the delta so getUSyncDevices can
                    // later fetch the full device list. Caching just the notification
                    // entries would make a partial list look authoritative.
                    logger.debug({ user, tag }, 'device list not cached, deferring to USync refresh');
                    continue;
                }
                const affected = new Set(entries.map(e => e.device));
                let updatedDevices;
                switch (tag) {
                    case 'add':
                        logger.info({ deviceHash, count: entries.length }, 'devices added');
                        updatedDevices = [
                            ...existingCache.filter(d => !affected.has(d.device)),
                            ...entries.map(e => ({ user: e.user, server: e.server, device: e.device }))
                        ];
                        break;
                    case 'remove':
                        logger.info({ deviceHash, count: entries.length }, 'devices removed');
                        updatedDevices = existingCache.filter(d => !affected.has(d.device));
                        break;
                    default:
                        logger.debug({ tag }, 'Unknown device list change tag');
                        continue;
                }
                if (updatedDevices.length === 0) {
                    await userDevicesCache?.del(user);
                }
                else {
                    await userDevicesCache?.set(user, updatedDevices);
                }
            }
        });
    };
    const processNotification = async (node) => {
        const result = {};
        /** acked at once without an error unless a handler says otherwise */
        let ack;
        const [child] = getAllBinaryNodeChildren(node);
        const nodeType = node.attrs.type;
        switch (nodeType) {
            case 'newsletter':
                await handleNewsletterNotification(node);
                break;
            case 'mex':
                if (!handleGroupPropertyMexNotification(node, result)) {
                    await handleMexNewsletterNotification(node);
                }
                break;
            case 'w:gp2':
                // TODO: HANDLE PARTICIPANT_PN
                handleGroupNotification(node, child, result);
                break;
            case 'mediaretry':
                const event = decodeMediaRetryNode(node);
                ev.emit('messages.media-update', [event]);
                break;
            case 'encrypt':
                ack = await handleEncryptNotification(node);
                break;
            case 'devices':
                try {
                    await handleDevicesNotification(node);
                }
                catch (error) {
                    logger.error({ error, node }, 'failed to handle devices notification');
                }
                break;
            case 'server_sync': {
                // WA Web WAWebHandleServerSyncNotification marks every <collection> of the notification, leaving
                // unknown names out (WAWebSyncdConst.CollectionName.cast), and acks without waiting for the sync
                const names = getBinaryNodeChildren(node, 'collection').map(collection => collection.attrs.name);
                const known = names.filter((name) => ALL_WA_PATCH_NAMES.includes(name));
                if (known.length < names.length) {
                    logger.warn({ names }, 'server_sync notification names unknown app state collections');
                }
                scheduleServerSync(known);
                break;
            }
            case 'picture':
                ack = handlePictureNotification(node, result);
                break;
            case 'account_sync':
                if (child.tag === 'disappearing_mode') {
                    const newDuration = +child.attrs.duration;
                    const timestamp = +child.attrs.t;
                    logger.info({ newDuration }, 'updated account disappearing mode');
                    ev.emit('creds.update', {
                        accountSettings: {
                            ...authState.creds.accountSettings,
                            defaultDisappearingMode: {
                                ephemeralExpiration: newDuration,
                                ephemeralSettingTimestamp: timestamp
                            }
                        }
                    });
                }
                else if (child.tag === 'blocklist') {
                    const blocklists = getBinaryNodeChildren(child, 'item');
                    for (const { attrs } of blocklists) {
                        // WA Web WAWebHandleAccountSyncNotification requires the item's jid; never emit an undefined one
                        if (!attrs.jid) {
                            logger.warn({ attrs }, 'ignoring blocklist notification item without jid');
                            continue;
                        }
                        const type = attrs.action === 'block' ? 'add' : 'remove';
                        ev.emit('blocklist.update', { blocklist: [attrs.jid], type });
                    }
                }
                break;
            case 'link_code_companion_reg':
                const linkCodeCompanionReg = getBinaryNodeChild(node, 'link_code_companion_reg');
                const ref = toRequiredBuffer(getBinaryNodeChildBuffer(linkCodeCompanionReg, 'link_code_pairing_ref'));
                // primary_hello finishes the link requestPairingCode started on this connection (WA Web
                // WAWebAltDeviceLinkingApi handlePrimaryHello): none pending, another ref, a code older than 180 s or a
                // fourth attempt is refused. The phone's jid and the code come from that request, not from creds.me
                const pairing = sock.getPendingPairingCode();
                const pairingRefusal = !pairing
                    ? 'no pairing code pending on this connection'
                    : pairing.ref && !pairing.ref.equals(ref)
                        ? 'unexpected ref'
                        : Date.now() - pairing.requestedAt > PAIRING_CODE_MAX_AGE_MS
                            ? 'pairing code too old'
                            : ++pairing.primaryHelloAttempts > MAX_PRIMARY_HELLO_ATTEMPTS
                                ? 'too many primary_hello attempts for this code'
                                : undefined;
                if (!pairing || pairingRefusal) {
                    logger.warn({ reason: pairingRefusal }, 'ignoring primary_hello');
                    break;
                }
                const primaryIdentityPublicKey = toRequiredBuffer(getBinaryNodeChildBuffer(linkCodeCompanionReg, 'primary_identity_pub'));
                const primaryEphemeralPublicKeyWrapped = toRequiredBuffer(getBinaryNodeChildBuffer(linkCodeCompanionReg, 'link_code_pairing_wrapped_primary_ephemeral_pub'));
                if (primaryEphemeralPublicKeyWrapped.length < 80) {
                    throw new Boom(`unexpected length of link_code_pairing_wrapped_primary_ephemeral_pub: ${primaryEphemeralPublicKeyWrapped.length}`, { statusCode: 400 });
                }
                const codePairingPublicKey = await decipherLinkPublicKey(primaryEphemeralPublicKeyWrapped, pairing.code);
                const companionSharedKey = Curve.sharedKey(authState.creds.pairingEphemeralKeyPair.private, codePairingPublicKey);
                const random = randomBytes(32);
                const linkCodeSalt = randomBytes(32);
                const linkCodePairingExpanded = hkdf(companionSharedKey, 32, {
                    salt: linkCodeSalt,
                    info: 'link_code_pairing_key_bundle_encryption_key'
                });
                const encryptPayload = Buffer.concat([
                    Buffer.from(authState.creds.signedIdentityKey.public),
                    primaryIdentityPublicKey,
                    random
                ]);
                const encryptIv = randomBytes(12);
                const encrypted = aesEncryptGCM(encryptPayload, linkCodePairingExpanded, encryptIv, Buffer.alloc(0));
                const encryptedPayload = Buffer.concat([linkCodeSalt, encryptIv, encrypted]);
                const identitySharedKey = Curve.sharedKey(authState.creds.signedIdentityKey.private, primaryIdentityPublicKey);
                const identityPayload = Buffer.concat([companionSharedKey, identitySharedKey, random]);
                authState.creds.advSecretKey = Buffer.from(hkdf(identityPayload, 32, { info: 'adv_secret' })).toString('base64');
                await query({
                    tag: 'iq',
                    attrs: {
                        to: S_WHATSAPP_NET,
                        type: 'set',
                        id: sock.generateMessageTag(),
                        xmlns: 'md'
                    },
                    content: [
                        {
                            tag: 'link_code_companion_reg',
                            attrs: {
                                jid: pairing.jid,
                                stage: 'companion_finish'
                            },
                            content: [
                                {
                                    tag: 'link_code_pairing_wrapped_key_bundle',
                                    attrs: {},
                                    content: encryptedPayload
                                },
                                {
                                    tag: 'companion_identity_public',
                                    attrs: {},
                                    content: authState.creds.signedIdentityKey.public
                                },
                                {
                                    tag: 'link_code_pairing_ref',
                                    attrs: {},
                                    content: ref
                                }
                            ]
                        }
                    ]
                });
                authState.creds.registered = true;
                ev.emit('creds.update', authState.creds);
                break;
            case 'passkey_prologue_request':
            case 'crsc_continuation':
                handleShortcakeNotification(node);
                break;
            case 'privacy_token':
                await handlePrivacyTokenNotification(node);
                break;
            case 'companion_reg_refresh':
                handleCompanionRegRefresh(node);
                break;
        }
        return { msg: Object.keys(result).length ? result : undefined, ack };
    };
    /**
     * WA Web WAWebHandleProfilePicNotification (wa-rulings R33): the child is read with the precedence delete > set >
     * request > set_avatar (none of them is a parse error), and the chat it changes is the child's `jid`; the stanza's
     * `from` only addresses the ack. A legacy child without `jid` names a contact by `hash`, which the fork can't look
     * up: it keeps using `from` for those. `set` / `delete` update the picture (a group also gets the icon stub, authored
     * by the child's `author`, else by us); `request` must name our own PN or LID (else a parse error) and changes
     * nothing; `set_avatar` changes nothing. Returns a NACK for a notification WA Web's parser rejects
     */
    const handlePictureNotification = (node, result) => {
        const pictureChild = getBinaryNodeChild(node, 'delete') ||
            getBinaryNodeChild(node, 'set') ||
            getBinaryNodeChild(node, 'request') ||
            getBinaryNodeChild(node, 'set_avatar');
        if (!pictureChild) {
            logger.warn({ attrs: node.attrs }, 'unexpected profile picture notification type');
            return { errorCode: NACK_REASONS.ParsingError };
        }
        const childJid = pictureChild.attrs.jid ? jidNormalizedUser(pictureChild.attrs.jid) : undefined;
        switch (pictureChild.tag) {
            case 'request':
                // WA Web: "request jid must match self PN or LID"
                if (!childJid ||
                    !(areJidsSameUser(childJid, authState.creds.me?.id) || areJidsSameUser(childJid, authState.creds.me?.lid))) {
                    logger.warn({ jid: childJid }, 'profile picture request for a jid that is not ours');
                    return { errorCode: NACK_REASONS.ParsingError };
                }
                return undefined;
            case 'set_avatar':
                logger.debug('set_avatar picture notification is not implemented (as in WA Web)');
                return undefined;
        }
        const isSet = pictureChild.tag === 'set';
        const jid = childJid || jidNormalizedUser(node.attrs.from);
        // processNode checked only the stanza's sender against shouldIgnoreJid (upstream Baileys a36c2c295b)
        if (shouldIgnoreJid(jid)) {
            return undefined;
        }
        ev.emit('contacts.update', [{ id: jid, imgUrl: isSet ? 'changed' : 'removed' }]);
        if (isJidGroup(jid)) {
            const author = pictureChild.attrs.author || jidNormalizedUser(authState.creds.me?.id);
            result.messageStubType = WAMessageStubType.GROUP_CHANGE_ICON;
            if (isSet && pictureChild.attrs.id) {
                result.messageStubParameters = [pictureChild.attrs.id];
            }
            result.participant = author;
            result.key = {
                ...(result.key || {}),
                remoteJid: jid,
                participant: author,
                fromMe: areJidsSameUser(author, authState.creds.me?.id) || areJidsSameUser(author, authState.creds.me?.lid)
            };
        }
        return undefined;
    };
    /**
     * whatsmeow 9ec8f76d / WA Web companion_reg_refresh: the server asks the still-unpaired
     * companion to rotate its ADV secret; socket.ts re-shows the current QR with the new one.
     */
    const handleCompanionRegRefresh = (node) => {
        if (node.attrs.from !== S_WHATSAPP_NET) {
            logger.warn({ from: node.attrs.from }, 'ignoring companion_reg_refresh from non-server JID');
            return;
        }
        if (!getBinaryNodeChild(node, 'companion_reg_refresh') && !getBinaryNodeChild(node, 'pair-device-rotate-qr')) {
            logger.debug({ node }, 'unrecognized companion_reg_refresh notification');
            return;
        }
        // WA Web WAWebHandleCompanionReqRefreshNotification checks neither a paired nor a pending state: it always rotates
        // (wa-rulings R29), also on a logged-in connection (pinned by pairing-lifecycle.stress 7b). upstream Baileys
        // 16d3d381e5 ignores it once creds.me is set; not ported. Once paired nothing reads the secret, and a pending
        // pairing code derives its own at primary_hello
        ev.emit('creds.update', { advSecretKey: randomBytes(32).toString('base64') });
    };
    const handlePrivacyTokenNotification = async (node) => {
        const tokensNode = getBinaryNodeChild(node, 'tokens');
        const from = jidNormalizedUser(node.attrs.from);
        if (!tokensNode)
            return;
        // WA Web uses: senderLid ?? toLid(from) for the storage key
        // The sender_lid attribute provides the LID directly when available
        const senderLid = node.attrs.sender_lid && isLidUser(jidNormalizedUser(node.attrs.sender_lid))
            ? jidNormalizedUser(node.attrs.sender_lid)
            : undefined;
        const storageJid = senderLid ??
            (await resolveTcTokenJid(from, signalRepository.lidMapping.getLIDForPN.bind(signalRepository.lidMapping)));
        const tokenNodes = getBinaryNodeChildren(tokensNode, 'token');
        for (const tokenNode of tokenNodes) {
            if (tokenNode.attrs.type !== 'trusted_contact' || !(tokenNode.content instanceof Uint8Array)) {
                continue;
            }
            const { timestamp } = tokenNode.attrs;
            logger.debug({
                from,
                storageJid,
                timestamp,
                tcToken: tokenNode.content
            }, 'received trusted contact token');
            // Preserve existing senderTimestamp to avoid racing with fire-and-forget
            const existingData = await authState.keys.get('tctoken', [storageJid]);
            const existingEntry = existingData[storageJid];
            // Timestamp monotonicity guard — only store if incoming timestamp >= existing
            const existingTs = existingEntry?.timestamp ? Number(existingEntry.timestamp) : 0;
            const incomingTs = timestamp ? Number(timestamp) : 0;
            if (existingTs > 0 && incomingTs > 0 && existingTs > incomingTs) {
                logger.debug({ storageJid, existingTs, incomingTs }, 'skipping tctoken store — existing timestamp is newer');
                continue;
            }
            await authState.keys.set({
                tctoken: { [storageJid]: { ...existingEntry, token: Buffer.from(tokenNode.content), timestamp } }
            });
            if (!tcTokenKnownJids.has(storageJid)) {
                tcTokenKnownJids.add(storageJid);
                scheduleTcTokenIndexSave();
            }
        }
    };
    async function decipherLinkPublicKey(data, pairingCode) {
        const buffer = toRequiredBuffer(data);
        const salt = buffer.slice(0, 32);
        const secretKey = await derivePairingCodeKey(pairingCode, salt);
        const iv = buffer.slice(32, 48);
        const payload = buffer.slice(48, 80);
        return aesDecryptCTR(payload, secretKey, iv);
    }
    function toRequiredBuffer(data) {
        if (data === undefined) {
            throw new Boom('Invalid buffer', { statusCode: 400 });
        }
        return data instanceof Buffer ? data : Buffer.from(data);
    }
    const willSendMessageAgain = async (id, participant) => {
        const key = `${id}:${participant}`;
        const retryCount = (await msgRetryCache.get(key)) || 0;
        return retryCount < maxMsgRetryCount;
    };
    const updateSendMessageAgainCount = async (id, participant) => {
        const key = `${id}:${participant}`;
        const newValue = ((await msgRetryCache.get(key)) || 0) + 1;
        await msgRetryCache.set(key, newValue);
    };
    /**
     * WA Web WAWebHandleRetryRequest (WAWebApiDeviceList.hasDevice): a retry from a device missing from its user's
     * device list is dropped. The fork's local list is the user devices cache (USync results, kept current by devices
     * notifications); a user it holds no list for is not refused. The cache is a snapshot, not WA Web's synced list, so
     * a device linked since may be missing from it: the server is asked once (which also refreshes the cache for the
     * next send) before a retry is refused.
     */
    const isKnownRequesterDevice = async (jid) => {
        const decoded = jidDecode(jid);
        if (!decoded?.user || !userDevicesCache) {
            return true;
        }
        const devices = await userDevicesCache.get(decoded.user);
        if (!devices?.length) {
            return true;
        }
        const device = decoded.device || 0;
        if (devices.some(d => (d.device || 0) === device)) {
            return true;
        }
        try {
            const fresh = await getUSyncDevices([jidNormalizedUser(jid)], false, false);
            return fresh.some(d => d.user === decoded.user && (d.device || 0) === device);
        }
        catch (error) {
            // no answer: don't refuse a device we could not check
            logger.warn({ error, jid }, 'could not refresh the device list of a retry requester, answering it');
            return true;
        }
    };
    /**
     * WA Web WAWebUpdateLocalSignalSession: a group retry forgets the sender key of the device that asked only
     * (WAWebApiParticipantStore.markForgetSenderKey(group, [requester])), so our next group message hands it the key
     * again; the other devices keep theirs
     */
    const forgetSenderKeyOf = async (group, device) => {
        const memoryIds = [authState.creds.me?.id, authState.creds.me?.lid]
            .filter((me) => !!me)
            .map(me => `${group}:${me}`);
        const memory = await authState.keys.get('sender-key-memory', memoryIds);
        const updates = {};
        for (const id of memoryIds) {
            const devices = memory[id];
            if (devices && device in devices) {
                const { [device]: _forgotten, ...rest } = devices;
                updates[id] = rest;
            }
        }
        if (Object.keys(updates).length) {
            await authState.keys.set({ 'sender-key-memory': updates });
        }
    };
    /**
     * whether a retry requester (the device, then its other addressing) is a member of the group now: by the app's
     * cachedGroupMetadata, else by a groupMetadata query bounded by defaultQueryTimeoutMs (60 s when unset). A cache that
     * has the group answers alone; a query that fails or does not answer in time is no. Network I/O: called under the
     * receipt mutex only, never under a session lock or meId
     */
    const isCurrentGroupMember = async (group, requester) => {
        const users = new Set(requester.map(jid => jidNormalizedUser(jid)).filter(Boolean));
        const lists = (metadata) => metadata.participants.some(({ id, lid, phoneNumber }) => [id, lid, phoneNumber].some(jid => !!jid && users.has(jidNormalizedUser(jid))));
        let cached;
        try {
            cached = await config.cachedGroupMetadata?.(group);
        }
        catch (error) {
            logger.warn({ error, group }, 'cachedGroupMetadata failed for a retry requester, asking the server');
        }
        if (cached && Array.isArray(cached.participants)) {
            return lists(cached);
        }
        try {
            const fresh = await promiseTimeout(config.defaultQueryTimeoutMs || 60000, (resolve, reject) => {
                groupMetadata(group).then(resolve, reject);
            });
            return lists(fresh);
        }
        catch (error) {
            logger.warn({ error, group, participant: requester[0] }, 'could not check the group membership of a retry requester, refusing it');
            return false;
        }
    };
    /** WA Web WAWebPostMessageHighRetryCountMetric.MAX_RETRY: a retry receipt counting this many tries is refused */
    const MAX_RETRY_RECEIPT_COUNT = 5;
    const sendMessagesAgain = async (key, ids, retryNode, receiptNode) => {
        const remoteJid = key.remoteJid;
        const participant = key.participant || remoteJid;
        const isStatus = isJidStatusBroadcast(remoteJid);
        // a 1:1 retry may fall back to the app's store; a group, status or broadcast one is answered from our send cache
        const is1on1 = !isJidGroup(remoteJid) && !isJidBroadcast(remoteJid) && !isJidNewsletter(remoteJid);
        const retryCount = +(retryNode?.attrs.count ?? 0) || 1;
        const msgId = ids[0];
        // WA Web WAWebHandleRetryRequest: cap_exhausted and an unknown device are refused before any session work (the
        // receipt is still acked)
        if (retryCount >= MAX_RETRY_RECEIPT_COUNT) {
            logger.info({ participant, ids, retryCount }, 'refusing retry receipt: retry count exhausted');
            return;
        }
        if (!(await isKnownRequesterDevice(participant))) {
            logger.warn({ participant, ids }, 'refusing retry receipt from a device not in its device list');
            return;
        }
        // upstream Baileys bff9c116ad, WA Web WAWebProcessRetryKeyBundle: only a message we sent is resent. WA Web looks
        // it up as {remote, id, fromMe: true, participant: meLid} (and its PN/LID alternate); here that is our send cache
        // (chat + id; a 1:1 device's chat also by its alternate). A message we did not send is "not authorized"
        const msgs = [];
        /** group history bundles among them: resent pairwise, the group's sender key left alone */
        let bundles = 0;
        /** the requester's membership of the group, checked once per receipt when a record misses it */
        let isMemberNow;
        for (const id of ids) {
            let msg;
            if (messageRetryManager) {
                const cachedMsg = messageRetryManager.getRecentMessage(remoteJid, id) ?? (await findSent1on1(remoteJid, id));
                if (cachedMsg?.audience && !(await isInStatusAudience(participant, cachedMsg.audience))) {
                    logger.warn({ id, participant }, 'retry for a status from outside its audience, not resending');
                    msgs.push(undefined);
                    continue;
                }
                // WA Web WAWebProcessRetryKeyBundle.getMsgIfAuthorized (WAWebApiMessageInfoStore.getRetryEligibilityWithMetadata):
                // only a device in the receipt record kept at send, not one that has reported delivery; its other addressing is
                // tried too. A group's record is checked by user only: the fork does not follow a send up when the server's ack
                // says our list was stale (phash; WA Web WAWebSendGroupSkmsgJob resendPersistedGroupMsgWrapper), so a member's
                // device unknown at send may hold only the server's skmsg. For the same reason a user the record misses is
                // answered when it is a member now: the server delivered the message to the members at send time
                if (cachedMsg?.recipients) {
                    const alt = await alternateDeviceJid(participant);
                    const requester = alt ? [participant, alt] : [participant];
                    const isGroupRecord = isJidGroup(remoteJid);
                    let eligibility = getRetryEligibility(cachedMsg.recipients, requester, { userLevel: isGroupRecord });
                    if (eligibility === 'not-recipient' && isGroupRecord) {
                        isMemberNow ?? (isMemberNow = isCurrentGroupMember(remoteJid, requester));
                        if (await isMemberNow) {
                            logger.info({ id, participant }, 'retry from a member our record missed at send, resending');
                            eligibility = 'eligible';
                        }
                    }
                    if (eligibility !== 'eligible') {
                        logger.warn({ id, participant, eligibility }, 'retry not authorized by the receipt record, not resending');
                        msgs.push(undefined);
                        continue;
                    }
                }
                // a group history bundle went only to its receivers and our devices (group-direct): no one else gets it
                if (cachedMsg?.kind === 'group-history') {
                    bundles++;
                    const bundle = normalizeMessageContent(cachedMsg.message)?.messageHistoryBundle;
                    const allowed = !!bundle &&
                        (await isGroupHistoryRetryAllowed(bundle, participant, authState.creds.me, jid => isLidUser(jid)
                            ? signalRepository.lidMapping.getPNForLID(jid)
                            : signalRepository.lidMapping.getLIDForPN(jid)));
                    if (!allowed) {
                        logger.warn({ id, participant }, 'retry for a group history bundle from a non-receiver, not resending');
                        msgs.push(undefined);
                        continue;
                    }
                }
                if (cachedMsg) {
                    msg = cachedMsg.message;
                    logger.debug({ jid: remoteJid, id }, 'found message in retry cache');
                    // the entry stays for the next device that asks
                    messageRetryManager.markRetrySuccess(id);
                }
            }
            // the app's store is asked for a 1:1 message only: it may hold messages others wrote under the same id, and in
            // a group the resend would put one of them out under our identity (getMessage must honour key.fromMe)
            if (!msg && is1on1) {
                msg = await getMessage({ ...key, id });
                if (msg) {
                    logger.debug({ jid: remoteJid, id }, 'found message via getMessage');
                    messageRetryManager?.markRetrySuccess(id);
                }
            }
            else if (!msg) {
                logger.warn({ jid: remoteJid, id, participant }, 'retry for a message not in our send cache, not resending');
            }
            msgs.push(msg);
        }
        const sessionId = signalRepository.jidToSignalProtocolAddress(participant);
        let injectedFromBundle = false;
        const bundle = extractE2ESessionFromRetryReceipt(receiptNode);
        if (bundle) {
            try {
                await signalRepository.injectE2ESession({ jid: participant, session: bundle });
                injectedFromBundle = true;
                logger.debug({ participant, retryCount }, 'injected session from retry receipt key bundle');
            }
            catch (error) {
                logger.warn({ error, participant }, 'failed to inject session from retry receipt');
            }
        }
        if (!injectedFromBundle) {
            const receivedRegId = getBinaryNodeChildUInt(receiptNode, 'registration', 4);
            if (typeof receivedRegId === 'number' && Number.isInteger(receivedRegId)) {
                const info = await signalRepository.getSessionInfo(participant);
                if (info && info.registrationId !== 0 && info.registrationId !== receivedRegId) {
                    logger.info({ participant, stored: info.registrationId, received: receivedRegId }, 'reg id mismatch on retry without bundle, deleting session');
                    // WA Web WAWebDeleteRetrySessions → deleteRemoteSession(wid): the sessions of every scope
                    await signalRepository.deleteSession([participant]);
                }
            }
        }
        const BASE_KEY_CHECK_RETRY = 2;
        if (msgId && messageRetryManager) {
            const info = await signalRepository.getSessionInfo(participant);
            if (info) {
                if (retryCount === BASE_KEY_CHECK_RETRY) {
                    messageRetryManager.saveBaseKey(sessionId, msgId, info.baseKey);
                }
                else if (retryCount > BASE_KEY_CHECK_RETRY) {
                    if (messageRetryManager.hasSameBaseKey(sessionId, msgId, info.baseKey)) {
                        logger.warn({ participant, retryCount }, 'base key collision on retry, forcing fresh session');
                        // WA Web WAWebUpdateLocalSignalSession: only the retry's scope, the default one (we never send
                        // status-scoped)
                        await signalRepository.deleteSession([participant], { scopes: ['default'] });
                    }
                    messageRetryManager.deleteBaseKey(sessionId, msgId);
                }
            }
        }
        let shouldRecreateSession = false;
        let recreateReason = '';
        if (enableAutoSessionRecreation && messageRetryManager && retryCount > 1 && !injectedFromBundle) {
            try {
                const hasSession = await signalRepository.validateSession(participant);
                const errorCode = messageRetryManager.parseRetryErrorCode(retryNode?.attrs.error);
                const result = messageRetryManager.shouldRecreateSession(participant, hasSession.exists, errorCode);
                shouldRecreateSession = result.recreate;
                recreateReason = result.reason;
                if (shouldRecreateSession) {
                    logger.debug({ participant, retryCount, reason: recreateReason }, 'recreating session for outgoing retry');
                    await signalRepository.deleteSession([participant], { scopes: ['default'] });
                }
            }
            catch (error) {
                logger.warn({ error, participant }, 'failed to check session recreation for outgoing retry');
            }
        }
        if (!injectedFromBundle) {
            await assertSessions([participant], true);
        }
        // a bundle's resend is pairwise: the group's sender-key memory stays as it was
        if (isJidGroup(remoteJid) && bundles < ids.length) {
            await forgetSenderKeyOf(remoteJid, participant);
        }
        logger.debug({ participant, shouldRecreateSession, recreateReason, injectedFromBundle }, 'prepared session for retry resend');
        for (const [i, msg] of msgs.entries()) {
            if (!ids[i])
                continue;
            if (msg && (await willSendMessageAgain(ids[i], participant))) {
                await updateSendMessageAgainCount(ids[i], participant);
                // WA Web WAWebSendRetryMsgJob / WAWebSendMsgCreateDeviceStanza: the resend goes to the device that asked
                // only, a phone (device 0) included; a group resend is a device stanza with participant = that device and
                // one pairwise <enc>. A status goes to its LID device when known (WA Web WAWebResendStatusMsg)
                const msgRelayOpts = {
                    messageId: ids[i],
                    participant: {
                        jid: isStatus ? await statusResendTarget(participant) : participant,
                        count: retryCount
                    }
                };
                await relayMessage(key.remoteJid, msg, msgRelayOpts);
            }
            else {
                logger.debug({ jid: key.remoteJid, id: ids[i] }, 'recv retry request, but message not available');
            }
        }
    };
    /**
     * a direct chat receipt: the message status, and the receipt time as a receipt update (upstream Baileys a9c44323cc).
     * WA Web WAWebHandleDirectChatReceipt never changes the message t: the time goes to the receipt record
     * (WAWebMessageReceiptBatcher). A receipt from our own device has no receiver (WA Web acceptPeerReceipt): no user
     */
    const emitDirectReceipt = (keys, status, t, receiver) => {
        ev.emit('messages.update', keys.map(key => ({ key, update: { status } })));
        const updateKey = DIRECT_RECEIPT_TIME_FIELDS[status];
        const time = Number(t);
        if (receiver && updateKey && Number.isSafeInteger(time) && time > 0) {
            ev.emit('message-receipt.update', keys.map(key => ({ key, receipt: { userJid: jidNormalizedUser(receiver), [updateKey]: time } })));
        }
    };
    /**
     * WA Web WAWebHandleMsgReceiptParser / WAWebHandleMsgReceiptUtils (whatsmeow 52f1408c26): a <participants> receipt
     * is one receipt per <user>, at that user's own time. `<participants key>` (grouped by type): every user takes the
     * stanza type; accepted only from a group or a broadcast (a status counts), never for server-error
     * (WAWebHandleMsgReceipt). `<participants message_id>` (grouped by message): a user's type overrides, none or an
     * unknown one is a delivery; from any chat.
     */
    const emitGroupedReceipt = (node, grouped, key) => {
        const { attrs } = node;
        const byType = !grouped.attrs.message_id;
        const id = grouped.attrs.message_id || grouped.attrs.key;
        if (byType && ((!isJidGroup(attrs.from) && !isJidBroadcast(attrs.from)) || attrs.type === 'server-error')) {
            logger.warn({ attrs }, 'ignoring a receipt grouped by type outside a group or broadcast, or for server-error');
            return;
        }
        const isChatOfUsers = isJidGroup(key.remoteJid || undefined) || isJidStatusBroadcast(key.remoteJid);
        const receipts = [];
        // a direct chat's message gets one status update, the highest: the event buffer merges updates of one key
        // with Object.assign, so one per user let a later delivery overwrite an earlier read
        let directStatus;
        for (const user of getBinaryNodeChildren(grouped, 'user')) {
            const { jid, t } = user.attrs;
            const status = getStatusFromReceiptType(byType ? attrs.type : receiptTypeOf(user.attrs.type));
            // WA Web drops a <user> its parser cannot read (jid, t)
            if (!jid || !t || typeof status === 'undefined') {
                continue;
            }
            if (!isChatOfUsers) {
                directStatus = directStatus === undefined ? status : Math.max(directStatus, status);
                const updateKey = DIRECT_RECEIPT_TIME_FIELDS[status];
                const time = Number(t);
                if (!isOwnAccountJid(jid) && updateKey && Number.isSafeInteger(time) && time > 0) {
                    receipts.push({ key: { ...key, id }, receipt: { userJid: jidNormalizedUser(jid), [updateKey]: time } });
                }
                continue;
            }
            // our own device is no reader of our message, nor a viewer of our status (CUSTOMIZATIONS §8)
            if (isOwnAccountJid(jid)) {
                continue;
            }
            const updateKey = DIRECT_RECEIPT_TIME_FIELDS[status];
            if (!updateKey) {
                continue;
            }
            receipts.push({
                key: { ...key, id, participant: jid, participantUsername: normalizeUsername(user.attrs.participant_username) },
                receipt: { userJid: jidNormalizedUser(jid), [updateKey]: +t }
            });
        }
        if (directStatus !== undefined) {
            ev.emit('messages.update', [{ key: { ...key, id }, update: { status: directStatus } }]);
        }
        if (receipts.length) {
            ev.emit('message-receipt.update', receipts);
        }
    };
    const handleReceipt = async (node) => {
        const { attrs } = node;
        const isLid = attrs.from.includes('lid');
        const isNodeFromMe = areJidsSameUser(attrs.participant || attrs.from, isLid ? authState.creds.me?.lid : authState.creds.me?.id);
        // a status receipt is about status@broadcast whoever sends it: it names no recipient, even from our own device
        const remoteJid = !isNodeFromMe || isJidGroup(attrs.from) || isJidStatusBroadcast(attrs.from) ? attrs.from : attrs.recipient;
        const fromMe = !attrs.recipient || ((attrs.type === 'retry' || attrs.type === 'sender') && isNodeFromMe);
        // our own device getting our status (it gets our posts, like WA Web's fanout) is no viewer: its receipt
        // would read as a view by ourselves
        const isOwnStatusReceipt = isJidStatusBroadcast(attrs.from) && isOwnAccountJid(attrs.participant);
        const key = {
            remoteJid,
            id: '',
            fromMe,
            participant: attrs.participant,
            // WA Web WAWebHandleMsgReceiptParser (zapo 471ca18a)
            participantUsername: normalizeUsername(attrs.participant_username)
        };
        // no offline drop: offline receipts are processed like live ones (WA Web WAWebHandleMsgReceipt, whatsmeow,
        // upstream), so delivery / read updates land and retry requests are answered with a resend
        const ids = [attrs.id];
        const list = getBinaryNodeChild(node, 'list');
        if (list) {
            ids.push(...getBinaryNodeChildren(list, 'item').map(i => i.attrs.id));
        }
        // WA Web WAWebHandleMsgReceiptParser: a <participants> naming its message neither by `key` nor by `message_id`
        // does not parse (WAWebCreateNackFromStanza ParsingError)
        const grouped = getBinaryNodeChild(node, 'participants');
        const isUnparsable = !!grouped && !grouped.attrs.key && !grouped.attrs.message_id;
        try {
            if (isUnparsable) {
                logger.warn({ attrs }, 'receipt <participants> names no message, nacking');
                return;
            }
            await Promise.all([
                receiptMutex.mutex(async () => {
                    if (grouped) {
                        emitGroupedReceipt(node, grouped, key);
                        return;
                    }
                    const status = getStatusFromReceiptType(attrs.type);
                    if (typeof status !== 'undefined' &&
                        !isOwnStatusReceipt &&
                        // basically, we only want to know when a message from us has been delivered to/read by the other person
                        // or another device of ours has read some messages
                        (status >= proto.WebMessageInfo.Status.SERVER_ACK || !isNodeFromMe)) {
                        if (isJidGroup(remoteJid) || isJidStatusBroadcast(remoteJid)) {
                            // played has a time of its own (proto UserReceipt.playedTimestamp), as in a direct chat
                            const updateKey = DIRECT_RECEIPT_TIME_FIELDS[status];
                            if (attrs.participant && updateKey) {
                                ev.emit('message-receipt.update', ids.map(id => ({
                                    key: { ...key, id },
                                    receipt: {
                                        userJid: jidNormalizedUser(attrs.participant),
                                        [updateKey]: +attrs.t
                                    }
                                })));
                            }
                        }
                        else {
                            emitDirectReceipt(ids.map(id => ({ ...key, id })), status, attrs.t, isNodeFromMe ? undefined : attrs.from);
                        }
                    }
                    if (!isNodeFromMe &&
                        messageRetryManager &&
                        (attrs.type === undefined ||
                            attrs.type === 'read' ||
                            attrs.type === 'played' ||
                            attrs.type === 'inactive') &&
                        !isJidGroup(remoteJid) &&
                        !isJidBroadcast(remoteJid) &&
                        !isJidNewsletter(remoteJid)) {
                        await noteRetryRecordDelivery(ids, attrs.from);
                    }
                    if (attrs.type === 'retry') {
                        // correctly set who is asking for the retry
                        key.participant = key.participant || attrs.from;
                        const retryNode = getBinaryNodeChild(node, 'retry');
                        if (ids[0] && key.participant && (await willSendMessageAgain(ids[0], key.participant))) {
                            if (key.fromMe) {
                                try {
                                    // sendMessagesAgain counts each resend; counting the receipt here too halved maxMsgRetryCount
                                    logger.debug({ attrs, key }, 'recv retry request');
                                    await sendMessagesAgain(key, ids, retryNode, node);
                                }
                                catch (error) {
                                    logger.error({ key, ids, trace: error instanceof Error ? error.stack : 'Unknown error' }, 'error in sending message again');
                                }
                            }
                            else {
                                logger.info({ attrs, key }, 'recv retry for not fromMe message');
                            }
                        }
                        else {
                            logger.info({ attrs, key }, 'will not send message again, as sent too many times');
                        }
                    }
                })
            ]);
        }
        finally {
            await sendMessageAck(node, isUnparsable ? NACK_REASONS.ParsingError : undefined).catch(ackErr => logger.error({ ackErr }, 'failed to ack receipt'));
        }
    };
    const handleNotification = async (node) => {
        const remoteJid = node.attrs.from;
        // offline notifications always run, whatever ignoreOfflineMessages says: devices, encrypt, groups and
        // account_sync changes made while we were away are protocol state, not chat messages
        let ack;
        try {
            await Promise.all([
                notificationMutex.mutex(async () => {
                    const processed = await processNotification(node);
                    ack = processed.ack;
                    const { msg } = processed;
                    if (msg) {
                        const fromMe = areJidsSameUser(node.attrs.participant || remoteJid, authState.creds.me.id);
                        const { senderAlt: participantAlt, addressingMode } = extractAddressingContext(node);
                        msg.key = {
                            remoteJid,
                            fromMe,
                            participant: node.attrs.participant,
                            participantAlt,
                            participantUsername: node.attrs.participant_username,
                            addressingMode,
                            id: node.attrs.id,
                            ...(msg.key || {})
                        };
                        msg.participant ?? (msg.participant = node.attrs.participant);
                        // a handler may date the change itself (a MEX group property change: its update_time)
                        msg.messageTimestamp ?? (msg.messageTimestamp = +node.attrs.t);
                        const fullMsg = proto.WebMessageInfo.fromObject(msg);
                        // fromObject keeps the MessageKey proto fields only: the fork's (the author's phone number and username,
                        // the addressing mode...) go back on, as processMessage names the author of groups.update,
                        // group-participants.update and group.join-request by them (as server_id on a channel post above)
                        for (const field of FORK_ONLY_KEY_FIELDS) {
                            const value = msg.key[field];
                            if (value !== undefined && value !== null) {
                                ;
                                fullMsg.key[field] = value;
                            }
                        }
                        await upsertMessage(fullMsg, 'append');
                    }
                })
            ]);
        }
        finally {
            const ackNotification = (errorCode) => sendMessageAck(node, errorCode).catch(ackErr => logger.error({ ackErr }, 'failed to ack notification'));
            if (ack && 'after' in ack) {
                // detached: the stanzas behind this one don't wait for the task the ack waits for. A socket that ended
                // meanwhile can't ack; the server redelivers the notification on the next connection
                const ackWhenSettled = () => ws.isOpen ? ackNotification() : logger.debug({ id: node.attrs.id }, 'socket ended before the ack');
                void ack.after.then(ackWhenSettled, ackWhenSettled);
            }
            else {
                await ackNotification(ack?.errorCode);
            }
        }
    };
    /**
     * A Meta AI reply (`<enc type="msmsg">`) is not Signal-encrypted: it is sealed with the messageSecret of our message
     * the bot answers (WA Web WAWebBotMessageSecret, upstream Baileys 88d32b96fc). Decrypted, it is receipted and upserted
     * like a message; one that cannot be decrypted is NACKed 495 (MissingMessageSecret) as before — msmsg has no retry
     */
    const handleBotReply = async (node, encNode, skipAppProcessing) => {
        let acked = false;
        try {
            const { fullMessage: msg, author } = decodeMessageNode(node, authState.creds.me.id, authState.creds.me.lid || '');
            await messageMutex.mutex(async () => {
                const result = encNode.content instanceof Uint8Array
                    ? await decryptBotReply({
                        key: msg.key,
                        author,
                        ciphertext: encNode.content,
                        ...msg.metaInfo,
                        editType: msg.botInfo?.editType,
                        editTargetId: msg.botInfo?.editTargetId
                    }, addonDeps())
                    : { ok: false, reason: 'invalid-envelope' };
                if (!result.ok) {
                    logger.debug({ key: msg.key, reason: result.reason, targetKey: result.targetKey }, 'could not decrypt msmsg');
                    acked = true;
                    return sendMessageAck(node, NACK_REASONS.MissingMessageSecret);
                }
                msg.message = result.message;
                acked = true;
                await sendReceipt(msg.key.remoteJid, msg.key.participant, [msg.key.id], sendActiveReceipts ? undefined : 'inactive');
                messageSecretStore?.remember(msg);
                if (skipAppProcessing) {
                    return;
                }
                cleanMessage(msg, authState.creds.me.id, authState.creds.me.lid);
                await upsertMessage(msg, node.attrs.offline ? 'append' : 'notify');
            });
        }
        catch (error) {
            logger.error({ error, msgId: node.attrs.id }, 'error in handling msmsg');
            if (!acked) {
                await sendMessageAck(node, NACK_REASONS.MissingMessageSecret).catch(ackErr => logger.error({ ackErr }, 'failed to nack msmsg after error'));
            }
        }
    };
    const handleMessage = async (node) => {
        const msgId = node.attrs.id;
        // ignoreOfflineMessages (fork, CUSTOMIZATIONS §2) skips only the app-level processing (upsertMessage) of an
        // offline message and of the resend of one we retried. The message is still decrypted, receipted and acked like
        // WA Web WAWebHandleMsg, whatsmeow and upstream do with offline stanzas, so the sessions and sender keys it
        // carries are stored and the sender's next live message decrypts. Peer traffic from our own devices always runs
        const skipAppProcessing = ignoreOfflineMessages &&
            !isOwnDevicePeerMessage(node) &&
            (!!node.attrs.offline || (!!msgId && !!skippedOfflineRetryIds.get(msgId)));
        const encNode = getBinaryNodeChild(node, 'enc');
        if (encNode?.attrs.type === 'msmsg') {
            return handleBotReply(node, encNode, skipAppProcessing);
        }
        const { fullMessage: msg, category, author, decrypt } = decryptMessageNode(node, authState.creds.me.id, authState.creds.me.lid || '', signalRepository, config);
        if (node.tag === 'status' && isJidNewsletter(msg.key.remoteJid)) {
            msg.key.isNewsletterStatus = true;
        }
        const alt = msg.key.participantAlt || msg.key.remoteJidAlt;
        // store new mappings we didn't have before
        if (!!alt) {
            const altServer = jidDecode(alt)?.server;
            const primaryJid = msg.key.participant || msg.key.remoteJid;
            if (altServer === 'lid') {
                if (!(await signalRepository.lidMapping.getPNForLID(alt))) {
                    await signalRepository.lidMapping.storeLIDPNMappings([{ lid: alt, pn: primaryJid }]);
                    await signalRepository.migrateSession(primaryJid, alt);
                }
            }
            else {
                await signalRepository.lidMapping.storeLIDPNMappings([{ lid: primaryJid, pn: alt }]);
                await signalRepository.migrateSession(alt, primaryJid);
            }
        }
        else {
            // proactive migration if we have a mapping but the current message didn't provide alt JID
            const primaryJid = msg.key.participant || msg.key.remoteJid;
            if (primaryJid && isPnUser(primaryJid)) {
                const lid = await signalRepository.lidMapping.getLIDForPN(primaryJid);
                if (lid) {
                    await signalRepository.migrateSession(primaryJid, lid);
                }
            }
        }
        // upstream Baileys bff9c116ad: a received message never goes into the retry cache. A retry receipt is answered
        // by sending the cached message again under our identity, so its sender (or any group member) could have it
        // re-sent as ours. Messages we send are cached in relayMessage
        // `acked` tracks whether sendMessageAck has run for this node within the
        // mutex body. The catch handler below uses it to decide whether to send
        // a NACK on uncaught error (without it, an early-throw before any ack
        // would silently drop the message and the server would retry forever).
        let acked = false;
        /** the receipt of a message whose content we have: decrypted now, or before (a duplicate) */
        const sendDeliveryReceipt = async () => {
            if (isJidNewsletter(msg.key.remoteJid)) {
                acked = true;
                await sendMessageAck(node);
                logger.debug({ key: msg.key }, 'processed newsletter message without receipts');
                return;
            }
            // no type in the receipt => message delivered
            let type = undefined;
            let participant = msg.key.participant;
            if (category === 'peer') {
                // special peer message
                type = 'peer_msg';
            }
            else if (msg.key.fromMe) {
                // message was sent by us from a different device
                type = 'sender';
                // need to specially handle this case
                if (isLidUser(msg.key.remoteJid) || isLidUser(msg.key.remoteJidAlt)) {
                    participant = author; // TODO: investigate sending receipts to LIDs and not PNs
                }
            }
            else if (!sendActiveReceipts) {
                type = 'inactive';
            }
            if (msg.key.isGroupStatus) {
                // WA Web WAWebDeliveryReceiptClassUtils: a group status (flagged on the stanza) is receipted class=status
                await sendReceipt(msg.key.remoteJid, participant, [msg.key.id], type, 'status');
            }
            else {
                await sendReceipt(msg.key.remoteJid, participant, [msg.key.id], type);
            }
            // send ack for history message
            const isAnyHistoryMsg = getHistoryMsg(msg.message);
            if (isAnyHistoryMsg) {
                const jid = jidNormalizedUser(msg.key.remoteJid);
                await sendReceipt(jid, undefined, [msg.key.id], 'hist_sync'); // TODO: investigate
            }
        };
        try {
            await messageMutex.mutex(async () => {
                const { nackReason, failure } = await decrypt();
                // WA Web WAWebHandleMsgSendReceipt: a message its parser or processing rejects (e.g. a sender key
                // distribution outside its group) is nacked as a whole: no receipt, no retry, no upsert
                if (nackReason) {
                    acked = true;
                    return sendMessageAck(node, nackReason);
                }
                // message failed to decrypt
                if (msg.messageStubType === proto.WebMessageInfo.StubType.CIPHERTEXT && msg.category !== 'peer') {
                    // a duplicate (e.g. a message redelivered from the offline queue after we decrypted it) gets the receipt a
                    // decrypted message gets and nothing else: no retry, no session or sender-key reset, no upsert. WA Web
                    // WAWebMsgProcessingDecryptionHandler (errDuplicateMsg, SignalMessageCounterError ->
                    // SIGNAL_OLD_COUNTER_ERROR) and WAWebHandleMsgSendReceipt send it the SUCCESS receipt; whatsmeow skips
                    // ErrOldCounter and sends its receipt. A retry would reset the sender's session for nothing and make
                    // its next message fail. libsignal 7 reports it, 1:1 or group, as DUPLICATE_MESSAGE
                    if (failure === 'duplicate') {
                        logger.debug({ key: msg.key, error: msg.messageStubParameters?.[0] }, 'duplicate message, sending its receipt');
                        return sendDeliveryReceipt();
                    }
                    if (msg.messageStubParameters?.[0] === NO_MESSAGE_FOUND_ERROR_TEXT) {
                        // Message arrived without encryption (e.g. CTWA ads messages).
                        // Check if this is eligible for placeholder resend (matching WA Web filters).
                        // WA Web WAWebHandleMsgParser reads only <unavailable type|hosted>; WAWebUnavailableFanoutPlaceholderType
                        // makes a <bot> message bot_unavailable_fanout, hosted="true" hosted_…, type="view_once" view_once_…
                        // and type="sender_drop" acp_unavailable_fanout, none of which
                        // WAWebNonMessageDataRequestPlaceholderMessageResendUtils asks the phone for (whatsmeow ae388b0429,
                        // zapo 22d111d127); only a plain fanout placeholder is
                        const unavailableNode = getBinaryNodeChild(node, 'unavailable');
                        const unavailableType = unavailableNode?.attrs?.type;
                        if (!!getBinaryNodeChild(node, 'bot') ||
                            unavailableNode?.attrs?.hosted === 'true' ||
                            unavailableType === 'view_once' ||
                            unavailableType === 'sender_drop') {
                            logger.debug({ msgId: msg.key.id, unavailable: unavailableNode?.attrs }, 'skipping placeholder resend for excluded unavailable type');
                            acked = true;
                            return sendMessageAck(node);
                        }
                        const messageAge = unixTimestampSeconds() - toNumber(msg.messageTimestamp);
                        if (messageAge > PLACEHOLDER_MAX_AGE_SECONDS) {
                            logger.debug({ msgId: msg.key.id, messageAge }, 'skipping placeholder resend for old message');
                            acked = true;
                            return sendMessageAck(node);
                        }
                        // the placeholder resend only recovers content the app opted out of (ignoreOfflineMessages);
                        // the phone's answer would surface as a fresh 'notify' upsert
                        if (skipAppProcessing) {
                            logger.debug({ msgId: msg.key.id }, 'skipping placeholder resend for an ignored offline message');
                            acked = true;
                            return sendMessageAck(node);
                        }
                        const cleanKey = {
                            remoteJid: msg.key.remoteJid,
                            fromMe: msg.key.fromMe,
                            id: msg.key.id,
                            participant: msg.key.participant
                        };
                        const msgData = {
                            key: msg.key,
                            messageTimestamp: msg.messageTimestamp,
                            pushName: msg.pushName,
                            participant: msg.participant,
                            verifiedBizName: msg.verifiedBizName
                        };
                        requestPlaceholderResend(cleanKey, msgData)
                            .then(requestId => {
                            if (requestId && requestId !== 'RESOLVED') {
                                logger.debug({ msgId: msg.key.id, requestId }, 'requested placeholder resend for unavailable message');
                                ev.emit('messages.update', [
                                    {
                                        key: msg.key,
                                        update: { messageStubParameters: [NO_MESSAGE_FOUND_ERROR_TEXT, requestId] }
                                    }
                                ]);
                            }
                        })
                            .catch(err => {
                            logger.warn({ err, msgId: msg.key.id }, 'failed to request placeholder resend for unavailable message');
                        });
                        acked = true;
                        await sendMessageAck(node);
                        // nothing is upserted for it: the CIPHERTEXT stub is never upserted (below), the app hears of the
                        // pending resend through the messages.update above, and the phone's answer arrives as the message
                    }
                    else {
                        // Skip retry for expired status messages (>24h old), group statuses included (WA Web WAWebStatusModel)
                        if (isJidStatusBroadcast(msg.key.remoteJid) || msg.key.isGroupStatus) {
                            const messageAge = unixTimestampSeconds() - toNumber(msg.messageTimestamp);
                            if (messageAge > STATUS_EXPIRY_SECONDS) {
                                logger.debug({ msgId: msg.key.id, messageAge, remoteJid: msg.key.remoteJid }, 'skipping retry for expired status message');
                                acked = true;
                                return sendMessageAck(node);
                            }
                        }
                        const errorMessage = msg?.messageStubParameters?.[0] || '';
                        const isPreKeyError = failure === 'missing-pre-key';
                        // (a duplicate is handled above: WA Web SIGNAL_OLD_COUNTER_ERROR)
                        const isSessionError = !!failure && SESSION_FAILURES.has(failure);
                        logger.debug({ failure }, `[handleMessage] Attempting retry request for failed decryption, isSessionError=${isSessionError}`);
                        // the retry still runs (it heals the session), but the resend answering it arrives live with the
                        // same id: its app-level processing is skipped too, and the phone is not asked for the content
                        if (skipAppProcessing && msg.key.id) {
                            skippedOfflineRetryIds.set(msg.key.id, true);
                        }
                        // Execute retry logic asynchronously WITHOUT await to not block other messages
                        // REMOVED MUTEX TO PREVENT DEADLOCKS
                        ;
                        (async () => {
                            try {
                                if (!ws.isOpen) {
                                    logger.debug({ node }, 'Connection closed, skipping retry');
                                    return;
                                }
                                // Handle Session Errors by wiping session to force full re-negotiation
                                let forceIncludeKeys = false;
                                const retryKey = `${msg.key.id}:${msg.key.participant || node.attrs.participant || msg.key.remoteJid}`;
                                const retryCount = (await msgRetryCache.get(retryKey)) || 0;
                                // Parity with whatsmeow: force include keys if retry count > 1
                                if (retryCount >= 1) {
                                    forceIncludeKeys = true;
                                }
                                if (isSessionError) {
                                    // WA Web WAWebMsgProcessingDecryptionHandler deletes no session and no sender key when a
                                    // decrypt fails, scoped or not: a retry receipt with our keys makes the sender rebuild its
                                    // session (WAWebHandleRetryRequest, WAWebProcessKeyBundleInWorker) and resend as a pkmsg,
                                    // which starts a new session here. WA Web sends keys from the second retry
                                    // (WAWebSendRetryReceiptJob), the fork with the first after a session error. Before, the
                                    // fork wiped the session and the sender key of an unscoped message (a legacy fix), which
                                    // also threw away a session a later message might still have used
                                    forceIncludeKeys = true;
                                }
                                if (isPreKeyError) {
                                    // the sender used a pre-key we don't hold: WA Web uploads nothing to the server here (the fork
                                    // used to upload 5 and wait 1 s); our keys go in the retry receipt, whose pre-key is the first
                                    // one not uploaded yet, marked uploaded (WAWebSendRetryReceiptJob :261-285, wa-rulings R27)
                                    logger.info({ error: errorMessage }, 'pre-key error, asking for a retry with our keys');
                                    forceIncludeKeys = true;
                                }
                                const encNode = getBinaryNodeChild(node, 'enc');
                                await sendRetryRequest(node, !encNode || forceIncludeKeys);
                                if (retryRequestDelayMs) {
                                    await delay(retryRequestDelayMs);
                                }
                            }
                            catch (err) {
                                logger.error({ err, isPreKeyError }, 'Failed to handle retry, attempting basic retry');
                                // Still attempt a retry even if the handling above failed
                                try {
                                    const encNode = getBinaryNodeChild(node, 'enc');
                                    await sendRetryRequest(node, !encNode);
                                }
                                catch (retryErr) {
                                    logger.error({ retryErr }, 'Failed to send retry after error handling');
                                }
                            }
                            await sendMessageAck(node, NACK_REASONS.UnhandledError);
                        })().catch(err => {
                            logger.error({ err }, 'Uncaught error in retry async block');
                        });
                    }
                }
                else {
                    if (messageRetryManager && msg.key.id) {
                        messageRetryManager.cancelPendingPhoneRequest(msg.key.id);
                    }
                    await sendDeliveryReceipt();
                }
                if (msg.messageStubType !== proto.WebMessageInfo.StubType.CIPHERTEXT) {
                    // its secret, for the add-ons to come (polls and events into the key store), offline or not
                    messageSecretStore?.remember(msg);
                    if (skipAppProcessing) {
                        // processMessage, which drops the secret of a message its author revokes, does not run for it
                        void messageSecretStore?.applyRevoke(msg);
                        logger.debug({ key: msg.key }, 'ignoreOfflineMessages: processed offline message, skipping upsert');
                        return;
                    }
                    // zapo c02165a724: a message holding only a sender key distribution (stored by decrypt) is no message
                    if (isSenderKeyCarrier(msg.message)) {
                        logger.debug({ key: msg.key }, 'sender key carrier, not upserting it');
                        return;
                    }
                    // decrypt secret encrypted messages (message / event / poll edits, poll added options) and emit the
                    // decrypted content instead of the opaque secret envelope
                    if (msg.message?.secretEncryptedMessage) {
                        const secretEnc = msg.message.secretEncryptedMessage;
                        const decrypted = await decryptSecretEncryptedMessage(secretEnc, {
                            getMessage: config.getMessage,
                            signalRepository,
                            meId: authState.creds.me.id,
                            meLid: authState.creds.me.lid || undefined,
                            msgKey: msg.key,
                            logger,
                            messageSecretStore,
                            messageTimestamp: toNumber(msg.messageTimestamp)
                        });
                        if (decrypted) {
                            // carry over messageContextInfo if the decrypted message lacks it
                            if (msg.message.messageContextInfo && !decrypted.messageContextInfo) {
                                decrypted.messageContextInfo = msg.message.messageContextInfo;
                            }
                            // rewrite a MESSAGE_EDIT to the plaintext protocolMessage shape so it emits
                            // messages.update (updates the original) instead of a fresh message
                            msg.message = rewriteSecretEditToProtocolMessage(decrypted, secretEnc);
                        }
                        // else: keep the raw secret message as-is (helper already logged a warning)
                    }
                    else if (msg.message?.encCommentMessage) {
                        // a comment (WA Web WAWebProcessCommentMsg) is a message of its own: like a secret edit, its decrypted
                        // content replaces the envelope, with the parent in commentMetadata
                        const result = await decryptMessageAddon(msg, addonDeps());
                        if (result.ok) {
                            msg.message = result.message;
                            msg.commentMetadata = { commentParentKey: result.targetKey };
                            messageSecretStore?.remember(msg);
                        }
                        else {
                            logger.warn({ key: msg.key, reason: result.reason }, 'could not decrypt comment');
                        }
                    }
                    cleanMessage(msg, authState.creds.me.id, authState.creds.me.lid);
                    await upsertMessage(msg, node.attrs.offline ? 'append' : 'notify');
                    // a bundle's <reporting>, for its import to check the bundled messages' tokens against
                    groupHistory.noteBundleStanza(msg, node);
                    if (config.autoImportGroupHistory) {
                        groupHistory.maybeAutoImport(msg);
                    }
                }
            });
        }
        catch (error) {
            logger.error({ error }, 'ERROR in handleMessage');
            if (!acked) {
                await sendMessageAck(node, NACK_REASONS.UnhandledError).catch(ackErr => logger.error({ ackErr }, 'failed to ack message after error'));
            }
        }
    };
    const handleCall = async (node) => {
        // processNode ran the handler as the stanza arrived (a stanza handed in another way runs it here)
        const handlerAck = callHandlerAcks.has(node) ? callHandlerAcks.get(node) : runCallStanzaHandler(node);
        callHandlerAcks.delete(node);
        try {
            const { attrs } = node;
            const [infoChild] = getAllBinaryNodeChildren(node);
            if (!infoChild) {
                throw new Boom('Missing call info in call node');
            }
            const status = getCallStatusFromNode(infoChild);
            const callId = infoChild.attrs['call-id'];
            const from = infoChild.attrs.from || infoChild.attrs['call-creator'];
            // WA Web WAWebVoipCallLogTimestamp: a missing or invalid <call t> is now (it used to be an Invalid Date)
            const callTime = Number(attrs.t);
            const call = {
                chatId: attrs.from,
                from,
                callerPn: infoChild.attrs['caller_pn'],
                id: callId,
                date: Number.isFinite(callTime) && callTime > 0 ? new Date(callTime * 1000) : new Date(),
                offline: !!attrs.offline,
                status
            };
            if (status === 'relaylatency') {
                const latencyValue = infoChild.attrs.latency || infoChild.attrs['latency_ms'] || infoChild.attrs['latency-ms'];
                const latencyMs = latencyValue ? Number(latencyValue) : undefined;
                if (Number.isFinite(latencyMs)) {
                    call.latencyMs = latencyMs;
                }
            }
            // WA Web WAWebVoipActionWebHandleIncomingSignalingMessage (zapo 87dd5b0): the outcome of a call is read
            // from <terminate reason> (accepted_elsewhere, rejected_elsewhere, timeout, group_call_ended, absent)
            if (infoChild.tag === 'terminate' && infoChild.attrs.reason) {
                call.reason = infoChild.attrs.reason;
            }
            if (status === 'offer') {
                // WA Web WAWebHandleVoipOfferNotice: <offer_notice> names the media in an attribute
                // (isVideo = media === "video"); a full <offer> carries a <video/> child (WAWebHandleVoipCall)
                call.isVideo =
                    infoChild.tag === 'offer_notice'
                        ? infoChild.attrs.media === 'video'
                        : !!getBinaryNodeChild(infoChild, 'video');
                call.isGroup = infoChild.attrs.type === 'group' || !!infoChild.attrs['group-jid'];
                call.groupJid = infoChild.attrs['group-jid'];
                await callOfferCache.set(call.id, call);
            }
            const existingCall = await callOfferCache.get(call.id);
            // use existing call info to populate this event (WA Web reads isVideo and the group from the stored call)
            if (existingCall) {
                call.isVideo = existingCall.isVideo;
                call.isGroup = existingCall.isGroup;
                call.groupJid = call.groupJid || existingCall.groupJid;
                call.callerPn = call.callerPn || existingCall.callerPn;
            }
            // WA Web WAWebCallCollection keeps the call after its <terminate> (a timeout is a terminate too) and later
            // signals reuse it (wa-rulings R34; upstream Baileys 0a0fcd498d kept it through the timeout): the offer is
            // not dropped here, the cache TTL bounds it
            ev.emit('call', [call]);
        }
        catch (error) {
            logger.error({ error, node: binaryNodeToString(node) }, 'error in handling call');
        }
        finally {
            // a call stanza handler that took the ack sends it itself
            if (!handlerAck || !(await handlerAck)) {
                await sendMessageAck(node).catch(ackErr => logger.error({ ackErr }, 'failed to ack call'));
            }
        }
    };
    const handleBadAck = async (node) => {
        const { attrs } = node;
        const key = { remoteJid: attrs.from, fromMe: true, id: attrs.id };
        // a channel ack its send took is the send's to report (messages-send sendNewsletterStanza watches frames without
        // taking them off this queue)
        if (isClaimedNewsletterAck(node)) {
            return;
        }
        // a channel ack the send no longer waited for, or not the one it waited for. An edit or revoke goes under the
        // post's id, and its ack says so (edit=3 / 8: WASmaxInMessagePublishAckAdminEditMixin, AdminRevokeMixin): its
        // outcome is not the post's. A post's server id is reported like the send reports it
        if (isJidNewsletter(attrs.from)) {
            if (attrs.edit === '3' || attrs.edit === '8') {
                logger.warn({ attrs }, 'late ack of a channel edit / revoke');
                return;
            }
            if (!attrs.error && attrs.server_id) {
                ev.emit('messages.update', [
                    { key, update: { key: { ...key, server_id: attrs.server_id }, status: WAMessageStatus.SERVER_ACK } }
                ]);
                return;
            }
        }
        // WARNING: REFRAIN FROM ENABLING THIS FOR NOW. IT WILL CAUSE A LOOP
        // // current hypothesis is that if pash is sent in the ack
        // // it means -- the message hasn't reached all devices yet
        // // we'll retry sending the message here
        // if(attrs.phash) {
        // 	logger.info({ attrs }, 'received phash in ack, resending message...')
        // 	const msg = await getMessage(key)
        // 	if(msg) {
        // 		await relayMessage(key.remoteJid!, msg, { messageId: key.id!, useUserDevicesCache: false })
        // 	} else {
        // 		logger.warn({ attrs }, 'could not send message again, as it was not found')
        // 	}
        // }
        // error in acknowledgement,
        // device could not display the message
        if (attrs.error) {
            if (attrs.error === SERVER_ERROR_CODES.MessageAccountRestriction) {
                // 463 = 1:1 message missing privacy token (tctoken). Usually means the
                // account is restricted: WhatsApp blocks starting new chats but preserves
                // existing ones, since established chats already carry a tctoken.
                // WA Web prevents this client-side (disables the compose bar).
                // No retry — retrying counts as another "reach out" and worsens the restriction.
                logger.warn({ msgId: attrs.id, from: attrs.from }, 'error 463: message rejected — missing tctoken (will be available for next send)');
                // Auto-recover: issue our privacy token to the contact so the next
                // 1:1 send carries a tctoken. Deduped per target JID to avoid a
                // flood of issuance IQs when several messages fail 463 at once.
                const ackFrom = attrs.from;
                if (ackFrom && !inFlight463Recoveries.has(ackFrom)) {
                    inFlight463Recoveries.add(ackFrom);
                    void (async () => {
                        try {
                            // AB prop 14303 controls whether issuance targets the LID or the PN.
                            const getLIDForPN = signalRepository.lidMapping.getLIDForPN.bind(signalRepository.lidMapping);
                            const getPNForLID = signalRepository.lidMapping.getPNForLID.bind(signalRepository.lidMapping);
                            const issueJid = await resolveIssuanceJid(ackFrom, sock.serverProps.lidTrustedTokenIssueToLid, getLIDForPN, getPNForLID);
                            await getPrivacyTokens([issueJid], unixTimestampSeconds());
                            logger.debug({ from: ackFrom }, 'completed 463 token recovery issuance');
                        }
                        catch (err) {
                            logger.debug({ from: ackFrom, err: err?.message }, 'failed 463 token recovery issuance');
                        }
                        finally {
                            inFlight463Recoveries.delete(ackFrom);
                        }
                    })();
                }
            }
            else if (attrs.error === SERVER_ERROR_CODES.SmaxInvalid) {
                logger.warn({ msgId: attrs.id, from: attrs.from }, 'smax-invalid (479): stanza rejected by server — likely stale device session or malformed addressing');
            }
            else {
                logger.warn({ attrs }, 'received error in ack');
            }
            if (attrs.error === '479' && isJidGroup(key.remoteJid)) {
                const remoteJid = key.remoteJid;
                await authState.keys.set({
                    'sender-key-memory': {
                        [remoteJid]: null,
                        [`${remoteJid}:${authState.creds.me?.id}`]: null,
                        [`${remoteJid}:${authState.creds.me?.lid}`]: null
                    }
                });
                logger.info({ remoteJid }, 'cleared sender-key-memory due to 479 error');
            }
            ev.emit('messages.update', [
                {
                    key,
                    update: {
                        status: WAMessageStatus.ERROR,
                        messageStubParameters: [attrs.error]
                    }
                }
            ]);
            // resend the message with device_fanout=false, use at your own risk
            // if (attrs.error === '475') {
            // 	const msg = await getMessage(key)
            // 	if (msg) {
            // 		await relayMessage(key.remoteJid!, msg, {
            // 			messageId: key.id!,
            // 			useUserDevicesCache: false,
            // 			additionalAttributes: {
            // 				device_fanout: 'false'
            // 			}
            // 		})
            // 	}
            // }
        }
    };
    /// processes a node with the given function
    /// and adds the task to the existing buffer if we're buffering events
    const processNodeWithBuffer = async (node, identifier, exec) => {
        ev.buffer();
        await execTask();
        ev.flush();
        function execTask() {
            return exec(node, false).catch(err => onUnexpectedError(err, identifier));
        }
    };
    /**
     * whatsmeow a2381054: channel (newsletter) statuses are processed like newsletter messages.
     * WA Web WAWebCommsHandleMessagingStanza puts every other <status> through the message parser: one from a
     * group is a group status (key.isGroupStatus), one from status@broadcast a status, which a sender
     * publishes over <status> once WAWebEncryptAndSendStatusMsg's smax path is on, one from a user a 1:1 message
     * (WAWebHandleMsgParser). The tag stays `status`, so acks and nacks keep class=status
     * (WAWebHandleMsgSendReceipt). One the parser rejects is nacked (WAWebHandleMsgUnparsableStanza): a group or
     * broadcast without the participant it requires ("… with no participant") or any other sender with 487
     * (ParsingError), 490 (UnrecognizedStanzaType) when it has no type either.
     */
    const handleStatus = async (node) => {
        const { from, participant } = node.attrs;
        const isGroupOrBroadcast = !!from && (isJidGroup(from) || isJidBroadcast(from));
        const isUser = isPnUser(from) || isLidUser(from) || isHostedPnUser(from) || isHostedLidUser(from);
        if (isJidNewsletter(from) || (isGroupOrBroadcast && !!participant) || isUser) {
            await handleMessage(node);
            return;
        }
        logger.warn({ attrs: node.attrs }, 'nacking a <status> the message parser rejects');
        await sendMessageAck(node, node.attrs.type ? NACK_REASONS.ParsingError : NACK_REASONS.UnrecognizedStanzaType);
    };
    const offlineNodeProcessor = makeOfflineNodeProcessor(new Map([
        ['message', handleMessage],
        ['call', handleCall],
        ['receipt', handleReceipt],
        ['notification', handleNotification],
        ['status', handleStatus]
    ]), {
        isWsOpen: () => ws.isOpen,
        onUnexpectedError,
        yieldToEventLoop: () => new Promise(resolve => setImmediate(resolve)),
        onNodeProcessed: () => offlineBatch.onBacklogProcessed()
    });
    // WA Web WAWebOfflineHandler (zapo 8be4b0b8): the pull loop holds its next request while more than one
    // window of offline stanzas waits here; socket.ts reports each offline stanza as it reaches the handlers
    offlineBatch.setBacklogCounter(() => offlineNodeProcessor.pending());
    const processNode = async (type, node, identifier, exec) => {
        // Fast path: ack and drop ignored JIDs before entering the buffer/queue
        const from = node.attrs.from;
        let ignoreJid = from;
        if (type === 'receipt' && from) {
            const attrs = node.attrs;
            const isLid = attrs.from.includes('lid');
            const isNodeFromMe = areJidsSameUser(attrs.participant || attrs.from, isLid ? authState.creds.me?.lid : authState.creds.me?.id);
            ignoreJid = !isNodeFromMe || isJidGroup(attrs.from) ? attrs.from : attrs.recipient;
        }
        if (ignoreJid &&
            ignoreJid !== S_WHATSAPP_NET &&
            // zapo 408d48c: dropping our own devices' peer traffic starves the protocol (an app-state key share that
            // never lands leaves every collection blocked on a missing key), so no ignore rule applies to it
            !(type === 'message' && isOwnDevicePeerMessage(node)) &&
            shouldIgnoreJid(ignoreJid)) {
            await sendMessageAck(node, type === 'message' ? NACK_REASONS.UnhandledError : undefined);
            return;
        }
        // a call stanza handler sees the stanza now, in arrival order, before it can wait in the offline queue
        if (type === 'call' && callStanzaHandler) {
            callHandlerAcks.set(node, runCallStanzaHandler(node));
        }
        const isOffline = !!node.attrs.offline;
        if (isOffline) {
            offlineNodeProcessor.enqueue(type, node);
        }
        else {
            await processNodeWithBuffer(node, identifier, exec);
        }
    };
    // recv a message
    ws.on('CB:message', async (node) => {
        await processNode('message', node, 'processing message', handleMessage);
    });
    ws.on('CB:call', async (node) => {
        await processNode('call', node, 'handling call', handleCall);
    });
    ws.on('CB:receipt', async (node) => {
        await processNode('receipt', node, 'handling receipt', handleReceipt);
    });
    ws.on('CB:notification', async (node) => {
        await processNode('notification', node, 'handling notification', handleNotification);
    });
    ws.on('CB:status', async (node) => {
        await processNode('status', node, 'handling status', handleStatus);
    });
    ws.on('CB:ack,class:message', (node) => {
        handleBadAck(node).catch(error => onUnexpectedError(error, 'handling bad ack'));
    });
    const onCall = async ([call]) => {
        if (!call) {
            return;
        }
        // missed call + group call notification message generation
        if (call.status === 'timeout' || (call.status === 'offer' && call.isGroup)) {
            const msg = {
                key: {
                    remoteJid: call.chatId,
                    id: call.id,
                    fromMe: false
                },
                messageTimestamp: unixTimestampSeconds(call.date)
            };
            if (call.status === 'timeout') {
                if (call.isGroup) {
                    msg.messageStubType = call.isVideo
                        ? WAMessageStubType.CALL_MISSED_GROUP_VIDEO
                        : WAMessageStubType.CALL_MISSED_GROUP_VOICE;
                }
                else {
                    msg.messageStubType = call.isVideo ? WAMessageStubType.CALL_MISSED_VIDEO : WAMessageStubType.CALL_MISSED_VOICE;
                }
            }
            else {
                msg.message = { call: { callKey: Buffer.from(call.id) } };
            }
            const protoMsg = proto.WebMessageInfo.fromObject(msg);
            await upsertMessage(protoMsg, call.offline ? 'append' : 'notify');
        }
    };
    /** dedupe in-flight 463 recovery token issuance by target JID */
    const inFlight463Recoveries = new Set();
    const onConnectionUpdate = ({ isOnline }) => {
        if (typeof isOnline !== 'undefined') {
            sendActiveReceipts = isOnline;
            logger.trace(`sendActiveReceipts set to "${sendActiveReceipts}"`);
            // Prune expired tctokens when coming online (at most once per 24h)
            if (isOnline) {
                pruneExpiredTcTokens().catch(err => logger.warn({ err }, 'failed to prune tctokens on connection online'));
            }
        }
    };
    ev.on('call', onCall);
    ev.on('connection.update', onConnectionUpdate);
    disposables.push(() => ev.off('call', onCall));
    disposables.push(() => ev.off('connection.update', onConnectionUpdate));
    // Clean up tctoken index timer on socket close
    disposables.push(() => {
        if (tcTokenIndexTimer) {
            clearTimeout(tcTokenIndexTimer);
            tcTokenIndexTimer = undefined;
        }
    });
    return {
        ...sock,
        sendMessageAck,
        sendRetryRequest,
        rejectCall,
        setCallStanzaHandler,
        fetchMessageHistory,
        requestPlaceholderResend,
        messageRetryManager,
        /** download a received group history bundle and emit its messages in messaging-history.set */
        importGroupHistoryBundle: groupHistory.importGroupHistoryBundle
    };
};
//# sourceMappingURL=messages-recv.js.map