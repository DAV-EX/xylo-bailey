import { LRUCache } from 'lru-cache';
import { proto } from '../../WAProto/index.js';
import { isHostedLidUser, isHostedPnUser, isJidBroadcast, isJidGroup, isJidNewsletter, isJidStatusBroadcast, isLidUser, isPnUser, jidDecode, jidEncode, jidNormalizedUser } from '../WABinary/index.js';
import { toMessageSecretBytes } from './crypto.js';
import { toNumber, unixTimestampSeconds } from './generics.js';
import { makeKeyedMutex } from './make-mutex.js';
import { getContentType, normalizeMessageContent } from './messages.js';
/** the secrets of the recent messages, sent or received, kept in memory (edit targets, Meta AI requests, …) */
const RECENT_SECRETS = 2048;
/**
 * The key store keeps a chat's newest polls' and events' secrets only (by send time): each chat's list is rewritten
 * whole on every new one, and neither it nor the rows may grow without bound
 */
const MAX_STORED_PER_CHAT = 1000;
/** WA Web WAWebStatusModel: a status (and with it its secret) is gone 24 h after it was posted */
const STATUS_LIFETIME_S = 24 * 60 * 60;
/** the sender part of the record id of a message we sent, from any of our devices: no PN/LID ambiguity for ourselves */
const ME = 'me';
/**
 * how long the long-lived chat check may take: a chat it has not confirmed by then keeps its records' secrets in memory,
 * as an unconfirmed chat does
 */
const LONG_LIVED_CHAT_CHECK_TIMEOUT_MS = 2000;
/** `widToUserJid`: no device or agent; hosted domains on their plain server */
const toPlainJid = (jid) => {
    if (!jid) {
        return '';
    }
    const decoded = jidDecode(jid);
    if (!decoded?.user) {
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
/**
 * Escapes the id separator `_` and every character a file-based key store may rewrite or refuse (`:` `/` `\` in
 * useMultiFileAuthState, Windows-reserved file name characters, control characters) and `%` itself (upstream Baileys
 * 393b1b18c5)
 */
const escapeIdPart = (part) => part.replace(/[%_:/\\<>"|?*\u0000-\u001f]/g, c => `%${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
/**
 * Key store id of a `message-secret` record: chat, sender and message id, each escaped, joined with `_`. Chat and
 * sender are user JIDs without device (as received: PN or LID); the sender of a message we sent is `me`. A lookup tries
 * the LID/PN alternate of the chat or sender too
 */
export const getMessageSecretRecordId = (chat, sender, id) => [chat, sender, id].map(escapeIdPart).join('_');
const unescapeIdPart = (part) => part.replace(/%([0-9a-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
/** the chat part of a record id: the id of the chat's `message-secret-index` */
const chatIndexId = (chat) => escapeIdPart(chat);
/** the message key (from our perspective) a record id names */
const keyOfRecordId = (recordId) => {
    const parts = recordId.split('_');
    if (parts.length !== 3) {
        return undefined;
    }
    const [chat, sender, id] = parts.map(unescapeIdPart);
    if (sender === ME) {
        return { remoteJid: chat, fromMe: true, id };
    }
    return isJidGroup(chat) || isJidBroadcast(chat)
        ? { remoteJid: chat, participant: sender, fromMe: false, id }
        : { remoteJid: chat, fromMe: false, id };
};
/** the `messageSecret` of a message: its own messageContextInfo, or the one inside a futureproof/ephemeral wrapper */
export const getMessageSecret = (message) => {
    const secret = toMessageSecretBytes(message?.messageContextInfo?.messageSecret ?? normalizeMessageContent(message)?.messageContextInfo?.messageSecret);
    return secret?.length === 32 ? secret : undefined;
};
/**
 * The messages whose add-ons have no time limit, so their secret is kept in the key store: polls (votes, poll edits,
 * added options) and events (responses, event edits). Edits of other messages are refused 20 min after the message
 * (WA Web WAWebMessageEditUtils), Meta AI answers come at once: those secrets are kept in memory only
 */
export const isLongLivedAddonTarget = (message) => {
    const content = normalizeMessageContent(message);
    return !!(content?.pollCreationMessage ||
        content?.pollCreationMessageV2 ||
        content?.pollCreationMessageV3 ||
        content?.pollCreationMessageV4 ||
        content?.pollCreationMessageV5 ||
        content?.pollCreationMessageV6 ||
        content?.eventMessage);
};
/**
 * content kept for the chat's sake (MessageSecretStore.setLongLivedChatCheck): a message itself, not a protocol message
 * or a secret edit, which carry their parent's secret
 */
const isChatLongLivedCandidate = (message) => {
    const content = normalizeMessageContent(message);
    return !!content && !content.protocolMessage && !content.secretEncryptedMessage;
};
/** disappearing-message timer of a message, from its content's contextInfo */
const getEphemeralExpiration = (message) => {
    const content = normalizeMessageContent(message);
    const type = content ? getContentType(content) : undefined;
    const inner = type ? content[type] : undefined;
    return typeof inner === 'object' && inner ? inner.contextInfo?.expiration || undefined : undefined;
};
const recentSecretsByAccount = new WeakMap();
/**
 * The in-memory secrets of an account (keyed by its `creds` object), shared by its sockets like the retry cache: a
 * reconnect keeps them, so an edit or a Meta AI reply that lands right after one still finds its parent
 */
export const recentMessageSecretsOf = (creds) => {
    let recent = recentSecretsByAccount.get(creds);
    if (!recent) {
        recent = new LRUCache({ max: RECENT_SECRETS });
        recentSecretsByAccount.set(creds, recent);
    }
    return recent;
};
/**
 * Keeps message secrets so add-ons decrypt without the app's `getMessage` (upstream Baileys #2978/#3030, reworked):
 *
 * - every message with a 32-byte secret, sent or received (not channels), is kept in memory (the most recent ones);
 * - polls and events are also written to the key store (`message-secret`), with a per-chat list of them
 *   (`message-secret-index`), updated under a per-chat lock, so a cleared or deleted chat can drop them — `SignalKeyStore`
 *   cannot list; so are the other messages of a group the long-lived chat check confirms (`setLongLivedChatCheck`: the
 *   socket names community announcement groups, whose reactions are sealed with the post's secret);
 * - a chat keeps at most 1000 of them in the key store (`MAX_STORED_PER_CHAT`): past that the oldest by send time are
 *   deleted in the same write (an older one's add-ons then need `getMessage`);
 * - a stored secret is never replaced by different bytes;
 * - like WA Web, which keeps the secret on the message and loses it with the message, a secret goes when its message is
 *   revoked by its author or deleted for me, when its chat is cleared or deleted (up to the action's range), and when
 *   the message expires (disappearing messages, statuses after 24 h): on the next lookup, and whenever its chat's list
 *   is read.
 *
 * Key store writes are batched on the next tick, outside any transaction; failures are logged, never thrown.
 */
export class MessageSecretStore {
    constructor(options) {
        /** records waiting for the next flush, by record id, with the chat (as stored) they belong to */
        this.pending = new Map();
        /** records kept for their chat's sake, waiting for its long-lived chat check: they go to `pending` if it confirms */
        this.held = new Map();
        /** the running long-lived chat checks, one per chat (as stored), each settled within the timeout */
        this.chatChecks = new Map();
        /**
         * the records the running flush took and has not written yet: a delete takes them out, and the flush writes only
         * those still here (a flush writes one chat after another; a revoke of a later chat's record would come back)
         */
        this.inFlight = new Map();
        this.flushScheduled = false;
        /** flushes run one after another */
        this.flushing = Promise.resolve();
        /** a chat's records and list are read and written under its lock (a leaf lock: nothing is taken inside) */
        this.chatLocks = makeKeyedMutex();
        /** bumped on every delete: a key store read that raced one is not cached */
        this.deletes = 0;
        this.keys = options.keys;
        this.getMe = options.getMe;
        this.lidMapping = options.lidMapping;
        this.logger = options.logger;
        this.persist = options.persist !== false;
        this.recent = options.recent || new LRUCache({ max: RECENT_SECRETS });
    }
    /**
     * Which chats keep every message's secret in the key store, not only polls' and events': the socket names community
     * announcement groups, whose reactions are sealed with the post's secret long after the memory forgot it. Asked about
     * a group when one of its messages with a secret is kept, one check per group at a time (the records that come in
     * meanwhile share it), with `history` for history-synced records; outside any lock and the write queue, so a slow
     * check holds no other write. A chat it does not confirm within 2 s (false, undefined, a throw, no answer) keeps those
     * records' secrets in memory as before. `undefined` removes it
     */
    setLongLivedChatCheck(check) {
        this.longLivedChatCheck = check;
    }
    /**
     * Keep the secret of one message, if it has one. With `longLivedOnly` (history sync), only a poll's or an event's,
     * or one of a chat the long-lived chat check confirms: old messages are past their edit window, and would push the
     * recent ones out of memory. Never throws
     */
    remember(msg, { longLivedOnly = false } = {}) {
        try {
            const { key } = msg;
            if (!key?.id || !key.remoteJid || isJidNewsletter(key.remoteJid)) {
                return;
            }
            const longLived = isLongLivedAddonTarget(msg.message);
            // a group's other messages go to the key store too when the chat check confirms the chat at the flush
            const ifLongLivedChat = !longLived &&
                this.persist &&
                !!this.longLivedChatCheck &&
                isJidGroup(key.remoteJid) &&
                isChatLongLivedCandidate(msg.message);
            if (longLivedOnly && !longLived && !ifLongLivedChat) {
                return;
            }
            const secret = getMessageSecret(msg.message);
            const parts = secret && this.recordParts(key);
            if (!secret || !parts) {
                return;
            }
            const id = getMessageSecretRecordId(parts.chat, parts.sender, key.id);
            const timestampS = toNumber(msg.messageTimestamp) || undefined;
            const ephemeralS = msg.ephemeralDuration || getEphemeralExpiration(msg.message);
            const expiresAtS = !timestampS
                ? undefined
                : isJidStatusBroadcast(key.remoteJid)
                    ? timestampS + STATUS_LIFETIME_S
                    : ephemeralS
                        ? timestampS + ephemeralS
                        : undefined;
            const record = {
                secret,
                ...(timestampS && { timestampS }),
                ...(expiresAtS && { expiresAtS })
            };
            const known = this.recent.get(id) || this.queued(id);
            if (known) {
                if (!Buffer.from(known.secret).equals(secret)) {
                    this.logger?.warn({ key }, 'message secret differs from the one kept for this message, keeping the first');
                    return;
                }
                if (known.timestampS || !timestampS) {
                    return;
                }
            }
            // an old message of a chat to check goes only to the key store, if at all
            if (!longLivedOnly || longLived) {
                this.recent.set(id, record);
            }
            if (this.persist && longLived) {
                this.pending.set(id, { chat: parts.chat, record });
                this.scheduleFlush();
            }
            else if (ifLongLivedChat) {
                this.holdForChatCheck(id, { chat: parts.chat, record }, longLivedOnly);
            }
        }
        catch (err) {
            this.logger?.warn({ err, key: msg?.key }, 'failed to keep message secret');
        }
    }
    /** Keep the secrets of received or synced messages (see `remember`). Never throws */
    rememberMessages(messages, options) {
        for (const msg of messages) {
            this.remember(msg, options);
        }
    }
    /**
     * The secret of the message with this key (from our perspective: `fromMe` = we sent it), from memory or the key
     * store, under the key's chat/sender or their LID/PN alternate. Never throws
     */
    async get(key) {
        try {
            const ids = await this.candidateIds(key);
            if (!ids.length) {
                return undefined;
            }
            let found;
            for (const id of ids) {
                const record = this.recent.get(id) || this.queued(id);
                if (record) {
                    found = { id, record };
                    break;
                }
            }
            if (!found && this.persist) {
                const deletes = this.deletes;
                const stored = await this.keys.get('message-secret', ids);
                for (const id of ids) {
                    const record = stored[id];
                    if (record?.secret) {
                        found = { id, record };
                        if (deletes === this.deletes) {
                            this.recent.set(id, record);
                        }
                        break;
                    }
                }
            }
            if (!found) {
                return undefined;
            }
            if (found.record.expiresAtS && found.record.expiresAtS <= unixTimestampSeconds()) {
                // only this record: another sender's message with the same id has its own expiry
                const expiredId = found.id;
                void this.dropFromChat(key.remoteJid, id => id === expiredId);
                return undefined;
            }
            const messageSecret = toMessageSecretBytes(found.record.secret);
            return messageSecret?.length === 32 ? { messageSecret, timestampS: found.record.timestampS } : undefined;
        }
        catch (err) {
            this.logger?.warn({ err, key }, 'failed to read message secret');
            return undefined;
        }
    }
    /**
     * The keys (from our perspective) of the messages with this id whose secret is kept in this chat, under any sender,
     * from memory and the chat's list in the key store; expired ones are left out. An edit names its parent by a key its
     * sender writes: the parent's author is the one in the record. Never throws
     */
    async findKeys(chatJid, msgId) {
        try {
            if (!chatJid || !msgId || isJidNewsletter(chatJid)) {
                return [];
            }
            const suffix = `_${escapeIdPart(msgId)}`;
            const now = unixTimestampSeconds();
            const live = (expiresAtS) => !expiresAtS || expiresAtS > now;
            const found = new Set();
            for (const chat of await this.chatForms(chatJid)) {
                const prefix = `${chatIndexId(chat)}_`;
                const matches = (id) => id.startsWith(prefix) && id.endsWith(suffix);
                for (const [id, record] of this.recent.entries()) {
                    if (matches(id) && live(record.expiresAtS)) {
                        found.add(id);
                    }
                }
                for (const [id, { record }] of [...this.pending, ...this.inFlight, ...this.held]) {
                    if (matches(id) && live(record.expiresAtS)) {
                        found.add(id);
                    }
                }
                if (this.persist) {
                    const indexId = chatIndexId(chat);
                    const { [indexId]: index } = await this.keys.get('message-secret-index', [indexId]);
                    let hasExpired = false;
                    for (const [id, { x }] of Object.entries(index || {})) {
                        if (!live(x)) {
                            hasExpired = true;
                        }
                        else if (matches(id)) {
                            found.add(id);
                        }
                    }
                    if (hasExpired) {
                        this.deletes++;
                        void this.detached(() => this.dropStored(chat, () => false)).catch(err => this.logger?.warn({ err, chat }, 'failed to delete expired message secrets'));
                    }
                }
            }
            return [...found].map(keyOfRecordId).filter((key) => !!key);
        }
        catch (err) {
            this.logger?.warn({ err, chat: chatJid, id: msgId }, 'failed to look up message secrets by id');
            return [];
        }
    }
    /**
     * Write the queued records now (they are written on the next tick anyway), and those waiting for their chat's
     * long-lived chat check once it has answered or timed out. Never throws
     */
    async flush() {
        await Promise.all(this.chatChecks.values());
        return this.flushQueued();
    }
    /**
     * Drop the secret of a message (any sender, both forms of a 1:1 chat): WA Web drops it with the message when it is
     * deleted for me. For a received or sent REVOKE use `applyRevoke`, which drops only the author's. Never throws
     */
    forget(chatJid, msgId) {
        return this.dropFromChat(chatJid, id => id.endsWith(`_${escapeIdPart(msgId)}`));
    }
    /**
     * Drop the secret of the message a REVOKE names, as WA Web drops it with the message (WAWebDBProcessRevokeMsgs keeps
     * no secret on the tombstone): only the record of the author the revoke's key names from our side, and only when the
     * revoke comes from that author (WAWebDBProcessRevokeMsgs:553-573: the revoked key's chat, participant and fromMe
     * equal the revoke's own; LID and PN forms alike). An admin revoke of another member's message, which this side does
     * not authorise, leaves it. Not a REVOKE: nothing. Never throws
     */
    async applyRevoke({ key, message }) {
        try {
            const protocolMsg = normalizeMessageContent(message)?.protocolMessage;
            const target = protocolMsg?.key;
            const chat = key?.remoteJid;
            if (protocolMsg?.type !== proto.Message.ProtocolMessage.Type.REVOKE || !target?.id || !chat) {
                return;
            }
            const isMultiParty = isJidGroup(chat) || isJidBroadcast(chat);
            let author;
            if (key.fromMe) {
                // ours, from this or another of our devices; `fromMe: false` is our admin revoke of another member's message
                if (!target.fromMe) {
                    return;
                }
                author = { remoteJid: chat, fromMe: true, id: target.id };
            }
            else {
                // the revoker wrote the key for itself: `fromMe` is its own message; otherwise it must name itself
                const revoker = isMultiParty ? key.participant : chat;
                if (!revoker) {
                    return;
                }
                if (!target.fromMe) {
                    const named = isMultiParty ? target.participant : undefined;
                    const [namedForms, revokerForms] = await Promise.all([this.forms(named), this.forms(revoker)]);
                    if (!namedForms.some(form => revokerForms.includes(form))) {
                        return;
                    }
                }
                author = { remoteJid: chat, ...(isMultiParty && { participant: revoker }), fromMe: false, id: target.id };
            }
            const ids = new Set(await this.candidateIds(author));
            if (ids.size) {
                await this.dropFromChat(chat, id => ids.has(id));
            }
        }
        catch (err) {
            this.logger?.warn({ err, key }, 'failed to drop the secret of a revoked message');
        }
    }
    /**
     * Drop the secrets of a chat, as WA Web does when the chat is cleared or deleted: with `untilS`, only those of
     * messages sent at or before it (the action's message range); records without a send time go too. Never throws
     */
    forgetChat(chatJid, untilS) {
        return this.dropFromChat(chatJid, (_, t) => !untilS || !t || t <= untilS);
    }
    /**
     * The app-state actions that delete messages: delete for me, clear chat, delete chat (a REMOVE is a no-op, WA Web
     * R19). Others are ignored. Never throws
     */
    applySyncAction({ syncAction, index, operation }) {
        if (operation === proto.SyncdMutation.SyncdOperation.REMOVE) {
            return Promise.resolve();
        }
        const action = syncAction?.value;
        const [type, jid, msgId] = index || [];
        if (!jid) {
            return Promise.resolve();
        }
        if (action?.deleteMessageForMeAction || type === 'deleteMessageForMe') {
            return msgId ? this.forget(jid, msgId) : Promise.resolve();
        }
        if (action?.clearChatAction || type === 'clearChat' || action?.deleteChatAction || type === 'deleteChat') {
            const range = action?.clearChatAction?.messageRange ?? action?.deleteChatAction?.messageRange;
            const bound = toNumber((range?.lastMessageTimestamp || range?.lastSystemMessageTimestamp || 0));
            return this.forgetChat(jid, bound || undefined);
        }
        return Promise.resolve();
    }
    /** the chat (as stored) and sender of a key's record; undefined when the key cannot name them */
    recordParts(key) {
        const chat = toPlainJid(key.remoteJid);
        if (!chat) {
            return undefined;
        }
        if (key.fromMe) {
            return { chat, sender: ME };
        }
        const isMultiParty = isJidGroup(key.remoteJid) || isJidBroadcast(key.remoteJid);
        const sender = toPlainJid(isMultiParty ? key.participant : key.remoteJid);
        return sender ? { chat, sender } : undefined;
    }
    /**
     * a JID and its LID/PN alternate, without device; ours from creds, others from what the mapping store knows locally:
     * the store's lookups run on every revoke, app-state delete and add-on, and must not query the server (USync)
     */
    async forms(jid) {
        const plain = toPlainJid(jid);
        if (!plain) {
            return [];
        }
        let alt;
        const me = this.getMe();
        const mePn = toPlainJid(me?.id);
        const meLid = toPlainJid(me?.lid);
        if (plain === mePn) {
            alt = meLid;
        }
        else if (plain === meLid) {
            alt = mePn;
        }
        else {
            try {
                if (isLidUser(plain)) {
                    alt = await this.lidMapping?.getPNForLID(plain);
                }
                else if (isPnUser(plain)) {
                    alt = this.lidMapping?.getKnownLIDsForPNs
                        ? (await this.lidMapping.getKnownLIDsForPNs([plain]))[0]?.lid
                        : await this.lidMapping?.getLIDForPN(plain);
                }
            }
            catch (err) {
                this.logger?.debug({ err, jid }, 'LID/PN lookup for a message secret failed');
            }
        }
        const altPlain = toPlainJid(alt);
        return altPlain && altPlain !== plain ? [plain, altPlain] : [plain];
    }
    /** the forms a chat may be stored under: a 1:1 chat as PN or LID, a group or broadcast as is */
    async chatForms(chatJid) {
        return isJidGroup(chatJid) || isJidBroadcast(chatJid) ? [toPlainJid(chatJid)].filter(Boolean) : this.forms(chatJid);
    }
    /** the record ids a key may be stored under, the key as given first */
    async candidateIds(key) {
        if (!key.id || !key.remoteJid || isJidNewsletter(key.remoteJid)) {
            return [];
        }
        const ids = [];
        if (isJidGroup(key.remoteJid) || isJidBroadcast(key.remoteJid)) {
            const chat = toPlainJid(key.remoteJid);
            const senders = key.fromMe ? [ME] : await this.forms(key.participant);
            for (const sender of senders) {
                ids.push(getMessageSecretRecordId(chat, sender, key.id));
            }
        }
        else {
            // a 1:1 chat: the other side is chat and sender, so its forms move together
            for (const chat of await this.forms(key.remoteJid)) {
                ids.push(getMessageSecretRecordId(chat, key.fromMe ? ME : chat, key.id));
            }
        }
        return ids;
    }
    scheduleFlush() {
        if (this.flushScheduled) {
            return;
        }
        this.flushScheduled = true;
        setImmediate(() => {
            this.flushScheduled = false;
            void this.flushQueued();
        });
    }
    /** the queued records, written one flush after another (the checks are not waited for: they queue when confirmed) */
    flushQueued() {
        this.flushing = this.flushing.then(() => this.detached(() => this.flushPending()));
        return this.flushing;
    }
    /**
     * keep a record for its chat's sake if the long-lived chat check confirms the chat: one check per chat at a time, run
     * outside the write queue (a slow one holds no other write); the records that come in meanwhile share its answer
     */
    holdForChatCheck(id, entry, history) {
        this.held.set(id, entry);
        const { chat } = entry;
        if (this.chatChecks.has(chat)) {
            return;
        }
        const settled = this.confirmChat(chat, history).then(confirmed => {
            this.chatChecks.delete(chat);
            for (const [heldId, held] of this.held) {
                if (held.chat === chat) {
                    this.held.delete(heldId);
                    if (confirmed) {
                        this.pending.set(heldId, held);
                    }
                }
            }
            if (confirmed) {
                this.scheduleFlush();
            }
        });
        this.chatChecks.set(chat, settled);
    }
    /** whether the long-lived chat check confirms a chat within LONG_LIVED_CHAT_CHECK_TIMEOUT_MS. Never throws */
    async confirmChat(chat, history) {
        const check = this.longLivedChatCheck;
        let timer;
        try {
            const answer = await Promise.race([
                Promise.resolve().then(() => check?.(chat, { history })),
                new Promise(resolve => {
                    timer = setTimeout(() => resolve('timeout'), LONG_LIVED_CHAT_CHECK_TIMEOUT_MS);
                })
            ]);
            if (answer === 'timeout') {
                this.logger?.debug({ chat }, 'long-lived chat check did not answer in time, keeping its message secrets in memory');
            }
            return answer === true;
        }
        catch (err) {
            this.logger?.debug({ err, chat }, 'long-lived chat check failed, keeping its message secrets in memory');
            return false;
        }
        finally {
            clearTimeout(timer);
        }
    }
    /**
     * Key store work runs outside the caller's transaction: a write queued inside one (relayMessage runs in the
     * meId transaction) would land in a context that has already committed and be lost
     */
    detached(work) {
        return this.keys.exitTransaction ? this.keys.exitTransaction(work) : work();
    }
    /** a record waiting for a flush (or for its chat's check) or taken by the running one */
    queued(id) {
        return this.pending.get(id)?.record || this.inFlight.get(id)?.record || this.held.get(id)?.record;
    }
    async flushPending() {
        if (!this.pending.size) {
            return;
        }
        this.inFlight = this.pending;
        this.pending = new Map();
        try {
            for (const chat of new Set([...this.inFlight.values()].map(({ chat }) => chat))) {
                try {
                    await this.chatLocks.mutex(chat, () => this.writeChat(chat));
                }
                catch (err) {
                    this.logger?.warn({ err, chat }, 'failed to store message secrets');
                }
            }
        }
        finally {
            this.inFlight = new Map();
        }
    }
    /** one chat's new records (those of the running flush a delete has not taken out) and its list, under its lock */
    async writeChat(chat) {
        const records = new Map();
        for (const [id, entry] of this.inFlight) {
            if (entry.chat === chat) {
                records.set(id, entry.record);
            }
        }
        if (!records.size) {
            return;
        }
        const ids = [...records.keys()];
        const indexId = chatIndexId(chat);
        const [stored, { [indexId]: storedIndex }] = await Promise.all([
            this.keys.get('message-secret', ids),
            this.keys.get('message-secret-index', [indexId])
        ]);
        const now = unixTimestampSeconds();
        const index = { ...storedIndex };
        const writes = {};
        let indexChanged = false;
        for (const [id, record] of records) {
            const existing = stored[id];
            const existingSecret = existing && toMessageSecretBytes(existing.secret);
            if (existingSecret) {
                if (!existingSecret.equals(Buffer.from(record.secret))) {
                    // WA Web keeps the secret on the message it first stored; a second copy never replaces it
                    this.logger?.warn({ id }, 'stored message secret differs, keeping the stored one');
                    this.recent.set(id, existing);
                    continue;
                }
                if (existing.timestampS || !record.timestampS) {
                    continue;
                }
            }
            writes[id] = record;
            index[id] = {
                ...(record.timestampS && { t: record.timestampS }),
                ...(record.expiresAtS && { x: record.expiresAtS })
            };
            indexChanged = true;
        }
        // expired messages are gone in WA Web: their records go whenever the chat's list is read
        for (const [id, { x }] of Object.entries(index)) {
            if (x && x <= now) {
                writes[id] = null;
                delete index[id];
                this.recent.delete(id);
                indexChanged = true;
            }
        }
        if (!indexChanged) {
            return;
        }
        // the list (rewritten whole on every new record) and the rows stay bounded: the oldest by send time go, in this
        // write; a record without a send time counts as the oldest
        const indexed = Object.keys(index);
        if (indexed.length > MAX_STORED_PER_CHAT) {
            indexed.sort((a, b) => (index[a].t || 0) - (index[b].t || 0));
            for (const id of indexed.slice(0, indexed.length - MAX_STORED_PER_CHAT)) {
                writes[id] = null;
                delete index[id];
            }
        }
        const data = {
            'message-secret': writes,
            'message-secret-index': { [indexId]: Object.keys(index).length ? index : null }
        };
        await this.keys.set(data);
    }
    /** drop the records of a chat (both forms of a 1:1 chat) that `match`, from memory and the key store */
    dropFromChat(chatJid, match) {
        return this.detached(async () => {
            try {
                this.deletes++;
                for (const chat of await this.chatForms(chatJid)) {
                    const prefix = `${chatIndexId(chat)}_`;
                    for (const [id, record] of this.recent.entries()) {
                        if (id.startsWith(prefix) && match(id, record.timestampS)) {
                            this.recent.delete(id);
                        }
                    }
                    for (const queue of [this.pending, this.inFlight, this.held]) {
                        for (const [id, { record }] of queue) {
                            if (id.startsWith(prefix) && match(id, record.timestampS)) {
                                queue.delete(id);
                            }
                        }
                    }
                    if (this.persist) {
                        await this.dropStored(chat, match);
                    }
                }
            }
            catch (err) {
                this.logger?.warn({ err, chat: chatJid }, 'failed to delete message secrets');
            }
        });
    }
    /**
     * Under the chat's lock, drop the key store records of one chat (as stored) that `match` and the expired ones, rows
     * and list in one write
     */
    dropStored(chat, match) {
        return this.chatLocks.mutex(chat, async () => {
            const indexId = chatIndexId(chat);
            const { [indexId]: index } = await this.keys.get('message-secret-index', [indexId]);
            if (!index) {
                return;
            }
            const now = unixTimestampSeconds();
            const remaining = { ...index };
            const writes = {};
            for (const [id, { t, x }] of Object.entries(index)) {
                const expired = !!x && x <= now;
                if (expired || match(id, t)) {
                    writes[id] = null;
                    delete remaining[id];
                    if (expired) {
                        this.recent.delete(id);
                    }
                }
            }
            if (!Object.keys(writes).length) {
                return;
            }
            await this.keys.set({
                'message-secret': writes,
                'message-secret-index': { [indexId]: Object.keys(remaining).length ? remaining : null }
            });
            this.logger?.debug({ chat, count: Object.keys(writes).length }, 'deleted message secrets');
        });
    }
}
//# sourceMappingURL=message-secret-store.js.map