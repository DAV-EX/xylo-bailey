import { Boom } from '@hapi/boom';
import { importLegacySessionRecordV1 } from 'baileys-core';
import { addressToString, createAddress, createSenderKeyDistribution, decrypt, encrypt, groupDecrypt, groupEncrypt, isSignalError, parseAddress, processPreKeyBundle, processSenderKeyDistribution, senderKeyId } from 'libsignal';
import { entryRegistrationId, hasOpenLegacySession, hasOpenSession, isLegacySessionRecord, legacySkippedKeyLimit, pickOpenLegacySession, toTypedRecord } from 'libsignal/session-format';
import { LRUCache } from 'lru-cache';
import { proto } from '../../WAProto/index.js';
import { Curve, generateSignalPubKey } from '../Utils/crypto.js';
import { isHostedLidUser, isHostedPnUser, isLidUser, isPnUser, jidDecode, jidEncode, WAJIDDomains } from '../WABinary/index.js';
import { LIDMappingStore } from './lid-mapping.js';
/**
 * Every session and sender-key row is written in libsignal 7's native format (the wacore record bytes). 6.x JSON rows
 * are still read, and each is rewritten native by the first operation that stores it (user decision 2026-12-11: one
 * backend, no 6.x writes)
 */
const SIGNAL_FORMATS = { sessionFormat: 'native', senderKeyFormat: 'native' };
/** WA Web WASignalCipher decryptMsgFromSession: the receiving chains a session keeps (`recvChains.slice(-4)` + new) */
const MAX_RECEIVING_CHAINS = 5;
/** WA Web WASignalCipher MAX_UNUSED_KEYS: the skipped message keys a receiving chain keeps, the oldest dropped first */
const MAX_UNUSED_KEYS = 2000;
/** libsignal 6 chain_type.js ChainType.RECEIVING; a 6.x chain without a type is read as one */
const RECEIVING_CHAIN = 2;
/**
 * The receiving chains of a 6.x session cut to WA Web's limits: the chain of the peer's current ratchet key and the
 * newest others up to 5 (libsignal 6 adds chains to `_chains` in order), each with its 2000 newest skipped keys. `chains`
 * itself is never changed (rows come from a cache that does not clone): the same object back when nothing is cut
 */
const pruneLegacyChains = (chains, lastRemote) => {
    const receiving = Object.keys(chains).filter(id => (chains[id]?.chainType ?? RECEIVING_CHAIN) === RECEIVING_CHAIN);
    const kept = new Set(lastRemote && receiving.includes(lastRemote) ? [lastRemote] : []);
    for (const id of [...receiving].reverse()) {
        if (kept.size >= MAX_RECEIVING_CHAINS)
            break;
        kept.add(id);
    }
    let cut;
    for (const id of receiving) {
        if (!kept.has(id)) {
            cut ?? (cut = { ...chains });
            delete cut[id];
            continue;
        }
        const chain = chains[id];
        const counters = Object.keys(chain.messageKeys ?? {});
        if (counters.length <= MAX_UNUSED_KEYS)
            continue;
        const newest = counters.sort((a, b) => Number(a) - Number(b)).slice(-MAX_UNUSED_KEYS);
        cut ?? (cut = { ...chains });
        cut[id] = {
            ...chain,
            messageKeys: Object.fromEntries(newest.map(counter => [counter, chain.messageKeys[counter]]))
        };
    }
    return cut ?? chains;
};
/**
 * A 6.x session row as libsignal 7 is handed it while it is still 6.x JSON: a copy whose sessions keep 5 receiving
 * chains and 2000 skipped keys per chain. libsignal 6 kept every key it skipped; a chain over 4000 makes libsignal 7
 * refuse the whole row (LEGACY_SESSION_IMPORT_LIMIT), a fresh pkmsg included, and one of 2001 to 4000 would keep more
 * than WA Web's 2000. The row is rewritten native, cut, by the first operation that stores it. Anything malformed is
 * left for libsignal to judge (an unreadable row is treated as absent and logged)
 */
const pruneLegacyRow = (row) => {
    try {
        let sessions;
        for (const [baseKey, entry] of Object.entries(row._sessions ?? {})) {
            const { _chains: chains, currentRatchet } = (entry ?? {});
            if (!chains || typeof chains !== 'object')
                continue;
            const cut = pruneLegacyChains(chains, currentRatchet?.lastRemoteEphemeralKey);
            if (cut !== chains) {
                sessions ?? (sessions = { ...row._sessions });
                sessions[baseKey] = { ...entry, _chains: cut };
            }
        }
        return sessions ? { ...row, _sessions: sessions } : row;
    }
    catch {
        return row;
    }
};
/**
 * a value libsignal 7 reads as non-empty bytes: a Buffer envelope, an array, base64 text, or bytes a store revived (a
 * Buffer, a Uint8Array)
 */
const hasBytes = (value) => {
    if (typeof value === 'string' || Array.isArray(value) || value instanceof Uint8Array)
        return value.length > 0;
    const data = value?.data;
    return value?.type === 'Buffer' && hasBytes(data);
};
/** the message keys of `states` without a seed dropped, or undefined when every key has one */
const dropSeedlessKeys = (states) => {
    let changed = false;
    const kept = states.map(state => {
        const keys = state?.senderMessageKeys;
        if (!Array.isArray(keys) || keys.every(key => hasBytes(key?.seed)))
            return state;
        changed = true;
        return { ...state, senderMessageKeys: keys.filter(key => hasBytes(key?.seed)) };
    });
    return changed ? kept : undefined;
};
/**
 * The JSON text of 6.x sender-key states, as libsignal 7 reads it. Bytes a store revived go back to Buffer envelopes: a
 * Buffer by its toJSON, a plain Uint8Array here (JSON.stringify alone writes it as `{"0":..}`, which libsignal 7 cannot
 * read). Not BufferJSON.replacer: it re-encodes the base64 text of an envelope no store revived as UTF-8
 */
const legacyStatesText = (states) => Buffer.from(JSON.stringify(states, (_, value) => value instanceof Uint8Array ? { type: 'Buffer', data: Buffer.from(value).toString('base64') } : value));
/**
 * A stored sender key as libsignal 7 reads it (upstream Baileys normalizeStoredSenderKey). A 6.x row is the JSON text of
 * its states; releases around 6.17.16 stored the bare array of states, which a store hands back as a JS value. A message
 * key without a seed (written as `{}` by those releases) can decrypt nothing, and libsignal 7 refuses the whole row over
 * it, so it is dropped. Native rows (protobuf, never starting with `[`) pass as they are
 */
const normalizeSenderKey = (stored) => {
    if (Array.isArray(stored)) {
        if (stored.every(byte => typeof byte === 'number'))
            return Uint8Array.from(stored);
        return legacyStatesText(dropSeedlessKeys(stored) ?? stored);
    }
    const bytes = stored;
    if (bytes[0] !== 0x5b)
        return bytes;
    try {
        const states = JSON.parse(Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf-8'));
        const kept = Array.isArray(states) ? dropSeedlessKeys(states) : undefined;
        return kept ? legacyStatesText(kept) : bytes;
    }
    catch {
        return bytes;
    }
};
/** the identity key a pkmsg carries (PreKeySignalMessage.identityKey), read without decrypting it */
const pkmsgIdentity = (ciphertext) => {
    if (ciphertext.length < 2 || (ciphertext[0] & 0xf) !== 3)
        return undefined;
    try {
        const { identityKey } = proto.PreKeySignalMessage.decode(ciphertext.subarray(1));
        return identityKey?.length ? generateSignalPubKey(identityKey) : undefined;
    }
    catch {
        return undefined;
    }
};
const sameKey = (a, b) => {
    const left = generateSignalPubKey(a);
    const right = generateSignalPubKey(b);
    return left.length === right.length && left.every((byte, i) => byte === right[i]);
};
/**
 * The libsignal operation names a row its pinned locks do not hold (lead design, like auth-utils
 * guardSessionStateWrite): throws under tests; elsewhere warns and goes on
 */
const assertPinned = (records, pinned, logger) => {
    const outside = records.filter(({ id }) => !pinned.has(id)).map(({ type, id }) => `${type}:${id}`);
    if (!outside.length) {
        return;
    }
    const message = 'signal operation on a row outside its pinned locks';
    if (process.env.NODE_ENV === 'test') {
        throw new Error(`${message}: ${outside.join(', ')}`);
    }
    logger.warn({ outside, trace: new Error().stack }, message);
};
/** withSessions: the addresses resolved before the locks were taken have moved since, the operation starts again */
const ADDRESS_MOVED = Symbol('address moved');
/**
 * A stored sender key the core cannot read: neither its protobuf nor 6.x JSON it can migrate (wacore storage_adapter
 * load_sender_key / migrate_sender_key InvalidState), which libsignal 7 reports as INVALID_MESSAGE
 */
const isUnreadableSenderKey = (error) => isSignalError(error, 'INVALID_MESSAGE') && /^invalid state in (load|migrate)_sender_key\b/.test(error.message);
/** group (`123-456@g.us`, `120363...@g.us`) and broadcast (`status@broadcast`, `123@broadcast`) JIDs */
const SENDER_KEY_GROUP_ID = /^(?:\d+(?:-\d+)?@g\.us|(?:status|\d+)@broadcast)$/;
export function makeLibSignalRepository(auth, logger, pnToLIDFunc) {
    const { creds } = auth;
    const parsedKeys = auth.keys;
    const lidMapping = new LIDMappingStore(parsedKeys, logger, pnToLIDFunc);
    /** migrateSession: the PN devices it looked at for a LID user (`<pn user>.<device>><lid user>`), not read again */
    const migratedSessionCache = new LRUCache({
        ttl: 3 * 24 * 60 * 60 * 1000, // 7 days
        ttlAutopurge: true,
        updateAgeOnGet: true
    });
    /**
     * libsignal's options: native rows, and its logger. libsignal 7 warns only when a stored session cannot be read and
     * is treated as absent (a later pkmsg replaces it): that loses the session, so it is logged as an error, with the
     * address and the reason
     */
    const signalOptions = (context) => ({
        ...SIGNAL_FORMATS,
        logger: {
            warn: (obj, msg) => logger.error({ ...context, ...obj }, msg),
            info: (obj, msg) => logger.info({ ...context, ...obj }, msg)
        }
    });
    /** `local`: the mappings from the cache and the store only, never a USync (under a session lock) */
    const resolveSessionAddress = async (jid, local = false) => {
        const addr = signalAddressId(jid);
        const wire = await resolveLIDSignalAddress(addr, lidMapping, local);
        const pn = wire !== addr ? addr : await resolvePNForLIDAddress(wire, lid => lidMapping.getPNForLID(lid));
        return pn && pn !== wire ? { addr, wire, pn } : { addr, wire };
    };
    /**
     * Runs one session read-modify-write of `jids` (lead design; upstream Baileys #2572 H0, #2573 H1): their addresses
     * are resolved first, then `work` runs under the `sess:` locks of every row they reach (PN and LID alike, so a
     * PN-addressed and a LID-addressed operation on one device take a common lock), on the addresses pinned by that
     * resolution, in a transaction of its own that commits before the locks go, also when called inside another
     * transaction (relayMessage's transaction(meId)). No network I/O may run in `work`
     */
    const withSessions = async (jids, work, retried = false) => {
        const addrs = await Promise.all(jids.map(jid => resolveSessionAddress(jid)));
        const names = addrs.flatMap(({ addr, wire, pn }) => (pn ? [addr, wire, pn] : [addr, wire]));
        const run = async () => {
            // a PN with no LID yet (or a LID with no PN) may have learned it while this waited for the locks: an envelope
            // naming the LID stores the mapping and its migrateSession moves the PN row to the LID address under its
            // locks. The pinned address then reaches no session any more (a send would leave the device out) and the
            // locks held are not the new row's. Resolved again from the store (no USync under a lock): moved, it is
            // retried once from the start, with the new address and its locks
            if (!retried) {
                for (const [i, address] of addrs.entries()) {
                    if (address.pn || address.wire !== address.addr)
                        continue;
                    const now = await resolveSessionAddress(jids[i], true);
                    if (now.wire !== address.wire || now.pn !== address.pn) {
                        return ADDRESS_MOVED;
                    }
                }
            }
            return work(addrs);
        };
        const result = typeof parsedKeys.sessionTransaction === 'function'
            ? await parsedKeys.sessionTransaction(names, run)
            : // a key store without session locks (a custom one): its transaction, under the first address
                await parsedKeys.transaction(run, [...new Set(names)].sort()[0]);
        if (result === ADDRESS_MOVED) {
            logger.debug({ jids }, 'session address moved to its LID before its lock was taken, resolving it again');
            return withSessions(jids, work, true);
        }
        return result;
    };
    /**
     * The session row of a pinned address in `scope` (the default one without). A session still stored under the PN
     * address of a LID one moves to the LID address on first access (lazy PN→LID migration, store-agnostic: a
     * receive-only contact is never covered by migrateSession). Runs under the address's session locks
     */
    const loadSessionRow = async ({ wire, pn }, scope) => {
        const key = scopedSessionKey(wire, scope);
        const { [key]: row } = await parsedKeys.get('session', [key]);
        if (row || !pn) {
            return (row || null);
        }
        const pnKey = scopedSessionKey(pn, scope);
        const { [pnKey]: pnRow } = await parsedKeys.get('session', [pnKey]);
        if (!pnRow) {
            return null;
        }
        await parsedKeys.set({ session: { [key]: pnRow, [pnKey]: null } });
        logger.debug({ from: pnKey, to: key }, 'migrated 1:1 session PN→LID on read');
        return pnRow;
    };
    /**
     * Whether a stored row holds a session libsignal 7 sends with: what validateSession(s), the gate of a send's
     * assertSessions, report. A native row is read as it is. libsignal 7 imports a 6.x row on each read and treats one it
     * cannot import as absent (encrypt throws NO_SESSION), which the row's JSON does not show: the import is dry-run on
     * the copy loadSession hands libsignal (pruned), so such a row counts as no session and the send fetches the device's
     * bundle, which builds a session over it. A 6.x row is checked about once: the encrypt or the bundle that follows the
     * check rewrites it native
     */
    const canSendWith = (row) => {
        if (!isLegacySessionRecord(row)) {
            return hasOpenSession(row);
        }
        if (!hasOpenLegacySession(row)) {
            return false;
        }
        try {
            const pruned = pruneLegacyRow(row);
            const imported = importLegacySessionRecordV1(toTypedRecord(pruned), { identityKey: generateSignalPubKey(creds.signedIdentityKey.public), registrationId: creds.registrationId }, legacySkippedKeyLimit(pruned));
            return hasOpenSession(imported);
        }
        catch {
            return false;
        }
    };
    /**
     * libsignal 7's store for one 1:1 operation on a pinned address. It reads what the operation needs, and `commit`
     * writes what it changed in one set, inside the address's session transaction, committed before its locks go
     */
    const sessionStore = (op) => {
        const { address, scope } = op;
        const pinned = new Set([address.addr, address.wire, ...(address.pn ? [address.pn] : [])]);
        const identities = new Map();
        /** the identity stored for the address before the operation (TOFU: per device, as whatsmeow and WA Web) */
        const loadIdentity = (id) => {
            let identity = identities.get(id);
            if (!identity) {
                identity = Promise.resolve(parsedKeys.get('identity-key', [id])).then(found => found[id] || undefined);
                identities.set(id, identity);
            }
            return identity;
        };
        return {
            getLocalIdentity: () => ({
                identityKeyPair: {
                    public: generateSignalPubKey(creds.signedIdentityKey.public),
                    private: creds.signedIdentityKey.private
                },
                registrationId: creds.registrationId
            }),
            loadSession: async (id) => {
                if (op.unreadable) {
                    return null;
                }
                const row = await loadSessionRow(address, scope);
                if (!row) {
                    return null;
                }
                // WA Web deleteRemoteInfo (WAWebSignalSessionApi): the sessions of a replaced identity are deleted, not
                // kept. Handed the old session, the core would archive it under the new identity's session
                if (op.identity) {
                    const stored = await loadIdentity(id);
                    if (stored && !sameKey(stored, op.identity)) {
                        logger.info({ address: id, scope }, 'identity key changed, the session of the old one is not kept');
                        return null;
                    }
                }
                return isLegacySessionRecord(row) ? pruneLegacyRow(row) : row;
            },
            loadIdentity: async (id) => (await loadIdentity(id)) ?? null,
            loadPreKey: async (id) => {
                const { [id]: key } = await parsedKeys.get('pre-key', [id.toString()]);
                return key ? { public: key.public, private: key.private } : null;
            },
            // upstream Baileys and WA Web WACryptoLibraryDbCallbacks loadSignedPreKey: only the signed pre-key the message
            // names
            loadSignedPreKey: id => {
                const { keyId, keyPair, signature } = creds.signedPreKey;
                return id === keyId ? { keyPair, signature } : null;
            },
            transaction: (records, work) => {
                assertPinned(records, pinned, logger);
                return work();
            },
            commit: async (writes) => {
                var _a;
                const sessions = {};
                for (const [id, row] of Object.entries(writes.sessions ?? {})) {
                    // CUSTOMIZATIONS §6 stateless pkmsg: the prekey is consumed and the identity saved, the session is not
                    // stored, so the session we encrypt with stays unchanged
                    if (row && op.stateless)
                        continue;
                    sessions[scopedSessionKey(id, scope)] = row;
                }
                for (const [id, identity] of Object.entries(writes.identities ?? {})) {
                    const before = await loadIdentity(id);
                    if (!before || sameKey(before, identity))
                        continue;
                    // a replaced identity: every scope's session of the device goes (WA Web deleteRemoteInfo) but the one
                    // this operation built on the new identity, under the PN address too: the PN→LID move on read would
                    // bring an old-identity session back (under the address's locks, pinned)
                    for (const addr of address.pn ? [id, address.pn] : [id]) {
                        for (const sibling of [undefined, ...SESSION_SCOPES]) {
                            sessions[_a = scopedSessionKey(addr, sibling)] ?? (sessions[_a] = null);
                        }
                    }
                }
                const set = {};
                if (Object.keys(sessions).length)
                    set.session = sessions;
                if (writes.identities)
                    set['identity-key'] = writes.identities;
                if (writes.preKeys)
                    set['pre-key'] = writes.preKeys;
                if (Object.keys(set).length) {
                    await parsedKeys.set(set);
                }
            }
        };
    };
    /**
     * The sender key `jid` holds in `group`, resolved before the group transaction (getLIDForPN may USync): a PN author
     * signs under its LID once the mapping is known, the name the key is stored under; a hosted PN one (device 99) under
     * its hosted LID, as decode-wa-message's getDecryptionJid names it. The PN-named row it may still be in moves to the
     * LID name on read. `own`: our own key, sent under relayMessage's transaction(meId) and the group's, so our LID is
     * read from the cache and the store only, never USynced (socket.ts stores our mapping on connect; until then the key
     * keeps our PN name and moves on its first use after)
     */
    const resolveSenderKey = async (group, jid, own) => {
        const pnAuthor = isPnUser(jid) || isHostedPnUser(jid);
        const lid = !pnAuthor
            ? null
            : own
                ? (await lidMapping.getKnownLIDsForPNs([jid]))[0]?.lid
                : await lidMapping.getLIDForPN(jid);
        const address = jidToSignalAddress(lid || jid);
        const id = senderKeyId(group, address);
        const pn = lid
            ? senderKeyId(group, jidToSignalAddress(jid))
            : await resolvePNForLIDSenderKey(id, lid => lidMapping.getPNForLID(lid));
        return pn && pn !== id ? { address, id, pn } : { address, id };
    };
    /**
     * libsignal 7's store for one sender-key operation, inside the group's transaction. `unreadable`: the stored record
     * cannot be read, the operation runs as if there were none (an SKDM replaces it)
     */
    const senderKeyStore = ({ id, pn }, unreadable = false) => ({
        loadSenderKey: async (key) => {
            if (unreadable) {
                return null;
            }
            const { [key]: row } = await parsedKeys.get('sender-key', [key]);
            if (row) {
                return normalizeSenderKey(row);
            }
            if (!pn || key !== id) {
                return null;
            }
            // lazy PN→LID migration of group and status@broadcast sender keys
            const { [pn]: pnRow } = await parsedKeys.get('sender-key', [pn]);
            if (!pnRow) {
                return null;
            }
            await parsedKeys.set({ 'sender-key': { [key]: pnRow, [pn]: null } });
            logger.debug({ from: pn, to: key }, 'migrated sender-key PN→LID on read');
            return normalizeSenderKey(pnRow);
        },
        transaction: (records, work) => {
            assertPinned(records, new Set([id]), logger);
            return work();
        },
        commit: async ({ senderKeys }) => {
            if (senderKeys && Object.keys(senderKeys).length) {
                await parsedKeys.set({ 'sender-key': senderKeys });
            }
        }
    });
    /** a sender-key operation of `jid` in `group`, in the group's transaction */
    const withSenderKey = async (group, jid, work, { own = false } = {}) => {
        const op = await resolveSenderKey(group, jid, own);
        return parsedKeys.transaction(() => work(op), group);
    };
    const repository = {
        decryptGroupMessage({ group, authorJid, msg }) {
            return withSenderKey(group, authorJid, op => groupDecrypt(senderKeyStore(op), group, op.address, msg, signalOptions({ group, author: authorJid })));
        },
        async processSenderKeyDistributionMessage({ item, authorJid }) {
            const { groupId, axolotlSenderKeyDistributionMessage: distribution } = item;
            if (!groupId) {
                throw new Error('Group ID is required for sender key distribution message');
            }
            // upstream Baileys fa42d535de: the sender's groupId becomes part of a key store id (a file name in
            // useMultiFileAuthState), so only a group or broadcast JID is taken; WA Web WAWebMsgProcessingApiUtils accepts
            // sender keys only in group and broadcast chats (whether it is this chat is checked where the message is decoded)
            if (!SENDER_KEY_GROUP_ID.test(groupId)) {
                throw new Error('Invalid group ID in sender key distribution message');
            }
            if (!distribution?.length) {
                throw new Error('Sender key distribution message is required');
            }
            await withSenderKey(groupId, authorJid, async (op) => {
                const process = (unreadable) => processSenderKeyDistribution(senderKeyStore(op, unreadable), groupId, op.address, distribution, signalOptions({ group: groupId, author: authorJid }));
                try {
                    await process();
                }
                catch (error) {
                    // the stored record cannot be read: the SKDM could never replace it, so every skmsg of the sender failed
                    // and every retry brought the same SKDM back. An SKDM carries all a record needs: it replaces the row, as
                    // a pkmsg replaces an unreadable session
                    if (!isUnreadableSenderKey(error)) {
                        throw error;
                    }
                    logger.error({ group: groupId, author: authorJid, err: error }, 'stored sender key is unreadable, replacing it with the distributed one');
                    await process(true);
                }
            });
        },
        async decryptMessage({ jid, type, ciphertext, stateless, scope }) {
            // the identity save of a pkmsg runs under the session lock too (upstream Baileys #2573 H1): saved before it,
            // its session clear could be overwritten by a send holding the old session. WA Web
            // WAWebCryptoLibraryDbCallbacksApi loadSessionStatusScope / handleNewSessionStatusScope: a scoped decrypt loads
            // and stores the session of its scope; the prekeys and the identity (on the default address) are shared
            return withSessions([jid], ([address]) => decrypt(sessionStore({
                address: address,
                scope,
                stateless: !!stateless && type === 'pkmsg',
                identity: type === 'pkmsg' ? pkmsgIdentity(ciphertext) : undefined
            }), parseAddress(address.wire), { type, ciphertext }, signalOptions({ jid, scope })));
        },
        async encryptMessage({ jid, data }) {
            return withSessions([jid], ([address]) => encrypt(sessionStore({ address: address }), parseAddress(address.wire), data, signalOptions({ jid })));
        },
        async encryptGroupMessage({ group, meId, data }) {
            return withSenderKey(group, meId, op => groupEncrypt(senderKeyStore(op), group, op.address, data, signalOptions({ group })), { own: true });
        },
        async getSenderKeyDistributionMessage({ group, meId }) {
            return withSenderKey(group, meId, op => createSenderKeyDistribution(senderKeyStore(op), group, op.address, signalOptions({ group })), { own: true });
        },
        async hasSenderKey({ group, meId }) {
            const senderName = senderKeyId(group, jidToSignalAddress(meId));
            const { [senderName]: key } = await parsedKeys.get('sender-key', [senderName]);
            return !!key;
        },
        async getSessionInfo(jid) {
            // a read that may move a PN row forward: under the session lock
            const row = await withSessions([jid], ([address]) => loadSessionRow(address));
            return openSessionInfo(row);
        },
        async injectE2ESession({ jid, session }) {
            logger.trace({ jid }, 'injecting E2EE session');
            // WA Web WACryptoLibrary createOutgoingSession: the identity must have signed the signed pre-key
            // (WASignalSignatures.verifyMsgSignalVariant, else errSignalInvalidKey). libsignal 7 checks it too
            // (INVALID_BUNDLE); checked first so a bad bundle is a Boom 400 before any lock or row
            const { identityKey, signedPreKey, preKey, registrationId } = session;
            if (!Curve.verify(identityKey, generateSignalPubKey(signedPreKey.publicKey), signedPreKey.signature)) {
                throw new Boom('invalid signed pre-key signature, no session built', { statusCode: 400, data: { jid } });
            }
            const bundle = {
                registrationId,
                identityKey,
                signedPreKey: {
                    keyId: signedPreKey.keyId,
                    publicKey: signedPreKey.publicKey,
                    signature: signedPreKey.signature
                },
                preKey: preKey ? { keyId: preKey.keyId, publicKey: preKey.publicKey } : undefined
            };
            // stored when this returns, also inside relayMessage's transaction(meId): the encrypt after it reads the store
            await withSessions([jid], async ([address]) => {
                const build = (unreadable) => processPreKeyBundle(sessionStore({ address: address, identity: identityKey, unreadable }), parseAddress(address.wire), bundle, signalOptions({ jid }));
                try {
                    await build();
                }
                catch (error) {
                    // a native row the core cannot parse: libsignal 7 replaces one only for a pkmsg, so a bundle over it
                    // failed on every send and the device got none of our messages. A bundle builds a session from nothing
                    // too: the row is treated as absent, as libsignal 7 treats a 6.x row it cannot import
                    if (!isSignalError(error, 'INVALID_SESSION') || !error.message.startsWith('snapshot.session')) {
                        throw error;
                    }
                    logger.error({ jid, address: address.wire, err: error }, 'stored session is unreadable, building a new one from the pre-key bundle');
                    await build(true);
                }
            });
        },
        jidToSignalProtocolAddress(jid) {
            return signalAddressId(jid);
        },
        // Optimized direct access to LID mapping store
        lidMapping,
        async validateSession(jid) {
            try {
                // a read that may move a PN row forward: under the session lock
                const row = await withSessions([jid], ([address]) => loadSessionRow(address));
                if (!row) {
                    return { exists: false, reason: 'no session' };
                }
                return canSendWith(row) ? { exists: true } : { exists: false, reason: 'no open session' };
            }
            catch (error) {
                return { exists: false, reason: 'validation error' };
            }
        },
        async validateSessions(jids) {
            if (!jids.length)
                return {};
            const uniqueJids = [...new Set(jids)];
            const wireAddrStrings = await Promise.all(uniqueJids.map(jid => resolveLIDSignalAddress(signalAddressId(jid), lidMapping)));
            // an existence check, read from the store: a transaction around it (relayMessage's transaction(meId)) holds no
            // session row, its session transactions commit before they return
            const read = async () => parsedKeys.get('session', wireAddrStrings);
            const sessions = await (typeof parsedKeys.exitTransaction === 'function'
                ? parsedKeys.exitTransaction(read)
                : read());
            const results = {};
            for (const [i, jid] of uniqueJids.entries()) {
                const row = sessions[wireAddrStrings[i]];
                if (!row) {
                    results[jid] = { exists: false, reason: 'no session' };
                }
                else {
                    results[jid] = canSendWith(row) ? { exists: true } : { exists: false, reason: 'no open session' };
                }
            }
            return results;
        },
        async deleteSession(jids, opts) {
            if (!jids.length)
                return;
            // WA Web WAWebSignalSessionApi.deleteRemoteSession(wid, scope?): the sessions of every scope, or of the one given
            const scopes = opts?.scopes ?? ['default', ...SESSION_SCOPES];
            return withSessions(jids, async (addrs) => {
                const sessionUpdates = {};
                // the address, and its PN/LID alternate: a session still stored under a PN would come back with the
                // PN→LID move on read
                for (const { addr, wire, pn } of addrs) {
                    for (const row of new Set([addr, wire, pn])) {
                        if (!row)
                            continue;
                        for (const scope of scopes) {
                            sessionUpdates[scopedSessionKey(row, scope === 'default' ? undefined : scope)] = null;
                        }
                    }
                }
                await parsedKeys.set({ session: sessionUpdates });
            });
        },
        async deleteIdentity(jids) {
            if (!jids.length)
                return;
            // the identity of the address and of the LID a PN resolves to
            return withSessions(jids, async (addrs) => {
                const identityUpdates = {};
                for (const { addr, wire } of addrs) {
                    identityUpdates[addr] = null;
                    identityUpdates[wire] = null;
                }
                await parsedKeys.set({ 'identity-key': identityUpdates });
            });
        },
        async migrateSession(fromJid, toJid) {
            // TODO: use usync to handle this entire mess
            if (!fromJid || (!isLidUser(toJid) && !isHostedLidUser(toJid)))
                return { migrated: 0, skipped: 0, total: 0 };
            // Only support PN to LID migration
            if (!isPnUser(fromJid) && !isHostedPnUser(fromJid)) {
                return { migrated: 0, skipped: 0, total: 1 };
            }
            const { user, device: fromDevice } = jidDecode(fromJid);
            const { user: lidUser } = jidDecode(toJid);
            logger.debug({ fromJid }, 'bulk device migration - loading all user devices');
            // Get user's device list from storage
            const { [user]: userDevices } = await parsedKeys.get('device-list', [user]);
            if (!userDevices) {
                return { migrated: 0, skipped: 0, total: 0 };
            }
            const routes = [];
            for (const device of new Set([...userDevices, (fromDevice || 0).toString()])) {
                const id = Number(device);
                // devices already looked at are not read again (messages-recv migrates on every message naming the pair)
                if (!Number.isInteger(id) || id < 0 || migratedSessionCache.has(`${user}.${device}>${lidUser}`))
                    continue;
                // upstream Baileys 0f964dd2ac / 67c001ae12: device 99 is a hosted device, its session on the hosted PN
                // address (the plain one checked too) and moving to the hosted LID one
                const hosted = id === 99;
                const plain = `${user}.${device}`;
                routes.push({
                    device,
                    sources: hosted ? [`${user}_${WAJIDDomains.HOSTED}.${device}`, plain] : [plain],
                    target: signalAddressId(jidEncode(lidUser, hosted ? 'hosted.lid' : 'lid', id))
                });
            }
            if (!routes.length) {
                return { migrated: 0, skipped: 0, total: 0 };
            }
            // the pair's mapping is stored: every session operation of the PN resolves to the LID address (withSessions
            // resolves again under its locks), so a PN row is stale and no session comes back to it. storeLIDPNMappings
            // refuses some pairs taken here (a hosted LID): PN-addressed operations then keep using the PN rows
            const known = (await lidMapping.getKnownLIDsForPNs([fromJid]))[0];
            const mapped = !!known && jidDecode(known.lid)?.user === lidUser;
            const names = routes.flatMap(({ sources, target }) => [...sources, target]);
            const migratedDevices = new Set();
            const migrate = async () => {
                // every row of a device, the status-scoped ones too (upstream Baileys #2904: they move with their chat row)
                const rowIds = [];
                for (const { sources, target } of routes) {
                    for (const scope of [undefined, ...SESSION_SCOPES]) {
                        rowIds.push(...sources.map(source => scopedSessionKey(source, scope)), scopedSessionKey(target, scope));
                    }
                }
                const rows = (await parsedKeys.get('session', rowIds));
                const sessionUpdates = {};
                const seenDevices = new Set();
                for (const { device, sources, target } of routes) {
                    for (const scope of [undefined, ...SESSION_SCOPES]) {
                        const sourceIds = sources.map(source => scopedSessionKey(source, scope));
                        if (!sourceIds.some(id => rows[id]))
                            continue;
                        seenDevices.add(device);
                        // upstream Baileys 67c001ae12: a live LID session is newer than the PN one and stays. With the mapping
                        // stored the PN rows go (upstream keeps them): nothing reads them any more but the PN→LID move on
                        // read, which would bring the stale session back once the LID row is gone (an identity change clears
                        // only that row), the reason deleteSession clears the PN alternate too. hasOpenSession reads both row
                        // formats (6.x JSON and native)
                        const targetId = scopedSessionKey(target, scope);
                        if (hasOpenSession(rows[targetId])) {
                            for (const id of mapped ? sourceIds : []) {
                                if (rows[id])
                                    sessionUpdates[id] = null;
                            }
                            continue;
                        }
                        const sourceId = sourceIds.find(id => hasOpenSession(rows[id]));
                        if (!sourceId)
                            continue;
                        // the row moves as it is stored (a byte copy, whatever its format)
                        sessionUpdates[targetId] = rows[sourceId];
                        sessionUpdates[sourceId] = null;
                        migratedDevices.add(device);
                        // sender keys, status@broadcast's included, are not moved here: a PN-named row moves to the LID name
                        // on its first read, inside the group's transaction and never over a LID-named row
                        // (resolveSenderKey + loadSenderKey)
                    }
                }
                if (Object.keys(sessionUpdates).length) {
                    await parsedKeys.set({ session: sessionUpdates });
                    logger.debug({ migratedSessions: migratedDevices.size }, 'bulk session migration complete');
                }
                return {
                    migrated: migratedDevices.size,
                    skipped: seenDevices.size - migratedDevices.size,
                    total: seenDevices.size
                };
            };
            // every PN and LID row of the user's devices under its session lock, not a synthetic `migrate-N` key
            const result = typeof parsedKeys.sessionTransaction === 'function'
                ? await parsedKeys.sessionTransaction(names, migrate)
                : await parsedKeys.transaction(migrate, [...names].sort()[0]);
            // committed: with the mapping stored, no device looked at has a session left to move for the pair, whether it
            // moved, stayed behind a live LID session or had none, and none can get one again. Without it, only a device
            // whose session moved is done
            for (const { device } of routes) {
                if (mapped || migratedDevices.has(device)) {
                    migratedSessionCache.set(`${user}.${device}>${lidUser}`, true);
                }
            }
            return result;
        }
    };
    return repository;
}
/**
 * The open session of a stored row, in either format: its base key and the peer's registration id. A 6.x row names
 * them on its open session entry; a native row on its current session (wacore's RecordStructure, read-only: a native
 * row is never re-encoded, wacore keeps fields WAProto does not know)
 */
const openSessionInfo = (row) => {
    if (!row) {
        return null;
    }
    try {
        if (isLegacySessionRecord(row)) {
            const open = pickOpenLegacySession(row);
            const baseKey = open?.indexInfo?.baseKey;
            const registrationId = entryRegistrationId(open, row);
            return baseKey && typeof registrationId === 'number'
                ? { baseKey: new Uint8Array(Buffer.from(baseKey, 'base64')), registrationId }
                : null;
        }
        const current = proto.RecordStructure.decode(row).currentSession;
        const baseKey = current?.aliceBaseKey;
        const registrationId = current?.remoteRegistrationId;
        return baseKey?.length && typeof registrationId === 'number'
            ? { baseKey: new Uint8Array(baseKey), registrationId }
            : null;
    }
    catch {
        return null;
    }
};
const jidToSignalAddress = (jid) => {
    const decoded = jidDecode(jid);
    const { user, device, server, domainType } = decoded;
    if (!user) {
        throw new Error(`JID decoded but user is empty: "${jid}" -> user: "${user}", server: "${server}", device: ${device}`);
    }
    const signalUser = domainType !== WAJIDDomains.WHATSAPP ? `${user}_${domainType}` : user;
    const finalDevice = device || 0;
    if (device === 99 && decoded.server !== 'hosted' && decoded.server !== 'hosted.lid') {
        throw new Error('Unexpected non-hosted device JID with device 99. This ID seems invalid. ID:' + jid);
    }
    return createAddress(signalUser, finalDevice);
};
/** the signal address string (`user_domainType.device`) a jid's sessions and identity are stored under */
const signalAddressId = (jid) => addressToString(jidToSignalAddress(jid));
/**
 * The key a session of `scope` is stored under: WA Web WAWebSignalAddress appends `_status` to the address. Always
 * applied to an address already resolved: the PN/LID resolvers parse `user_domainType.device` and would misread it
 */
const scopedSessionKey = (addr, scope) => (scope ? `${addr}_${scope}` : addr);
/** the scopes a 1:1 session can have besides the default one, all cleared with it (WA Web deleteRemoteInfo) */
const SESSION_SCOPES = ['status'];
/**
 * Inverse of the PN→LID address resolution: given a LID signal-address string
 * (`user_domainType.device`), return the PN signal-address string if a mapping
 * exists, else null. Used for lazy PN→LID migration on read — when a record is
 * looked up under the LID address but was persisted under the PN address before
 * the mapping was learned. Store-agnostic (no device-list / SQL LIKE needed).
 */
export const resolvePNForLIDAddress = async (lidAddrStr, getPNForLID) => {
    if (!lidAddrStr.includes('.') || lidAddrStr.includes('-'))
        return null;
    const [deviceId, device] = lidAddrStr.split('.');
    const [user, domainType_] = deviceId.split('_');
    const domainType = parseInt(domainType_ || '0');
    if (domainType !== WAJIDDomains.LID && domainType !== WAJIDDomains.HOSTED_LID)
        return null;
    const server = domainType === WAJIDDomains.HOSTED_LID ? 'hosted.lid' : 'lid';
    const lidJid = `${user}${device && device !== '0' ? `:${device}` : ''}@${server}`;
    const pn = await getPNForLID(lidJid);
    if (!pn)
        return null;
    return signalAddressId(pn);
};
/**
 * Inverse resolver for sender-key names: given a LID-keyed name
 * (`group::user_domainType::device`), return the PN-keyed name if a mapping
 * exists, else null. Used for lazy group/status sender-key migration on read.
 */
export const resolvePNForLIDSenderKey = async (lidKeyId, getPNForLID) => {
    const parts = lidKeyId.split('::');
    if (parts.length !== 3)
        return null;
    const [groupId, user, device] = parts;
    if (!user.includes('_'))
        return null; // already a PN-keyed name
    const [lidUser, domainType_] = user.split('_');
    const domainType = parseInt(domainType_ || '0');
    if (domainType !== WAJIDDomains.LID && domainType !== WAJIDDomains.HOSTED_LID)
        return null;
    const server = domainType === WAJIDDomains.HOSTED_LID ? 'hosted.lid' : 'lid';
    const lidJid = `${lidUser}${device && device !== '0' ? `:${device}` : ''}@${server}`;
    const pn = await getPNForLID(lidJid);
    if (!pn)
        return null;
    return senderKeyId(groupId, jidToSignalAddress(pn));
};
/**
 * a PN signal address resolved to the LID one when the mapping is known (getLIDForPN may USync; `local` reads the
 * mapping from the cache and the store only)
 */
const resolveLIDSignalAddress = async (id, lidMapping, local = false) => {
    if (id.includes('.') && !id.includes('-')) {
        const [deviceId, device] = id.split('.');
        const [user, domainType_] = deviceId.split('_');
        const domainType = parseInt(domainType_ || '0');
        if (domainType === WAJIDDomains.LID || domainType === WAJIDDomains.HOSTED_LID)
            return id;
        const pnJid = `${user}${device !== '0' ? `:${device}` : ''}@${domainType === WAJIDDomains.HOSTED ? 'hosted' : 's.whatsapp.net'}`;
        const lidForPN = local
            ? (await lidMapping.getKnownLIDsForPNs([pnJid]))[0]?.lid
            : await lidMapping.getLIDForPN(pnJid);
        if (lidForPN) {
            return signalAddressId(lidForPN);
        }
    }
    return id;
};
//# sourceMappingURL=libsignal.js.map