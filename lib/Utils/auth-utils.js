import NodeCache from '@cacheable/node-cache';
import { Boom } from '@hapi/boom';
import { AsyncLocalStorage } from 'async_hooks';
import { Mutex } from 'async-mutex';
import { randomBytes } from 'crypto';
import PQueue from 'p-queue';
import { DEFAULT_CACHE_TTLS } from '../Defaults/index.js';
import { Curve, signedKeyPair } from './crypto.js';
import { delay, generateRegistrationId } from './generics.js';
import { PreKeyManager } from './pre-key-manager.js';
/** the key types a session read-modify-write owns: written only inside a session transaction */
const SESSION_STATE_TYPES = ['session', 'identity-key'];
/** locks by name, taken and released by hand (waiters are served in order) */
const makeNamedLocks = () => {
    const locks = new Map();
    return {
        async acquire(name) {
            let entry = locks.get(name);
            if (!entry) {
                entry = { mutex: new Mutex(), users: 0 };
                locks.set(name, entry);
            }
            const held = entry;
            held.users++;
            let release;
            try {
                release = await held.mutex.acquire();
            }
            catch (error) {
                held.users--;
                throw error;
            }
            let released = false;
            return () => {
                if (released)
                    return;
                released = true;
                release();
                held.users--;
                if (!held.users && locks.get(name) === held) {
                    locks.delete(name);
                }
            };
        }
    };
};
/**
 * Adds caching capability to a SignalKeyStore
 * @param store the store to add caching to
 * @param logger to log trace events
 * @param _cache cache store to use
 */
export function makeCacheableSignalKeyStore(store, logger, _cache) {
    const cache = _cache ||
        new NodeCache({
            stdTTL: DEFAULT_CACHE_TTLS.SIGNAL_STORE, // 5 minutes
            useClones: false,
            deleteOnExpire: true
        });
    // Mutex for protecting cache operations
    const cacheMutex = new Mutex();
    function getUniqueId(type, id) {
        return `${type}.${id}`;
    }
    return {
        async get(type, ids) {
            return cacheMutex.runExclusive(async () => {
                const data = {};
                const idsToFetch = [];
                for (const id of ids) {
                    const item = (await cache.get(getUniqueId(type, id)));
                    if (typeof item !== 'undefined') {
                        data[id] = item;
                    }
                    else {
                        idsToFetch.push(id);
                    }
                }
                if (idsToFetch.length) {
                    logger?.trace({ items: idsToFetch.length }, 'loading from store');
                    const fetched = await store.get(type, idsToFetch);
                    for (const id of idsToFetch) {
                        const item = fetched[id];
                        if (item) {
                            data[id] = item;
                            await cache.set(getUniqueId(type, id), item);
                        }
                    }
                }
                return data;
            });
        },
        async set(data) {
            return cacheMutex.runExclusive(async () => {
                // the store first, the cache only once it took the write (upstream Baileys #2574 H6): a failed write left
                // its value in the cache, served as stored until the TTL ran out
                try {
                    await store.set(data);
                }
                catch (error) {
                    // a write can fail halfway (useMultiFileAuthState writes one file per key, in parallel), leaving some keys
                    // newer in the store than in the cache: every key of it is read from the store again
                    for (const type in data) {
                        for (const id in data[type]) {
                            await cache.del(getUniqueId(type, id));
                        }
                    }
                    throw error;
                }
                let keys = 0;
                for (const type in data) {
                    for (const id in data[type]) {
                        await cache.set(getUniqueId(type, id), data[type][id]);
                        keys += 1;
                    }
                }
                logger?.trace({ keys }, 'updated cache');
            });
        },
        async clear() {
            await cache.flushAll();
            await store.clear?.();
        }
    };
}
/**
 * One AsyncLocalStorage for every store, holding each store's transaction context under the store (upstream Baileys
 * #3017): where AsyncLocalStorage is built on async_hooks, an instance that ran once stays registered and is copied onto
 * every new async resource, so one per socket made every async operation pay for every socket ever created
 */
const sharedTxStorage = new AsyncLocalStorage();
/**
 * Adds DB-like transaction capability to the SignalKeyStore
 * Uses AsyncLocalStorage for automatic context management
 * @param state the key store to apply this capability to
 * @param logger logger to log events
 * @returns SignalKeyStore with transaction capability
 */
export const addTransactionCapability = (state, logger, { maxCommitRetries, delayBetweenTriesMs }) => {
    // this store's view of the shared storage: other stores' transactions are invisible here and left alone
    const owner = {};
    const txStorage = {
        getStore: () => sharedTxStorage.getStore()?.get(owner),
        run: (ctx, work) => {
            const contexts = new Map(sharedTxStorage.getStore());
            contexts.set(owner, ctx);
            return sharedTxStorage.run(contexts, work);
        },
        exit: (work) => {
            const current = sharedTxStorage.getStore();
            if (!current?.has(owner)) {
                return work();
            }
            const contexts = new Map(current);
            contexts.delete(owner);
            return sharedTxStorage.run(contexts, work);
        }
    };
    // Queues for concurrency control (keyed by signal data type - bounded set)
    const keyQueues = new Map();
    // Transaction mutexes with reference counting for cleanup
    const txMutexes = new Map();
    const txMutexRefCounts = new Map();
    // Pre-key manager for specialized operations
    const preKeyManager = new PreKeyManager(state, logger);
    // `sess:<address>` locks of the session read-modify-writes (upstream Baileys #2572 H0: taken even when nested)
    const sessionLocks = makeNamedLocks();
    /**
     * Get or create a queue for a specific key type
     */
    function getQueue(key) {
        if (!keyQueues.has(key)) {
            keyQueues.set(key, new PQueue({ concurrency: 1 }));
        }
        return keyQueues.get(key);
    }
    /**
     * Get or create a transaction mutex
     */
    function getTxMutex(key) {
        if (!txMutexes.has(key)) {
            txMutexes.set(key, new Mutex());
            txMutexRefCounts.set(key, 0);
        }
        return txMutexes.get(key);
    }
    /**
     * Acquire a reference to a transaction mutex
     */
    function acquireTxMutexRef(key) {
        const count = txMutexRefCounts.get(key) ?? 0;
        txMutexRefCounts.set(key, count + 1);
    }
    /**
     * Release a reference to a transaction mutex and cleanup if no longer needed
     */
    function releaseTxMutexRef(key) {
        const count = (txMutexRefCounts.get(key) ?? 1) - 1;
        txMutexRefCounts.set(key, count);
        // Cleanup if no more references and mutex is not locked
        if (count <= 0) {
            const mutex = txMutexes.get(key);
            if (mutex && !mutex.isLocked()) {
                txMutexes.delete(key);
                txMutexRefCounts.delete(key);
            }
        }
    }
    /**
     * Check if currently in a transaction
     */
    function isInTransaction() {
        return !!txStorage.getStore();
    }
    /**
     * Commit transaction with retries
     */
    async function commitWithRetry(mutations) {
        if (Object.keys(mutations).length === 0) {
            logger.trace('no mutations in transaction');
            return;
        }
        logger.trace('committing transaction');
        for (let attempt = 0; attempt < maxCommitRetries; attempt++) {
            try {
                await state.set(mutations);
                logger.trace({ mutationCount: Object.keys(mutations).length }, 'committed transaction');
                return;
            }
            catch (error) {
                const retriesLeft = maxCommitRetries - attempt - 1;
                logger.warn(`failed to commit mutations, retries left=${retriesLeft}`);
                if (retriesLeft === 0) {
                    throw error;
                }
                await delay(delayBetweenTriesMs);
            }
        }
    }
    /** a write outside any transaction: each type through its own queue, pre-key deletions validated first */
    async function writeDirect(data) {
        const types = Object.keys(data);
        // Write all data in parallel
        await Promise.all(types.map(type => getQueue(type).add(async () => {
            const typeData = { [type]: data[type] };
            // upstream Baileys #2571 H2: a deletion is validated in the same queue task as its write, so no write of
            // the pre-key lands between the check and the delete
            if (type === 'pre-key') {
                await preKeyManager.validateDeletions(typeData, type);
            }
            await state.set(typeData);
        })));
    }
    /**
     * The session or identity-key writes of `data` made inside a transaction no session lock opened. Its commit comes
     * after the work (relayMessage: after sendNode), so such a write can overwrite a ratchet step a session
     * transaction stored meanwhile (Bad MAC, counter reuse). Throws under tests; elsewhere warns and writes them
     * through at once, so the transaction holds none of them back. Returns the rest of `data`
     */
    async function guardSessionStateWrite(ctx, data) {
        const sessionState = {};
        for (const type of SESSION_STATE_TYPES) {
            const values = data[type];
            if (values && Object.keys(values).length) {
                sessionState[type] = values;
            }
        }
        const types = Object.keys(sessionState);
        if (!types.length) {
            return data;
        }
        const message = 'session or identity write in a transaction without its session lock';
        if (process.env.NODE_ENV === 'test') {
            throw new Error(`${message} (${types.join(', ')}): use sessionTransaction`);
        }
        logger.warn({ types, trace: new Error().stack }, `${message}, writing it through`);
        await writeDirect(sessionState);
        for (const type of types) {
            ctx.cache[type] = ctx.cache[type] || {};
            Object.assign(ctx.cache[type], sessionState[type]);
        }
        const rest = { ...data };
        for (const type of types) {
            delete rest[type];
        }
        return rest;
    }
    /**
     * Takes the session lock `name` for the session transaction `ctx`, on behalf of a session operation nested in it. A
     * second operation asking for the same name meanwhile waits for the same lock: taking it again would wait for `ctx`,
     * which waits for both. Resolves false, keeping no lock, when the work of `ctx` ended meanwhile: the operation is a
     * task it left running, whose lock would otherwise be released by no one (`ctx` already ran its releases)
     */
    function joinSessionLock(ctx, name) {
        if (!ctx.sessionLocks) {
            return Promise.resolve(false);
        }
        if (ctx.sessionLocks.has(name)) {
            return Promise.resolve(true);
        }
        let joining = ctx.joining.get(name);
        if (!joining) {
            joining = sessionLocks
                .acquire(name)
                .then(release => {
                if (!ctx.sessionLocks) {
                    release();
                    return false;
                }
                ctx.releases.push(release);
                ctx.sessionLocks.add(name);
                return true;
            })
                .finally(() => {
                ctx.joining.delete(name);
            });
            ctx.joining.set(name, joining);
        }
        return joining;
    }
    /** runs `work` in the fresh context `ctx` and commits its mutations */
    async function runTransaction(ctx, work) {
        logger.trace('entering transaction');
        try {
            const result = await txStorage.run(ctx, work);
            // Commit mutations
            await commitWithRetry(ctx.mutations);
            logger.trace({ dbQueries: ctx.dbQueries }, 'transaction completed');
            return result;
        }
        catch (error) {
            logger.error({ error }, 'transaction failed, rolling back');
            throw error;
        }
    }
    return {
        get: async (type, ids) => {
            const ctx = txStorage.getStore();
            if (!ctx) {
                // No transaction - direct read without exclusive lock for concurrency
                return state.get(type, ids);
            }
            // In transaction - check cache first
            const cached = ctx.cache[type] || {};
            const missing = ids.filter(id => !(id in cached));
            if (missing.length > 0) {
                ctx.dbQueries++;
                logger.trace({ type, count: missing.length }, 'fetching missing keys in transaction');
                const fetched = await getTxMutex(type).runExclusive(() => state.get(type, missing));
                // Update cache
                ctx.cache[type] = ctx.cache[type] || {};
                Object.assign(ctx.cache[type], fetched);
            }
            // Return requested ids from cache
            const result = {};
            for (const id of ids) {
                const value = ctx.cache[type]?.[id];
                if (value !== undefined && value !== null) {
                    result[id] = value;
                }
            }
            return result;
        },
        set: async (data) => {
            const ctx = txStorage.getStore();
            if (!ctx) {
                // No transaction - direct write with queue protection
                await writeDirect(data);
                return;
            }
            if (!ctx.sessionLocks) {
                data = await guardSessionStateWrite(ctx, data);
            }
            // In transaction - update cache and mutations
            logger.trace({ types: Object.keys(data) }, 'caching in transaction');
            for (const key_ in data) {
                const key = key_;
                // Ensure structures exist
                ctx.cache[key] = ctx.cache[key] || {};
                ctx.mutations[key] = ctx.mutations[key] || {};
                // Special handling for pre-keys
                if (key === 'pre-key') {
                    await preKeyManager.processOperations(data, key, ctx.cache, ctx.mutations, true);
                }
                else {
                    // Normal key types
                    Object.assign(ctx.cache[key], data[key]);
                    Object.assign(ctx.mutations[key], data[key]);
                }
            }
        },
        isInTransaction,
        // Run `work` with the AsyncLocalStorage transaction context cleared, so its get/set
        // hit the underlying store directly. Used by fire-and-forget writes that run after the
        // enclosing transaction has committed (a plain set there would append to the already-
        // flushed ctx.mutations and never persist).
        exitTransaction: (work) => txStorage.exit(work),
        transaction: async (work, key) => {
            const existing = txStorage.getStore();
            // Nested transaction - reuse existing context
            if (existing) {
                logger.trace('reusing existing transaction context');
                return work();
            }
            // New transaction - acquire mutex and create context
            const mutex = getTxMutex(key);
            acquireTxMutexRef(key);
            try {
                return await mutex.runExclusive(() => runTransaction({ cache: {}, mutations: {}, dbQueries: 0 }, work));
            }
            finally {
                releaseTxMutexRef(key);
            }
        },
        // Lead design (upstream Baileys #2572 H0 / #2573 H1, without its LockManager): relayMessage runs the encrypts and
        // the session injections of a send inside transaction(meId), whose nesting suppressed their per-jid lock and held
        // their session writes until after sendNode, so a decrypt of the same peer committed in between was overwritten
        sessionTransaction: async (names, work) => {
            const lockNames = [...new Set(names.map(name => `sess:${name}`))].sort();
            const ctx = txStorage.getStore();
            if (ctx?.sessionLocks) {
                // nested in a session transaction: run in it. A lock it does not hold yet is taken now and kept until its
                // commit. That is out of sorted order, safe while no operation nests session operations of two devices
                // (none in the fork does)
                let joined = true;
                for (const name of lockNames) {
                    if (!(await joinSessionLock(ctx, name))) {
                        joined = false;
                        break;
                    }
                }
                if (joined) {
                    return work();
                }
                // its work ended while this waited: a task it left running, which runs as a session transaction of its
                // own below (a lock it joined before is released with that transaction's commit)
            }
            const releases = [];
            try {
                for (const name of lockNames) {
                    releases.push(await sessionLocks.acquire(name));
                }
                const fresh = {
                    cache: {},
                    mutations: {},
                    dbQueries: 0,
                    sessionLocks: new Set(lockNames),
                    releases,
                    joining: new Map()
                };
                // outside any enclosing transaction: its writes are committed here, before the locks go
                return await txStorage.exit(() => runTransaction(fresh, async () => {
                    try {
                        return await work();
                    }
                    finally {
                        // its work is over: a task still in this context holds no lock and joins none any more (its
                        // commit would miss what it writes now), its session operations take their own
                        delete fresh.sessionLocks;
                    }
                }));
            }
            finally {
                for (const release of releases.reverse()) {
                    release();
                }
            }
        }
    };
};
/**
 * Returns the authenticated user's JID, or throws a Boom-401 if creds are not yet authenticated.
 * Use this anywhere we'd otherwise reach for `creds.me!.id` to fail fast with a descriptive error.
 */
export const assertMeId = (creds) => {
    const id = creds.me?.id;
    if (!id) {
        throw new Boom('Cannot proceed: socket is not authenticated yet (creds.me.id is missing)', { statusCode: 401 });
    }
    return id;
};
export const initAuthCreds = () => {
    const identityKey = Curve.generateKeyPair();
    return {
        noiseKey: Curve.generateKeyPair(),
        pairingEphemeralKeyPair: Curve.generateKeyPair(),
        signedIdentityKey: identityKey,
        signedPreKey: signedKeyPair(identityKey, 1),
        registrationId: generateRegistrationId(),
        advSecretKey: randomBytes(32).toString('base64'),
        processedHistoryMessages: [],
        nextPreKeyId: 1,
        firstUnuploadedPreKeyId: 1,
        accountSyncCounter: 0,
        accountSettings: {
            unarchiveChats: false
        },
        registered: false,
        pairingCode: undefined,
        lastPropHash: undefined,
        routingInfo: undefined,
        additionalData: undefined
    };
};
//# sourceMappingURL=auth-utils.js.map