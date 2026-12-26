import { Boom } from '@hapi/boom';
import { expandAppStateKeys } from 'baileys-core';
import { proto } from '../../WAProto/index.js';
import { DisconnectReason } from '../Types/index.js';
import { LabelAssociationType } from '../Types/LabelAssociation.js';
import { getBinaryNodeChild, getBinaryNodeChildren, isHostedLidUser, isJidGroup, isJidMetaAI, isLidUser, isPnBot, isPnUser, jidNormalizedUser } from '../WABinary/index.js';
import { aesDecrypt, aesEncrypt, constantTimeEqual, hmacSign } from './crypto.js';
import { toNumber } from './generics.js';
import { LT_HASH_ANTI_TAMPERING } from './lt-hash.js';
import { downloadContentFromMessage } from './messages-media.js';
const mutationKeys = (keydata) => {
    const keys = expandAppStateKeys(keydata);
    return {
        indexKey: keys.indexKey,
        valueEncryptionKey: keys.valueEncryptionKey,
        valueMacKey: keys.valueMacKey,
        snapshotMacKey: keys.snapshotMacKey,
        patchMacKey: keys.patchMacKey
    };
};
const generateMac = (operation, data, keyId, key) => {
    const opByte = operation === proto.SyncdMutation.SyncdOperation.SET ? 0x01 : 0x02;
    const keyIdBuffer = typeof keyId === 'string' ? Buffer.from(keyId, 'base64') : keyId;
    const keyData = new Uint8Array(1 + keyIdBuffer.length);
    keyData[0] = opByte;
    keyData.set(keyIdBuffer, 1);
    const last = new Uint8Array(8);
    last[7] = keyData.length;
    const total = new Uint8Array(keyData.length + data.length + last.length);
    total.set(keyData, 0);
    total.set(data, keyData.length);
    total.set(last, keyData.length + data.length);
    const hmac = hmacSign(total, key, 'sha512');
    return hmac.subarray(0, 32);
};
const to64BitNetworkOrder = (e) => {
    const buff = Buffer.alloc(8);
    buff.writeUint32BE(e, 4);
    return buff;
};
export const makeLtHashGenerator = ({ indexValueMap, hash }) => {
    indexValueMap = { ...indexValueMap };
    const addBuffs = [];
    const subBuffs = [];
    return {
        mix: ({ indexMac, valueMac, operation }) => {
            const indexMacBase64 = Buffer.from(indexMac).toString('base64');
            const prevOp = indexValueMap[indexMacBase64];
            if (operation === proto.SyncdMutation.SyncdOperation.REMOVE) {
                if (!prevOp) {
                    // WA Web does not throw here — it logs a warning and skips the subtract.
                    // The missing REMOVE will cause an LTHash mismatch, which is handled
                    // by the MAC validation layer (snapshot recovery or retry).
                    return;
                }
                // remove from index value mac, since this mutation is erased
                delete indexValueMap[indexMacBase64];
            }
            else {
                addBuffs.push(valueMac);
                // add this index into the history map
                indexValueMap[indexMacBase64] = { valueMac };
            }
            if (prevOp) {
                subBuffs.push(prevOp.valueMac);
            }
        },
        finish: () => {
            const result = LT_HASH_ANTI_TAMPERING.subtractThenAdd(hash, subBuffs, addBuffs);
            return {
                hash: Buffer.from(result),
                indexValueMap
            };
        }
    };
};
const generateSnapshotMac = (lthash, version, name, key) => {
    const total = Buffer.concat([lthash, to64BitNetworkOrder(version), Buffer.from(name, 'utf-8')]);
    return hmacSign(total, key, 'sha256');
};
const generatePatchMac = (snapshotMac, valueMacs, version, type, key) => {
    const total = Buffer.concat([snapshotMac, ...valueMacs, to64BitNetworkOrder(version), Buffer.from(type, 'utf-8')]);
    return hmacSign(total, key);
};
export const newLTHashState = () => ({ version: 0, hash: Buffer.alloc(128), indexValueMap: {} });
export const ensureLTHashStateVersion = (state) => {
    if (typeof state.version !== 'number' || isNaN(state.version)) {
        state.version = 0;
    }
    return state;
};
export const MAX_SYNC_ATTEMPTS = 2;
/**
 * Check if an error is a missing app state sync key.
 * WA Web treats these as "Blocked" (waits for key arrival), not fatal.
 * In Baileys we retry with a snapshot which may use a different key.
 */
export const isMissingKeyError = (error) => {
    return error?.data?.isMissingKey === true;
};
/**
 * Determines if an app state sync error is unrecoverable.
 * TypeError indicates a WASM crash; otherwise we give up after MAX_SYNC_ATTEMPTS.
 * Missing keys are NOT checked here — they are handled separately as "Blocked".
 */
export const isAppStateSyncIrrecoverable = (error, attempts) => {
    return attempts >= MAX_SYNC_ATTEMPTS || error?.name === 'TypeError';
};
/**
 * The one key-store lock every app-state writer takes: the resync, appPatch (whose resync runs nested in it) and the
 * key share. Not the me.id lock the sends hold, so an app-state round trip never stalls a send (upstream Baileys
 * #2587 A57). Nested transactions ignore their own key, so all three must use this same one.
 */
export const APP_STATE_LOCK_KEY = 'app-state';
/**
 * WA Web SyncdFatalError: the patch (snapshot, record) cannot be trusted. WA Web logs out; the fork drops the batch
 * without applying any of it and forces a snapshot of the collection on the next attempt, within the retry budget
 * (CUSTOMIZATIONS §7: no logout for app state). Carries the key id (whatsmeow 307a2edf, 1956f968)
 */
export const appStateFatalError = (message, data) => new Boom(message, { data: { ...data, isAppStateFatal: true } });
export const isAppStateFatalError = (error) => error?.data?.isAppStateFatal === true;
/**
 * WA Web SyncdRetryableError (WAWebSyncdAntiTampering precheck): a MAC failure explained by local state that is out
 * of step with the patch; nothing is applied and the collection is fetched again later, without a snapshot
 */
export const appStateRetryableError = (message, data) => new Boom(message, { data: { ...data, isAppStateRetryable: true } });
export const isAppStateRetryableError = (error) => error?.data?.isAppStateRetryable === true;
const keyIdOf = (keyId) => (keyId ? Buffer.from(keyId).toString('base64') : undefined);
/** WA Web WAWebSyncdServerSync: an app-state fetch failing with one of these IQ codes is fatal (SyncdFatalError) */
const APP_STATE_FATAL_FETCH_CODES = [400, 404, 405, 406];
/** retry rounds after a failed app-state fetch; WA Web keeps retrying for days, a socket gives up sooner */
export const APP_STATE_FETCH_MAX_RETRIES = 3;
/**
 * longest wait between two app-state fetch rounds inside one sync; a longer server backoff is not waited for there:
 * the collection gets a not-before deadline and is fetched again by a timer once it passes
 */
export const APP_STATE_FETCH_MAX_DELAY_MS = 10000;
/** WA Web WAWebSyncd: the longest app-state retry delay (1 h), whatever the server backoff asks for */
export const APP_STATE_FETCH_MAX_BACKOFF_MS = 60 * 60 * 1000;
/**
 * WA Web WAWebSyncdServerSync (C = 500): one sync attempt sends at most 500 IQ rounds; collections still
 * asking for more patches after that are retried later (ErrorRetry) instead of being looped on
 */
export const APP_STATE_SYNC_MAX_ROUNDS = 500;
/**
 * WA Web WAWebSyncdServerSync (v = 419) / WAWebSyncdResponseParser: the resource-limit code. With AB 42960
 * (syncd_no_retry_on_resource_limit_enabled, default off) it is ErrorResourceLimit -- not retried, the collection
 * syncs again with the next trigger; with the prop off it is retryable like any other code
 */
export const APP_STATE_RESOURCE_LIMIT_CODE = 419;
/**
 * WA Web WAWebSyncdConst FINITE_FAILURE_EXPIRY_DURATION (2 days): a collection that has kept failing to sync this
 * long since its first failure is fatal (WAWebSyncd getExpiredCollections / hasFiniteFailureExpired; WA Web logs
 * out). The fork's fatal is a snapshot of the collection (CUSTOMIZATIONS §9)
 */
export const APP_STATE_FAILURE_EXPIRY_MS = 2 * 24 * 60 * 60 * 1000;
/** WA Web WAWebSyncdCollectionsStateMachine.hasFiniteFailureExpired: failing for more than 2 days */
export const isAppStateFailureExpired = (state, now = Date.now()) => typeof state?.failingSince === 'number' && state.failingSince + APP_STATE_FAILURE_EXPIRY_MS < now;
/**
 * WA Web WAWebSyncdServerSync: a fetch failing with 400/404/405/406 is fatal; anything else, a
 * timeout included, is retryable (honouring the server backoff). A closed connection ends the sync.
 */
export const classifyAppStateFetchError = (error) => {
    if (error?.output?.statusCode === DisconnectReason.connectionClosed) {
        return { kind: 'closed' };
    }
    const code = typeof error?.data === 'number' && !isNaN(error.data) ? error.data : undefined;
    if (code !== undefined && APP_STATE_FATAL_FETCH_CODES.includes(code)) {
        return { kind: 'fatal', code };
    }
    const backoff = Number(error?.backoff);
    return { kind: 'retryable', code, ...(backoff > 0 ? { backoffMs: backoff * 1000 } : {}) };
};
/** WA Web WAWebSyncd: min(max(2^retry s, server backoff), cap); WA Web caps at 1 h */
export const appStateFetchRetryDelayMs = (retry, serverBackoffMs = 0) => Math.min(Math.max(2 ** retry * 1000, serverBackoffMs), APP_STATE_FETCH_MAX_DELAY_MS);
export const encodeSyncdPatch = async ({ type, index, syncAction, apiVersion, operation }, myAppStateKeyId, state, getAppStateSyncKey) => {
    const key = !!myAppStateKeyId ? await getAppStateSyncKey(myAppStateKeyId) : undefined;
    if (!key) {
        throw new Boom(`myAppStateKey ("${myAppStateKeyId}") not present`, { data: { isMissingKey: true } });
    }
    const encKeyId = Buffer.from(myAppStateKeyId, 'base64');
    state = { ...state, indexValueMap: { ...state.indexValueMap } };
    const indexBuffer = Buffer.from(JSON.stringify(index));
    const dataProto = proto.SyncActionData.fromObject({
        index: indexBuffer,
        value: syncAction,
        padding: new Uint8Array(0),
        version: apiVersion
    });
    const encoded = proto.SyncActionData.encode(dataProto).finish();
    const keyValue = mutationKeys(key.keyData);
    const encValue = aesEncrypt(encoded, keyValue.valueEncryptionKey);
    const valueMac = generateMac(operation, encValue, encKeyId, keyValue.valueMacKey);
    const indexMac = hmacSign(indexBuffer, keyValue.indexKey);
    // update LT hash
    const generator = makeLtHashGenerator(state);
    generator.mix({ indexMac, valueMac, operation });
    Object.assign(state, generator.finish());
    state.version += 1;
    const snapshotMac = generateSnapshotMac(state.hash, state.version, type, keyValue.snapshotMacKey);
    const patch = {
        patchMac: generatePatchMac(snapshotMac, [valueMac], state.version, type, keyValue.patchMacKey),
        snapshotMac: snapshotMac,
        keyId: { id: encKeyId },
        mutations: [
            {
                operation: operation,
                record: {
                    index: {
                        blob: indexMac
                    },
                    value: {
                        blob: Buffer.concat([encValue, valueMac])
                    },
                    keyId: { id: encKeyId }
                }
            }
        ]
    };
    const base64Index = indexMac.toString('base64');
    state.indexValueMap[base64Index] = { valueMac };
    return { patch, state };
};
/**
 * Decrypts and checks every record of a patch or snapshot. A missing key throws isMissingKey (WA Web "Blocked");
 * any other bad record makes the whole patch / snapshot fatal (WA Web WAWebSyncdDecryptMutations, WAWebSyncdDecode,
 * WAWebSyncdValidateSyncActionProtobuf, WAWebSyncdValidateMutations): value MAC or index MAC mismatch, a value
 * that does not decrypt or decode, a missing / unparseable index, a missing action version, a SET without a value
 * or a timestamp. Nothing is skipped: a skipped record would leave the collection's LTHash wrong for good.
 */
export const decodeSyncdMutations = async (msgMutations, initialState, getAppStateSyncKey, onMutation, validateMacs, errorData = {}) => {
    const ltGenerator = makeLtHashGenerator(initialState);
    const derivedKeyCache = new Map();
    // indexKey used to HMAC sign record.index.blob
    // valueEncryptionKey used to AES-256-CBC encrypt record.value.blob[0:-32]
    // the remaining record.value.blob[0:-32] is the mac, it the HMAC sign of key.keyId + decoded proto data + length of bytes in keyId
    for (const msgMutation of msgMutations) {
        // if it's a syncdmutation, get the operation property
        // otherwise, if it's only a record -- it'll be a SET mutation
        const operation = 'operation' in msgMutation ? msgMutation.operation : proto.SyncdMutation.SyncdOperation.SET;
        const record = 'record' in msgMutation && !!msgMutation.record ? msgMutation.record : msgMutation;
        const keyId = keyIdOf(record.keyId?.id);
        const fatal = (message) => appStateFatalError(message, { ...errorData, keyId });
        // a missing key propagates (isMissingKey) so the orchestrator parks the collection (Blocked) and retries when
        // an APP_STATE_SYNC_KEY_SHARE arrives
        const key = await getKey(record.keyId.id);
        const content = record.value.blob;
        const encContent = content.subarray(0, -32);
        const ogValueMac = content.subarray(-32);
        if (validateMacs) {
            const contentHmac = generateMac(operation, encContent, record.keyId.id, key.valueMacKey);
            if (!constantTimeEqual(contentHmac, ogValueMac)) {
                throw fatal('decryption failure: valueMAC mismatch');
            }
        }
        let syncAction;
        try {
            syncAction = proto.SyncActionData.decode(aesDecrypt(encContent, key.valueEncryptionKey));
        }
        catch {
            throw fatal('decryption failure: undecryptable or undecodable sync action');
        }
        if (!syncAction.index?.length) {
            throw fatal('missing action index');
        }
        if (syncAction.version === null || syncAction.version === undefined) {
            throw fatal('missing action version');
        }
        if (operation === proto.SyncdMutation.SyncdOperation.SET) {
            if (!syncAction.value) {
                throw fatal('missing action value');
            }
            if (syncAction.value.timestamp === null || syncAction.value.timestamp === undefined) {
                throw fatal('missing action timestamp');
            }
        }
        if (validateMacs) {
            const hmac = hmacSign(syncAction.index, key.indexKey);
            if (!constantTimeEqual(hmac, record.index.blob)) {
                throw fatal('decryption failure: indexMAC mismatch');
            }
        }
        let index;
        try {
            index = JSON.parse(Buffer.from(syncAction.index).toString());
        }
        catch {
            throw fatal('unparseable action index');
        }
        onMutation({ syncAction, index, operation: operation });
        ltGenerator.mix({
            indexMac: record.index.blob,
            valueMac: ogValueMac,
            operation: operation
        });
    }
    return ltGenerator.finish();
    async function getKey(keyId) {
        const base64Key = Buffer.from(keyId).toString('base64');
        const cached = derivedKeyCache.get(base64Key);
        if (cached) {
            return cached;
        }
        const keyEnc = await getAppStateSyncKey(base64Key);
        if (!keyEnc) {
            throw new Boom(`failed to find key "${base64Key}" to decode mutation`, {
                data: { ...errorData, isMissingKey: true, keyId: base64Key, msgMutations }
            });
        }
        const keys = mutationKeys(keyEnc.keyData);
        derivedKeyCache.set(base64Key, keys);
        return keys;
    }
};
const isEmptyLtHash = (hash) => hash.every(byte => byte === 0);
/**
 * WA Web WAWebSyncdAntiTampering (q, before a MAC failure is judged): when the local state is out of step with the
 * patch -- its version is not the one before the patch, or its LTHash is empty past v1 -- the failure says nothing
 * about the patch: retryable, nothing applied
 */
const macFailurePrecheck = (local, patchVersion, data) => {
    if (local.version !== patchVersion - 1) {
        return appStateRetryableError(`patch v${patchVersion} does not follow local v${local.version}`, data);
    }
    if (isEmptyLtHash(local.hash) && patchVersion !== 1) {
        return appStateRetryableError(`empty local LTHash at patch v${patchVersion}`, data);
    }
    return undefined;
};
/**
 * Checks a patch's MAC and decodes its mutations on top of `initialState`, the collection state before the patch.
 * A patch MAC mismatch is fatal (WA Web WAWebSyncdAntiTampering "unable to validate patch mac") unless the precheck
 * makes it retryable.
 */
export const decodeSyncdPatch = async (msg, name, initialState, getAppStateSyncKey, onMutation, validateMacs) => {
    const version = toNumber(msg.version.version);
    const keyId = keyIdOf(msg.keyId?.id);
    if (validateMacs) {
        if (!keyId) {
            throw appStateFatalError(`patch ${name} v${version} names no key`, { name, version });
        }
        const mainKeyObj = await getAppStateSyncKey(keyId);
        if (!mainKeyObj) {
            throw new Boom(`failed to find key "${keyId}" to decode patch`, {
                data: { name, version, isMissingKey: true, keyId, msg }
            });
        }
        const mainKey = mutationKeys(mainKeyObj.keyData);
        const mutationmacs = msg.mutations.map(mutation => mutation.record.value.blob.slice(-32));
        const patchMac = generatePatchMac(msg.snapshotMac, mutationmacs, version, name, mainKey.patchMacKey);
        if (!constantTimeEqual(patchMac, msg.patchMac)) {
            throw (macFailurePrecheck(initialState, version, { name, version, keyId }) ??
                appStateFatalError(`unable to validate the patch MAC of ${name} v${version}`, { name, version, keyId }));
        }
    }
    const errorData = { name, version };
    return decodeSyncdMutations(msg.mutations, initialState, getAppStateSyncKey, onMutation, validateMacs, errorData);
};
export const extractSyncdPatches = async (result, options, mediaHosts) => {
    const syncNode = getBinaryNodeChild(result, 'sync');
    const collectionNodes = getBinaryNodeChildren(syncNode, 'collection');
    const final = {};
    await Promise.all(collectionNodes.map(async (collectionNode) => {
        const patchesNode = getBinaryNodeChild(collectionNode, 'patches');
        const patches = getBinaryNodeChildren(patchesNode || collectionNode, 'patch');
        const snapshotNode = getBinaryNodeChild(collectionNode, 'snapshot');
        const syncds = [];
        const name = collectionNode.attrs.name;
        const hasMorePatches = collectionNode.attrs.has_more_patches === 'true';
        // WA Web WAWebSyncdResponseParser: a per-collection failure is <collection type="error"><error code text/>
        let error;
        if (collectionNode.attrs.type === 'error') {
            const errorNode = getBinaryNodeChild(collectionNode, 'error');
            const code = Number(errorNode?.attrs.code);
            error = { code: isNaN(code) ? undefined : code, text: errorNode?.attrs.text };
        }
        let snapshot = undefined;
        if (snapshotNode && !!snapshotNode.content) {
            if (!Buffer.isBuffer(snapshotNode)) {
                snapshotNode.content = Buffer.from(Object.values(snapshotNode.content));
            }
            const blobRef = proto.ExternalBlobReference.decode(snapshotNode.content);
            const data = await downloadExternalBlob(blobRef, options, mediaHosts);
            snapshot = proto.SyncdSnapshot.decode(data);
        }
        for (let { content } of patches) {
            if (content) {
                if (!Buffer.isBuffer(content)) {
                    content = Buffer.from(Object.values(content));
                }
                const syncd = proto.SyncdPatch.decode(content);
                if (!syncd.version) {
                    syncd.version = { version: +collectionNode.attrs.version + 1 };
                }
                syncds.push(syncd);
            }
        }
        final[name] = { patches: syncds, hasMorePatches, snapshot, ...(error ? { error } : {}) };
    }));
    return final;
};
export const downloadExternalBlob = async (blob, options, mediaHosts) => {
    const stream = await downloadContentFromMessage(blob, 'md-app-state', { options, ...(await mediaHosts?.()) });
    const bufferArray = [];
    for await (const chunk of stream) {
        bufferArray.push(chunk);
    }
    return Buffer.concat(bufferArray);
};
export const downloadExternalPatch = async (blob, options, mediaHosts) => {
    const buffer = await downloadExternalBlob(blob, options, mediaHosts);
    const syncData = proto.SyncdMutations.decode(buffer);
    return syncData;
};
export const decodeSyncdSnapshot = async (name, snapshot, getAppStateSyncKey, minimumVersionNumber, validateMacs = true, logger) => {
    const newState = newLTHashState();
    newState.version = toNumber(snapshot.version.version);
    const mutationMap = {};
    const areMutationsRequired = typeof minimumVersionNumber === 'undefined' || newState.version > minimumVersionNumber;
    const { hash, indexValueMap } = await decodeSyncdMutations(snapshot.records, newState, getAppStateSyncKey, areMutationsRequired
        ? mutation => {
            const index = mutation.syncAction.index?.toString();
            mutationMap[index] = mutation;
        }
        : () => { }, validateMacs, { name, version: newState.version });
    newState.hash = hash;
    newState.indexValueMap = indexValueMap;
    if (validateMacs) {
        const keyId = keyIdOf(snapshot.keyId?.id);
        const keyEnc = keyId ? await getAppStateSyncKey(keyId) : undefined;
        if (!keyEnc) {
            throw new Boom(`failed to find key "${keyId}" to decode mutation`, {
                data: { name, version: newState.version, isMissingKey: true, keyId }
            });
        }
        const result = mutationKeys(keyEnc.keyData);
        const computedSnapshotMac = generateSnapshotMac(newState.hash, newState.version, name, result.snapshotMacKey);
        if (!constantTimeEqual(snapshot.mac, computedSnapshotMac)) {
            // WA Web WAWebSyncdAntiTampering: a snapshot whose MAC does not verify is fatal -- no record of it is
            // skipped any more, so the mismatch means the snapshot itself is bad
            logger?.warn({ name, version: newState.version, keyId }, 'snapshot MAC mismatch, dropping the snapshot');
            throw appStateFatalError(`snapshot MAC mismatch for ${name} v${newState.version}`, {
                name,
                version: newState.version,
                keyId
            });
        }
    }
    return {
        state: newState,
        mutationMap
    };
};
export const decodePatches = async (name, syncds, initial, getAppStateSyncKey, options, minimumVersionNumber, logger, validateMacs = true, mediaHosts) => {
    const newState = {
        ...initial,
        indexValueMap: { ...initial.indexValueMap }
    };
    const mutationMap = {};
    // WA Web WAWebSyncdCollectionHandler: each patch is applied whole or not at all, none of its records skipped; a
    // patch that fails throws, and the caller drops the batch (nothing of it is stored). The rules per patch:
    // - at or below the local version: already applied, skipped (`:2645-2659`)
    // - past local + 1 (on a synced collection): patches are missing, fatal (`:352-417`)
    // - patch MAC, record MAC, decrypt or decode failure: fatal (retryable when the precheck says local state is off)
    // - LTHash (snapshot MAC) mismatch with a valid patch MAC: tolerated, applied with the local LTHash
    //   (WAWebSyncdAntiTampering `:716-770`, whatsmeow 2987013f)
    for (const syncd of syncds) {
        const { version, keyId, snapshotMac } = syncd;
        const patchVersion = toNumber(version.version);
        const patchKeyId = keyIdOf(keyId?.id);
        if (newState.version && patchVersion <= newState.version) {
            logger?.debug({ name, version: patchVersion, local: newState.version }, 'skipping an app state patch already applied');
            continue;
        }
        if (newState.version && patchVersion > newState.version + 1) {
            throw appStateFatalError(`${name} is missing patches between v${newState.version} and v${patchVersion}`, {
                name,
                version: patchVersion,
                keyId: patchKeyId
            });
        }
        if (syncd.externalMutations) {
            logger?.trace({ name, version }, 'downloading external patch');
            const ref = await downloadExternalPatch(syncd.externalMutations, options, mediaHosts);
            logger?.debug({ name, version, mutations: ref.mutations.length }, 'downloaded external patch');
            syncd.mutations?.push(...ref.mutations);
        }
        const shouldMutate = typeof minimumVersionNumber === 'undefined' || patchVersion > minimumVersionNumber;
        const patchMutations = {};
        // decoded on top of the state before the patch (the MAC precheck compares its version)
        const decodeResult = await decodeSyncdPatch(syncd, name, newState, getAppStateSyncKey, shouldMutate
            ? mutation => {
                const index = mutation.syncAction.index?.toString();
                patchMutations[index] = mutation;
            }
            : () => { }, validateMacs);
        if (validateMacs) {
            const keyEnc = patchKeyId ? await getAppStateSyncKey(patchKeyId) : undefined;
            if (!keyEnc) {
                throw new Boom(`failed to find key "${patchKeyId}" to decode mutation`, {
                    data: { name, version: patchVersion, isMissingKey: true, keyId: patchKeyId }
                });
            }
            const result = mutationKeys(keyEnc.keyData);
            const computedSnapshotMac = generateSnapshotMac(decodeResult.hash, patchVersion, name, result.snapshotMacKey);
            if (!constantTimeEqual(snapshotMac, computedSnapshotMac)) {
                const notInStep = macFailurePrecheck(newState, patchVersion, { name, version: patchVersion, keyId: patchKeyId });
                if (notInStep) {
                    throw notInStep;
                }
                logger?.warn({ name, version: patchVersion, keyId: patchKeyId }, 'LTHash mismatch on a patch with a valid patch MAC, applying it with the local LTHash');
            }
        }
        newState.version = patchVersion;
        newState.hash = decodeResult.hash;
        newState.indexValueMap = decodeResult.indexValueMap;
        Object.assign(mutationMap, patchMutations);
        // clear memory used up by the mutations
        syncd.mutations = [];
    }
    return { state: newState, mutationMap };
};
export const chatModificationToAppPatch = (mod, jid) => {
    const OP = proto.SyncdMutation.SyncdOperation;
    const getMessageRange = (lastMessages) => {
        let messageRange;
        if (Array.isArray(lastMessages)) {
            const lastMsg = lastMessages[lastMessages.length - 1];
            messageRange = {
                lastMessageTimestamp: lastMsg?.messageTimestamp,
                messages: lastMessages?.length
                    ? lastMessages.map(m => {
                        if (!m.key?.id || !m.key?.remoteJid) {
                            throw new Boom('Incomplete key', { statusCode: 400, data: m });
                        }
                        if (isJidGroup(m.key.remoteJid) && !m.key.fromMe && !m.key.participant) {
                            throw new Boom('Expected not from me message to have participant', { statusCode: 400, data: m });
                        }
                        if (!m.messageTimestamp || !toNumber(m.messageTimestamp)) {
                            throw new Boom('Missing timestamp in last message list', { statusCode: 400, data: m });
                        }
                        if (m.key.participant) {
                            m.key.participant = jidNormalizedUser(m.key.participant);
                        }
                        return m;
                    })
                    : undefined
            };
        }
        else {
            messageRange = lastMessages;
        }
        return messageRange;
    };
    let patch;
    if ('mute' in mod) {
        patch = {
            syncAction: {
                muteAction: {
                    muted: !!mod.mute,
                    muteEndTimestamp: mod.mute || undefined
                }
            },
            index: ['mute', jid],
            type: 'regular_high',
            apiVersion: 2,
            operation: OP.SET
        };
    }
    else if ('archive' in mod) {
        patch = {
            syncAction: {
                archiveChatAction: {
                    archived: !!mod.archive,
                    messageRange: getMessageRange(mod.lastMessages)
                }
            },
            index: ['archive', jid],
            type: 'regular_low',
            apiVersion: 3,
            operation: OP.SET
        };
    }
    else if ('markRead' in mod) {
        patch = {
            syncAction: {
                markChatAsReadAction: {
                    read: mod.markRead,
                    messageRange: getMessageRange(mod.lastMessages)
                }
            },
            index: ['markChatAsRead', jid],
            type: 'regular_low',
            apiVersion: 3,
            operation: OP.SET
        };
    }
    else if ('deleteForMe' in mod) {
        const { timestamp, key, deleteMedia } = mod.deleteForMe;
        patch = {
            syncAction: {
                deleteMessageForMeAction: {
                    deleteMedia,
                    messageTimestamp: timestamp
                }
            },
            index: ['deleteMessageForMe', jid, key.id, key.fromMe ? '1' : '0', '0'],
            type: 'regular_high',
            apiVersion: 3,
            operation: OP.SET
        };
    }
    else if ('clear' in mod) {
        patch = {
            syncAction: {
                clearChatAction: {
                    messageRange: getMessageRange(mod.lastMessages)
                }
            },
            index: ['clearChat', jid, '1' /*the option here is 0 when keep starred messages is enabled*/, '0'],
            type: 'regular_high',
            apiVersion: 6,
            operation: OP.SET
        };
    }
    else if ('pin' in mod) {
        patch = {
            syncAction: {
                pinAction: {
                    pinned: !!mod.pin
                }
            },
            index: ['pin_v1', jid],
            type: 'regular_low',
            apiVersion: 5,
            operation: OP.SET
        };
    }
    else if ('contact' in mod) {
        patch = {
            syncAction: {
                contactAction: mod.contact || {}
            },
            index: ['contact', jid],
            type: 'critical_unblock_low',
            apiVersion: 2,
            operation: mod.contact ? OP.SET : OP.REMOVE
        };
    }
    else if ('disableLinkPreviews' in mod) {
        patch = {
            syncAction: {
                privacySettingDisableLinkPreviewsAction: mod.disableLinkPreviews || {}
            },
            index: ['setting_disableLinkPreviews'],
            type: 'regular',
            apiVersion: 8,
            operation: OP.SET
        };
    }
    else if ('star' in mod) {
        const key = mod.star.messages[0];
        patch = {
            syncAction: {
                starAction: {
                    starred: !!mod.star.star
                }
            },
            index: ['star', jid, key.id, key.fromMe ? '1' : '0', '0'],
            type: 'regular_low',
            apiVersion: 2,
            operation: OP.SET
        };
    }
    else if ('delete' in mod) {
        patch = {
            syncAction: {
                deleteChatAction: {
                    messageRange: getMessageRange(mod.lastMessages)
                }
            },
            index: ['deleteChat', jid, '1'],
            type: 'regular_high',
            apiVersion: 6,
            operation: OP.SET
        };
    }
    else if ('pushNameSetting' in mod) {
        patch = {
            syncAction: {
                pushNameSetting: {
                    name: mod.pushNameSetting
                }
            },
            index: ['setting_pushName'],
            type: 'critical_block',
            apiVersion: 1,
            operation: OP.SET
        };
    }
    else if ('quickReply' in mod) {
        patch = {
            syncAction: {
                quickReplyAction: {
                    count: 0,
                    deleted: mod.quickReply.deleted || false,
                    keywords: [],
                    message: mod.quickReply.message || '',
                    shortcut: mod.quickReply.shortcut || ''
                }
            },
            index: ['quick_reply', mod.quickReply.timestamp || String(Math.floor(Date.now() / 1000))],
            type: 'regular',
            apiVersion: 2,
            operation: OP.SET
        };
    }
    else if ('addLabel' in mod) {
        patch = {
            syncAction: {
                labelEditAction: {
                    name: mod.addLabel.name,
                    color: mod.addLabel.color,
                    predefinedId: mod.addLabel.predefinedId,
                    deleted: mod.addLabel.deleted
                }
            },
            index: ['label_edit', mod.addLabel.id],
            type: 'regular',
            apiVersion: 3,
            operation: OP.SET
        };
    }
    else if ('addChatLabel' in mod) {
        patch = {
            syncAction: {
                labelAssociationAction: {
                    labeled: true
                }
            },
            index: [LabelAssociationType.Chat, mod.addChatLabel.labelId, jid],
            type: 'regular',
            apiVersion: 3,
            operation: OP.SET
        };
    }
    else if ('removeChatLabel' in mod) {
        patch = {
            syncAction: {
                labelAssociationAction: {
                    labeled: false
                }
            },
            index: [LabelAssociationType.Chat, mod.removeChatLabel.labelId, jid],
            type: 'regular',
            apiVersion: 3,
            operation: OP.SET
        };
    }
    else if ('addMessageLabel' in mod) {
        patch = {
            syncAction: {
                labelAssociationAction: {
                    labeled: true
                }
            },
            index: [LabelAssociationType.Message, mod.addMessageLabel.labelId, jid, mod.addMessageLabel.messageId, '0', '0'],
            type: 'regular',
            apiVersion: 3,
            operation: OP.SET
        };
    }
    else if ('removeMessageLabel' in mod) {
        patch = {
            syncAction: {
                labelAssociationAction: {
                    labeled: false
                }
            },
            index: [
                LabelAssociationType.Message,
                mod.removeMessageLabel.labelId,
                jid,
                mod.removeMessageLabel.messageId,
                '0',
                '0'
            ],
            type: 'regular',
            apiVersion: 3,
            operation: OP.SET
        };
    }
    else if ('groupHistoryToggle' in mod) {
        // WA Web WAWebGroupHistoryToggleSync: regular_low, index [group_history_toggle, group], version 1, mode ON / OFF
        const { GROUP_HISTORY_TOGGLE_MODE_ON, GROUP_HISTORY_TOGGLE_MODE_OFF } = proto.SyncActionValue.GroupHistoryToggleAction.GroupHistoryToggleMode;
        patch = {
            syncAction: {
                groupHistoryToggleAction: {
                    groupHistoryToggleMode: mod.groupHistoryToggle ? GROUP_HISTORY_TOGGLE_MODE_ON : GROUP_HISTORY_TOGGLE_MODE_OFF
                }
            },
            index: ['group_history_toggle', jid],
            type: 'regular_low',
            apiVersion: 1,
            operation: OP.SET
        };
    }
    else {
        throw new Boom('not supported');
    }
    patch.syncAction.timestamp = Date.now();
    return patch;
};
export const processSyncAction = (syncAction, ev, me, initialSyncOpts, logger) => {
    const isInitialSync = !!initialSyncOpts;
    const accountSettings = initialSyncOpts?.accountSettings;
    logger?.trace({ syncAction, initialSync: !!initialSyncOpts }, 'processing sync action');
    const { syncAction: { value: action }, index: [type, id, msgId, fromMe], operation } = syncAction;
    // WA Web WAWebSyncdCollectionHandler: a REMOVE reaches a handler as { operation: "remove", indexParts } with no
    // value, and most handlers only act on "set" (mute, archive, star, labels, markChatAsRead, lockChat, pushName,
    // deleteMessageForMe, ...). Here a REMOVE carries the removed value, which made it act like a SET.
    if (operation === proto.SyncdMutation.SyncdOperation.REMOVE) {
        if (type === 'contact') {
            // WA Web WAWebContactSync: not for a LID or bot index; the contact stays, its saved name goes
            // (WAWebApiContact.setNotAddressBookContacts; whatsmeow 93ce5f1e)
            if (id && !isLidUser(id) && !isHostedLidUser(id) && !isJidMetaAI(id) && !isPnBot(id)) {
                ev.emit('contacts.update', [{ id, name: undefined }]);
            }
        }
        else if (type === 'lid_contact') {
            // WA Web WAWebLidContactSync: a removed (username) contact keeps its row without its saved name / username
            if (id && isLidUser(id)) {
                ev.emit('contacts.update', [{ id, name: undefined, username: undefined }]);
            }
        }
        else if (action?.nctSaltSyncAction || type === 'nct_salt_sync') {
            // the NCT salt is cleared (CUSTOMIZATIONS §5)
            logger?.info({ operation }, 'nct_salt_sync received');
            ev.emit('creds.update', { nctSalt: undefined });
        }
        else {
            logger?.debug({ index: syncAction.index }, 'ignoring an app state REMOVE its handler does not act on');
        }
        return;
    }
    if (action?.muteAction) {
        ev.emit('chats.update', [
            {
                id,
                muteEndTime: action.muteAction?.muted ? toNumber(action.muteAction.muteEndTimestamp) : null,
                conditional: getChatUpdateConditional(id, undefined)
            }
        ]);
    }
    else if (action?.archiveChatAction || type === 'archive' || type === 'unarchive') {
        // okay so we've to do some annoying computation here
        // when we're initially syncing the app state
        // there are a few cases we need to handle
        // 1. if the account unarchiveChats setting is true
        //   a. if the chat is archived, and no further messages have been received -- simple, keep archived
        //   b. if the chat was archived, and the user received messages from the other person afterwards
        //		then the chat should be marked unarchved --
        //		we compare the timestamp of latest message from the other person to determine this
        // 2. if the account unarchiveChats setting is false -- then it doesn't matter,
        //	it'll always take an app state action to mark in unarchived -- which we'll get anyway
        const archiveAction = action?.archiveChatAction;
        const isArchived = archiveAction ? archiveAction.archived : type === 'archive';
        // // basically we don't need to fire an "archive" update if the chat is being marked unarchvied
        // // this only applies for the initial sync
        // if(isInitialSync && !isArchived) {
        // 	isArchived = false
        // }
        const msgRange = !accountSettings?.unarchiveChats ? undefined : archiveAction?.messageRange;
        // logger?.debug({ chat: id, syncAction }, 'message range archive')
        ev.emit('chats.update', [
            {
                id,
                archived: isArchived,
                conditional: getChatUpdateConditional(id, msgRange)
            }
        ]);
    }
    else if (action?.markChatAsReadAction) {
        const markReadAction = action.markChatAsReadAction;
        // basically we don't need to fire an "read" update if the chat is being marked as read
        // because the chat is read by default
        // this only applies for the initial sync
        const isNullUpdate = isInitialSync && markReadAction.read;
        ev.emit('chats.update', [
            {
                id,
                unreadCount: isNullUpdate ? null : !!markReadAction?.read ? 0 : -1,
                conditional: getChatUpdateConditional(id, markReadAction?.messageRange)
            }
        ]);
    }
    else if (action?.contactAction) {
        const lidJid = action.contactAction.lidJid;
        const idIsPn = isPnUser(id);
        const phoneNumber = idIsPn ? id : action.contactAction.pnJid || undefined;
        ev.emit('contacts.upsert', [
            {
                id: id,
                name: action.contactAction.fullName || action.contactAction.firstName || action.contactAction.username || undefined,
                lid: lidJid || undefined,
                phoneNumber
            }
        ]);
        if (lidJid && isLidUser(lidJid) && idIsPn) {
            ev.emit('lid-mapping.update', { lid: lidJid, pn: id });
        }
    }
    else if (action?.deleteMessageForMeAction || type === 'deleteMessageForMe') {
        ev.emit('messages.delete', {
            keys: [
                {
                    remoteJid: id,
                    id: msgId,
                    fromMe: fromMe === '1'
                }
            ]
        });
    }
    else if (action?.contactAction) {
        ev.emit('contacts.upsert', [
            {
                id: id,
                name: action.contactAction.fullName,
                lid: action.contactAction.lidJid || undefined,
                phoneNumber: action.contactAction.pnJid || undefined
            }
        ]);
    }
    else if (action?.pushNameSetting) {
        const name = action?.pushNameSetting?.name;
        if (name && me?.name !== name) {
            ev.emit('creds.update', { me: { ...me, name } });
        }
    }
    else if (action?.pinAction) {
        ev.emit('chats.update', [
            {
                id,
                pinned: action.pinAction?.pinned ? toNumber(action.timestamp) : null,
                conditional: getChatUpdateConditional(id, undefined)
            }
        ]);
    }
    else if (action?.unarchiveChatsSetting) {
        const unarchiveChats = !!action.unarchiveChatsSetting.unarchiveChats;
        ev.emit('creds.update', { accountSettings: { unarchiveChats } });
        logger?.info(`archive setting updated => '${action.unarchiveChatsSetting.unarchiveChats}'`);
        if (accountSettings) {
            accountSettings.unarchiveChats = unarchiveChats;
        }
    }
    else if (action?.starAction || type === 'star') {
        let starred = action?.starAction?.starred;
        if (typeof starred !== 'boolean') {
            starred = syncAction.index[syncAction.index.length - 1] === '1';
        }
        ev.emit('messages.update', [
            {
                key: { remoteJid: id, id: msgId, fromMe: fromMe === '1' },
                update: { starred }
            }
        ]);
    }
    else if (action?.deleteChatAction || type === 'deleteChat') {
        if (!isInitialSync) {
            ev.emit('chats.delete', [id]);
        }
    }
    else if (action?.labelEditAction) {
        const { name, color, deleted, predefinedId } = action.labelEditAction;
        ev.emit('labels.edit', {
            id: id,
            name: name,
            color: color,
            deleted: deleted,
            predefinedId: predefinedId ? String(predefinedId) : undefined
        });
    }
    else if (action?.labelAssociationAction) {
        ev.emit('labels.association', {
            type: action.labelAssociationAction.labeled ? 'add' : 'remove',
            association: type === LabelAssociationType.Chat
                ? {
                    type: LabelAssociationType.Chat,
                    chatId: syncAction.index[2],
                    labelId: syncAction.index[1]
                }
                : {
                    type: LabelAssociationType.Message,
                    chatId: syncAction.index[2],
                    messageId: syncAction.index[3],
                    labelId: syncAction.index[1]
                }
        });
    }
    else if (action?.localeSetting?.locale) {
        ev.emit('settings.update', { setting: 'locale', value: action.localeSetting.locale });
    }
    else if (action?.timeFormatAction) {
        ev.emit('settings.update', { setting: 'timeFormat', value: action.timeFormatAction });
    }
    else if (action?.pnForLidChatAction) {
        if (action.pnForLidChatAction.pnJid) {
            ev.emit('lid-mapping.update', { lid: id, pn: action.pnForLidChatAction.pnJid });
        }
    }
    else if (action?.privacySettingRelayAllCalls) {
        ev.emit('settings.update', {
            setting: 'privacySettingRelayAllCalls',
            value: action.privacySettingRelayAllCalls
        });
    }
    else if (action?.statusPrivacy) {
        ev.emit('settings.update', { setting: 'statusPrivacy', value: action.statusPrivacy });
    }
    else if (action?.groupHistoryToggleAction || type === 'group_history_toggle') {
        // WA Web WAWebGroupHistoryToggleSync: a SET with an ON / OFF mode on a group index; anything else is malformed
        const { GROUP_HISTORY_TOGGLE_MODE_ON, GROUP_HISTORY_TOGGLE_MODE_OFF } = proto.SyncActionValue.GroupHistoryToggleAction.GroupHistoryToggleMode;
        const mode = action?.groupHistoryToggleAction?.groupHistoryToggleMode;
        if (id && isJidGroup(id) && (mode === GROUP_HISTORY_TOGGLE_MODE_ON || mode === GROUP_HISTORY_TOGGLE_MODE_OFF)) {
            ev.emit('chats.update', [{ id, groupHistoryToggle: mode === GROUP_HISTORY_TOGGLE_MODE_ON }]);
        }
        else {
            logger?.debug({ id, mode }, 'ignoring a malformed group history toggle');
        }
    }
    else if (action?.lockChatAction) {
        ev.emit('chats.lock', { id: id, locked: !!action.lockChatAction.locked });
    }
    else if (action?.privacySettingDisableLinkPreviewsAction) {
        ev.emit('settings.update', {
            setting: 'disableLinkPreviews',
            value: action.privacySettingDisableLinkPreviewsAction
        });
    }
    else if (action?.notificationActivitySettingAction?.notificationActivitySetting) {
        ev.emit('settings.update', {
            setting: 'notificationActivitySetting',
            value: action.notificationActivitySettingAction.notificationActivitySetting
        });
    }
    else if (action?.lidContactAction) {
        ev.emit('contacts.upsert', [
            {
                id: id,
                name: action.lidContactAction.fullName ||
                    action.lidContactAction.firstName ||
                    action.lidContactAction.username ||
                    undefined,
                username: action.lidContactAction.username || undefined,
                lid: id,
                phoneNumber: undefined
            }
        ]);
    }
    else if (action?.privacySettingChannelsPersonalisedRecommendationAction) {
        ev.emit('settings.update', {
            setting: 'channelsPersonalisedRecommendation',
            value: action.privacySettingChannelsPersonalisedRecommendationAction
        });
    }
    else if (action?.nctSaltSyncAction) {
        // Worth surfacing: the NCT salt is server-issued and gates cstoken (and therefore the
        // 463 reach-out accounting). Accounts that have never been issued one carry no
        // nct_salt_sync mutation at all, so this line is the only positive signal it arrived.
        logger?.info({ operation, saltLen: action.nctSaltSyncAction.salt?.length }, 'nct_salt_sync received');
        // NCT salt for cstoken derivation — account-level, persisted in creds.
        // SET stores the new salt (rotations arrive as SET); a REMOVE clears it (above).
        ev.emit('creds.update', { nctSalt: action.nctSaltSyncAction.salt ?? undefined });
    }
    else {
        logger?.debug({ syncAction, id }, 'unprocessable update');
    }
    function getChatUpdateConditional(id, msgRange) {
        return isInitialSync
            ? data => {
                const chat = data.historySets.chats[id] || data.chatUpserts[id];
                if (chat) {
                    return msgRange ? isValidPatchBasedOnMessageRange(chat, msgRange) : true;
                }
            }
            : undefined;
    }
    function isValidPatchBasedOnMessageRange(chat, msgRange) {
        const lastMsgTimestamp = Number(msgRange?.lastMessageTimestamp || msgRange?.lastSystemMessageTimestamp || 0);
        const chatLastMsgTimestamp = Number(chat?.lastMessageRecvTimestamp || 0);
        return lastMsgTimestamp >= chatLastMsgTimestamp;
    }
};
//# sourceMappingURL=chat-utils.js.map