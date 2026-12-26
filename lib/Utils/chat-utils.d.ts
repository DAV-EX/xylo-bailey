import { Boom } from '@hapi/boom';
import { proto } from '../../WAProto/index.js';
import type { BaileysEventEmitter, ChatModification, ChatMutation, Contact, InitialAppStateSyncOptions, LTHashState, WAPatchCreate, WAPatchName } from '../Types/index.js';
import { type BinaryNode } from '../WABinary/index.js';
import type { ILogger } from './logger.js';
import { type MediaHostsProvider } from './messages-media.js';
type FetchAppStateSyncKey = (keyId: string) => Promise<proto.Message.IAppStateSyncKeyData | null | undefined>;
export type ChatMutationMap = {
    [index: string]: ChatMutation;
};
type Mac = {
    indexMac: Uint8Array;
    valueMac: Uint8Array;
    operation: proto.SyncdMutation.SyncdOperation;
};
export declare const makeLtHashGenerator: ({ indexValueMap, hash }: Pick<LTHashState, "hash" | "indexValueMap">) => {
    mix: ({ indexMac, valueMac, operation }: Mac) => void;
    finish: () => {
        hash: Buffer<ArrayBuffer>;
        indexValueMap: {
            [indexMacBase64: string]: {
                valueMac: Uint8Array | Buffer;
            };
        };
    };
};
export declare const newLTHashState: () => LTHashState;
export declare const ensureLTHashStateVersion: (state: LTHashState) => LTHashState;
export declare const MAX_SYNC_ATTEMPTS = 2;
/**
 * Check if an error is a missing app state sync key.
 * WA Web treats these as "Blocked" (waits for key arrival), not fatal.
 * In Baileys we retry with a snapshot which may use a different key.
 */
export declare const isMissingKeyError: (error: any) => boolean;
/**
 * Determines if an app state sync error is unrecoverable.
 * TypeError indicates a WASM crash; otherwise we give up after MAX_SYNC_ATTEMPTS.
 * Missing keys are NOT checked here — they are handled separately as "Blocked".
 */
export declare const isAppStateSyncIrrecoverable: (error: any, attempts: number) => boolean;
/**
 * The one key-store lock every app-state writer takes: the resync, appPatch (whose resync runs nested in it) and the
 * key share. Not the me.id lock the sends hold, so an app-state round trip never stalls a send (upstream Baileys
 * #2587 A57). Nested transactions ignore their own key, so all three must use this same one.
 */
export declare const APP_STATE_LOCK_KEY = "app-state";
type AppStateErrorData = {
    name?: WAPatchName;
    version?: number;
    keyId?: string;
};
/**
 * WA Web SyncdFatalError: the patch (snapshot, record) cannot be trusted. WA Web logs out; the fork drops the batch
 * without applying any of it and forces a snapshot of the collection on the next attempt, within the retry budget
 * (CUSTOMIZATIONS §7: no logout for app state). Carries the key id (whatsmeow 307a2edf, 1956f968)
 */
export declare const appStateFatalError: (message: string, data: AppStateErrorData) => Boom<{
    isAppStateFatal: boolean;
    name?: WAPatchName;
    version?: number;
    keyId?: string;
}>;
export declare const isAppStateFatalError: (error: any) => boolean;
/**
 * WA Web SyncdRetryableError (WAWebSyncdAntiTampering precheck): a MAC failure explained by local state that is out
 * of step with the patch; nothing is applied and the collection is fetched again later, without a snapshot
 */
export declare const appStateRetryableError: (message: string, data: AppStateErrorData) => Boom<{
    isAppStateRetryable: boolean;
    name?: WAPatchName;
    version?: number;
    keyId?: string;
}>;
export declare const isAppStateRetryableError: (error: any) => boolean;
/** retry rounds after a failed app-state fetch; WA Web keeps retrying for days, a socket gives up sooner */
export declare const APP_STATE_FETCH_MAX_RETRIES = 3;
/**
 * longest wait between two app-state fetch rounds inside one sync; a longer server backoff is not waited for there:
 * the collection gets a not-before deadline and is fetched again by a timer once it passes
 */
export declare const APP_STATE_FETCH_MAX_DELAY_MS = 10000;
/** WA Web WAWebSyncd: the longest app-state retry delay (1 h), whatever the server backoff asks for */
export declare const APP_STATE_FETCH_MAX_BACKOFF_MS: number;
/**
 * WA Web WAWebSyncdServerSync (C = 500): one sync attempt sends at most 500 IQ rounds; collections still
 * asking for more patches after that are retried later (ErrorRetry) instead of being looped on
 */
export declare const APP_STATE_SYNC_MAX_ROUNDS = 500;
/**
 * WA Web WAWebSyncdServerSync (v = 419) / WAWebSyncdResponseParser: the resource-limit code. With AB 42960
 * (syncd_no_retry_on_resource_limit_enabled, default off) it is ErrorResourceLimit -- not retried, the collection
 * syncs again with the next trigger; with the prop off it is retryable like any other code
 */
export declare const APP_STATE_RESOURCE_LIMIT_CODE = 419;
/**
 * WA Web WAWebSyncdConst FINITE_FAILURE_EXPIRY_DURATION (2 days): a collection that has kept failing to sync this
 * long since its first failure is fatal (WAWebSyncd getExpiredCollections / hasFiniteFailureExpired; WA Web logs
 * out). The fork's fatal is a snapshot of the collection (CUSTOMIZATIONS §9)
 */
export declare const APP_STATE_FAILURE_EXPIRY_MS: number;
/** WA Web WAWebSyncdCollectionsStateMachine.hasFiniteFailureExpired: failing for more than 2 days */
export declare const isAppStateFailureExpired: (state: Pick<LTHashState, "failingSince"> | undefined, now?: number) => boolean;
export type AppStateFetchErrorClass = {
    /** fatal: never retried; retryable: retried after a backoff; closed: the connection is gone */
    kind: 'fatal' | 'retryable' | 'closed';
    /** the IQ error code */
    code?: number;
    /** the server's `<error backoff>` (seconds), in ms */
    backoffMs?: number;
};
/**
 * WA Web WAWebSyncdServerSync: a fetch failing with 400/404/405/406 is fatal; anything else, a
 * timeout included, is retryable (honouring the server backoff). A closed connection ends the sync.
 */
export declare const classifyAppStateFetchError: (error: any) => AppStateFetchErrorClass;
/** WA Web WAWebSyncd: min(max(2^retry s, server backoff), cap); WA Web caps at 1 h */
export declare const appStateFetchRetryDelayMs: (retry: number, serverBackoffMs?: number) => number;
export declare const encodeSyncdPatch: ({ type, index, syncAction, apiVersion, operation }: WAPatchCreate, myAppStateKeyId: string, state: LTHashState, getAppStateSyncKey: FetchAppStateSyncKey) => Promise<{
    patch: proto.ISyncdPatch;
    state: LTHashState;
}>;
/**
 * Decrypts and checks every record of a patch or snapshot. A missing key throws isMissingKey (WA Web "Blocked");
 * any other bad record makes the whole patch / snapshot fatal (WA Web WAWebSyncdDecryptMutations, WAWebSyncdDecode,
 * WAWebSyncdValidateSyncActionProtobuf, WAWebSyncdValidateMutations): value MAC or index MAC mismatch, a value
 * that does not decrypt or decode, a missing / unparseable index, a missing action version, a SET without a value
 * or a timestamp. Nothing is skipped: a skipped record would leave the collection's LTHash wrong for good.
 */
export declare const decodeSyncdMutations: (msgMutations: (proto.ISyncdMutation | proto.ISyncdRecord)[], initialState: LTHashState, getAppStateSyncKey: FetchAppStateSyncKey, onMutation: (mutation: ChatMutation) => void, validateMacs: boolean, errorData?: AppStateErrorData) => Promise<{
    hash: Buffer<ArrayBuffer>;
    indexValueMap: {
        [indexMacBase64: string]: {
            valueMac: Uint8Array | Buffer;
        };
    };
}>;
/**
 * Checks a patch's MAC and decodes its mutations on top of `initialState`, the collection state before the patch.
 * A patch MAC mismatch is fatal (WA Web WAWebSyncdAntiTampering "unable to validate patch mac") unless the precheck
 * makes it retryable.
 */
export declare const decodeSyncdPatch: (msg: proto.ISyncdPatch, name: WAPatchName, initialState: LTHashState, getAppStateSyncKey: FetchAppStateSyncKey, onMutation: (mutation: ChatMutation) => void, validateMacs: boolean) => Promise<{
    hash: Buffer<ArrayBuffer>;
    indexValueMap: {
        [indexMacBase64: string]: {
            valueMac: Uint8Array | Buffer;
        };
    };
}>;
export declare const extractSyncdPatches: (result: BinaryNode, options: RequestInit, mediaHosts?: MediaHostsProvider) => Promise<{
    critical_unblock_low: {
        patches: proto.ISyncdPatch[];
        hasMorePatches: boolean;
        snapshot?: proto.ISyncdSnapshot;
        /** set when the server answered the collection with `type="error"` */
        error?: {
            code?: number;
            text?: string;
        };
    };
    regular_high: {
        patches: proto.ISyncdPatch[];
        hasMorePatches: boolean;
        snapshot?: proto.ISyncdSnapshot;
        /** set when the server answered the collection with `type="error"` */
        error?: {
            code?: number;
            text?: string;
        };
    };
    regular_low: {
        patches: proto.ISyncdPatch[];
        hasMorePatches: boolean;
        snapshot?: proto.ISyncdSnapshot;
        /** set when the server answered the collection with `type="error"` */
        error?: {
            code?: number;
            text?: string;
        };
    };
    critical_block: {
        patches: proto.ISyncdPatch[];
        hasMorePatches: boolean;
        snapshot?: proto.ISyncdSnapshot;
        /** set when the server answered the collection with `type="error"` */
        error?: {
            code?: number;
            text?: string;
        };
    };
    regular: {
        patches: proto.ISyncdPatch[];
        hasMorePatches: boolean;
        snapshot?: proto.ISyncdSnapshot;
        /** set when the server answered the collection with `type="error"` */
        error?: {
            code?: number;
            text?: string;
        };
    };
}>;
export declare const downloadExternalBlob: (blob: proto.IExternalBlobReference, options: RequestInit, mediaHosts?: MediaHostsProvider) => Promise<Buffer<ArrayBuffer>>;
export declare const downloadExternalPatch: (blob: proto.IExternalBlobReference, options: RequestInit, mediaHosts?: MediaHostsProvider) => Promise<proto.SyncdMutations>;
export declare const decodeSyncdSnapshot: (name: WAPatchName, snapshot: proto.ISyncdSnapshot, getAppStateSyncKey: FetchAppStateSyncKey, minimumVersionNumber: number | undefined, validateMacs?: boolean, logger?: ILogger) => Promise<{
    state: LTHashState;
    mutationMap: ChatMutationMap;
}>;
export declare const decodePatches: (name: WAPatchName, syncds: proto.ISyncdPatch[], initial: LTHashState, getAppStateSyncKey: FetchAppStateSyncKey, options: RequestInit, minimumVersionNumber?: number, logger?: ILogger, validateMacs?: boolean, mediaHosts?: MediaHostsProvider) => Promise<{
    state: LTHashState;
    mutationMap: ChatMutationMap;
}>;
export declare const chatModificationToAppPatch: (mod: ChatModification, jid: string) => WAPatchCreate;
export declare const processSyncAction: (syncAction: ChatMutation, ev: BaileysEventEmitter, me: Contact, initialSyncOpts?: InitialAppStateSyncOptions, logger?: ILogger) => void;
export {};
//# sourceMappingURL=chat-utils.d.ts.map