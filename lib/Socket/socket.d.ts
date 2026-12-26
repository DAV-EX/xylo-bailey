import { Boom } from '@hapi/boom';
import type { SocketConfig } from '../Types/index.js';
import { type BinaryNode } from '../WABinary/index.js';
import { BinaryInfo } from '../WAM/BinaryInfo.js';
import { type UsernameLookupResult, USyncQuery } from '../WAUSync/index.js';
import { WebSocketClient } from './Client/index.js';
/** A pairing-code link in progress (WA Web WAWebAltDeviceLinkingApi state, in memory only) */
export type PendingPairingCode = {
    /** the phone number's jid companion_hello named */
    jid: string;
    code: string;
    /** link_code_pairing_ref of the companion_hello reply; primary_hello must carry the same */
    ref?: Buffer;
    requestedAt: number;
    primaryHelloAttempts: number;
};
export declare const makeSocket: (config: SocketConfig) => {
    type: "md";
    ws: WebSocketClient;
    ev: any;
    authState: {
        creds: import("../Types/index.js").AuthenticationCreds;
        keys: import("../Types/index.js").SignalKeyStore & {
            isInTransaction: () => boolean;
            transaction<T>(exec: () => Promise<T>, key: string): Promise<T>;
            exitTransaction<T>(work: () => Promise<T>): Promise<T>;
            sessionTransaction?<T>(names: string[], work: () => Promise<T>): Promise<T>;
        } & Required<Pick<import("../Types/index.js").SignalKeyStoreWithTransaction, "sessionTransaction">>;
    };
    signalRepository: import("../Types/index.js").SignalRepositoryWithLIDStore;
    logger: import("../Utils/logger.js").ILogger;
    readonly user: import("../Types/index.js").Contact | undefined;
    generateMessageTag: () => string;
    query: (node: BinaryNode, timeoutMs?: number) => Promise<any>;
    refreshMediaConn: (forceGet?: boolean) => Promise<import("../Types/index.js").MediaConnInfo>;
    getMediaDownloadHosts: import("../Utils/index.js").MediaHostsProvider;
    waitForMessage: <T>(msgId: string, timeoutMs?: number | undefined, signal?: AbortSignal) => Promise<T>;
    waitForSocketOpen: () => Promise<void>;
    sendRawMessage: (data: Uint8Array | Buffer) => Promise<void>;
    sendNode: (frame: BinaryNode) => Promise<void>;
    /** offline delivery pull loop (WA Web WAWebOfflineHandler) */
    offlineBatch: {
        start(): void;
        onOfflineStanza(): void;
        onBacklogProcessed(): void;
        setBacklogCounter(counter: () => number): void;
        stop: () => void;
        isActive: () => boolean;
    };
    logout: (msg?: string) => Promise<void>;
    end: (error: Error | undefined) => void;
    onUnexpectedError: (err: Error | Boom, msg: string) => void;
    uploadPreKeys: (count?: number, retryCount?: number) => Promise<void>;
    refillPreKeys: () => Promise<void> | undefined;
    uploadPreKeysToServerIfRequired: () => Promise<void>;
    digestKeyBundle: () => Promise<void>;
    rotateSignedPreKey: () => Promise<void>;
    requestPairingCode: (phoneNumber: string, customPairingCode?: string) => Promise<string>;
    /** the pairing-code link requestPairingCode started on this connection, if WhatsApp accepted it */
    getPendingPairingCode: () => PendingPairingCode | undefined;
    wamBuffer: BinaryInfo;
    /** Waits for the connection to WA to reach a state */
    waitForConnectionUpdate: (check: (u: Partial<import("../Types/index.js").ConnectionState>) => Promise<boolean | undefined>, timeoutMs?: number) => Promise<void>;
    sendWAMBuffer: (wamBuffer: Buffer) => Promise<any>;
    executeUSyncQuery: (usyncQuery: USyncQuery) => Promise<import("../index.js").USyncQueryResult | undefined>;
    onWhatsApp: (...phoneNumber: string[]) => Promise<{
        jid: string;
        exists: boolean;
        lid?: string;
    }[] | undefined>;
    resolveUsername: (handle: string, usernameKey?: string) => Promise<UsernameLookupResult>;
    updateServerTimeOffset: ({ attrs }: BinaryNode) => void;
    /** Server-corrected wall clock (ms): Date.now() adjusted by the measured server time offset. */
    getServerTime: () => number;
    getUnifiedSessionId: () => string;
    disposables: (() => void)[];
};
//# sourceMappingURL=socket.d.ts.map