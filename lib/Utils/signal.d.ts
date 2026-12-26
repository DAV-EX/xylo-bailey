import type { SignalRepositoryWithLIDStore } from '../Types/index.js';
import type { AuthenticationCreds, AuthenticationState, KeyPair, SignalIdentity, SignalKeyStore, SignedKeyPair } from '../Types/Auth.js';
import { type BinaryNode, type FullJid } from '../WABinary/index.js';
import type { USyncQueryResultList } from '../WAUSync/index.js';
import type { ILogger } from './logger.js';
export declare const createSignalIdentity: (wid: string, accountSignatureKey: Uint8Array) => SignalIdentity;
export declare const getPreKeys: ({ get }: SignalKeyStore, min: number, limit: number) => Promise<{
    [id: string]: KeyPair;
}>;
export declare const generateOrGetPreKeys: (creds: AuthenticationCreds, range: number) => {
    newPreKeys: {
        [id: number]: KeyPair;
    };
    lastPreKeyId: number;
    preKeysRange: readonly [number, number];
};
export declare const xmppSignedPreKey: (key: SignedKeyPair) => BinaryNode;
export declare const xmppPreKey: (pair: KeyPair, id: number) => BinaryNode;
export declare const extractE2ESessionFromRetryReceipt: (receipt: BinaryNode) => {
    registrationId: number;
    identityKey: Uint8Array<ArrayBufferLike> | Buffer<ArrayBufferLike>;
    signedPreKey: {
        keyId: number;
        publicKey: Uint8Array<ArrayBufferLike> | Buffer<ArrayBufferLike>;
        signature: Uint8Array<ArrayBufferLike> | Buffer<ArrayBufferLike>;
    };
    preKey: {
        keyId: number;
        publicKey: Uint8Array;
    } | undefined;
} | null;
/**
 * Builds a session from each device bundle of an encrypt key-fetch reply. A device whose bundle fails (a signed pre-key
 * its identity did not sign, a malformed key) gets no session and is skipped, logged with its jid; the rest of the
 * batch goes on, as WA Web WAWebProcessKeyBundle catches createSignalSession per device ("createSignalSession: failed
 * for device"). A send then leaves that device out. Returns the jids of the skipped devices
 */
export declare const parseAndInjectE2ESessions: (node: BinaryNode, repository: SignalRepositoryWithLIDStore, logger?: ILogger) => Promise<string[]>;
export declare const extractDeviceJids: (result: USyncQueryResultList[], myJid: string, myLid: string, excludeZeroDevices: boolean) => FullJid[];
/**
 * get the next N keys for upload or processing
 * @param count number of pre-keys to get or generate
 */
export declare const getNextPreKeys: ({ creds, keys }: AuthenticationState, count: number) => Promise<{
    update: Partial<AuthenticationCreds>;
    preKeys: {
        [id: string]: KeyPair;
    };
}>;
/** WA Web WAWebUploadPreKeysJob: a failed pre-key upload is retried after a fibonacci number of seconds, 1 s up to 610 s */
export declare const preKeyUploadBackoffMs: (attempt: number) => number;
export declare const getNextPreKeysNode: (state: AuthenticationState, count: number) => Promise<{
    update: Partial<AuthenticationCreds>;
    node: BinaryNode;
}>;
//# sourceMappingURL=signal.d.ts.map