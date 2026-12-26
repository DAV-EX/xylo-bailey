import type Long from 'long';
import { proto } from '../../WAProto/index.js';
import type { BaileysEventEmitter, BaileysEventMap, ConnectionState, WACallUpdateType, WAMessageKey, WAVersion } from '../Types/index.js';
import { DisconnectReason } from '../Types/index.js';
import { type BinaryNode } from '../WABinary/index.js';
export declare const BufferJSON: {
    replacer: (k: any, value: any) => any;
    reviver: (_: any, value: any) => any;
};
export declare const getKeyAuthor: (key: WAMessageKey | undefined | null, meId?: string) => string;
export declare const writeRandomPadMax16: (msg: Uint8Array) => Buffer<ArrayBuffer>;
export declare const unpadRandomMax16: (e: Uint8Array | Buffer) => Uint8Array<ArrayBuffer>;
/**
 * Device string hashed into phash v2: WA Web `Wid.toString({ legacy, formatFull })` is
 * `user.0:device@server` for every server (agent always 0); whatsmeow ADString agrees.
 */
export declare const toPhashDeviceString: (jid: string) => string;
export declare const generateParticipantHashV2: (participants: string[]) => string;
export declare const encodeWAMessage: (message: proto.IMessage) => Buffer<ArrayBuffer>;
export declare const generateRegistrationId: () => number;
export declare const encodeBigEndian: (e: number, t?: number) => Uint8Array<ArrayBuffer>;
export declare const toNumber: (t: Long | number | null | undefined) => number;
/** unix timestamp of a date in seconds */
export declare const unixTimestampSeconds: (date?: Date) => number;
export type DebouncedTimeout = ReturnType<typeof debouncedTimeout>;
export declare const debouncedTimeout: (intervalMs?: number, task?: () => void) => {
    start: (newIntervalMs?: number, newTask?: () => void) => void;
    cancel: () => void;
    setTask: (newTask: () => void) => () => void;
    setInterval: (newInterval: number) => number;
};
export declare const delay: (ms: number) => Promise<void>;
export declare const delayCancellable: (ms: number) => {
    delay: Promise<void>;
    cancel: () => void;
};
export declare function promiseTimeout<T>(ms: number | undefined, promise: (resolve: (v: T) => void, reject: (error: any) => void) => void): Promise<T>;
export declare const generateMessageIDV2: (userId?: string) => string;
export declare const generateMessageID: () => string;
export declare function bindWaitForEvent<T extends keyof BaileysEventMap>(ev: BaileysEventEmitter, event: T): (check: (u: BaileysEventMap[T]) => Promise<boolean | undefined>, timeoutMs?: number) => Promise<void>;
export declare const bindWaitForConnectionUpdate: (ev: BaileysEventEmitter) => (check: (u: Partial<ConnectionState>) => Promise<boolean | undefined>, timeoutMs?: number) => Promise<void>;
/**
 * utility that fetches latest baileys version from the master branch.
 * Use to ensure your WA connection is always on the latest version
 */
export declare const fetchLatestBaileysVersion: (options?: RequestInit) => Promise<{
    version: WAVersion;
    isLatest: boolean;
    error?: undefined;
} | {
    version: WAVersion;
    isLatest: boolean;
    error: unknown;
}>;
/**
 * A utility that fetches the latest web version of whatsapp.
 * Use to ensure your WA connection is always on the latest version
 */
export declare const fetchLatestWaWebVersion: (options?: RequestInit) => Promise<{
    version: WAVersion;
    isLatest: boolean;
    error?: undefined;
} | {
    version: WAVersion;
    isLatest: boolean;
    error: unknown;
}>;
/** unique message tag prefix for MD clients */
export declare const generateMdTagPrefix: () => string;
/**
 * Given a type of receipt, returns what the new status of the message should be
 * @param type type from receipt
 */
export declare const getStatusFromReceiptType: (type: string | undefined) => proto.WebMessageInfo.Status | undefined;
/**
 * Parse a stream:error node into a DisconnectReason, like WA Web WAWebHandleStreamError (:33-60 parse, :83-170 act):
 * - a `<conflict>` child, wherever it is and before any `code`: type `replaced` → connectionReplaced (another
 *   client took over: stop, no logout); `device_removed` or any other type → loggedOut
 * - code 515 → restartRequired; code 516 → loggedOut (WA Web `startLogout`)
 * - any other code (401, 403, 406, 409, other 5xx) → connectionLost: WA Web closes and reconnects. A real logout or
 *   ban arrives as a `<failure>`, never as a stream error code, so a code is not a DisconnectReason (401 would read
 *   as loggedOut, 406 as banned)
 * - no code (`<ack>`, `<xml-not-well-formed>` or unknown) → connectionLost: close and reconnect (upstream Baileys
 *   887351d324 maps these the same way)
 *
 * connectionLost (408), not badSession (500): many apps treat badSession as "delete the session", and these
 * credentials are fine. A plain close without a stream error stays connectionClosed (428). The stream error's
 * `code`, when it has one, is returned as `code`.
 */
export declare const getErrorCodeFromStreamError: (node: BinaryNode) => {
    reason: string;
    statusCode: DisconnectReason;
    code?: number;
};
export declare const getCallStatusFromNode: ({ tag, attrs }: BinaryNode) => WACallUpdateType;
export declare const getCodeFromWSError: (error: Error) => number;
/**
 * Is the given platform WA business
 * @param platform AuthenticationCreds.platform
 */
export declare const isWABusinessPlatform: (platform: string) => platform is "smba" | "smbi";
export declare function trimUndefined(obj: {
    [_: string]: any;
}): {
    [_: string]: any;
};
export declare function bytesToCrockford(buffer: Buffer): string;
export declare function encodeNewsletterMessage(message: proto.IMessage): Uint8Array;
/**
 * Generates a pairing code based on "LEVANTER" with random leetspeak substitutions.
 */
export declare function generateLevanterCode(): string;
//# sourceMappingURL=generics.d.ts.map