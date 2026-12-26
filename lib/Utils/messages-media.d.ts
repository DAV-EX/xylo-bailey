import { Boom } from '@hapi/boom';
import type { Agent } from 'https';
import { Readable, Transform } from 'stream';
import { URL } from 'url';
import { proto } from '../../WAProto/index.js';
import { type MediaType } from '../Defaults/index.js';
import type { DownloadableMessage, MediaConnHost, MediaConnInfo, MediaDecryptionKeyInfo, MediaGenerationOptions, SocketConfig, WAMediaUpload, WAMediaUploadFunction, WAMessageContent, WAMessageKey } from '../Types/index.js';
import { type BinaryNode } from '../WABinary/index.js';
import type { ILogger } from './logger.js';
export declare const hkdfInfoKey: (type: MediaType) => string;
export declare const getRawMediaUploadData: (media: WAMediaUpload, mediaType: MediaType, logger?: ILogger) => Promise<{
    filePath: string;
    fileSha256: Buffer<ArrayBufferLike>;
    fileLength: number;
}>;
/** generates all the keys required to encrypt/decrypt & sign a media message */
export declare function getMediaKeys(buffer: Uint8Array | string | null | undefined, mediaType: MediaType): Promise<MediaDecryptionKeyInfo>;
export declare const extractImageThumb: (bufferOrFilePath: Readable | Buffer | string, width?: number, maxSize?: number) => Promise<{
    buffer: any;
    original: {
        width: any;
        height: any;
    };
}>;
/**
 * @deprecated uploads now name the file like WA Web, padding kept (see `urlSafeBase64`); kept for callers. Url-safe
 * base64 without its padding, URI-encoded
 */
export declare const encodeBase64EncodedStringForUpload: (b64: string) => string;
export declare const generateProfilePicture: (mediaUpload: WAMediaUpload, dimensions?: {
    width: number;
    height: number;
}) => Promise<{
    img: Buffer<ArrayBufferLike>;
}>;
/** gets the SHA256 of the given media message */
export declare const mediaMessageSHA256B64: (message: WAMessageContent) => string | null | undefined;
export declare function getAudioDuration(buffer: Buffer | string | Readable | ReadableStream): Promise<number | undefined>;
/**
  referenced from and modifying https://github.com/wppconnect-team/wa-js/blob/main/src/chat/functions/prepareAudioWaveform.ts
 */
export declare function getAudioWaveform(buffer: Buffer | string | Readable | ReadableStream, logger?: ILogger): Promise<Uint8Array<ArrayBuffer> | undefined>;
export declare const toReadable: (buffer: Buffer) => Readable;
export declare const toBuffer: (stream: Readable | ReadableStream, maxSize?: number) => Promise<Buffer<ArrayBuffer>>;
export declare const getStream: (item: WAMediaUpload, opts?: RequestInit & {
    maxContentLength?: number;
}) => Promise<{
    readonly stream: Readable;
    readonly type: "buffer";
} | {
    readonly stream: Readable;
    readonly type: "readable";
} | {
    readonly stream: Readable;
    readonly type: "remote";
} | {
    readonly stream: import("fs").ReadStream;
    readonly type: "file";
}>;
/** generates a thumbnail for a given media, if required */
export declare function generateThumbnail(file: string, mediaType: 'video' | 'image', options: {
    logger?: ILogger;
}): Promise<{
    thumbnail: string | undefined;
    originalImageDimensions: {
        width: number;
        height: number;
    } | undefined;
}>;
/**
 * GET `url` as a stream; throws a Boom carrying the HTTP status (`output.statusCode`, `data.status`) before
 * returning when the response is not 2xx.
 * With `isAllowedRedirect`, redirects (301/302/303/307/308) are followed manually, at most 5, and only to URLs it
 * accepts (upstream Baileys e15846d4b9). Credential headers never go to another origin (upstream b9b32dfa81).
 */
export declare const getHttpStream: (url: string | URL, options?: RequestInit & {
    isStream?: true;
    maxContentLength?: number;
    /** when set, redirects are followed only to URLs this accepts; others throw */
    isAllowedRedirect?: (url: URL) => boolean;
}) => Promise<Readable>;
type EncryptedStreamOptions = {
    saveOriginalFileIfRequired?: boolean;
    /** also compute the streaming sidecar (WA Web: video and audio uploads) */
    calculateStreamingSidecar?: boolean;
    /** also read the WebP's frames and compute the first-frame sidecar of an animated one (WA Web: sticker uploads) */
    calculateFirstFrameSidecar?: boolean;
    logger?: ILogger;
    opts?: RequestInit;
};
export declare const encryptedStream: (media: WAMediaUpload, mediaType: MediaType, { logger, saveOriginalFileIfRequired, calculateStreamingSidecar, calculateFirstFrameSidecar: readFrames, opts }?: EncryptedStreamOptions) => Promise<{
    mediaKey: Buffer<ArrayBufferLike>;
    originalFilePath: string | undefined;
    encFilePath: string;
    mac: Buffer<ArrayBuffer>;
    fileEncSha256: Buffer<ArrayBufferLike>;
    fileSha256: Buffer<ArrayBufferLike>;
    fileLength: number;
    streamingSidecar: Buffer<ArrayBuffer> | undefined;
    /** where the first frame of an animated WebP sticker ends (when asked) */
    firstFrameLength: number | undefined;
    firstFrameSidecar: Buffer<ArrayBufferLike> | undefined;
    /** whether a sticker is an animated WebP whose frames last (when asked and the file was read) */
    isAnimated: boolean | undefined;
}>;
/** a media_conn host, as far as downloads need it */
export type MediaDownloadHost = Pick<MediaConnHost, 'hostname' | 'fallbackHostname' | 'isFallback' | 'downloadBuckets' | 'downloadTypes'>;
/** resolves the hosts a download should use, on demand (a socket's media_conn hosts; see `getMediaDownloadHosts`) */
export type MediaHostsProvider = () => Promise<Pick<MediaDownloadOptions, 'hosts' | 'trustedHosts'>>;
export type MediaDownloadOptions = {
    startByte?: number;
    endByte?: number;
    options?: RequestInit;
    /**
     * media_conn hosts to download from (WA Web: the selected host — the bucket-0 host, else the first host serving
     * the media type — for attempts 1–2, its `fallback_hostname` for the third, the `type="fallback"` host for the
     * last). Without them, mmg.whatsapp.net is used.
     */
    hosts?: MediaDownloadHost[];
    /** further hosts (e.g. customUploadHosts) a message url or a redirect may point at, besides *.whatsapp.net */
    trustedHosts?: string[];
    /** channel (newsletter) media: not encrypted, checked against fileSha256 (WA Web WAWebMediaCryptoEligibilityUtils) */
    newsletter?: boolean;
    /**
     * the `mode` a directPath download names: 'manual' (asked for by a user) or 'auto' (an automatic download), like WA
     * Web (WAWebMsgModel.downloadMedia). None unless given; downloadMediaMessage gives 'manual' by default
     */
    mode?: 'auto' | 'manual';
};
/** the hashes a downloaded file is checked against */
export type MediaContentHashes = {
    /** sha256 of the downloaded file (ciphertext‖mac) */
    fileEncSha256?: Uint8Array | string | null;
    /** sha256 of the plaintext */
    fileSha256?: Uint8Array | string | null;
};
/**
 * The URL of `directPath` on `host`. WA Web WAWebMmsClientFormatDownloadUrl: the path is resolved against the host
 * and must not leave it ("malicious directPath"), so "@evil.host/x" stays on the host and "//evil.host/x" is refused
 * (upstream Baileys ba53965a3f concatenated it onto the host).
 */
export declare const getUrlFromDirectPath: (directPath: string, host?: string) => string;
/** Whether a host name may serve WhatsApp media: only WhatsApp's own domain (upstream Baileys ba53965a3f) */
export declare const isWhatsAppMediaHost: (hostname: string) => boolean;
/**
 * Whether a failed media download means the file is gone from the CDN and the sender's phone must re-upload it.
 * WA Web WAWebMmsClientMmsDownload (MediaNotFoundError): 404, 410, and a 403 whose body says "URL signature expired"
 * or whose URL's `oe` has passed. The download throws a Boom: the status is on `output.statusCode`.
 */
export declare const isMediaReuploadRequired: (error: any) => boolean;
/**
 * Downloads the media of a message: an encrypted file checked and decrypted with its media key, or, for channel
 * media (`opts.newsletter`), the plaintext checked against fileSha256 (WA Web WAWebDownloadManager).
 * - URL: `directPath` on a media_conn host (`opts.hosts`; mmg.whatsapp.net without them) with WA Web's query (the
 *   hash, the media type, `opts.mode`); a message `url`, as it is, only when there is no usable directPath and it is
 *   on a WhatsApp media host
 * - up to 4 attempts on network errors, 401 and 5xx (not 507), with 1/2/4 s backoff (WA Web WAWebMmsClient)
 * - a full download is checked against fileEncSha256 when given (WA Web requires it; the fork allows its absence —
 *   the MAC is always checked), the MAC and fileSha256; channel media needs fileSha256
 * Errors before the stream is returned carry the HTTP status, so a caller can ask for a re-upload
 * (`isMediaReuploadRequired`).
 */
export declare const downloadContentFromMessage: ({ mediaKey, directPath, url, fileEncSha256, fileSha256 }: DownloadableMessage, type: MediaType, opts?: MediaDownloadOptions) => Promise<Transform>;
/**
 * Decrypts and downloads an AES256-CBC encrypted file given the keys.
 * The file is the ciphertext followed by a 10 byte MAC.
 *
 * On a full download it is checked like WA Web WAWebCryptoDecryptMedia, in this order: sha256 of the whole file ==
 * fileEncSha256 (when given), at least the 10 byte MAC, HMAC-SHA256(macKey, iv ‖ ciphertext)[:10] == the MAC (when
 * `macKey` is given), sha256 of the plaintext == fileSha256 (when given); the stream errors on a mismatch.
 * Decrypted bytes are streamed as they arrive, so a consumer must treat them as untrusted until the stream ends
 * without an error. Range downloads (`startByte`/`endByte`, a Range header) can't be checked.
 * Connection errors are reported on the returned stream (upstream Baileys 9ae460c9ef).
 * */
export declare const downloadEncryptedContent: (downloadUrl: string, { cipherKey, iv, macKey }: MediaDecryptionKeyInfo, opts?: MediaDownloadOptions & MediaContentHashes) => Promise<Transform>;
export declare function extensionForMediaMessage(message: WAMessageContent): string;
type MediaUploadResult = {
    url?: string;
    direct_path?: string;
    handle?: string;
    meta_hmac?: string;
    ts?: number;
    fbid?: string | number;
};
export type UploadParams = {
    url: string;
    filePath: string;
    headers: Record<string, string>;
    /** on Node an idle timeout (no network activity for this long), default 60 s; 0 turns it off */
    timeoutMs?: number;
    agent?: Agent;
    /** hosts besides *.whatsapp.net an upload may be redirected to (customUploadHosts) */
    trustedHosts?: string[];
};
export declare const uploadWithNodeHttp: (params: UploadParams, redirectCount?: number) => Promise<MediaUploadResult | undefined>;
export declare const getWAUploadToServer: ({ customUploadHosts, fetchAgent, logger, options }: SocketConfig, refreshMediaConn: (force: boolean) => Promise<MediaConnInfo>) => WAMediaUploadFunction;
/**
 * @deprecated channel uploads go through getWAUploadToServer with `isNewsletter` (sendMessage does this). Kept for
 * callers: the same upload, its handle also returned as `fbid` like before
 */
export declare const getWANewsletterUploadToServer: (config: SocketConfig, refreshMediaConn: (force: boolean) => Promise<MediaConnInfo>) => WAMediaUploadFunction;
/**
 * Generate a binary node that will request the phone to re-upload the media & return the newly uploaded URL
 */
export declare const encryptMediaRetryRequest: (key: WAMessageKey, mediaKey: Uint8Array | string, meId: string) => BinaryNode;
export declare const decodeMediaRetryNode: (node: BinaryNode) => {
    key: WAMessageKey;
    media?: {
        ciphertext: Uint8Array;
        iv: Uint8Array;
    };
    error?: Boom;
};
export declare const decryptMediaRetryData: ({ ciphertext, iv }: {
    ciphertext: Uint8Array;
    iv: Uint8Array;
}, mediaKey: Uint8Array | string, msgId: string) => proto.MediaRetryNotification;
export declare const getStatusCodeForMediaRetry: (code: number) => 200 | 412 | 404 | 418;
/**
 * @deprecated sendMessage prepares channel media itself (prepareWAMessageMedia with a channel jid). Kept for callers:
 * uploads raw media as channel media and returns its message and upload handle. `mediaTypeOverride` names the kind
 * (ptt → a voice note, gif → a gif video, ptv → a video note)
 */
export declare const prepareNewsletterMedia: (media: WAMediaUpload, options: MediaGenerationOptions) => Promise<{
    message: proto.IMessage;
    handle: string | undefined;
}>;
export {};
//# sourceMappingURL=messages-media.d.ts.map