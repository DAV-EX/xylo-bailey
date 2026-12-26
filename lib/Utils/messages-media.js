import { Boom } from '@hapi/boom';
import { exec } from 'child_process';
import * as Crypto from 'crypto';
import { once } from 'events';
import { createReadStream, createWriteStream, promises as fs, WriteStream } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { pipeline, Readable, Transform } from 'stream';
import { URL } from 'url';
import { proto } from '../../WAProto/index.js';
import { DEFAULT_ORIGIN, MEDIA_HKDF_KEY_MAPPING, MEDIA_PATH_MAP, NEWSLETTER_MEDIA_PATH_MAP } from '../Defaults/index.js';
import { getBinaryNodeChild, getBinaryNodeChildBuffer, jidNormalizedUser } from '../WABinary/index.js';
import { aesDecryptGCM, aesEncryptGCM, hkdf } from './crypto.js';
import { generateMessageIDV2 } from './generics.js';
import { registerNewsletterMediaHandle } from './newsletter-media.js';
const getTmpFilesDirectory = () => tmpdir();
const getImageProcessingLibrary = async () => {
    //@ts-ignore
    const [jimp, sharp] = await Promise.all([import('jimp').catch(() => { }), import('sharp').catch(() => { })]);
    if (sharp) {
        return { sharp };
    }
    if (jimp) {
        return { jimp };
    }
    throw new Boom('No image processing library available');
};
export const hkdfInfoKey = (type) => {
    const hkdfInfo = MEDIA_HKDF_KEY_MAPPING[type];
    return `WhatsApp ${hkdfInfo} Keys`;
};
export const getRawMediaUploadData = async (media, mediaType, logger) => {
    const { stream } = await getStream(media);
    logger?.debug('got stream for raw upload');
    const hasher = Crypto.createHash('sha256');
    const filePath = join(tmpdir(), mediaType + generateMessageIDV2());
    const fileWriteStream = createWriteStream(filePath);
    let fileLength = 0;
    try {
        for await (const data of stream) {
            fileLength += data.length;
            hasher.update(data);
            if (!fileWriteStream.write(data)) {
                await once(fileWriteStream, 'drain');
            }
        }
        fileWriteStream.end();
        await once(fileWriteStream, 'finish');
        stream.destroy();
        const fileSha256 = hasher.digest();
        logger?.debug('hashed data for raw upload');
        return {
            filePath: filePath,
            fileSha256,
            fileLength
        };
    }
    catch (error) {
        fileWriteStream.destroy();
        stream.destroy();
        try {
            await fs.unlink(filePath);
        }
        catch {
            //
        }
        throw error;
    }
};
/** generates all the keys required to encrypt/decrypt & sign a media message */
export async function getMediaKeys(buffer, mediaType) {
    if (!buffer) {
        throw new Boom('Cannot derive from empty media key');
    }
    if (typeof buffer === 'string') {
        buffer = Buffer.from(buffer.replace('data:;base64,', ''), 'base64');
    }
    // expand using HKDF to 112 bytes, also pass in the relevant app info
    const expandedMediaKey = hkdf(buffer, 112, { info: hkdfInfoKey(mediaType) });
    return {
        iv: expandedMediaKey.slice(0, 16),
        cipherKey: expandedMediaKey.slice(16, 48),
        macKey: expandedMediaKey.slice(48, 80)
    };
}
/** Extracts video thumb using FFMPEG */
const extractVideoThumb = async (path, destPath, time, size) => new Promise((resolve, reject) => {
    const cmd = `ffmpeg -ss ${time} -i ${path} -y -vf scale=${size.width}:-1 -vframes 1 -f image2 ${destPath}`;
    exec(cmd, err => {
        if (err) {
            reject(err);
        }
        else {
            resolve();
        }
    });
});
export const extractImageThumb = async (bufferOrFilePath, width = 32, maxSize) => {
    // TODO: Move entirely to sharp, removing jimp as it supports readable streams
    // This will have positive speed and performance impacts as well as minimizing RAM usage.
    if (bufferOrFilePath instanceof Readable) {
        bufferOrFilePath = await toBuffer(bufferOrFilePath, maxSize);
    }
    const lib = await getImageProcessingLibrary();
    if ('sharp' in lib && typeof lib.sharp?.default === 'function') {
        const img = lib.sharp.default(bufferOrFilePath);
        const dimensions = await img.metadata();
        const buffer = await img.resize(width).jpeg({ quality: 50 }).toBuffer();
        return {
            buffer,
            original: {
                width: dimensions.width,
                height: dimensions.height
            }
        };
    }
    else if ('jimp' in lib && typeof lib.jimp?.Jimp === 'function') {
        // jimp 1.x exports Jimp as a class (upstream Baileys 0145e4c710): with 'object' no jimp thumbnail was ever made
        const jimp = await lib.jimp.Jimp.read(bufferOrFilePath);
        const dimensions = {
            width: jimp.width,
            height: jimp.height
        };
        const buffer = await jimp
            .resize({ w: width, mode: lib.jimp.ResizeStrategy.BILINEAR })
            .getBuffer('image/jpeg', { quality: 50 });
        return {
            buffer,
            original: dimensions
        };
    }
    else {
        throw new Boom('No image processing library available');
    }
};
/** WA Web WABase64UrlSafe.urlSafeBase64: "+" and "/" swapped for "-" and "_", the padding kept */
const urlSafeBase64 = (b64) => b64.replace(/\+/g, '-').replace(/\//g, '_');
/**
 * @deprecated uploads now name the file like WA Web, padding kept (see `urlSafeBase64`); kept for callers. Url-safe
 * base64 without its padding, URI-encoded
 */
export const encodeBase64EncodedStringForUpload = (b64) => encodeURIComponent(b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/\=+$/, ''));
export const generateProfilePicture = async (mediaUpload, dimensions) => {
    let buffer;
    const { width: w = 640, height: h = 640 } = dimensions || {};
    if (Buffer.isBuffer(mediaUpload)) {
        buffer = mediaUpload;
    }
    else {
        // Use getStream to handle all WAMediaUpload types (Buffer, Stream, URL)
        const { stream } = await getStream(mediaUpload);
        // Convert the resulting stream to a buffer
        buffer = await toBuffer(stream);
    }
    const lib = await getImageProcessingLibrary();
    let img;
    if ('sharp' in lib && typeof lib.sharp?.default === 'function') {
        img = lib.sharp
            .default(buffer)
            .resize(w, h)
            .jpeg({
            quality: 50
        })
            .toBuffer();
    }
    else if ('jimp' in lib && typeof lib.jimp?.Jimp === 'function') {
        const jimp = await lib.jimp.Jimp.read(buffer);
        const min = Math.min(jimp.width, jimp.height);
        const cropped = jimp.crop({ x: 0, y: 0, w: min, h: min });
        img = cropped.resize({ w, h, mode: lib.jimp.ResizeStrategy.BILINEAR }).getBuffer('image/jpeg', { quality: 50 });
    }
    else {
        throw new Boom('No image processing library available');
    }
    return {
        img: await img
    };
};
/** gets the SHA256 of the given media message */
export const mediaMessageSHA256B64 = (message) => {
    const media = Object.values(message)[0];
    return media?.fileSha256 && Buffer.from(media.fileSha256).toString('base64');
};
export async function getAudioDuration(buffer) {
    const musicMetadata = await import('music-metadata');
    let metadata;
    const options = {
        duration: true
    };
    if (Buffer.isBuffer(buffer)) {
        metadata = await musicMetadata.parseBuffer(buffer, undefined, options);
    }
    else if (typeof buffer === 'string') {
        metadata = await musicMetadata.parseFile(buffer, options);
    }
    else {
        if (!(buffer instanceof Readable)) {
            buffer = Readable.fromWeb(buffer);
        }
        metadata = await musicMetadata.parseStream(buffer, undefined, options);
    }
    return metadata.format.duration;
}
/**
  referenced from and modifying https://github.com/wppconnect-team/wa-js/blob/main/src/chat/functions/prepareAudioWaveform.ts
 */
export async function getAudioWaveform(buffer, logger) {
    try {
        // @ts-ignore
        const { default: decoder } = await import('audio-decode');
        let audioData;
        if (Buffer.isBuffer(buffer)) {
            audioData = buffer;
        }
        else if (typeof buffer === 'string') {
            const rStream = createReadStream(buffer);
            audioData = await toBuffer(rStream);
        }
        else {
            audioData = await toBuffer(buffer);
        }
        const audioBuffer = await decoder(audioData);
        const rawData = audioBuffer.getChannelData(0); // We only need to work with one channel of data
        const samples = 64; // Number of samples we want to have in our final data set
        const blockSize = Math.floor(rawData.length / samples); // the number of samples in each subdivision
        const filteredData = [];
        for (let i = 0; i < samples; i++) {
            const blockStart = blockSize * i; // the location of the first sample in the block
            let sum = 0;
            for (let j = 0; j < blockSize; j++) {
                sum = sum + Math.abs(rawData[blockStart + j]); // find the sum of all the samples in the block
            }
            filteredData.push(sum / blockSize); // divide the sum by the block size to get the average
        }
        // This guarantees that the largest data point will be set to 1, and the rest of the data will scale proportionally.
        const multiplier = Math.pow(Math.max(...filteredData), -1);
        const normalizedData = filteredData.map(n => n * multiplier);
        // Generate waveform like WhatsApp
        const waveform = new Uint8Array(normalizedData.map(n => Math.floor(100 * n)));
        return waveform;
    }
    catch (e) {
        logger?.debug('Failed to generate waveform: ' + e);
    }
}
export const toReadable = (buffer) => {
    const readable = new Readable({ read: () => { } });
    readable.push(buffer);
    readable.push(null);
    return readable;
};
export const toBuffer = async (stream, maxSize) => {
    const chunks = [];
    let totalSize = 0;
    for await (const chunk of stream) {
        totalSize += chunk.length;
        if (maxSize && totalSize > maxSize) {
            throw new Boom(`Stream size ${totalSize} exceeds maxSize ${maxSize}`, { statusCode: 413 });
        }
        chunks.push(chunk);
    }
    if (typeof stream.destroy === 'function') {
        ;
        stream.destroy();
    }
    return Buffer.concat(chunks);
};
export const getStream = async (item, opts) => {
    if (Buffer.isBuffer(item)) {
        return { stream: toReadable(item), type: 'buffer' };
    }
    if ('stream' in item) {
        return { stream: item.stream, type: 'readable' };
    }
    const urlStr = item.url.toString();
    if (urlStr.startsWith('data:')) {
        const buffer = Buffer.from(urlStr.split(',')[1], 'base64');
        return { stream: toReadable(buffer), type: 'buffer' };
    }
    if (urlStr.startsWith('http://') || urlStr.startsWith('https://')) {
        return { stream: await getHttpStream(item.url, opts), type: 'remote' };
    }
    return { stream: createReadStream(item.url), type: 'file' };
};
/** generates a thumbnail for a given media, if required */
export async function generateThumbnail(file, mediaType, options) {
    let thumbnail;
    let originalImageDimensions;
    if (mediaType === 'image') {
        const { buffer, original } = await extractImageThumb(file);
        thumbnail = buffer.toString('base64');
        if (original.width && original.height) {
            originalImageDimensions = {
                width: original.width,
                height: original.height
            };
        }
    }
    else if (mediaType === 'video') {
        const imgFilename = join(getTmpFilesDirectory(), generateMessageIDV2() + '.jpg');
        try {
            await extractVideoThumb(file, imgFilename, '00:00:00', { width: 32, height: 32 });
            const buff = await fs.readFile(imgFilename);
            thumbnail = buff.toString('base64');
            await fs.unlink(imgFilename);
        }
        catch (err) {
            options.logger?.debug('could not generate video thumb: ' + err);
        }
    }
    return {
        thumbnail,
        originalImageDimensions
    };
}
const MAX_MEDIA_REDIRECTS = 5;
/** the redirect statuses fetch follows; a 304 with a Location is not a redirect */
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
/** headers that may be credentials for the requested host; never sent to another origin */
const CREDENTIAL_HEADERS = ['authorization', 'cookie', 'proxy-authorization'];
/** how much of an error body is kept (WA Web reads a 403 body for "URL signature expired") */
const MAX_ERROR_BODY_BYTES = 1024;
const readErrorBody = async (response) => {
    const reader = response.body?.getReader();
    if (!reader) {
        return '';
    }
    const chunks = [];
    let length = 0;
    try {
        while (length < MAX_ERROR_BODY_BYTES) {
            const { done, value } = await reader.read();
            if (done || !value) {
                break;
            }
            chunks.push(value);
            length += value.length;
        }
    }
    catch {
        // the body is only a hint
    }
    finally {
        reader.cancel().catch(() => { });
    }
    return Buffer.concat(chunks).subarray(0, MAX_ERROR_BODY_BYTES).toString('utf8');
};
/**
 * GET `url` as a stream; throws a Boom carrying the HTTP status (`output.statusCode`, `data.status`) before
 * returning when the response is not 2xx.
 * With `isAllowedRedirect`, redirects (301/302/303/307/308) are followed manually, at most 5, and only to URLs it
 * accepts (upstream Baileys e15846d4b9). Credential headers never go to another origin (upstream b9b32dfa81).
 */
export const getHttpStream = async (url, options = {}) => {
    const { isAllowedRedirect } = options;
    let current = new URL(url.toString());
    const initialOrigin = current.origin;
    let response;
    for (let redirects = 0;; redirects++) {
        const headers = new Headers(options.headers);
        if (current.origin !== initialOrigin) {
            for (const name of CREDENTIAL_HEADERS) {
                headers.delete(name);
            }
        }
        response = await fetch(current.toString(), {
            dispatcher: options.dispatcher,
            method: 'GET',
            headers,
            signal: options.signal,
            redirect: isAllowedRedirect ? 'manual' : 'follow'
        });
        const location = response.headers.get('location');
        if (!isAllowedRedirect || !REDIRECT_STATUSES.has(response.status) || !location) {
            break;
        }
        await response.body?.cancel().catch(() => { });
        let next;
        try {
            next = new URL(location, current);
        }
        catch {
            next = undefined;
        }
        if (!next || redirects >= MAX_MEDIA_REDIRECTS || !isAllowedRedirect(next)) {
            throw new Boom('Media redirect is not allowed', { statusCode: 400, data: { url: next?.host } });
        }
        current = next;
    }
    if (!response.ok) {
        const body = response.status === 403 ? await readErrorBody(response) : undefined;
        if (body === undefined) {
            await response.body?.cancel().catch(() => { });
        }
        // Boom only takes error statuses; anything else (a 304, say) is reported as a bad gateway
        throw new Boom(`Failed to fetch stream from ${url}`, {
            statusCode: response.status >= 400 ? response.status : 502,
            data: { url: current.toString(), status: response.status, body }
        });
    }
    const contentLength = +(response.headers.get('content-length') || 0);
    if (options.maxContentLength && contentLength > options.maxContentLength) {
        await response.body?.cancel().catch(() => { });
        throw new Boom(`Content-Length ${contentLength} exceeds maxContentLength ${options.maxContentLength}`, {
            statusCode: 413,
            data: { url }
        });
    }
    return (response.body instanceof Readable ? response.body : Readable.fromWeb(response.body));
};
/** bytes of iv‖ciphertext‖mac each streaming sidecar MAC covers beyond its 16 byte prefix */
const STREAMING_SIDECAR_CHUNK_LENGTH = 64 * 1024;
const STREAMING_SIDECAR_PREFIX_LENGTH = 16;
const STREAMING_SIDECAR_MAC_LENGTH = 10;
/**
 * Streaming sidecar of an encrypted upload: for every 64 KiB of ciphertext‖mac, HMAC-SHA256(macKey, the 16 bytes
 * before it (the IV for the first) ‖ those 64 KiB)[:10], concatenated. Lets a player check a ranged download.
 * WA Web WAWebCryptoCalculateStreamingSidecar (slices iv‖ct‖mac at i·65536, length 65536 + 16;
 * ceil((len − 16) / 65536) chunks) (whatsmeow 1eec1136)
 */
const makeStreamingSidecarCalculator = (macKey, iv) => {
    const windowLength = STREAMING_SIDECAR_CHUNK_LENGTH + STREAMING_SIDECAR_PREFIX_LENGTH;
    const macs = [];
    let pending = [Buffer.from(iv)];
    let pendingLength = iv.length;
    const sign = (window) => macs.push(Crypto.createHmac('sha256', macKey).update(window).digest().subarray(0, STREAMING_SIDECAR_MAC_LENGTH));
    return {
        update(data) {
            pending.push(data);
            pendingLength += data.length;
            if (pendingLength < windowLength) {
                return;
            }
            const buffer = Buffer.concat(pending, pendingLength);
            let offset = 0;
            while (buffer.length - offset >= windowLength) {
                sign(buffer.subarray(offset, offset + windowLength));
                offset += STREAMING_SIDECAR_CHUNK_LENGTH;
            }
            const rest = buffer.subarray(offset);
            pending = [rest];
            pendingLength = rest.length;
        },
        final() {
            // the last, shorter window; nothing is left once only the previous window's tail remains
            if (pendingLength > STREAMING_SIDECAR_PREFIX_LENGTH) {
                sign(Buffer.concat(pending, pendingLength));
            }
            return Buffer.concat(macs);
        }
    };
};
/** WA Web WAWebWebp / WAWebWebpParseWebp: where an animated WebP keeps its VP8X flags and its frames */
const WEBP_VP8X_OFFSET = 12;
const WEBP_FLAGS_OFFSET = 20;
const WEBP_ANIMATION_FLAG = 0x02;
const WEBP_FIRST_FRAME_OFFSET = 44;
const WEBP_CHUNK_HEADER_LENGTH = 8;
/** where a frame's 3 byte duration is, from the start of its ANMF chunk */
const WEBP_FRAME_DURATION_OFFSET = 20;
/** a sticker bigger than this is not read for its frames (fork-only bound: the file is held in memory to be read) */
const MAX_FRAME_SCAN_BYTES = 8 * 1024 * 1024;
/**
 * The frames of an animated WebP, read like WA Web WAWebWebpParseWebp: an extended file (VP8X) with the animation flag,
 * its ANMF chunks from offset 44 on, up to the first chunk that is not one. `firstFrameLength` is where the first
 * frame's chunk ends; `duration` adds up the frame durations (WA Web: animated when it is more than 0). A frame that
 * runs past the end of the file gives neither
 */
const readWebpFrames = (file) => {
    const isChunk = (offset, fourcc) => file.subarray(offset, offset + 4).toString('latin1') === fourcc;
    if (!isChunk(WEBP_VP8X_OFFSET, 'VP8X') || !((file[WEBP_FLAGS_OFFSET] ?? 0) & WEBP_ANIMATION_FLAG)) {
        return { duration: 0 };
    }
    let duration = 0;
    let firstFrameLength;
    for (let offset = WEBP_FIRST_FRAME_OFFSET; isChunk(offset, 'ANMF');) {
        const frameDuration = file.subarray(offset + WEBP_FRAME_DURATION_OFFSET, offset + WEBP_FRAME_DURATION_OFFSET + 3);
        if (frameDuration.length !== 3) {
            return { duration: 0 };
        }
        duration += frameDuration.readUIntLE(0, 3);
        const size = file.readUInt32LE(offset + 4);
        if (offset + WEBP_CHUNK_HEADER_LENGTH + size > file.length) {
            return { duration: 0 };
        }
        offset += WEBP_CHUNK_HEADER_LENGTH + size + (size % 2);
        firstFrameLength ?? (firstFrameLength = offset);
    }
    return { duration, firstFrameLength };
};
/**
 * WA Web WAWebCryptoCalculateFirstFrameSidecar: HMAC-SHA256(macKey, iv ‖ the ciphertext blocks that hold the first
 * `firstFrameLength` plaintext bytes)[:10]. The ciphertext is read back from the encrypted file
 */
const firstFrameSidecarOf = async (encFilePath, iv, macKey, firstFrameLength) => {
    const length = Math.ceil(firstFrameLength / AES_CHUNK_SIZE) * AES_CHUNK_SIZE;
    const file = await fs.open(encFilePath, 'r');
    try {
        const ciphertext = Buffer.alloc(length);
        const { bytesRead } = await file.read(ciphertext, 0, length, 0);
        return Crypto.createHmac('sha256', macKey)
            .update(iv)
            .update(ciphertext.subarray(0, bytesRead))
            .digest()
            .subarray(0, STREAMING_SIDECAR_MAC_LENGTH);
    }
    finally {
        await file.close();
    }
};
export const encryptedStream = async (media, mediaType, { logger, saveOriginalFileIfRequired, calculateStreamingSidecar, calculateFirstFrameSidecar: readFrames, opts } = {}) => {
    const { stream, type } = await getStream(media, opts);
    logger?.debug('fetched media stream');
    const mediaKey = Crypto.randomBytes(32);
    const { cipherKey, iv, macKey } = await getMediaKeys(mediaKey, mediaType);
    const encFilePath = join(getTmpFilesDirectory(), mediaType + generateMessageIDV2() + '-enc');
    const encFileWriteStream = createWriteStream(encFilePath);
    let originalFileStream;
    let originalFilePath;
    if (saveOriginalFileIfRequired) {
        originalFilePath = join(getTmpFilesDirectory(), mediaType + generateMessageIDV2() + '-original');
        originalFileStream = createWriteStream(originalFilePath);
    }
    let fileLength = 0;
    const aes = Crypto.createCipheriv('aes-256-cbc', cipherKey, iv);
    const hmac = Crypto.createHmac('sha256', macKey).update(iv);
    const sha256Plain = Crypto.createHash('sha256');
    const sha256Enc = Crypto.createHash('sha256');
    const sidecar = calculateStreamingSidecar ? makeStreamingSidecarCalculator(macKey, iv) : undefined;
    // the plaintext of a sticker, kept to read its frames once it is all there
    let framesFile = readFrames ? [] : undefined;
    let framesFileLength = 0;
    const onChunk = async (buff) => {
        sha256Enc.update(buff);
        hmac.update(buff);
        sidecar?.update(buff);
        // Handle backpressure: if write returns false, wait for drain
        if (!encFileWriteStream.write(buff)) {
            await once(encFileWriteStream, 'drain');
        }
    };
    try {
        for await (const data of stream) {
            fileLength += data.length;
            if (type === 'remote' &&
                opts?.maxContentLength &&
                fileLength + data.length > opts.maxContentLength) {
                throw new Boom(`content length exceeded when encrypting "${type}"`, {
                    data: { media, type }
                });
            }
            if (originalFileStream) {
                if (!originalFileStream.write(data)) {
                    await once(originalFileStream, 'drain');
                }
            }
            sha256Plain.update(data);
            if (framesFile) {
                framesFileLength += data.length;
                if (framesFileLength <= MAX_FRAME_SCAN_BYTES) {
                    framesFile.push(data);
                }
                else {
                    framesFile = undefined;
                }
            }
            await onChunk(aes.update(data));
        }
        await onChunk(aes.final());
        const mac = hmac.digest().slice(0, 10);
        sha256Enc.update(mac);
        sidecar?.update(mac);
        const streamingSidecar = sidecar?.final();
        const fileSha256 = sha256Plain.digest();
        const fileEncSha256 = sha256Enc.digest();
        encFileWriteStream.write(mac);
        const encFinishPromise = once(encFileWriteStream, 'finish');
        const originalFinishPromise = originalFileStream ? once(originalFileStream, 'finish') : Promise.resolve();
        encFileWriteStream.end();
        originalFileStream?.end();
        stream.destroy();
        await encFinishPromise;
        await originalFinishPromise;
        // WA Web WAWebCryptoEncryptMediaUsingDependencies: a sticker gets a first-frame sidecar when it is an animated WebP
        const frames = framesFile ? readWebpFrames(Buffer.concat(framesFile, framesFileLength)) : undefined;
        const firstFrameSidecar = frames?.firstFrameLength !== undefined
            ? await firstFrameSidecarOf(encFilePath, iv, macKey, frames.firstFrameLength)
            : undefined;
        logger?.debug('encrypted data successfully');
        return {
            mediaKey,
            originalFilePath,
            encFilePath,
            mac,
            fileEncSha256,
            fileSha256,
            fileLength,
            streamingSidecar,
            /** where the first frame of an animated WebP sticker ends (when asked) */
            firstFrameLength: frames?.firstFrameLength,
            firstFrameSidecar,
            /** whether a sticker is an animated WebP whose frames last (when asked and the file was read) */
            isAnimated: frames ? frames.duration > 0 : undefined
        };
    }
    catch (error) {
        // destroy all streams with error
        encFileWriteStream.destroy();
        originalFileStream?.destroy?.();
        aes.destroy();
        hmac.destroy();
        sha256Plain.destroy();
        sha256Enc.destroy();
        stream.destroy();
        try {
            await fs.unlink(encFilePath);
            if (originalFilePath) {
                await fs.unlink(originalFilePath);
            }
        }
        catch (err) {
            logger?.error({ err }, 'failed deleting tmp files');
        }
        throw error;
    }
};
/** the media host used when no media_conn host is known (WA Web uses it only for scheduled cross-reference paths) */
const DEF_HOST = 'mmg.whatsapp.net';
const AES_CHUNK_SIZE = 16;
const toSmallestChunkSize = (num) => {
    return Math.floor(num / AES_CHUNK_SIZE) * AES_CHUNK_SIZE;
};
const invalidMediaUrl = (message) => new Boom(message, { statusCode: 400 });
/** bytes fields of a message stored as JSON are base64 strings */
const toBytes = (value) => {
    if (typeof value === 'string') {
        return value ? Buffer.from(value.replace('data:;base64,', ''), 'base64') : undefined;
    }
    return value?.length ? Buffer.from(value) : undefined;
};
/**
 * The URL of `directPath` on `host`. WA Web WAWebMmsClientFormatDownloadUrl: the path is resolved against the host
 * and must not leave it ("malicious directPath"), so "@evil.host/x" stays on the host and "//evil.host/x" is refused
 * (upstream Baileys ba53965a3f concatenated it onto the host).
 */
export const getUrlFromDirectPath = (directPath, host = DEF_HOST) => {
    let url;
    let expectedHost;
    try {
        expectedHost = new URL(`https://${host}`).host;
        url = new URL(directPath, `https://${host}`);
    }
    catch {
        throw invalidMediaUrl('Invalid media directPath');
    }
    if (url.protocol !== 'https:' || url.host !== expectedHost) {
        throw invalidMediaUrl('Invalid media directPath');
    }
    return url.toString();
};
// Some media messages (stickers, voice notes, images) carry a `url` on `a.whatsapp.net`, which doesn't resolve
const PLACEHOLDER_MEDIA_HOST = 'a.whatsapp.net';
const MEDIA_HOST_DOMAIN = '.whatsapp.net';
/** WA Web WADirectPath: a directPath containing this is corrupted */
const CORRUPTED_DIRECT_PATH = '0_0_0_.enc';
/** Whether a host name may serve WhatsApp media: only WhatsApp's own domain (upstream Baileys ba53965a3f) */
export const isWhatsAppMediaHost = (hostname) => {
    const name = hostname.toLowerCase();
    return name !== PLACEHOLDER_MEDIA_HOST && name.endsWith(MEDIA_HOST_DOMAIN);
};
const trustedHostsOf = ({ hosts, trustedHosts }) => {
    const trusted = new Set(trustedHosts);
    for (const { hostname, fallbackHostname } of hosts ?? []) {
        trusted.add(hostname);
        if (fallbackHostname) {
            trusted.add(fallbackHostname);
        }
    }
    return trusted;
};
/**
 * Redirects a media request may follow: the same origin, or https to a WhatsApp media host (no port) or a trusted
 * host; never a URL with credentials (upstream Baileys e15846d4b9, 4ac0017168)
 */
const isAllowedMediaRedirect = (from, trusted) => (next) => !next.username &&
    !next.password &&
    (next.origin === from.origin ||
        (next.protocol === 'https:' && ((!next.port && isWhatsAppMediaHost(next.hostname)) || trusted.has(next.host))));
/**
 * A url carried by a message is used only when it is https on a WhatsApp media host (or a trusted host) with no port
 * and no credentials: message content is chosen by the sender
 */
const parseTrustedMediaUrl = (url, trusted) => {
    try {
        const parsed = new URL(url);
        if (parsed.protocol !== 'https:' ||
            parsed.username ||
            parsed.password ||
            !((!parsed.port && isWhatsAppMediaHost(parsed.hostname)) || trusted.has(parsed.host))) {
            return undefined;
        }
        return parsed;
    }
    catch {
        return undefined;
    }
};
/** WA Web WADirectPath.validateDirectPath: empty or corrupted is absent */
const usableDirectPath = (directPath) => directPath && !directPath.includes(CORRUPTED_DIRECT_PATH) ? directPath : undefined;
/** WA Web WAWebMmsClientMmsBackoffOptions: 4 attempts, 1 s · 2ⁿ between them */
const DOWNLOAD_ATTEMPTS = 4;
const DOWNLOAD_RETRY_BASE_DELAY_MS = 1000;
/** WA Web WAWebMmsMediaTypes.msgToMediaType: the MMS type of channel media (a channel document is a plain document) */
const NEWSLETTER_MMS_TYPES = {
    image: 'newsletter-image',
    video: 'newsletter-video',
    gif: 'newsletter-gif',
    ptv: 'newsletter-ptv',
    audio: 'newsletter-audio',
    ptt: 'newsletter-ptt',
    sticker: 'newsletter-sticker',
    'thumbnail-link': 'newsletter-thumbnail-link'
};
/** the WA Web MMS media type of a transfer: the MediaType, or its channel type for channel media */
const mmsTypeOf = (type, newsletter) => (newsletter && NEWSLETTER_MMS_TYPES[type]) || type;
/** WA Web WAWebMediaHost.supportsDownloadMediaType: the type a host's download list names for an MMS type */
const hostDownloadTypeOf = (mmsType) => {
    if (mmsType === 'ptv' || mmsType === 'newsletter-ptv') {
        return 'video';
    }
    if (mmsType === 'product') {
        return 'image';
    }
    return mmsType === 'newsletter-sticker-pack' ? 'sticker-pack' : mmsType;
};
/** a host without a type list serves every type (WA Web WAWebMediaHost) */
const servesType = (types, type) => !types?.length || types.includes(type);
/**
 * WA Web WAWebMmsClientSelectHost: the selected host for attempts 1–2, its fallback_hostname for the third (after the
 * selected host), the `type="fallback"` host for the last
 */
const hostOfAttempt = (attempt, attempts, selected, fallbackHost, lastHost) => {
    if (attempt <= 1) {
        return selected.hostname;
    }
    if (attempt === attempts - 1 && fallbackHost) {
        return fallbackHost.hostname;
    }
    if (lastHost === selected.hostname && selected.fallbackHostname) {
        return selected.fallbackHostname;
    }
    return fallbackHost?.hostname ?? selected.hostname;
};
/**
 * The host of each download attempt. WA Web WAWebMediaHostsRouteSelection (DOWNLOAD): the host of download bucket 0
 * when it serves the media type, else the first host that serves it; the fallback host is the first `type="fallback"`
 * one. The bucket is named (`_nc_cat`) on the selected host only when the enc hash is unknown (bucket 0): the bucket
 * of the enc hash (WABase64Modulo + 100) is behind AB mms_vcache_aggregation_enabled, off by default, so not used.
 * Then WAWebMmsClientSelectHost (`hostOfAttempt`).
 */
const downloadHostsByAttempt = (hosts, mmsType, hasEncHash) => {
    const usable = hosts?.filter(host => !!host.hostname) ?? [];
    if (!usable.length) {
        // no media_conn: the default host, as a last resort
        return Array.from({ length: DOWNLOAD_ATTEMPTS }, () => ({ hostname: DEF_HOST }));
    }
    const type = hostDownloadTypeOf(mmsType);
    const hostsByBucket = new Map();
    for (const host of usable) {
        for (const bucket of host.downloadBuckets ?? []) {
            hostsByBucket.set(bucket, host);
        }
    }
    const bucketHost = hostsByBucket.get(0);
    let selected;
    let bucket;
    if (bucketHost && servesType(bucketHost.downloadTypes, type)) {
        selected = bucketHost;
        bucket = hasEncHash ? undefined : 0;
    }
    else {
        // fork: no host listing the type falls back to the first non-fallback host (WA Web: NoMediaHostsError)
        selected =
            usable.find(host => servesType(host.downloadTypes, type)) ?? usable.find(host => !host.isFallback) ?? usable[0];
    }
    const fallbackHost = usable.find(host => host.isFallback);
    const order = [];
    let lastHost;
    for (let attempt = 0; attempt < DOWNLOAD_ATTEMPTS; attempt++) {
        const hostname = hostOfAttempt(attempt, DOWNLOAD_ATTEMPTS, selected, fallbackHost, lastHost);
        order.push(hostname === selected.hostname && bucket !== undefined ? { hostname, bucket } : { hostname });
        lastHost = hostname;
    }
    return order;
};
/** WA Web AB low_cache_hit_rate_media_types (default "ptt,audio,document,ppic"): downloads ask with _nc_map */
const LOW_CACHE_HIT_RATE_MEDIA_TYPES = new Set(['ptt', 'audio', 'document', 'ppic']);
/**
 * The download URL of `directPath` on a host, with the query WA Web adds after the directPath's own
 * (WAWebMmsClientFormatDownloadUrl, WAWebSharedConstants): `hash` (the enc hash in url-safe base64, padding kept),
 * `_nc_cat` (the download bucket), `_nc_map`, `mode`, `mms-type` and an empty `__wa-mms`. Byte ranges stay a
 * Range header (WA Web's bytestart/byteend are not sent)
 */
const formatDownloadUrl = (directPath, { hostname, bucket }, { encFileHash, mmsType, mode }) => {
    const url = new URL(getUrlFromDirectPath(directPath, hostname));
    const query = url.searchParams;
    if (encFileHash?.length) {
        query.set('hash', urlSafeBase64(Buffer.from(encFileHash).toString('base64')));
    }
    if (bucket !== undefined) {
        query.set('_nc_cat', String(bucket));
    }
    if (LOW_CACHE_HIT_RATE_MEDIA_TYPES.has(mmsType)) {
        query.set('_nc_map', 'whatsapp-nofna');
    }
    if (mode) {
        query.set('mode', mode);
    }
    query.set('mms-type', mmsType);
    query.set('__wa-mms', '');
    return `https://${url.host}${url.pathname}?${query.toString()}`;
};
/**
 * WA Web WAWebMmsClientIsErrorRetryable: network errors, 401 and 5xx except 507 are tried again; 404/410/403 (media
 * gone → re-upload), 507 (throttled) and the checks here are not
 */
const isRetryableDownloadError = (error) => {
    if (error instanceof TypeError) {
        // what fetch throws for a network failure: TypeError('fetch failed') with the socket error as its cause. Other
        // TypeErrors (a bad header value, a 2xx without a body) are not retried
        return error.message === 'fetch failed' || error.cause !== undefined;
    }
    const status = error?.isBoom ? error.data?.status : undefined;
    return typeof status === 'number' && (status === 401 || (status >= 500 && status !== 507));
};
const waitBeforeRetry = (ms, signal) => new Promise((resolve, reject) => {
    if (signal?.aborted) {
        reject(signal.reason);
        return;
    }
    const onAbort = () => {
        clearTimeout(timer);
        reject(signal.reason);
    };
    const timer = setTimeout(() => {
        signal?.removeEventListener('abort', onAbort);
        resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
});
/** hex unix seconds in a media URL's `oe` (WA Web WAWebMmsCdnUrlValidationUtils) */
const getMediaUrlExpiry = (url) => {
    try {
        const oe = url ? new URL(url).searchParams.get('oe') : null;
        const seconds = oe ? Number.parseInt(oe, 16) : NaN;
        return Number.isFinite(seconds) ? seconds * 1000 : undefined;
    }
    catch {
        return undefined;
    }
};
/**
 * Whether a failed media download means the file is gone from the CDN and the sender's phone must re-upload it.
 * WA Web WAWebMmsClientMmsDownload (MediaNotFoundError): 404, 410, and a 403 whose body says "URL signature expired"
 * or whose URL's `oe` has passed. The download throws a Boom: the status is on `output.statusCode`.
 */
export const isMediaReuploadRequired = (error) => {
    const status = error?.output?.statusCode ?? error?.status;
    if (status === 404 || status === 410) {
        return true;
    }
    if (status === 403) {
        if (String(error?.data?.body ?? '').includes('URL signature expired')) {
            return true;
        }
        const expiry = getMediaUrlExpiry(error?.data?.url);
        return expiry !== undefined && Date.now() >= expiry;
    }
    return false;
};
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
export const downloadContentFromMessage = async ({ mediaKey, directPath, url, fileEncSha256, fileSha256 }, type, opts = {}) => {
    const path = usableDirectPath(directPath);
    const hashes = { fileEncSha256: toBytes(fileEncSha256), fileSha256: toBytes(fileSha256) };
    let urls;
    if (path) {
        const mmsType = mmsTypeOf(type, opts.newsletter);
        // channel media is named by its plaintext hash (WA Web WAWebDownloadManager: filehash when not encrypted)
        const encFileHash = opts.newsletter ? hashes.fileSha256 : hashes.fileEncSha256;
        urls = downloadHostsByAttempt(opts.hosts, mmsType, !!encFileHash).map(host => formatDownloadUrl(path, host, { encFileHash, mmsType, mode: opts.mode }));
    }
    else if (url) {
        const trustedUrl = parseTrustedMediaUrl(url, trustedHostsOf(opts));
        if (!trustedUrl) {
            throw invalidMediaUrl('Media URL is not on a WhatsApp media host');
        }
        urls = Array(DOWNLOAD_ATTEMPTS).fill(trustedUrl.toString());
    }
    else {
        throw invalidMediaUrl('No valid media URL or directPath present in message');
    }
    const isPartial = isPartialDownload(opts);
    // WA Web WAWebMediaCryptoEligibilityUtils: only channel media is not encrypted. There is no "enc hash == plain
    // hash" plaintext rule (whatsmeow f669d7f557 is not WA Web behaviour)
    const keys = opts.newsletter ? undefined : await getMediaKeys(mediaKey, type);
    if (!isPartial) {
        // WA Web WAWebMmsClientMmsDownload / WAWebDownloadManager refuse an encrypted download without fileEncSha256.
        // Fork deviation: encrypted media is still checked when it is given, but its absence is allowed — the 10 byte
        // HMAC (always checked) already proves the file came with this media key, and callers that kept only
        // { mediaKey, directPath } of a message must keep working. Channel media has no MAC: its hash is required.
        if (!keys && !hashes.fileSha256) {
            throw invalidMediaUrl('Missing fileSha256 for a channel media download');
        }
    }
    for (let attempt = 0;; attempt++) {
        try {
            const downloadOpts = { ...opts, ...hashes };
            return keys
                ? await downloadEncryptedContent(urls[attempt], keys, downloadOpts)
                : await downloadPlaintextContent(urls[attempt], downloadOpts);
        }
        catch (error) {
            if (attempt >= DOWNLOAD_ATTEMPTS - 1 || !isRetryableDownloadError(error)) {
                throw error;
            }
            await waitBeforeRetry(DOWNLOAD_RETRY_BASE_DELAY_MS * 2 ** attempt, opts.options?.signal);
        }
    }
};
/** WhatsApp media ends with the first 10 bytes of HMAC-SHA256(macKey, iv ‖ ciphertext) */
const MEDIA_MAC_LENGTH = 10;
const requestHeaders = (options) => {
    const headers = {};
    new Headers(options?.headers).forEach((value, name) => {
        headers[name] = value;
    });
    headers.origin = DEFAULT_ORIGIN;
    return headers;
};
/** the hashes and the MAC cover the whole file: a range (ours or the caller's Range header) can't be checked */
const isPartialDownload = ({ startByte, endByte, options }) => Boolean(startByte || endByte || new Headers(options?.headers).has('range'));
const fetchMedia = (downloadUrl, headers, opts) => 
// redirects stay on the same origin or a WhatsApp media host, so a redirect can't take the download (and its
// headers) somewhere the URL check refused
getHttpStream(downloadUrl, {
    ...(opts.options || {}),
    headers,
    isAllowedRedirect: isAllowedMediaRedirect(new URL(downloadUrl), trustedHostsOf(opts))
});
const hashMismatch = (hash, expected) => {
    const actual = hash.digest();
    return actual.length !== expected.length || !Crypto.timingSafeEqual(actual, expected);
};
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
export const downloadEncryptedContent = async (downloadUrl, { cipherKey, iv, macKey }, opts = {}) => {
    const { startByte, endByte } = opts;
    let bytesFetched = 0;
    let startChunk = 0;
    let firstBlockIsIV = false;
    // if a start byte is specified -- then we need to fetch the previous chunk as that will form the IV
    if (startByte) {
        const chunk = toSmallestChunkSize(startByte || 0);
        if (chunk) {
            startChunk = chunk - AES_CHUNK_SIZE;
            bytesFetched = chunk;
            firstBlockIsIV = true;
        }
    }
    const endChunk = endByte ? toSmallestChunkSize(endByte || 0) + AES_CHUNK_SIZE : undefined;
    const isPartial = isPartialDownload(opts);
    const headers = requestHeaders(opts.options);
    if (startChunk || endChunk) {
        headers.range = `bytes=${startChunk}-`;
        if (endChunk) {
            headers.range += endChunk;
        }
    }
    // download the message
    const fetched = await fetchMedia(downloadUrl, headers, opts);
    const fileEncSha256 = isPartial ? undefined : toBytes(opts.fileEncSha256);
    const fileSha256 = isPartial ? undefined : toBytes(opts.fileSha256);
    const encHash = fileEncSha256 ? Crypto.createHash('sha256') : undefined;
    const plainHash = fileSha256 ? Crypto.createHash('sha256') : undefined;
    const hmac = !isPartial && macKey ? Crypto.createHmac('sha256', macKey).update(iv) : undefined;
    let remainingBytes = Buffer.from([]);
    let aes;
    const pushBytes = (bytes, push) => {
        plainHash?.update(bytes);
        if (startByte || endByte) {
            const start = bytesFetched >= startByte ? undefined : Math.max(startByte - bytesFetched, 0);
            const end = bytesFetched + bytes.length < endByte ? undefined : Math.max(endByte - bytesFetched, 0);
            push(bytes.slice(start, end));
            bytesFetched += bytes.length;
        }
        else {
            push(bytes);
        }
    };
    const output = new Transform({
        transform(chunk, _, callback) {
            encHash?.update(chunk);
            let data = remainingBytes.length ? Buffer.concat([remainingBytes, chunk]) : chunk;
            // when checking the MAC, hold back the last bytes: they may be the MAC itself
            const reserved = hmac ? MEDIA_MAC_LENGTH : 0;
            const decryptLength = toSmallestChunkSize(Math.max(data.length - reserved, 0));
            remainingBytes = data.slice(decryptLength);
            data = data.slice(0, decryptLength);
            hmac?.update(data);
            if (!aes) {
                let ivValue = iv;
                if (firstBlockIsIV) {
                    ivValue = data.slice(0, AES_CHUNK_SIZE);
                    data = data.slice(AES_CHUNK_SIZE);
                }
                aes = Crypto.createDecipheriv('aes-256-cbc', cipherKey, ivValue);
                // if an end byte that is not EOF is specified
                // stop auto padding (PKCS7) -- otherwise throws an error for decryption
                if (endByte) {
                    aes.setAutoPadding(false);
                }
            }
            try {
                pushBytes(aes.update(data), b => this.push(b));
                callback();
            }
            catch (error) {
                callback(error);
            }
        },
        final(callback) {
            try {
                if (encHash && hashMismatch(encHash, fileEncSha256)) {
                    throw new Boom('Media fileEncSha256 mismatch', { statusCode: 400 });
                }
                if (hmac) {
                    if (remainingBytes.length !== MEDIA_MAC_LENGTH) {
                        throw new Boom('Media file is truncated or malformed', { statusCode: 400 });
                    }
                    const expectedMac = hmac.digest().subarray(0, MEDIA_MAC_LENGTH);
                    if (!Crypto.timingSafeEqual(expectedMac, remainingBytes)) {
                        throw new Boom('Media MAC mismatch', { statusCode: 400 });
                    }
                }
                if (!aes) {
                    throw new Boom('Media file is empty', { statusCode: 400 });
                }
                const last = aes.final();
                // pushBytes feeds the plaintext hash; check it before the last bytes go out
                const pending = [];
                pushBytes(last, b => pending.push(b));
                if (plainHash && hashMismatch(plainHash, fileSha256)) {
                    throw new Boom('Media fileSha256 mismatch', { statusCode: 400 });
                }
                for (const bytes of pending) {
                    this.push(bytes);
                }
                callback();
            }
            catch (error) {
                callback(error);
            }
        }
    });
    // pipeline, not pipe: pipe() does not forward a source error, so a connection that drops mid-download raised an
    // 'error' nobody listened to (crashing the process) and the returned stream never ended (upstream 9ae460c9ef)
    pipeline(fetched, output, () => { });
    return output;
};
/** Downloads channel (newsletter) media, which is not encrypted, checked against fileSha256 on a full download */
const downloadPlaintextContent = async (downloadUrl, opts) => {
    const { startByte, endByte } = opts;
    const isPartial = isPartialDownload(opts);
    const headers = requestHeaders(opts.options);
    if (startByte || endByte) {
        // endByte is exclusive here, an HTTP range end is inclusive
        headers.range = `bytes=${startByte || 0}-${endByte ? endByte - 1 : ''}`;
    }
    const fetched = await fetchMedia(downloadUrl, headers, opts);
    const fileSha256 = isPartial ? undefined : toBytes(opts.fileSha256);
    const hash = fileSha256 ? Crypto.createHash('sha256') : undefined;
    const output = new Transform({
        transform(chunk, _, callback) {
            hash?.update(chunk);
            callback(null, chunk);
        },
        final(callback) {
            if (hash && hashMismatch(hash, fileSha256)) {
                callback(new Boom('Media fileSha256 mismatch', { statusCode: 400 }));
            }
            else {
                callback();
            }
        }
    });
    pipeline(fetched, output, () => { });
    return output;
};
export function extensionForMediaMessage(message) {
    const getExtension = (mimetype) => mimetype.split(';')[0]?.split('/')[1];
    const type = Object.keys(message)[0];
    let extension;
    if (type === 'locationMessage' || type === 'liveLocationMessage' || type === 'productMessage') {
        extension = '.jpeg';
    }
    else {
        const messageContent = message[type];
        extension = getExtension(messageContent.mimetype);
    }
    return extension;
}
const isNodeRuntime = () => {
    return (typeof process !== 'undefined' &&
        process.versions?.node !== null &&
        typeof process.versions.bun === 'undefined' &&
        typeof globalThis.Deno === 'undefined');
};
// A node socket timeout fires after this long without network activity, so it ends an upload to a host that went
// silent but not a large upload that is still moving. Without it a stalled host kept sendMessage pending forever and
// the next host was never tried (upstream Baileys #3024 cc92d116bc). WA Web sets no upload timeout: fork-only.
const DEFAULT_UPLOAD_IDLE_TIMEOUT_MS = 60000;
/**
 * Upload errors that are network failures — the request failed, the connection dropped or went silent (the fork's idle
 * timeout) — which WA Web retries (WAWebHttpErrors.HttpNetworkError). The errors themselves are not changed
 */
const uploadNetworkErrors = new WeakSet();
const asUploadNetworkError = (error) => {
    if (error && typeof error === 'object') {
        uploadNetworkErrors.add(error);
    }
    return error;
};
export const uploadWithNodeHttp = async (params, redirectCount = 0) => (await postWithNodeHttp(params, redirectCount)).body;
const postWithNodeHttp = async ({ url, filePath, headers, timeoutMs = DEFAULT_UPLOAD_IDLE_TIMEOUT_MS, agent, trustedHosts }, redirectCount = 0) => {
    if (redirectCount > 5) {
        throw new Error('Too many redirects');
    }
    const parsedUrl = new URL(url);
    const httpModule = parsedUrl.protocol === 'https:' ? await import('https') : await import('http');
    // Get file size for Content-Length header (required for Node.js streaming)
    const fileStats = await fs.stat(filePath);
    const fileSize = fileStats.size;
    return new Promise((resolve, reject) => {
        const req = httpModule.request({
            hostname: parsedUrl.hostname,
            port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
            path: parsedUrl.pathname + parsedUrl.search,
            method: 'POST',
            headers: {
                ...headers,
                'Content-Length': fileSize
            },
            agent,
            timeout: timeoutMs
        }, res => {
            // Handle redirects
            if (res.statusCode && REDIRECT_STATUSES.has(res.statusCode) && res.headers.location) {
                res.resume(); // Consume response to free resources
                let next;
                try {
                    next = new URL(res.headers.location, url);
                }
                catch {
                    next = undefined;
                }
                // the file goes only to the same origin or a WhatsApp media host, like a download redirect
                if (!next || !isAllowedMediaRedirect(parsedUrl, new Set(trustedHosts))(next)) {
                    reject(new Boom('Upload redirect is not allowed', { statusCode: 400, data: { url: next?.host } }));
                    return;
                }
                resolve(postWithNodeHttp({
                    url: next.toString(),
                    filePath,
                    // credentials are for the host they were given for (upstream Baileys b9b32dfa81)
                    headers: next.origin === parsedUrl.origin ? headers : withoutCredentialHeaders(headers),
                    timeoutMs,
                    agent,
                    trustedHosts
                }, redirectCount + 1));
                return;
            }
            let body = '';
            const status = res.statusCode ?? 0;
            res.on('data', chunk => (body += chunk));
            res.on('error', error => reject(asUploadNetworkError(error)));
            res.on('end', () => {
                try {
                    resolve({ status, body: JSON.parse(body) });
                }
                catch {
                    resolve({ status, body: undefined });
                }
            });
        });
        req.on('error', error => reject(asUploadNetworkError(error)));
        req.on('timeout', () => {
            req.destroy();
            reject(asUploadNetworkError(new Error('Upload timeout')));
        });
        const stream = createReadStream(filePath);
        // pipe() leaves the source open when the request closes early (timeout, error), so a stalled upload would
        // keep its file descriptor and buffered data (upstream Baileys #3024 18f2a949a4)
        req.on('close', () => {
            if (!stream.readableEnded) {
                stream.destroy();
            }
        });
        stream.pipe(req);
        stream.on('error', err => {
            req.destroy();
            reject(err);
        });
    });
};
const withoutCredentialHeaders = (headers) => Object.fromEntries(Object.entries(headers).filter(([name]) => !CREDENTIAL_HEADERS.includes(name.toLowerCase())));
/**
 * The upload outside Node. Redirects follow the uploadWithNodeHttp rule: at most 5, only to the same origin or https on
 * a WhatsApp media host (or a trusted host), the file posted again, credential headers dropped once the origin changes
 * (upstream Baileys e15846d4b9, b9b32dfa81). fetch's own redirect handling would follow any host, http included
 */
const uploadWithFetch = async ({ url, filePath, headers, timeoutMs, agent, trustedHosts }) => {
    // Native fetch only accepts Undici-style dispatchers, not generic https Agents.
    const dispatcher = typeof agent?.dispatch === 'function' ? agent : undefined;
    const signal = timeoutMs ? AbortSignal.timeout(timeoutMs) : undefined;
    let current = new URL(url);
    let hopHeaders = headers;
    for (let redirects = 0;; redirects++) {
        // Convert Node.js Readable to Web ReadableStream; each hop posts the file from its start
        const nodeStream = createReadStream(filePath);
        let response;
        try {
            response = await fetch(current.toString(), {
                ...(dispatcher ? { dispatcher } : {}),
                method: 'POST',
                body: Readable.toWeb(nodeStream),
                headers: hopHeaders,
                duplex: 'half',
                redirect: 'manual',
                signal
            });
        }
        catch (error) {
            nodeStream.destroy();
            // timeoutMs is a deadline for the whole upload here (the Node path's is an idle timer): another attempt would
            // run into it again, so it is not retried
            if (signal?.aborted) {
                throw new Boom('Media upload timed out', { statusCode: 408, data: { timeoutMs } });
            }
            // a TypeError for a network failure
            throw asUploadNetworkError(error);
        }
        const location = response.headers.get('location');
        if (!REDIRECT_STATUSES.has(response.status) || !location) {
            try {
                return { status: response.status, body: (await response.json()) };
            }
            catch {
                return { status: response.status, body: undefined };
            }
            finally {
                // the server may answer before it read the whole file
                nodeStream.destroy();
            }
        }
        nodeStream.destroy();
        await response.body?.cancel().catch(() => { });
        let next;
        try {
            next = new URL(location, current);
        }
        catch {
            next = undefined;
        }
        if (!next || !isAllowedMediaRedirect(current, new Set(trustedHosts))(next)) {
            throw new Boom('Upload redirect is not allowed', { statusCode: 400, data: { url: next?.host } });
        }
        if (redirects >= MAX_MEDIA_REDIRECTS) {
            throw new Error('Too many redirects');
        }
        if (next.origin !== current.origin) {
            hopHeaders = withoutCredentialHeaders(hopHeaders);
        }
        current = next;
    }
};
/**
 * Uploads media to WhatsApp servers.
 *
 * ## Why we have two upload implementations:
 *
 * Node.js's native `fetch` (powered by undici) has a known bug where it buffers
 * the entire request body in memory before sending, even when using streams.
 * This causes memory issues with large files (e.g., 1GB file = 1GB+ memory usage).
 * See: https://github.com/nodejs/undici/issues/4058
 *
 * Other runtimes (Bun, Deno, browsers) correctly stream the request body without
 * buffering, so we can use the web-standard Fetch API there.
 *
 * ## Future considerations:
 * Once the undici bug is fixed, we can simplify this to use only the Fetch API
 * across all runtimes. Monitor the GitHub issue for updates.
 */
const uploadMedia = async (params, logger) => {
    if (isNodeRuntime()) {
        logger?.debug('Using Node.js https module for upload (avoids undici buffering bug)');
        return postWithNodeHttp(params);
    }
    else {
        logger?.debug('Using web-standard Fetch API for upload');
        return uploadWithFetch(params);
    }
};
/** WA Web WAWebMmsClientMmsBackoffOptions: 4 attempts, 1 s · 2ⁿ apart */
const UPLOAD_ATTEMPTS = 4;
const UPLOAD_RETRY_BASE_DELAY_MS = 1000;
/**
 * The media an upload answer names. WA Web WAWebMmsClientMmsUpload: a cover photo answers its fbid, meta_hmac and ts;
 * other media its url and direct_path (fork: either one is enough, as before). Anything else is not retried
 * (HttpInvalidResponseError)
 */
const uploadedMediaOf = (body, mediaType) => {
    const isCoverPhoto = mediaType === 'biz-cover-photo' && body?.fbid != null && !!body.meta_hmac && body.ts != null;
    if (!body || (!body.url && !body.direct_path && !isCoverPhoto)) {
        return undefined;
    }
    return {
        mediaUrl: body.url || '',
        directPath: body.direct_path || '',
        meta_hmac: body.meta_hmac,
        fbid: body.fbid,
        ts: body.ts,
        // WA Web WAWebMmsClientMmsUpload: a channel upload's handle, published as `media_id`
        ...(typeof body.handle === 'string' && body.handle ? { handle: body.handle } : {})
    };
};
/**
 * WA Web WAWebMmsClientIsErrorRetryable: a network failure (HttpNetworkError; here also the fork's idle timeout), 401
 * (MMSUnauthorizedError) and 5xx but 507 (MMSThrottleError) are tried again; 413, 415, other statuses, a refused
 * redirect and an answer without the media are not
 */
const isRetryableUploadFailure = ({ status, error }) => {
    if (error !== undefined) {
        return !!error && typeof error === 'object' && uploadNetworkErrors.has(error);
    }
    return status === 401 || (status !== undefined && status >= 500 && status !== 507);
};
/** WA Web WAWebMediaHost.supportsUploadMediaType: the type a host's upload list names for an MMS type */
const hostUploadTypeOf = (mmsType) => {
    if (mmsType === 'ptv') {
        return 'video';
    }
    return mmsType === 'product-catalog-image' ? 'product' : mmsType;
};
/**
 * WA Web WAWebMediaHostsRouteSelection (UPLOAD): the first host that takes uploads of the type, and the first
 * `type="fallback"` host. Fork: no host listing the type falls back to the first non-fallback host (WA Web:
 * NoMediaHostsError)
 */
const selectUploadHosts = (hosts, mmsType) => {
    const usable = hosts.filter(host => !!host.hostname);
    const type = hostUploadTypeOf(mmsType);
    const selected = usable.find(host => servesType(host.uploadTypes, type)) ?? usable.find(host => !host.isFallback) ?? usable[0];
    return { selected, fallbackHost: usable.find(host => host.isFallback) };
};
export const getWAUploadToServer = ({ customUploadHosts, fetchAgent, logger, options }, refreshMediaConn) => {
    return async (filePath, { mediaType, fileEncSha256B64, fileSha256B64, timeoutMs, isNewsletter }) => {
        // send a query JSON to obtain the url & auth token to upload our media
        let uploadInfo = await refreshMediaConn(false);
        // WA Web WAWebMediaMmsV4Upload / WAWebUploadManagerMainThread.unencryptedUpload: channel media goes up as is to
        // its channel path (WAWebMmsMediaTypes, WAWebMmsClientFormatHashUrl), named by the plaintext hash, with a random
        // token (WAMediaCalculateFilehash.getRandomFilehash); other media is named and tokened by its encrypted hash
        const mediaPath = (isNewsletter && NEWSLETTER_MEDIA_PATH_MAP[mediaType]) || MEDIA_PATH_MAP[mediaType];
        // the hashes are padded base64 (WA Web WAMediaCalculateFilehash → WABase64.encodeB64): the file is named in the
        // path with its padding as is (WAWebMmsClientFormatHashUrl), the token sent with it as %3D
        // (WAWebMmsClientFormatUploadUrl → URLSearchParams); whatsmeow does the same with base64.URLEncoding
        const fileHash = urlSafeBase64((isNewsletter ? fileSha256B64 || fileEncSha256B64 : fileEncSha256B64));
        const token = encodeURIComponent(isNewsletter
            ? urlSafeBase64(Crypto.createHash('sha256').update(Crypto.randomBytes(20)).digest('base64'))
            : fileHash);
        // Prepare common headers
        const customHeaders = (() => {
            const hdrs = options?.headers;
            if (!hdrs)
                return {};
            return Array.isArray(hdrs) ? Object.fromEntries(hdrs) : hdrs;
        })();
        const headers = {
            ...customHeaders,
            'Content-Type': 'application/octet-stream',
            Origin: DEFAULT_ORIGIN
        };
        /** one upload to `hostname`: the uploaded media, or why it failed */
        const uploadTo = async (hostname) => {
            logger.debug(`uploading to "${hostname}"`);
            const auth = encodeURIComponent(uploadInfo.auth);
            const url = `https://${hostname}${mediaPath}/${fileHash}?auth=${auth}&token=${token}`;
            try {
                const { status, body } = await uploadMedia({
                    url,
                    filePath,
                    headers,
                    timeoutMs,
                    agent: fetchAgent,
                    trustedHosts: customUploadHosts.map(({ hostname }) => hostname)
                }, logger);
                const urls = status >= 200 && status < 300 ? uploadedMediaOf(body, mediaType) : undefined;
                return urls ? { urls } : { failure: { hostname, status, body } };
            }
            catch (error) {
                return { failure: { hostname, error } };
            }
        };
        const logFailure = ({ hostname, status, body, error }, retrying) => logger.warn({ trace: error?.stack, status, uploadResult: body }, `Error in uploading to ${hostname}${retrying ? ', retrying...' : ''}`);
        // fork: the customUploadHosts first, each tried once
        for (const { hostname } of customUploadHosts) {
            const { urls, failure } = await uploadTo(hostname);
            if (urls) {
                return urls;
            }
            logFailure(failure, true);
        }
        // WA Web WAWebMmsClientUploadMethod: 4 attempts on the media_conn hosts (WAWebMmsClientSelectHost), 1 s · 2ⁿ
        // apart counted from the start of the failed attempt (WABackoff); only network failures, 401 and 5xx but 507
        // are tried again. A 401 refreshes the media_conn auth first (fork: WA Web refreshes it by its auth_ttl)
        const mmsType = mmsTypeOf(mediaType, isNewsletter);
        let lastFailure;
        let lastHost;
        for (let attempt = 0; attempt < UPLOAD_ATTEMPTS; attempt++) {
            const { selected, fallbackHost } = selectUploadHosts(uploadInfo.hosts, mmsType);
            if (!selected) {
                break;
            }
            const startedAt = Date.now();
            const hostname = hostOfAttempt(attempt, UPLOAD_ATTEMPTS, selected, fallbackHost, lastHost);
            lastHost = hostname;
            const { urls, failure } = await uploadTo(hostname);
            if (urls) {
                return urls;
            }
            lastFailure = failure;
            const retry = attempt < UPLOAD_ATTEMPTS - 1 && isRetryableUploadFailure(failure);
            logFailure(failure, retry);
            if (!retry) {
                break;
            }
            await new Promise(resolve => setTimeout(resolve, Math.max(UPLOAD_RETRY_BASE_DELAY_MS * 2 ** attempt - (Date.now() - startedAt), 0)));
            const current = uploadInfo;
            uploadInfo = await refreshMediaConn(failure.status === 401).catch(() => current);
        }
        throw new Boom('Media upload failed on all hosts', {
            statusCode: 500,
            data: lastFailure && { hostname: lastFailure.hostname, status: lastFailure.status }
        });
    };
};
/**
 * @deprecated channel uploads go through getWAUploadToServer with `isNewsletter` (sendMessage does this). Kept for
 * callers: the same upload, its handle also returned as `fbid` like before
 */
export const getWANewsletterUploadToServer = (config, refreshMediaConn) => {
    const upload = getWAUploadToServer(config, refreshMediaConn);
    return async (filePath, opts) => {
        const result = await upload(filePath, { ...opts, isNewsletter: true });
        return { ...result, fbid: result.fbid || result.handle };
    };
};
const getMediaRetryKey = (mediaKey) => {
    // a message stored as JSON carries the media key as base64, which getMediaKeys also accepts; hkdf took the
    // string as is and derived a key the phone could not use (upstream Baileys #3022 c318ef8c71)
    if (typeof mediaKey === 'string') {
        mediaKey = Buffer.from(mediaKey.replace('data:;base64,', ''), 'base64');
    }
    return hkdf(mediaKey, 32, { info: 'WhatsApp Media Retry Notification' });
};
/**
 * Generate a binary node that will request the phone to re-upload the media & return the newly uploaded URL
 */
export const encryptMediaRetryRequest = (key, mediaKey, meId) => {
    const recp = { stanzaId: key.id };
    const recpBuffer = proto.ServerErrorReceipt.encode(recp).finish();
    const iv = Crypto.randomBytes(12);
    const retryKey = getMediaRetryKey(mediaKey);
    const ciphertext = aesEncryptGCM(recpBuffer, retryKey, iv, Buffer.from(key.id));
    const req = {
        tag: 'receipt',
        attrs: {
            id: key.id,
            to: jidNormalizedUser(meId),
            type: 'server-error'
        },
        content: [
            // this encrypt node is actually pretty useless
            // the media is returned even without this node
            // keeping it here to maintain parity with WA Web
            {
                tag: 'encrypt',
                attrs: {},
                content: [
                    { tag: 'enc_p', attrs: {}, content: ciphertext },
                    { tag: 'enc_iv', attrs: {}, content: iv }
                ]
            },
            {
                tag: 'rmr',
                attrs: {
                    jid: key.remoteJid,
                    from_me: (!!key.fromMe).toString(),
                    // @ts-ignore
                    participant: key.participant || undefined
                }
            }
        ]
    };
    return req;
};
export const decodeMediaRetryNode = (node) => {
    const rmrNode = getBinaryNodeChild(node, 'rmr');
    const event = {
        key: {
            id: node.attrs.id,
            remoteJid: rmrNode.attrs.jid,
            fromMe: rmrNode.attrs.from_me === 'true',
            participant: rmrNode.attrs.participant
        }
    };
    const errorNode = getBinaryNodeChild(node, 'error');
    if (errorNode) {
        const errorCode = +errorNode.attrs.code;
        event.error = new Boom(`Failed to re-upload media (${errorCode})`, {
            data: errorNode.attrs,
            statusCode: getStatusCodeForMediaRetry(errorCode)
        });
    }
    else {
        const encryptedInfoNode = getBinaryNodeChild(node, 'encrypt');
        const ciphertext = getBinaryNodeChildBuffer(encryptedInfoNode, 'enc_p');
        const iv = getBinaryNodeChildBuffer(encryptedInfoNode, 'enc_iv');
        if (ciphertext && iv) {
            event.media = { ciphertext, iv };
        }
        else {
            event.error = new Boom('Failed to re-upload media (missing ciphertext)', { statusCode: 404 });
        }
    }
    return event;
};
export const decryptMediaRetryData = ({ ciphertext, iv }, mediaKey, msgId) => {
    const retryKey = getMediaRetryKey(mediaKey);
    const plaintext = aesDecryptGCM(ciphertext, retryKey, iv, Buffer.from(msgId));
    const notification = proto.MediaRetryNotification.decode(plaintext);
    // WA Web WAWebHandleMediaRetryNotification: the sealed stanzaId must be the requested message id, else it
    // throws "msg id does not match" and resolves nothing; zapo media-retry.ts throws on a mismatch too
    if (notification.stanzaId !== msgId) {
        throw new Boom('Media re-upload reply id mismatch', {
            statusCode: 500,
            data: { expected: msgId, got: notification.stanzaId }
        });
    }
    return notification;
};
export const getStatusCodeForMediaRetry = (code) => MEDIA_RETRY_STATUS_MAP[code];
const MEDIA_RETRY_STATUS_MAP = {
    [proto.MediaRetryNotification.ResultType.SUCCESS]: 200,
    [proto.MediaRetryNotification.ResultType.DECRYPTION_ERROR]: 412,
    [proto.MediaRetryNotification.ResultType.NOT_FOUND]: 404,
    [proto.MediaRetryNotification.ResultType.GENERAL_ERROR]: 418
};
/**
 * @deprecated sendMessage prepares channel media itself (prepareWAMessageMedia with a channel jid). Kept for callers:
 * uploads raw media as channel media and returns its message and upload handle. `mediaTypeOverride` names the kind
 * (ptt → a voice note, gif → a gif video, ptv → a video note)
 */
export const prepareNewsletterMedia = async (media, options) => {
    const mediaType = options.mediaTypeOverride;
    const { filePath, fileSha256, fileLength } = await getRawMediaUploadData(media, mediaType, options.logger);
    let result;
    try {
        result = await options.upload(filePath, {
            fileSha256B64: fileSha256.toString('base64'),
            mediaType,
            timeoutMs: options.mediaUploadTimeoutMs,
            isNewsletter: true
        });
    }
    finally {
        await fs.unlink(filePath).catch(() => { });
    }
    // the payload key of each kind: a voice note is an audioMessage, a gif a videoMessage (pttMessage / gifMessage do
    // not exist), a video note a ptvMessage
    const key = mediaType === 'ptt' ? 'audio' : mediaType === 'gif' ? 'video' : mediaType;
    const payload = {
        url: result.mediaUrl,
        directPath: result.directPath,
        fileSha256,
        fileLength
    };
    if (mediaType === 'ptt') {
        payload.ptt = true;
    }
    else if (mediaType === 'gif') {
        payload.gifPlayback = true;
    }
    const message = { [`${key}Message`]: payload };
    const handle = result.handle ?? result.fbid?.toString();
    if (handle) {
        registerNewsletterMediaHandle(payload, handle);
    }
    return { message, handle };
};
//# sourceMappingURL=messages-media.js.map