import { getBinaryNodeChild, getBinaryNodeChildren, S_WHATSAPP_NET } from '../WABinary/index.js';
import { promiseTimeout } from './generics.js';
/** a download waits this long for the media_conn hosts before it uses the default host */
export const MEDIA_HOSTS_LOOKUP_TIMEOUT_MS = 5000;
/**
 * The media types a host list may name: WA Web WAServerMediaType, less those WAWebQueryMediaConnsJob drops (kyc-id,
 * novi-image, novi-video, thumbnail-gif, xma-image)
 */
const SERVER_MEDIA_TYPES = new Set([
    'image',
    'sticker',
    'ptt',
    'audio',
    'document',
    'video',
    'gif',
    'ppic',
    'md-app-state',
    'md-msg-hist',
    'template',
    'thumbnail-image',
    'thumbnail-video',
    'thumbnail-document',
    'thumbnail-link',
    'payment-bg-image',
    'biz-cover-photo',
    'preview',
    'newsletter-music-artwork',
    'newsletter-audio',
    'newsletter-document',
    'newsletter-image',
    'newsletter-gif',
    'newsletter-ptt',
    'newsletter-sticker',
    'newsletter-thumbnail-link',
    'newsletter-video',
    'sticker-pack',
    'thumbnail-sticker-pack',
    'music-artwork',
    'group-history',
    'ads-image',
    'ads-video',
    'maiba-file'
]);
const childTagsOf = (node) => Array.isArray(node?.content) ? node.content.map(child => child.tag) : [];
/**
 * A host's `<download>`/`<upload>` list (one child per media type). Absent, or empty once unknown types are dropped,
 * it is no list: the host serves every type (WA Web WAMediaConnParser, WAWebQueryMediaConnsJob, WAWebMediaHost)
 */
const mediaTypeListOf = (host, tag) => {
    const types = childTagsOf(getBinaryNodeChild(host, tag)).filter(type => SERVER_MEDIA_TYPES.has(type));
    return types.length ? types : undefined;
};
/**
 * The `<media_conn>` answer: upload auth, its ttl and the media hosts. `fallback_hostname` and `type="fallback"` pick
 * the hosts of the last download attempts; `<download_buckets>` and the `<download>`/`<upload>` type lists pick the
 * host of a transfer (WA Web WAMediaConnParser, WAWebMediaHostsRouteSelection, WAWebMmsClientSelectHost)
 */
export const parseMediaConn = (result) => {
    const mediaConnNode = getBinaryNodeChild(result, 'media_conn');
    const maxBuckets = Number.parseInt(mediaConnNode.attrs.max_buckets ?? '', 10);
    return {
        hosts: getBinaryNodeChildren(mediaConnNode, 'host').map((host) => {
            const { attrs } = host;
            const downloadTypes = mediaTypeListOf(host, 'download');
            const uploadTypes = mediaTypeListOf(host, 'upload');
            const downloadBuckets = childTagsOf(getBinaryNodeChild(host, 'download_buckets'))
                .map(tag => Number.parseInt(tag, 10))
                .filter(bucket => Number.isInteger(bucket));
            return {
                hostname: attrs.hostname,
                maxContentLengthBytes: +attrs.maxContentLengthBytes,
                ...(attrs.fallback_hostname ? { fallbackHostname: attrs.fallback_hostname } : {}),
                ...(attrs.type === 'fallback' ? { isFallback: true } : {}),
                ...(downloadTypes ? { downloadTypes } : {}),
                ...(uploadTypes ? { uploadTypes } : {}),
                ...(downloadBuckets.length ? { downloadBuckets } : {})
            };
        }),
        auth: mediaConnNode.attrs.auth,
        ttl: +mediaConnNode.attrs.ttl,
        fetchDate: new Date(),
        ...(Number.isInteger(maxBuckets) ? { maxBuckets } : {})
    };
};
/**
 * `refreshMediaConn(forceGet?)`: the media_conn answer, queried once and cached for its ttl. A failed query is not
 * cached: it must not poison every later media request of the socket.
 */
export const makeMediaConnRefresher = (query, logger) => {
    let mediaConn;
    return async (forceGet = false) => {
        const media = await mediaConn?.catch(() => undefined);
        if (!media || forceGet || new Date().getTime() - media.fetchDate.getTime() > media.ttl * 1000) {
            mediaConn = (async () => {
                const result = await query({
                    tag: 'iq',
                    attrs: { type: 'set', xmlns: 'w:m', to: S_WHATSAPP_NET },
                    content: [{ tag: 'media_conn', attrs: {} }]
                });
                const node = parseMediaConn(result);
                logger.debug('fetched media conn');
                return node;
            })();
        }
        return mediaConn;
    };
};
/**
 * Where media downloads go: the media_conn hosts (WA Web WAWebMmsClientSelectHost), with `trustedHosts` (the
 * customUploadHosts) allowed as message-url and redirect targets. Without media_conn — not answered within
 * `timeoutMs`, or failing — only the trusted hosts, so the download uses the default host.
 */
export const makeMediaDownloadHostsProvider = (refreshMediaConn, trustedHosts, logger, timeoutMs = MEDIA_HOSTS_LOOKUP_TIMEOUT_MS) => {
    return async () => {
        try {
            const { hosts } = await promiseTimeout(timeoutMs, (resolve, reject) => {
                refreshMediaConn(false).then(resolve, reject);
            });
            return { hosts, trustedHosts };
        }
        catch (error) {
            logger.debug({ error }, 'no media_conn hosts for the download, using the default host');
            return { trustedHosts };
        }
    };
};
//# sourceMappingURL=media-conn.js.map