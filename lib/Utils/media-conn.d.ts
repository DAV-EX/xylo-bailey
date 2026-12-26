import type { MediaConnInfo } from '../Types/index.js';
import { type BinaryNode } from '../WABinary/index.js';
import type { ILogger } from './logger.js';
import type { MediaHostsProvider } from './messages-media.js';
/** a download waits this long for the media_conn hosts before it uses the default host */
export declare const MEDIA_HOSTS_LOOKUP_TIMEOUT_MS = 5000;
/**
 * The `<media_conn>` answer: upload auth, its ttl and the media hosts. `fallback_hostname` and `type="fallback"` pick
 * the hosts of the last download attempts; `<download_buckets>` and the `<download>`/`<upload>` type lists pick the
 * host of a transfer (WA Web WAMediaConnParser, WAWebMediaHostsRouteSelection, WAWebMmsClientSelectHost)
 */
export declare const parseMediaConn: (result: BinaryNode) => MediaConnInfo;
/**
 * `refreshMediaConn(forceGet?)`: the media_conn answer, queried once and cached for its ttl. A failed query is not
 * cached: it must not poison every later media request of the socket.
 */
export declare const makeMediaConnRefresher: (query: (node: BinaryNode) => Promise<any>, logger: ILogger) => (forceGet?: boolean) => Promise<MediaConnInfo>;
/**
 * Where media downloads go: the media_conn hosts (WA Web WAWebMmsClientSelectHost), with `trustedHosts` (the
 * customUploadHosts) allowed as message-url and redirect targets. Without media_conn — not answered within
 * `timeoutMs`, or failing — only the trusted hosts, so the download uses the default host.
 */
export declare const makeMediaDownloadHostsProvider: (refreshMediaConn: (forceGet?: boolean) => Promise<MediaConnInfo>, trustedHosts: string[], logger: ILogger, timeoutMs?: number) => MediaHostsProvider;
//# sourceMappingURL=media-conn.d.ts.map