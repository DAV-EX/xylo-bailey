/** records the handle of the upload `payload` points at */
export declare const registerNewsletterMediaHandle: (payload: object, handle: string) => void;
/**
 * The handle for `payload`, or for `original` (the payload before patchMessageBeforeSending), as long as `payload`
 * still points at the recorded upload: both paths must match, so a path changed or added after the upload drops it
 */
export declare const newsletterMediaHandleFor: (payload: object | undefined, original?: object) => string | undefined;
//# sourceMappingURL=newsletter-media.d.ts.map