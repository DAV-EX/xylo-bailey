const handles = new WeakMap();
const uploadPaths = (payload) => ({
    directPath: 'directPath' in payload ? payload.directPath : undefined,
    url: 'url' in payload ? payload.url : undefined
});
/** records the handle of the upload `payload` points at */
export const registerNewsletterMediaHandle = (payload, handle) => {
    handles.set(payload, { handle, ...uploadPaths(payload) });
};
/**
 * The handle for `payload`, or for `original` (the payload before patchMessageBeforeSending), as long as `payload`
 * still points at the recorded upload: both paths must match, so a path changed or added after the upload drops it
 */
export const newsletterMediaHandleFor = (payload, original) => {
    const entry = (payload && handles.get(payload)) || (original && handles.get(original));
    if (!entry || !payload) {
        return undefined;
    }
    const { directPath, url } = uploadPaths(payload);
    const sameUpload = !!(entry.directPath || entry.url) &&
        (entry.directPath ?? undefined) === (directPath ?? undefined) &&
        (entry.url ?? undefined) === (url ?? undefined);
    return sameUpload ? entry.handle : undefined;
};
//# sourceMappingURL=newsletter-media.js.map