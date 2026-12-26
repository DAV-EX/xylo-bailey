import { proto } from '../../WAProto/index.js';
import { type BinaryNode, type BinaryNodeAttributes } from '../WABinary/index.js';
/** an admin edit (`edit=3`) or admin revoke (`edit=8`) of a channel post */
export type NewsletterMutationKind = 'edit' | 'revoke';
export type NewsletterMutation = {
    kind: NewsletterMutationKind;
    /** the client id of the post: WA Web sends the change under it (WAWebNewsletterSendMessageJob `messageId`) */
    id: string;
    /** an edit carries the edited message itself, not a protocolMessage (WAWebNewsletterSendMsgAction.sendNewsletterEditMsg) */
    payload?: proto.IMessage;
};
/**
 * A revoke or edit protocol message addressed to a channel as the channel op WA Web sends for it
 * (WAWebNewsletterRevokeMsgAction, WAWebNewsletterSendMsgAction.sendNewsletterEditMsg); anything else publishes as is.
 * A revoke without the post's id, or an edit without it or the edited message, throws (Boom 400): published as is, it
 * would go out as a post of its own
 */
export declare const newsletterMutationOf: (message: proto.IMessage) => NewsletterMutation | undefined;
/**
 * The media payload of a channel post (the `imageMessage`, `stickerMessage`... object), found the way
 * newsletterMediaTypeOf finds what it classifies: inside the envelopes WA Web opens, and inside a lottie or audio
 * sticker, an envelope (FutureProofMessage) around its sticker. A group-status post is never opened (CUSTOMIZATIONS §6).
 * The object itself, not a copy: undefined when there is none
 */
export declare const newsletterMediaPayloadOf: (message: proto.IMessage | undefined) => Record<string, unknown> | undefined;
/**
 * The `<plaintext mediatype>` of a channel post: WA Web WAWebNewsletterSendMessageJob.v over
 * WAWebBackendJobsCommon.mediaTypeFromProtobuf (audio, document, gif, image, ptt, sticker, sticker_pack, url, vcard,
 * video; a link preview is `url`). Not a channel media type: undefined. `ptv` is accepted by the delivery schema
 * (WASmaxInMessageDeliverNewsletterMediaMixin) and has an upload path (newsletter-ptv), but WA Web's own job does
 * not publish it (it throws "Unsupported media type"): the fork sends it, unverified.
 */
export declare const newsletterMediaTypeOf: (message: proto.IMessage | undefined) => "vcard" | "image" | "video" | "sticker" | "audio" | "gif" | "document" | "url" | "ptt" | "ptv" | "sticker_pack" | undefined;
export type NewsletterStanzaShape = {
    /** the stanza `type`: text, media, poll (reactions have their own stanza) */
    type: string;
    /** the `<plaintext mediatype>` */
    mediatype?: string;
    /** the attrs of the one `<meta>` */
    meta: BinaryNodeAttributes;
};
/**
 * Type, mediatype and `<meta>` of a channel op (WASmaxOutMessagePublishNewsletter*Mixin): media `type=media`
 * (+ `message_association_type="media_poll"` for a poll option image, the only association WA Web publishes:
 * WAWebNewsletterSendMessageJob.b), a poll `type=poll` + `polltype="creation"` and `contenttype`, a result snapshot
 * `polltype="result_snapshot"`, everything else text; an edit is text or media, a revoke text; a subscriber-only op
 * `is_wamo_sub="true"` (WASmaxOutMessagePublishWAMOSubMixin)
 */
export declare const newsletterStanzaShape: (message: proto.IMessage | undefined, mutation?: NewsletterMutationKind, subscriberOnly?: boolean) => NewsletterStanzaShape;
/**
 * The channel publish stanza (WASmaxOutMessagePublishNewsletterRequest + ClientIDMixin): `to`, the client `id`,
 * `type`, `media_id` (the upload handle; publishes only), `edit` 3 / 8, the caller's attrs. WASmaxMixins.mergeStanzas
 * puts a mixin's children first, so `<meta>` comes before `<plaintext>`, except in an edit, whose `<plaintext>` is
 * merged in last. A revoke has an empty `<plaintext/>`.
 */
export declare const buildNewsletterStanza: ({ jid, id, shape, payload, mutation, mediaHandle, nodes, additionalAttributes }: {
    jid: string;
    id: string;
    shape: NewsletterStanzaShape;
    /** the encoded message; none for a revoke */
    payload?: Uint8Array;
    mutation?: NewsletterMutationKind;
    mediaHandle?: string;
    /** `<meta>` (already merged into one) and any other nodes */
    nodes?: BinaryNode[];
    additionalAttributes?: BinaryNodeAttributes;
}) => BinaryNode;
/** marks `ack` as taken by the send that waited for it */
export declare const claimNewsletterAck: (ack: BinaryNode) => void;
/** whether a send took `ack` as the answer it waited for */
export declare const isClaimedNewsletterAck: (ack: BinaryNode) => boolean;
/** a post's counters in a `<live_updates>` notification */
export type NewsletterLiveUpdate = {
    server_id: string;
    /** the client id, when given */
    id?: string;
    t?: number;
    reactions: {
        code: string;
        count: number;
    }[];
    views?: number;
    forwards?: number;
};
/**
 * The posts of `<live_updates><messages><message server_id id? t?>…` (WASmaxNewslettersLiveUpdatesNotificationRPC,
 * WASmaxInNewslettersNewsletterMessageHistoryWithAddOnsMixin): `<reactions><reaction code count/>`,
 * `<views_count count type?="views"/>` (WASmaxInNewslettersNewsletterViewsCountViewsOrDeprecatedMixinGroup),
 * `<forwards_count count/>`. Posts placed straight under `<live_updates>` are read too (whatsmeow 3be55acfe6).
 */
export declare const parseNewsletterLiveUpdates: (liveUpdates: BinaryNode) => NewsletterLiveUpdate[];
//# sourceMappingURL=newsletter-stanza.d.ts.map