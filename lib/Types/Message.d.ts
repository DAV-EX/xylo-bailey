import type { Readable } from 'stream';
import type { URL } from 'url';
import { proto } from '../../WAProto/index.js';
import type { MediaType } from '../Defaults/index.js';
import type { BinaryNode } from '../WABinary/index.js';
import type { GroupMetadata } from './GroupMetadata.js';
import type { InteractiveMessageOptions, ListOptions, NativeFlowResponseOptions, ReplyButtonsOptions, TemplateOptions } from './Interactive.js';
import type { CacheStore } from './Socket.js';
export { proto as WAProto };
export type MsgBotInfo = {
    editType: 'inner' | 'last' | 'none';
    editTargetId?: string;
    editSenderTimestampMs?: number;
};
export type MsgMetaInfo = {
    targetId?: string;
    targetSenderJid?: string;
    targetChatJid?: string;
};
export type WAMessage = proto.IWebMessageInfo & {
    key: WAMessageKey;
    messageStubParameters?: any;
    category?: string;
    retryCount?: number;
    botInfo?: MsgBotInfo;
    metaInfo?: MsgMetaInfo;
};
export type WAMessageContent = proto.IMessage;
export type WAContactMessage = proto.Message.IContactMessage;
export type WAContactsArrayMessage = proto.Message.IContactsArrayMessage;
export type WAMessageKey = proto.IMessageKey & {
    remoteJidAlt?: string;
    remoteJidUsername?: string;
    participantAlt?: string;
    participantUsername?: string;
    server_id?: string;
    addressingMode?: string;
    isViewOnce?: boolean;
    /** set on channel statuses delivered as top-level <status> stanzas (whatsmeow a2381054) */
    isNewsletterStatus?: boolean;
    /**
     * set when the stanza marks a group status: a <status> from a group, or <meta is_group_status="true">.
     * Add-ons (reactions, comments) on a group status carry it too; a post also wraps its content in
     * groupStatusMessageV2, which on a <message> may come without this flag
     */
    isGroupStatus?: boolean;
};
export type WATextMessage = proto.Message.IExtendedTextMessage;
export type WAContextInfo = proto.IContextInfo;
export type WALocationMessage = proto.Message.ILocationMessage;
export type WAGenericMediaMessage = proto.Message.IVideoMessage | proto.Message.IImageMessage | proto.Message.IAudioMessage | proto.Message.IDocumentMessage | proto.Message.IStickerMessage;
export declare const WAMessageStubType: typeof proto.WebMessageInfo.StubType;
export declare const WAMessageStatus: typeof proto.WebMessageInfo.Status;
import type { ILogger } from '../Utils/logger.js';
export type WAMediaPayloadURL = {
    url: URL | string;
};
export type WAMediaPayloadStream = {
    stream: Readable;
};
export type WAMediaUpload = Buffer | WAMediaPayloadStream | WAMediaPayloadURL;
/** Set of message types that are supported by the library */
export type MessageType = keyof proto.Message;
export declare enum WAMessageAddressingMode {
    PN = "pn",
    LID = "lid"
}
export type MessageWithContextInfo = 'imageMessage' | 'contactMessage' | 'locationMessage' | 'extendedTextMessage' | 'documentMessage' | 'audioMessage' | 'videoMessage' | 'call' | 'contactsArrayMessage' | 'liveLocationMessage' | 'templateMessage' | 'stickerMessage' | 'groupInviteMessage' | 'templateButtonReplyMessage' | 'productMessage' | 'listMessage' | 'orderMessage' | 'listResponseMessage' | 'buttonsMessage' | 'buttonsResponseMessage' | 'interactiveMessage' | 'interactiveResponseMessage' | 'pollCreationMessage' | 'requestPhoneNumberMessage' | 'messageHistoryBundle' | 'eventMessage' | 'newsletterAdminInviteMessage' | 'albumMessage' | 'stickerPackMessage' | 'pollResultSnapshotMessage' | 'messageHistoryNotice';
export type DownloadableMessage = {
    /** raw bytes, or base64 as in a message stored as JSON */
    mediaKey?: Uint8Array | string | null;
    directPath?: string | null;
    url?: string | null;
    /** sha256 of the downloaded (encrypted) file; checked when present (WA Web requires it; the MAC is always checked) */
    fileEncSha256?: Uint8Array | string | null;
    /** sha256 of the plaintext; checked when present */
    fileSha256?: Uint8Array | string | null;
};
export type MessageReceiptType = 'read' | 'read-self' | 'hist_sync' | 'peer_msg' | 'sender' | 'inactive' | 'played' | undefined;
/** a `<host>` of the media_conn answer (WA Web WAMediaConnParser) */
export type MediaConnHost = {
    hostname: string;
    maxContentLengthBytes: number;
    /** `fallback_hostname`: tried on the third download attempt (WA Web WAWebMmsClientSelectHost) */
    fallbackHostname?: string;
    /** `type="fallback"`: the host for the last download attempt */
    isFallback?: boolean;
    /** `<download_buckets>`: the download buckets this host serves (bucket 0 picks the download host) */
    downloadBuckets?: number[];
    /** `<download>`: the media types this host serves downloads of; absent = every type */
    downloadTypes?: string[];
    /** `<upload>`: the media types this host takes uploads of; absent = every type */
    uploadTypes?: string[];
};
export type MediaConnInfo = {
    auth: string;
    ttl: number;
    hosts: MediaConnHost[];
    fetchDate: Date;
    /** `max_buckets` */
    maxBuckets?: number;
};
export interface WAUrlInfo {
    'canonical-url': string;
    'matched-text': string;
    title: string;
    description?: string;
    jpegThumbnail?: Buffer;
    highQualityThumbnail?: proto.Message.IImageMessage;
    originalThumbnailUrl?: string;
}
type Mentionable = {
    /** list of jids that are mentioned in the accompanying text */
    mentions?: string[];
    /** mention all */
    mentionAll?: boolean;
};
type Contextable = {
    /** add contextInfo to the message */
    contextInfo?: proto.IContextInfo;
};
type ViewOnce = {
    viewOnce?: boolean;
};
type Editable = {
    edit?: WAMessageKey;
};
type WithDimensions = {
    width?: number;
    height?: number;
};
export type PollMessageOptions = {
    name: string;
    selectableCount?: number;
    values: string[];
    /**
     * Poll option type, text by default. `'IMAGE'` makes an image poll (sent as `pollCreationMessageV3`, like WA Web):
     * pass `optionImageHashes`, then send each option's image with `association: { type: 'MEDIA_POLL', parent }` and the
     * option name as its caption
     */
    contentType?: 'TEXT' | 'IMAGE';
    /**
     * Required for an image poll: the SHA-256 of each option's image file (the plaintext bytes you then send), in the
     * order of `values`. WA Web matches an image to its option through these (WAWebPollOptionHashUtils)
     */
    optionImageHashes?: Uint8Array[];
    /** 32 byte message secret to encrypt poll selections */
    messageSecret?: Uint8Array;
    toAnnouncementGroup?: boolean;
};
export type EventMessageOptions = {
    name: string;
    description?: string;
    startDate: Date;
    endDate?: Date;
    location?: WALocationMessage;
    call?: 'audio' | 'video';
    isCancelled?: boolean;
    isScheduleCall?: boolean;
    extraGuestsAllowed?: boolean;
    messageSecret?: Uint8Array<ArrayBufferLike>;
};
export type AlbumMessageOptions = {
    /** Number of images expected in the album */
    expectedImageCount?: number;
    /** Number of videos expected in the album */
    expectedVideoCount?: number;
};
/**
 * How a message relates to one we sent before, as WA Web sends associations (WAWebAssociationProtoUtils: an HD copy of
 * an image, an image of a poll option, an album item):
 * - `'HD'` (`'HD_IMAGE_DUAL_UPLOAD'`): an HD copy of a standard image sent before; it goes out once the server acked
 * the standard one (WA Web WAWebSendHdImagePair). Not in a broadcast, status or channel, not view-once, not an edit.
 * Receivers that do not know HD copies skip it.
 * - `'MEDIA_POLL'`: the image of an image poll's option, with the option name as its caption.
 * - `'MEDIA_ALBUM'`: an album item, the same as `albumParentKey`.
 *
 * Send the child once the parent's `sendMessage` has resolved: the parent is tracked for its ack only just before its
 * stanza goes out, so a child sent while the parent is still being prepared finds nothing to wait for and may go out
 * first. No association goes with `groupStatus` (400).
 */
export type WAMessageAssociationType = 'HD' | 'HD_IMAGE_DUAL_UPLOAD' | 'MEDIA_POLL' | 'MEDIA_ALBUM';
export type MessageAssociationOptions = {
    type: WAMessageAssociationType;
    /** the message this one belongs to, or its key; send the child after the parent's `sendMessage` resolved */
    parent: WAMessageKey | WAMessage;
};
type SharePhoneNumber = {
    sharePhoneNumber: boolean;
};
type RequestPhoneNumber = {
    requestPhoneNumber: boolean;
};
export type AnyMediaMessageContent = (({
    image: WAMediaUpload;
    caption?: string;
    jpegThumbnail?: string;
} & Mentionable & Contextable & WithDimensions) | ({
    video: WAMediaUpload;
    caption?: string;
    gifPlayback?: boolean;
    jpegThumbnail?: string;
    /** if set to true, will send as a `video note` */
    ptv?: boolean;
} & Mentionable & Contextable & WithDimensions) | {
    audio: WAMediaUpload;
    /** if set to true, will send as a `voice note` */
    ptt?: boolean;
    /** optionally tell the duration of the audio */
    seconds?: number;
} | ({
    sticker: WAMediaUpload;
    isAnimated?: boolean;
} & WithDimensions) | ({
    document: WAMediaUpload;
    mimetype: string;
    fileName?: string;
    caption?: string;
} & Contextable)) & {
    mimetype?: string;
} & Editable & {
    /** key of the parent albumMessage to associate this media with */
    albumParentKey?: WAMessageKey;
    /** link this media to a message sent before (only `sendMessage` reads it) */
    association?: MessageAssociationOptions;
};
export type ButtonReplyInfo = {
    displayText: string;
    id: string;
    index: number;
    /** Index of the carousel card whose button was pressed (template replies only) */
    carouselCardIndex?: number;
};
/**
 * Text or media with reply buttons, sent as a `buttonsMessage` with `<biz><buttons/>`.
 * Recipients reply with a `buttonsResponseMessage`. WA Web sends none from a personal account: phones may not show it.
 *
 * @example
 * ```ts
 * await sock.sendMessage(jid, {
 * 	replyButtons: {
 * 		body: 'Continue?',
 * 		buttons: [
 * 			{ id: 'yes', text: 'Yes' },
 * 			{ id: 'no', text: 'No' }
 * 		]
 * 	}
 * })
 * ```
 */
export type ButtonsMessageContent = {
    replyButtons: ReplyButtonsOptions;
} & Mentionable & Contextable;
/**
 * Text or media with template buttons, sent as a `templateMessage`.
 * WhatsApp shows templates only when they come from the Business API, so recipients usually
 * see nothing. Prefer `interactive` for new code.
 */
export type TemplateMessageContent = {
    template: TemplateOptions;
} & Mentionable & Contextable;
/**
 * A single-select list, sent as a `listMessage` with `<biz><list/>`. Recipients reply with a `listResponseMessage`.
 * WA Web sends none from a personal account: phones may not show it.
 */
export type ListMessageContent = {
    list: ListOptions;
} & Mentionable & Contextable;
/**
 * An `interactiveMessage` with native flow buttons or a carousel, sent with the `<biz>` naming its flow.
 * WA Web sends none from a personal account: phones may not show it.
 */
export type InteractiveMessageContent = {
    interactive: InteractiveMessageOptions;
} & Mentionable & Contextable;
export type GroupInviteInfo = {
    inviteCode: string;
    inviteExpiration: number;
    text: string;
    jid: string;
    subject: string;
};
export type WASendableProduct = Omit<proto.Message.ProductMessage.IProductSnapshot, 'productImage'> & {
    productImage: WAMediaUpload;
};
export type AnyRegularMessageContent = (({
    text: string;
    linkPreview?: WAUrlInfo | null;
} & Mentionable & Contextable & Editable) | AnyMediaMessageContent | {
    event: EventMessageOptions;
} | ({
    poll: PollMessageOptions;
} & Mentionable & Contextable & Editable) | ({
    album: AlbumMessageOptions;
} & Contextable & Mentionable) | {
    contacts: {
        displayName?: string;
        contacts: proto.Message.IContactMessage[];
    };
} | {
    location: WALocationMessage;
} | {
    react: proto.Message.IReactionMessage;
} | {
    buttonReply: ButtonReplyInfo;
    type: 'template' | 'plain';
} | {
    groupInvite: GroupInviteInfo;
} | ButtonsMessageContent | TemplateMessageContent | ListMessageContent | InteractiveMessageContent | ({
    /** Answer a native flow with an `interactiveResponseMessage` */
    nativeFlowResponse: NativeFlowResponseOptions;
} & Contextable) | {
    listReply: Omit<proto.Message.IListResponseMessage, 'contextInfo'>;
} | {
    pin: WAMessageKey;
    type: proto.PinInChat.Type;
    /**
     * 24 hours, 7 days, 30 days
     */
    time?: 86400 | 604800 | 2592000;
} | {
    product: WASendableProduct;
    businessOwnerJid?: string;
    body?: string;
    footer?: string;
} | SharePhoneNumber | RequestPhoneNumber) & ViewOnce;
export type AnyMessageContent = AnyRegularMessageContent | {
    forward: WAMessage;
    force?: boolean;
} | {
    /** Delete your message or anyone's message in a group (admin required) */
    delete: WAMessageKey;
} | {
    disappearingMessagesInChat: boolean | number;
} | {
    limitSharing: boolean;
};
export type GroupMetadataParticipants = Pick<GroupMetadata, 'participants'>;
type MinimalRelayOptions = {
    /** override the message ID with a custom provided string */
    messageId?: string;
    /** should we use group metadata cache, or fetch afresh from the server; default assumed to be "true" */
    useCachedGroupMetadata?: boolean;
    /**
     * channel (newsletter) posts, edits and deletes only: for the channel's subscribers only (WA Web `isWamoSub`,
     * `<meta is_wamo_sub="true">`)
     */
    newsletterSubscriberOnly?: boolean;
};
export type MessageRelayOptions = MinimalRelayOptions & {
    /** only send to a specific participant; used when a message decryption fails for a single user */
    participant?: {
        jid: string;
        count: number;
    };
    /** additional attributes to add to the WA binary node */
    additionalAttributes?: {
        [_: string]: string;
    };
    additionalNodes?: BinaryNode[];
    /** should we use the devices cache, or fetch afresh from the server; default assumed to be "true" */
    useUserDevicesCache?: boolean;
    /** jid list of participants for status@broadcast */
    statusJidList?: string[];
    /** the status privacy setting a status post names in <meta status_setting>; none unless set */
    statusSetting?: StatusSetting;
    /**
     * a group send marked as a group status: `<meta is_group_status="true">` (WA Web WAWebSendMsgMetaNode), and a
     * `groupStatusMessageV2` post is typed by its content (the `'meta'` shape of `wrapGroupStatusMessage`, which phones
     * showed for text, image and video posts in a live test on 2026-12-10). Without it a post goes as CUSTOMIZATIONS §6
     * describes: no is_group_status meta, typed `text`. A retry resend of a send that named the meta names it again
     */
    groupStatus?: boolean;
};
/**
 * How a group-status post is built and sent (see `wrapGroupStatusMessage`; WA Web never posts one): `'meta'`, the
 * default, upstream Baileys 7.2.0's shape (content flagged, <meta is_group_status="true">, typed by its content), which
 * phones showed for text, image and video posts in a live test on 2026-12-10; `'legacy'`, the CUSTOMIZATIONS §6 shape
 * (no <meta is_group_status>, typed text), which current WhatsApp no longer shows. A poll or an event keeps its
 * polltype / event_type meta in either shape; neither takes an `association`
 */
export type GroupStatusShape = 'legacy' | 'meta';
/**
 * The status privacy setting of a post, as WA Web names it on the wire (WAWebStatusPublishRequestArgs
 * .toStatusSettingMetaAttribute): my contacts, only share with (allow list), my contacts except (deny list)
 */
export type StatusSetting = 'contacts' | 'allowlist' | 'denylist';
export type MiscMessageGenerationOptions = MinimalRelayOptions & {
    /** optional, if you want to manually set the timestamp of the message */
    timestamp?: Date;
    /** the message you want to quote */
    quoted?: WAMessage;
    /** disappearing messages settings */
    ephemeralExpiration?: number | string;
    /** timeout for media upload to WA server */
    mediaUploadTimeoutMs?: number;
    /** jid list of participants for status@broadcast */
    statusJidList?: string[];
    /** the status privacy setting a status post names in <meta status_setting>; none unless set */
    statusSetting?: StatusSetting;
    /** backgroundcolor for status */
    backgroundColor?: string;
    /** fonts type for status */
    font?: number;
    /** if it is broadcast */
    broadcast?: boolean;
    /**
     * a group status (group jids only; WA Web never posts one): a post is wrapped in `groupStatusMessageV2` (`true` =
     * `'meta'`, upstream 7.2.0's shape sent with <meta is_group_status> and typed by its content, shown by phones for
     * text, image and video posts in a live test on 2026-12-10; `'legacy'` = the CUSTOMIZATIONS §6 shape, no longer
     * shown), and an add-on (reaction, pin, revoke, ...) is sent with <meta is_group_status="true">, as a reaction, pin
     * or revoke whose target key has `isGroupStatus` already is
     */
    groupStatus?: boolean | GroupStatusShape;
    /**
     * opt-in and unverified (WA Web has no status-mention send path): the users or groups (at most 5) a status@broadcast
     * post mentions. The post names them in <meta><mentioned_users>, and each gets a status mention notice
     * (statusMentionMessage / groupStatusMentionMessage with <meta is_status_mention> / <meta is_group_status_mention>)
     * after the post; a notice that fails is logged
     */
    statusMentions?: string[];
    /** should we use the devices cache, or fetch afresh from the server; default assumed to be "true" */
    useUserDevicesCache?: boolean;
};
export type MessageGenerationOptionsFromContent = MiscMessageGenerationOptions & {
    userJid: string;
};
export type WAMediaUploadFunction = (encFilePath: string, opts: {
    fileEncSha256B64?: string;
    fileSha256B64?: string;
    mediaType: MediaType;
    timeoutMs?: number;
    isNewsletter?: boolean;
}) => Promise<{
    mediaUrl: string;
    directPath: string;
    meta_hmac?: string;
    ts?: number;
    fbid?: string | number;
    /** a channel (newsletter) upload's handle, published as the post's `media_id` */
    handle?: string;
}>;
export type MediaGenerationOptions = {
    logger?: ILogger;
    mediaTypeOverride?: MediaType;
    upload: WAMediaUploadFunction;
    /** cache media so it does not have to be uploaded again */
    mediaCache?: CacheStore;
    mediaUploadTimeoutMs?: number;
    options?: RequestInit;
    backgroundColor?: string;
    font?: number;
};
export type MessageContentGenerationOptions = MediaGenerationOptions & {
    getUrlInfo?: (text: string) => Promise<WAUrlInfo | undefined>;
    getProfilePicUrl?: (jid: string, type: 'image' | 'preview') => Promise<string | undefined>;
    getCallLink?: (type: 'audio' | 'video', event?: {
        startTime: number;
    }) => Promise<string | undefined>;
    jid?: string;
};
export type MessageGenerationOptions = MessageContentGenerationOptions & MessageGenerationOptionsFromContent;
/**
 * Type of message upsert
 * 1. notify => notify the user, this message was just received
 * 2. append => append the message to the chat history, no notification required
 */
export type MessageUpsertType = 'append' | 'notify';
export type MessageUserReceipt = proto.IUserReceipt;
export type WAMessageUpdate = {
    update: Partial<WAMessage>;
    key: WAMessageKey;
};
export type WAMessageCursor = {
    before: WAMessageKey | undefined;
} | {
    after: WAMessageKey | undefined;
};
export type MessageUserReceiptUpdate = {
    key: WAMessageKey;
    receipt: MessageUserReceipt;
};
export type MediaDecryptionKeyInfo = {
    iv: Uint8Array;
    cipherKey: Uint8Array;
    macKey?: Uint8Array;
};
export type MinimalMessage = Pick<WAMessage, 'key' | 'messageTimestamp'>;
//# sourceMappingURL=Message.d.ts.map