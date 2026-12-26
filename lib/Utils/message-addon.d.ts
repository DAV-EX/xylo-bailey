import { proto } from '../../WAProto/index.js';
import type { WAMessage, WAMessageKey } from '../Types/index.js';
import type { ILogger } from './logger.js';
import { type MessageSecretParent } from './message-secret-store.js';
/** the add-ons sealed with their parent's messageSecret (WA Web WAWebAddonEncryption) */
export type MessageAddonKind = 'pollVote' | 'encReaction' | 'encComment' | 'eventResponse' | 'eventEdit' | 'messageEdit' | 'pollEdit' | 'pollAddOption';
/** WA Web WAUseCaseSecret.UseCaseSecretModificationType (whatsmeow db672202fb for "Poll Add Option") */
export declare const MESSAGE_ADDON_USE_CASE: Record<MessageAddonKind, string>;
/** WA Web WAWebMessageEditUtils: AB message_edit_window_duration_seconds, 1200 s when unset (channels: 30 days) */
export declare const MESSAGE_EDIT_WINDOW_SECONDS = 1200;
export type MessageAddonEnvelope = {
    kind: MessageAddonKind;
    /** the parent's key as the add-on's sender wrote it */
    targetKey?: proto.IMessageKey | null;
    encPayload?: Uint8Array | null;
    encIv?: Uint8Array | null;
};
/** the add-on a message carries, if any (an unknown secretEncType is none) */
export declare const getMessageAddonEnvelope: (message: proto.IMessage | null | undefined) => MessageAddonEnvelope | undefined;
/**
 * WA Web WAUseCaseSecret.createUseCaseSecret: HKDF(messageSecret, parent id + parent sender + add-on sender + use case)
 */
export declare const deriveAddonKey: (messageSecret: Uint8Array, parentId: string, originalSender: string, addonSender: string, kind: MessageAddonKind) => Buffer<ArrayBufferLike>;
/** Seal an add-on payload like WA Web's encryptAddOn (the encoded protobuf of the add-on) */
export declare const encryptMessageAddon: (kind: MessageAddonKind, plaintext: Uint8Array, { messageSecret, parentId, originalSender, addonSender, iv }: {
    messageSecret: Uint8Array;
    parentId: string;
    originalSender: string;
    addonSender: string;
    iv: Uint8Array;
}) => Buffer<ArrayBuffer>;
/**
 * A MESSAGE_EDIT protocol message sealed with its parent's messageSecret, as WA Web sends an edit of a message whose
 * secret it knows (WAWebSendMessageEditAction.addAndSendMessageEdit → WAWebCreateEncryptedMessageEditMsgData,
 * WAWebGenerateSecretMessageEditProto): `secretEncryptedMessage { targetMessageKey, encIv, encPayload, secretEncType:
 * MESSAGE_EDIT }` with the parent's secret in `messageContextInfo`. The payload is the encoded `{ protocolMessage }`
 * (WAWebAddonEncryption, use case "Message Edit", no AAD); WA Web names both senders by their LID when it knows it
 * (WAWebAddonEncryption.encryptAddOn), and a receiver tries the LID pair, the PN pair, then the pair as received.
 * `undefined` when `edit` is not a MESSAGE_EDIT protocol message of a text or a caption: send it as it is. The stanza
 * keeps `edit="1"` (WAWebSendMsgCommonApi)
 */
export declare const encryptMessageEdit: (edit: proto.IMessage, { messageSecret, originalSender, addonSender, iv }: {
    /** the parent's 32-byte secret */
    messageSecret: Uint8Array;
    /** the parent's author, a user JID (its LID when known) */
    originalSender: string;
    /** the edit's author (us), a user JID (our LID when known) */
    addonSender: string;
    /** 12 bytes; random by default */
    iv?: Uint8Array;
}) => proto.IMessage | undefined;
/** the LID/PN lookups the add-on ladder uses */
export type AddonLidMapping = {
    getLIDForPN(pn: string): Promise<string | null | undefined>;
    getPNForLID(lid: string): Promise<string | null | undefined>;
};
/**
 * WA Web WAWebAddonEncryption.decryptAddOn (zapo 0e921e3f): an addon (poll vote, event
 * response, …) may be sealed with either identity of the original author and the addon
 * sender — try both as LIDs, then both as PNs, then exactly as received.
 */
export declare const decryptAddonWithFallback: <T>(originalSender: string, addonSender: string, lidMapping: AddonLidMapping, tryDecrypt: (originalSenderJid: string, addonSenderJid: string) => T) => Promise<T>;
export type MessageAddonDeps = {
    /** our account (creds.me) */
    me: {
        id: string;
        lid?: string | null;
    };
    lidMapping: AddonLidMapping;
    /** secrets Baileys kept itself (MessageSecretStore); tried before `getMessage` */
    store?: {
        get(key: WAMessageKey): Promise<MessageSecretParent | undefined>;
        /** the keys of the kept messages with this id in this chat, any sender: an edit of one by another is refused */
        findKeys?(chatJid: string, msgId: string): Promise<WAMessageKey[]>;
    };
    /** the app's message store (SocketConfig.getMessage), the fallback */
    getMessage?: (key: WAMessageKey) => Promise<proto.IMessage | undefined>;
    logger?: ILogger;
};
/**
 * The parent key an add-on names, turned to our perspective (on a copy; the message is left as received), like
 * cleanMessage does for reactions and votes: the sender wrote `fromMe` for itself
 */
export declare const normaliseAddonTargetKey: (targetKey: proto.IMessageKey, addonKey: WAMessageKey, me: {
    id: string;
    lid?: string | null;
}) => WAMessageKey;
/**
 * The parent's secret: the secrets Baileys kept (memory or key store, under the key or its LID/PN alternate), then the
 * app's `getMessage` under the key and its alternate (WA Web looks a parent up by key and alternate key)
 */
export declare const lookupParentSecret: (targetKey: WAMessageKey, deps: MessageAddonDeps) => Promise<MessageSecretParent | undefined>;
export type DecryptedMessageAddon = {
    kind: 'pollVote';
    message: proto.Message.IPollVoteMessage;
} | {
    kind: 'encReaction';
    message: proto.Message.IReactionMessage;
} | {
    kind: 'eventResponse';
    message: proto.Message.IEventResponseMessage;
} | {
    kind: 'encComment' | 'eventEdit' | 'messageEdit' | 'pollEdit' | 'pollAddOption';
    message: proto.IMessage;
};
export type MessageAddonFailure = 
/** the message carries no add-on */
'not-addon'
/** no target key, IV not 12 bytes, payload shorter than the GCM tag */
 | 'invalid-envelope'
/** no secret for the parent: not kept, and `getMessage` has none */
 | 'secret-missing'
/** no LID/PN pair authenticated */
 | 'decrypt-failed'
/** decrypted, but not the expected protobuf, or it breaks a WA rule (reaction without timestamp, edit of another id) */
 | 'invalid-payload'
/** an edit whose author is not the parent's (WA Web PARENT_SENDER_MISMATCH) */
 | 'sender-mismatch'
/** a message edit sent 20 min or more after its parent (WA Web isParentWithinEditProcessingWindow) */
 | 'outside-edit-window';
export type MessageAddonResult = (DecryptedMessageAddon & {
    ok: true;
    /** the parent's key, from our perspective */
    targetKey: WAMessageKey;
    /** the parent's secret the add-on decrypted with */
    parentSecret: Buffer;
}) | {
    ok: false;
    reason: MessageAddonFailure;
    kind?: MessageAddonKind;
    targetKey?: WAMessageKey;
    error?: unknown;
};
/**
 * Decrypt an add-on sealed with its parent's messageSecret: poll votes, encrypted reactions and comments, event
 * responses, secret-encrypted message / event / poll edits and poll added options (WA Web WAWebAddonEncryption and the
 * WAWebProcessEncrypted*Msgs processors). The parent's secret comes from the store, then `getMessage`; the LID/PN
 * ladder of WA Web's decryptAddOn picks the sender pair. Edits must come from the parent's author (the one in the key
 * the sender wrote and, when the store keeps the message only under another sender, that one: no `getMessage` then),
 * and a message edit within 20 min of the parent when its send time is known. With only `getMessage` to go on, the
 * author check relies on it honouring `key.participant` and `key.fromMe`. The message is not changed.
 */
export declare function decryptMessageAddon(msg: Pick<WAMessage, 'key' | 'message' | 'messageTimestamp'>, deps: MessageAddonDeps, options?: {
    /** the add-on's target key is from our perspective already (cleanMessage does that for votes and reactions) */
    targetKeyIsOurs?: boolean;
}): Promise<MessageAddonResult>;
export type BotReplyInput = {
    /** the reply's key (decodeMessageNode) */
    key: WAMessageKey;
    /** the bot that wrote it: stanza participant or from */
    author: string;
    /** the content of `<enc type="msmsg">`: a MessageSecretMessage */
    ciphertext: Uint8Array;
    /** `<meta target_id target_sender_jid target_chat_jid>`: our message the bot answers */
    targetId?: string;
    targetSenderJid?: string;
    targetChatJid?: string;
    /** `<bot edit edit_target_id>` */
    editType?: string;
    editTargetId?: string;
};
export type BotReplyResult = {
    ok: true;
    message: proto.IMessage;
    targetKey: WAMessageKey;
} | {
    ok: false;
    reason: 'invalid-envelope' | 'secret-missing' | 'decrypt-failed' | 'invalid-payload';
    targetKey?: WAMessageKey;
    error?: unknown;
};
/**
 * Decrypt a Meta AI reply (`<enc type="msmsg">`, WA Web WAWebBotMessageSecret, upstream Baileys 88d32b96fc): it is
 * sealed with a key derived from the messageSecret of our message the bot answers. Bot key = HKDF(secret, "Bot
 * Message"); reply key = HKDF(bot key, reply id + target sender + bot); AES-GCM with `reply id \0 bot`. A @bot (fbid)
 * bot keys on our LID by default and, for an `inner` / `last` edit, on the edited reply's id first; other bots key on
 * our PN with the edited reply's id as the fallback. The other form of the target sender is tried last.
 */
export declare function decryptBotReply(input: BotReplyInput, deps: MessageAddonDeps): Promise<BotReplyResult>;
//# sourceMappingURL=message-addon.d.ts.map