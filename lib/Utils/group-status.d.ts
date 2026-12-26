import { proto } from '../../WAProto/index.js';
import type { GroupStatusShape, WAMessageContent, WAMessageKey } from '../Types/index.js';
/**
 * Most targets one status names in `<mentioned_users>` (WASmaxStatusPublishPostBroadcastStatusRPC,
 * `REPEATED_CHILD(..., 1, 5)`)
 */
export declare const MAX_STATUS_MENTIONS = 5;
/**
 * Whether the message is an add-on (or protocol message) to a group status rather than a post; looks inside
 * future-proof wrappers (upstream Baileys 3ef9e96947). A post already wrapped counts too: it is not wrapped again
 */
export declare const isGroupStatusAddon: (message: WAMessageContent) => boolean;
export type WrapGroupStatusOptions = {
    /**
     * `'meta'` (default): upstream Baileys 7.2.0's shape, which phones showed for text, image and video posts in a live
     * test on 2026-12-10: `contextInfo.isGroupStatus` on the content, a `conversation` turned into `extendedTextMessage`,
     * the post's messageSecret on the outer message only (a random one when the content has none). It must be relayed
     * with `groupStatus: true` (<meta is_group_status="true">, the stanza typed by the content), which `sendMessage`'s
     * `groupStatus: true` does.
     * `'legacy'`: the shape this fork posted before 2026-12 (CUSTOMIZATIONS §6), shown by phones on 2026-10-30 and no
     * longer on current WhatsApp (2026-12-10): one messageSecret on the outer message and on the content, the content as
     * it is, sent without <meta is_group_status> and typed `text` (sendMessage still gives a poll or an event its
     * polltype / event_type meta)
     */
    shape?: GroupStatusShape;
    /** the 32-byte message secret of the post; default: the content's own, else a random one */
    messageSecret?: Uint8Array;
};
/**
 * The content wrapped as a group-status post (`groupStatusMessageV2`, WAE2E field 103, which WA Web's receiver opens:
 * WAWebE2EProtoParser), in the `'meta'` shape unless asked otherwise. An add-on, or a post already wrapped, comes back
 * as it is. The caller's objects are not changed
 */
export declare const wrapGroupStatusMessage: (message: WAMessageContent, { shape, messageSecret }?: WrapGroupStatusOptions) => WAMessageContent;
/** whether the message carries a group-status post wrapper */
export declare const hasGroupStatusWrapper: (message: WAMessageContent | null | undefined) => boolean;
/** the users or groups a status may mention: user (PN or LID) and group JIDs, at most MAX_STATUS_MENTIONS */
export declare const assertStatusMentions: (targets: string[]) => void;
/**
 * The `<meta>` child naming the mentioned users of a status (WASmaxStatusPublishPostBroadcastStatusRPC:
 * `<meta><mentioned_users><to jid/>...</mentioned_users></meta>`); unverified on a `<message>` post
 */
export declare const getStatusMentionedUsersNode: (targets: string[]) => {
    tag: string;
    attrs: {};
    content: {
        tag: string;
        attrs: {};
        content: {
            tag: string;
            attrs: {
                jid: string;
            };
        }[];
    }[];
};
/**
 * The notice a target mentioned in a status gets: a group `groupStatusMentionMessage` (field 92), a user
 * `statusMentionMessage` (field 87), both around `protocolMessage { key, type: STATUS_MENTION_MESSAGE }`
 * (WA Web WAWebParseProtocolStatusGroupMentionMessageProto reads the status id from `protocolMessage.key.id`)
 */
export declare const generateStatusMentionMessage: (statusKey: WAMessageKey, target: string) => WAMessageContent;
/**
 * The `<meta>` of a status mention notice: WASmaxInMessageDeliverStatusMentionMessageMixin `is_status_mention`,
 * WASmaxInMessageDeliverGroupStatusMentionMessageMixin `is_group_status_mention`
 */
export declare const getStatusMentionMetaAttrs: (target: string) => Record<string, string>;
/**
 * Reads a status mention notice: the mentioned status and whether a group was mentioned, or `undefined` for any other
 * message. A status that names us arrives with `isMentionedInStatus` (`<meta status_mentioned>`, CUSTOMIZATIONS §8)
 */
export declare const getStatusMention: (message: WAMessageContent | null | undefined) => {
    statusId: string | undefined;
    statusKey: proto.IMessageKey | undefined;
    isGroupMention: boolean;
} | undefined;
//# sourceMappingURL=group-status.d.ts.map