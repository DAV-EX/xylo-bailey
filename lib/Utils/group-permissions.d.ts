import { proto } from '../../WAProto/index.js';
import type { GroupMetadata } from '../Types/index.js';
/**
 * Whether the message is one a member who is not an admin may still send to an announcement group. WA Web
 * WAWebSendGroupMsgJob (community announcement groups; a regular one is locked in the UI only, WAWebChatModel) lets
 * through `reaction_enc`, `comment`, `event_response`, a poll vote, an add-on revoke, a `sender_revoke` and an
 * UNDO_KEEP_FOR_ALL, and throws "CAG - non-admin trying to send a regular message" for everything else: poll
 * creations, edits, pins and keep-in-chat included. A plain reaction counts as one (the fork sends reactions in the
 * clear where WA Web encrypts them; whatsmeow 4cf8bc8e0a lets both through). A group-status post is not a chat message
 * and WA Web has no rule for it: it is not checked
 */
export declare const isAnnouncementGroupAddon: (message: proto.IMessage) => boolean;
type Me = {
    id?: string | null;
    lid?: string | null;
} | undefined;
/**
 * Whether we may send the message to the group: anything to a group open to all, anything as an admin, add-ons only
 * as a member of an announcement group (whatsmeow 4cf8bc8e0a / 3142697f59 `CanSend`, WA Web WAWebSendGroupMsgJob)
 */
export declare const canSendToGroup: (group: GroupMetadata, message: proto.IMessage, me: Me) => boolean;
/** throws a Boom 403 where `canSendToGroup` says no (opt-in `checkGroupPermissions`) */
export declare const assertGroupSendPermission: (group: GroupMetadata, message: proto.IMessage, me: Me) => void;
export {};
//# sourceMappingURL=group-permissions.d.ts.map