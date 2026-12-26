import { Boom } from '@hapi/boom';
import { proto } from '../../WAProto/index.js';
import { areJidsSameUser } from '../WABinary/index.js';
import { normalizeMessageContent } from './messages.js';
/**
 * Whether the message is one a member who is not an admin may still send to an announcement group. WA Web
 * WAWebSendGroupMsgJob (community announcement groups; a regular one is locked in the UI only, WAWebChatModel) lets
 * through `reaction_enc`, `comment`, `event_response`, a poll vote, an add-on revoke, a `sender_revoke` and an
 * UNDO_KEEP_FOR_ALL, and throws "CAG - non-admin trying to send a regular message" for everything else: poll
 * creations, edits, pins and keep-in-chat included. A plain reaction counts as one (the fork sends reactions in the
 * clear where WA Web encrypts them; whatsmeow 4cf8bc8e0a lets both through). A group-status post is not a chat message
 * and WA Web has no rule for it: it is not checked
 */
export const isAnnouncementGroupAddon = (message) => {
    const content = normalizeMessageContent(message);
    if (!content) {
        return false;
    }
    const protocol = content.protocolMessage;
    return !!(content.reactionMessage ||
        content.encReactionMessage ||
        content.encCommentMessage ||
        content.commentMessage ||
        content.encEventResponseMessage ||
        content.pollUpdateMessage?.vote ||
        content.keepInChatMessage?.keepType === proto.KeepType.UNDO_KEEP_FOR_ALL ||
        (protocol?.type === proto.Message.ProtocolMessage.Type.REVOKE && protocol.key?.fromMe !== false) ||
        content.groupStatusMessageV2);
};
const isAdminOf = (group, me) => group.participants?.some(participant => (participant.admin === 'admin' ||
    participant.admin === 'superadmin' ||
    !!participant.isAdmin ||
    !!participant.isSuperAdmin) &&
    [participant.id, participant.lid, participant.phoneNumber].some(jid => !!jid && ((!!me?.id && areJidsSameUser(jid, me.id)) || (!!me?.lid && areJidsSameUser(jid, me.lid))))) ?? false;
/**
 * Whether we may send the message to the group: anything to a group open to all, anything as an admin, add-ons only
 * as a member of an announcement group (whatsmeow 4cf8bc8e0a / 3142697f59 `CanSend`, WA Web WAWebSendGroupMsgJob)
 */
export const canSendToGroup = (group, message, me) => !group.announce || isAnnouncementGroupAddon(message) || isAdminOf(group, me);
/** throws a Boom 403 where `canSendToGroup` says no (opt-in `checkGroupPermissions`) */
export const assertGroupSendPermission = (group, message, me) => {
    if (!canSendToGroup(group, message, me)) {
        throw new Boom('No permission to send that message in the group: only admins can send to it', {
            statusCode: 403,
            data: { jid: group.id }
        });
    }
};
//# sourceMappingURL=group-permissions.js.map