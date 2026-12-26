import type { Contact } from './Contact.js';
import type { WAMessageAddressingMode } from './Message.js';
export type GroupParticipant = Contact & {
    isAdmin?: boolean;
    isSuperAdmin?: boolean;
    admin?: 'admin' | 'superadmin' | null;
};
/**
 * Who may send the recent message history to new members (WA Web WAWebGroupHistoryShareMode);
 * `all_member_share_toggle_on` is a server value WA Web reads but never sets
 */
export type GroupMemberShareHistoryMode = 'admin_share' | 'all_member_share' | 'all_member_share_toggle_on';
export type GroupCreateOptions = {
    /**
     * `<member_share_group_history_mode>` of the new group: WA Web always sends it, all_member_share by default
     * (every member may share history), admin_share when the creator turns it off
     */
    memberShareGroupHistoryMode?: 'admin_share' | 'all_member_share';
};
export type ParticipantAction = 'add' | 'remove' | 'promote' | 'demote' | 'modify';
export type RequestJoinAction = 'created' | 'revoked' | 'rejected';
export type RequestJoinMethod = 'invite_link' | 'linked_group_join' | 'non_admin_add' | undefined;
export interface GroupMetadata {
    id: string;
    notify?: string;
    /** group uses 'lid' or 'pn' to send messages */
    addressingMode?: WAMessageAddressingMode;
    owner: string | undefined;
    ownerPn?: string | undefined;
    ownerUsername?: string | undefined;
    owner_country_code?: string | undefined;
    subject: string;
    /** group subject owner */
    subjectOwner?: string;
    subjectOwnerPn?: string;
    subjectOwnerUsername?: string;
    /** group subject modification date */
    subjectTime?: number;
    creation?: number;
    desc?: string;
    descOwner?: string;
    descOwnerPn?: string;
    descOwnerUsername?: string;
    descId?: string;
    descTime?: number;
    /** if this group is part of a community, it returns the jid of the community to which it belongs */
    linkedParent?: string;
    /** is set when the group only allows admins to change group settings */
    restrict?: boolean;
    /** is set when the group only allows admins to write messages */
    announce?: boolean;
    /** is set when the group also allows members to add participants */
    memberAddMode?: boolean;
    /** who may send the recent message history to new members (`<member_share_group_history_mode>`) */
    memberShareGroupHistoryMode?: GroupMemberShareHistoryMode;
    /** Request approval to join the group (`<membership_approval_mode><group_join state="on"/>`) */
    joinApprovalMode?: boolean;
    /** invite info only (groupGetInviteInfo): we already asked to join and the request waits for admin approval */
    joinRequestPending?: boolean;
    /** is this a community */
    isCommunity?: boolean;
    /** is this the announce of a community */
    isCommunityAnnounce?: boolean;
    /** number of group participants */
    size?: number;
    participants: GroupParticipant[];
    ephemeralDuration?: number;
    inviteCode?: string;
    /** the person who added you to group or changed some setting in group */
    author?: string;
    authorPn?: string;
    authorUsername?: string;
}
export interface WAGroupCreateResponse {
    status: number;
    gid?: string;
    participants?: [{
        [key: string]: {};
    }];
}
export interface GroupModificationResponse {
    status: number;
    participants?: {
        [key: string]: {};
    };
}
//# sourceMappingURL=GroupMetadata.d.ts.map