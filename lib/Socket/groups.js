import { Boom } from '@hapi/boom';
import { proto } from '../../WAProto/index.js';
import { WAMessageAddressingMode, WAMessageStubType } from '../Types/index.js';
import { generateMessageIDV2, unixTimestampSeconds } from '../Utils/index.js';
import { buildTcTokenFromJid } from '../Utils/tc-token-utils.js';
import { getBinaryNodeChild, getBinaryNodeChildren, getBinaryNodeChildString, isLidUser, isPnUser, jidEncode, jidNormalizedUser } from '../WABinary/index.js';
import { makeChatsSocket } from './chats.js';
import { executeWMexQuery } from './mex.js';
/** WA Web WAWebMexUpdateGroupPropertyJobMutation (`xwa2_group_update_property`) */
const GROUP_UPDATE_PROPERTY_QUERY_ID = '9418211574894172';
/**
 * `<create>` payload as WA Web builds it (WASmaxOutGroupsCreateRequest / WAWebGroupCreateJob;
 * whatsmeow 8b4a8ba0 + 39b719ba + e277b766 + 0dcf1f50): no dedup `key`, LID participants
 * carry `phone_number`, explicit ephemeral / approval / member-add defaults. The mixins go first (WASmaxMixins
 * mergeStanzas, wa-rulings R20): `member_share_group_history_mode` — always sent, all_member_share by default
 * (WAWebCreateGroupAction), admin_share when off (upstream Baileys 8146c17d6c) — then `member_add_mode`, then the
 * create children in WA Web's order: participants, `ephemeral`, `membership_approval_mode`, `linked_parent`, ...
 */
export const buildGroupCreateNode = (subject, participants, extraContent = [], { memberShareGroupHistoryMode = 'all_member_share' } = {}) => ({
    tag: 'create',
    attrs: subject ? { subject } : {},
    content: [
        { tag: 'member_share_group_history_mode', attrs: {}, content: memberShareGroupHistoryMode },
        { tag: 'member_add_mode', attrs: {}, content: 'all_member_add' },
        ...participants.map(({ jid, phoneNumber, privacyToken }) => ({
            tag: 'participant',
            attrs: { jid, ...(phoneNumber ? { phone_number: phoneNumber } : {}) },
            ...(privacyToken ? { content: [{ tag: 'privacy', attrs: {}, content: privacyToken }] } : {})
        })),
        { tag: 'ephemeral', attrs: { expiration: '0' } },
        { tag: 'membership_approval_mode', attrs: {}, content: [{ tag: 'group_join', attrs: { state: 'off' } }] },
        ...extraContent
    ]
});
/** Normalizes participants, looks up the phone number of LID participants and their privacy tokens. */
export const resolveGroupCreateParticipants = async (jids, { authState, lidMapping }) => Promise.all(jids.map(async (rawJid) => {
    const jid = jidNormalizedUser(rawJid);
    const pn = isLidUser(jid) ? await lidMapping.getPNForLID(jid) : undefined;
    const tcNodes = await buildTcTokenFromJid({
        jid,
        authState,
        getLIDForPN: lidMapping.getLIDForPN.bind(lidMapping)
    });
    return {
        jid,
        ...(pn ? { phoneNumber: jidNormalizedUser(pn) } : {}),
        ...(tcNodes?.[0]?.content ? { privacyToken: tcNodes[0].content } : {})
    };
}));
export const makeGroupsSocket = (config) => {
    const sock = makeChatsSocket(config);
    const { authState, ev, query, upsertMessage, disposables, signalRepository } = sock;
    const groupQuery = async (jid, type, content) => query({
        tag: 'iq',
        attrs: {
            type,
            xmlns: 'w:g2',
            to: jid
        },
        content
    });
    const groupMetadata = async (jid) => {
        const result = await groupQuery(jid, 'get', [{ tag: 'query', attrs: { request: 'interactive' } }]);
        return extractGroupMetadata(result, sock);
    };
    /**
     * Joins a group with an invite code (or link), like WA Web WAWebGroupInviteJob joinGroupViaInvite (wa-rulings R21,
     * zapo ce3a023521): the server answers <group jid> when joined, or <membership_approval_request jid> when the group
     * needs admin approval and a join request was filed (`pending`). IQ error 304 means a request was already sent
     * (WA Web WAWebGroupInviteLinkModal): `pending`, with no jid in the answer
     */
    const groupJoinViaInvite = async (code) => {
        code = code.replace(/.*whatsapp\.com.*\//, '').replace(/\?.*/, '');
        let results;
        try {
            results = await groupQuery('@g.us', 'set', [{ tag: 'invite', attrs: { code } }]);
        }
        catch (error) {
            if (error instanceof Boom && error.data === 304) {
                return { jid: undefined, pending: true };
            }
            throw error;
        }
        const request = getBinaryNodeChild(results, 'membership_approval_request');
        if (request) {
            return { jid: request.attrs.jid, pending: true };
        }
        return { jid: getBinaryNodeChild(results, 'group')?.attrs.jid, pending: false };
    };
    const groupFetchAllParticipating = async () => {
        const result = await query({
            tag: 'iq',
            attrs: {
                to: '@g.us',
                xmlns: 'w:g2',
                type: 'get'
            },
            content: [
                {
                    tag: 'participating',
                    attrs: {},
                    content: [
                        { tag: 'participants', attrs: {} },
                        { tag: 'description', attrs: {} }
                    ]
                }
            ]
        });
        const data = {};
        const groupsChild = getBinaryNodeChild(result, 'groups');
        if (groupsChild) {
            const groups = getBinaryNodeChildren(groupsChild, 'group');
            for (const groupNode of groups) {
                const meta = extractGroupMetadata({
                    tag: 'result',
                    attrs: {},
                    content: [groupNode]
                }, sock);
                data[meta.id] = meta;
            }
        }
        // TODO: properly parse LID / PN DATA
        sock.ev.emit('groups.update', Object.values(data));
        return data;
    };
    const onDirty = async (node) => {
        const { attrs } = getBinaryNodeChild(node, 'dirty');
        if (attrs.type !== 'groups') {
            return;
        }
        await groupFetchAllParticipating();
        await sock.cleanDirtyBits('groups');
    };
    sock.ws.on('CB:ib,,dirty', onDirty);
    disposables.push(() => sock.ws.off('CB:ib,,dirty', onDirty));
    return {
        ...sock,
        groupMetadata,
        groupCreate: async (subject, participants, options) => {
            const createParticipants = await resolveGroupCreateParticipants(participants, {
                authState,
                lidMapping: signalRepository.lidMapping
            });
            const result = await groupQuery('@g.us', 'set', [buildGroupCreateNode(subject, createParticipants, [], options)]);
            return extractGroupMetadata(result, sock);
        },
        groupLeave: async (id) => {
            await groupQuery('@g.us', 'set', [
                {
                    tag: 'leave',
                    attrs: {},
                    content: [{ tag: 'group', attrs: { id } }]
                }
            ]);
        },
        groupUpdateSubject: async (jid, subject) => {
            await groupQuery(jid, 'set', [
                {
                    tag: 'subject',
                    attrs: {},
                    content: Buffer.from(subject, 'utf-8')
                }
            ]);
        },
        groupRequestParticipantsList: async (jid) => {
            const result = await groupQuery(jid, 'get', [
                {
                    tag: 'membership_approval_requests',
                    attrs: {}
                }
            ]);
            const node = getBinaryNodeChild(result, 'membership_approval_requests');
            const participants = getBinaryNodeChildren(node, 'membership_approval_request');
            return participants.map(v => v.attrs);
        },
        groupRequestParticipantsUpdate: async (jid, participants, action) => {
            const result = await groupQuery(jid, 'set', [
                {
                    tag: 'membership_requests_action',
                    attrs: {},
                    content: [
                        {
                            tag: action,
                            attrs: {},
                            content: participants.map(jid => ({
                                tag: 'participant',
                                attrs: { jid }
                            }))
                        }
                    ]
                }
            ]);
            const node = getBinaryNodeChild(result, 'membership_requests_action');
            const nodeAction = getBinaryNodeChild(node, action);
            const participantsAffected = getBinaryNodeChildren(nodeAction, 'participant');
            return participantsAffected.map(p => {
                return { status: p.attrs.error || '200', jid: p.attrs.jid };
            });
        },
        groupParticipantsUpdate: async (jid, participants, action) => {
            const content = await Promise.all(participants.map(async (pJid) => {
                let ptContent = undefined;
                if (action === 'add') {
                    const tcNodeArray = await buildTcTokenFromJid({
                        jid: pJid,
                        authState,
                        getLIDForPN: signalRepository.lidMapping.getLIDForPN.bind(signalRepository.lidMapping)
                    });
                    if (tcNodeArray?.length) {
                        ptContent = [
                            {
                                tag: 'privacy',
                                attrs: {},
                                content: tcNodeArray[0]?.content
                            }
                        ];
                    }
                }
                return {
                    tag: 'participant',
                    attrs: { jid: pJid },
                    content: ptContent
                };
            }));
            const result = await groupQuery(jid, 'set', [
                {
                    tag: action,
                    attrs: {},
                    content
                }
            ]);
            const node = getBinaryNodeChild(result, action);
            const participantsAffected = getBinaryNodeChildren(node, 'participant');
            return participantsAffected.map(p => {
                return { status: p.attrs.error || '200', jid: p.attrs.jid, content: p };
            });
        },
        groupUpdateDescription: async (jid, description) => {
            const metadata = await groupMetadata(jid);
            const prev = metadata.descId ?? null;
            await groupQuery(jid, 'set', [
                {
                    tag: 'description',
                    attrs: {
                        ...(description ? { id: generateMessageIDV2() } : { delete: 'true' }),
                        ...(prev ? { prev } : {})
                    },
                    content: description ? [{ tag: 'body', attrs: {}, content: Buffer.from(description, 'utf-8') }] : undefined
                }
            ]);
        },
        groupInviteCode: async (jid) => {
            const result = await groupQuery(jid, 'get', [{ tag: 'invite', attrs: {} }]);
            const inviteNode = getBinaryNodeChild(result, 'invite');
            return inviteNode?.attrs.code;
        },
        groupRevokeInvite: async (jid) => {
            const result = await groupQuery(jid, 'set', [{ tag: 'invite', attrs: {} }]);
            const inviteNode = getBinaryNodeChild(result, 'invite');
            return inviteNode?.attrs.code;
        },
        /**
         * Joins a group with an invite code (or link). Resolves the group's jid, also when the group needs admin
         * approval and a join request was filed instead (see `groupJoinViaInvite` for which it was); undefined when a
         * request had already been sent
         */
        groupAcceptInvite: async (code) => (await groupJoinViaInvite(code)).jid,
        groupJoinViaInvite,
        /**
         * revoke a v4 invite for someone
         * @param groupJid group jid
         * @param invitedJid jid of person you invited
         * @returns true if successful
         */
        groupRevokeInviteV4: async (groupJid, invitedJid) => {
            const result = await groupQuery(groupJid, 'set', [
                { tag: 'revoke', attrs: {}, content: [{ tag: 'participant', attrs: { jid: invitedJid } }] }
            ]);
            return !!result;
        },
        /**
         * accept a GroupInviteMessage
         * @param key the key of the invite message, or optionally only provide the jid of the person who sent the invite
         * @param inviteMessage the message to accept
         */
        groupAcceptInviteV4: ev.createBufferedFunction(async (key, inviteMessage) => {
            key = typeof key === 'string' ? { remoteJid: key } : key;
            const results = await groupQuery(inviteMessage.groupJid, 'set', [
                {
                    tag: 'accept',
                    attrs: {
                        code: inviteMessage.inviteCode,
                        expiration: inviteMessage.inviteExpiration.toString(),
                        admin: key.remoteJid
                    }
                }
            ]);
            // if we have the full message key
            // update the invite message to be expired
            if (key.id) {
                // create new invite message that is expired
                inviteMessage = proto.Message.GroupInviteMessage.fromObject(inviteMessage);
                inviteMessage.inviteExpiration = 0;
                inviteMessage.inviteCode = '';
                ev.emit('messages.update', [
                    {
                        key,
                        update: {
                            message: {
                                groupInviteMessage: inviteMessage
                            }
                        }
                    }
                ]);
            }
            // generate the group add message
            await upsertMessage({
                key: {
                    remoteJid: inviteMessage.groupJid,
                    id: generateMessageIDV2(sock.user?.id),
                    fromMe: false,
                    participant: key.remoteJid
                },
                messageStubType: WAMessageStubType.GROUP_PARTICIPANT_ADD,
                messageStubParameters: [JSON.stringify(authState.creds.me)],
                participant: key.remoteJid,
                messageTimestamp: unixTimestampSeconds()
            }, 'notify');
            return results.attrs.from;
        }),
        groupGetInviteInfo: async (code) => {
            code = code.replace(/.*whatsapp\.com.*\//, '').replace(/\?.*/, '');
            const results = await groupQuery('@g.us', 'get', [{ tag: 'invite', attrs: { code } }]);
            const metadata = extractGroupMetadata(results, sock);
            // WA Web WASmaxInGroupsInviteLinkGroupInfoMixin: a <membership_approval_request> child of the invite's
            // <group> is our own join request, still waiting for approval (zapo ce3a023521)
            metadata.joinRequestPending = !!getBinaryNodeChild(getBinaryNodeChild(results, 'group'), 'membership_approval_request');
            return metadata;
        },
        groupToggleEphemeral: async (jid, ephemeralExpiration) => {
            const content = ephemeralExpiration
                ? { tag: 'ephemeral', attrs: { expiration: ephemeralExpiration.toString() } }
                : { tag: 'not_ephemeral', attrs: {} };
            await groupQuery(jid, 'set', [content]);
        },
        groupSettingUpdate: async (jid, setting) => {
            await groupQuery(jid, 'set', [{ tag: setting, attrs: {} }]);
        },
        groupMemberAddMode: async (jid, mode) => {
            await groupQuery(jid, 'set', [{ tag: 'member_add_mode', attrs: {}, content: mode }]);
        },
        /**
         * Who may share the recent message history with new members of an existing group (`admin_share` or
         * `all_member_share`), as WA Web WAWebSetPropertyGroupAction changes it: the MEX mutation
         * WAWebMexUpdateGroupPropertyJob (upstream Baileys has the same), never a w:g2 IQ. A group in any state other than
         * ACTIVE is a 405. Members, us included, learn of the change from its MEX notification (a `groups.update`)
         */
        groupMemberShareHistoryMode: async (jid, mode) => {
            if (mode !== 'admin_share' && mode !== 'all_member_share') {
                throw new Boom(`Unknown group history share mode ${mode}`, { statusCode: 400 });
            }
            const data = await executeWMexQuery({
                group_id: jid,
                update: { member_share_group_history_mode: mode === 'all_member_share' ? 'ALL_MEMBER_SHARE' : 'ADMIN_SHARE' }
            }, GROUP_UPDATE_PROPERTY_QUERY_ID, '', query, sock.generateMessageTag);
            const state = data?.xwa2_group_update_property?.state;
            if (state && state !== 'ACTIVE') {
                throw new Boom(`group property update failed, the group is in ${state} state`, {
                    statusCode: 405,
                    data: data.xwa2_group_update_property
                });
            }
        },
        groupJoinApprovalMode: async (jid, mode) => {
            await groupQuery(jid, 'set', [
                { tag: 'membership_approval_mode', attrs: {}, content: [{ tag: 'group_join', attrs: { state: mode } }] }
            ]);
        },
        groupFetchAllParticipating
    };
};
/**
 * WA Web WAWebGroupsQueryApi / WASmaxInGroupsGroupInfoMixin (wa-rulings R20, whatsmeow b00a580926): join approval
 * is on only when `<membership_approval_mode><group_join state="on"/>`; the node alone (state="off") is not
 */
export const isGroupJoinApprovalOn = (group) => {
    const mode = getBinaryNodeChild(group, 'membership_approval_mode');
    return (getBinaryNodeChild(mode, 'group_join')?.attrs.state ?? mode?.attrs.state) === 'on';
};
export const extractGroupMetadata = (result, sock) => {
    const group = getBinaryNodeChild(result, 'group');
    if (!group) {
        // Mirror WAWeb: surface server/client errors with their code+text instead of crashing.
        const errorNode = getBinaryNodeChild(result, 'error');
        if (errorNode) {
            const code = errorNode.attrs.code ? +errorNode.attrs.code : 500;
            const text = errorNode.attrs.text || 'group metadata query failed';
            throw new Boom(text, { statusCode: code, data: errorNode });
        }
        throw new Boom('Invalid group metadata response: missing <group> node', { data: result });
    }
    if (!group.attrs.id) {
        throw new Boom('Invalid group metadata response: missing group id', { data: group });
    }
    const descChild = getBinaryNodeChild(group, 'description');
    let desc;
    let descId;
    let descOwner;
    let descOwnerPn;
    let descOwnerUsername;
    let descTime;
    if (descChild) {
        desc = getBinaryNodeChildString(descChild, 'body');
        descOwner = descChild.attrs.participant ? jidNormalizedUser(descChild.attrs.participant) : undefined;
        descOwnerPn = descChild.attrs.participant_pn ? jidNormalizedUser(descChild.attrs.participant_pn) : undefined;
        descOwnerUsername = descChild.attrs.participant_username || undefined;
        descTime = +descChild.attrs.t;
        descId = descChild.attrs.id;
    }
    const groupId = group.attrs.id.includes('@') ? group.attrs.id : jidEncode(group.attrs.id, 'g.us');
    const eph = getBinaryNodeChild(group, 'ephemeral')?.attrs.expiration;
    const memberAddMode = getBinaryNodeChildString(group, 'member_add_mode') === 'all_member_add';
    // WASmaxInGroupsGroupMemberShareGroupHistoryModeMixin: admin_share | all_member_share | all_member_share_toggle_on
    const memberShareGroupHistoryMode = getBinaryNodeChildString(group, 'member_share_group_history_mode');
    const metadata = {
        id: groupId,
        notify: group.attrs.notify,
        addressingMode: group.attrs.addressing_mode === 'lid' ? WAMessageAddressingMode.LID : WAMessageAddressingMode.PN,
        subject: group.attrs.subject,
        subjectOwner: group.attrs.s_o,
        subjectOwnerPn: group.attrs.s_o_pn,
        subjectOwnerUsername: group.attrs.s_o_username,
        subjectTime: +group.attrs.s_t,
        size: group.attrs.size ? +group.attrs.size : getBinaryNodeChildren(group, 'participant').length,
        creation: group.attrs.creation ? +group.attrs.creation : undefined,
        owner: group.attrs.creator ? jidNormalizedUser(group.attrs.creator) : undefined,
        ownerPn: group.attrs.creator_pn ? jidNormalizedUser(group.attrs.creator_pn) : undefined,
        ownerUsername: group.attrs.creator_username || undefined,
        owner_country_code: group.attrs.creator_country_code,
        desc,
        descId,
        descOwner,
        descOwnerPn,
        descOwnerUsername,
        descTime,
        linkedParent: getBinaryNodeChild(group, 'linked_parent')?.attrs.jid || undefined,
        restrict: !!getBinaryNodeChild(group, 'locked'),
        announce: !!getBinaryNodeChild(group, 'announcement'),
        isCommunity: !!getBinaryNodeChild(group, 'parent'),
        isCommunityAnnounce: !!getBinaryNodeChild(group, 'default_sub_group'),
        joinApprovalMode: isGroupJoinApprovalOn(group),
        memberAddMode,
        ...(memberShareGroupHistoryMode && { memberShareGroupHistoryMode }),
        participants: getBinaryNodeChildren(group, 'participant').map(({ attrs }) => {
            const jid = attrs.jid;
            const participant = {
                id: jid,
                username: attrs.participant_username || attrs.username || undefined,
                admin: (attrs.type || null)
            };
            if (isLidUser(jid) && isPnUser(attrs.phone_number)) {
                participant.phoneNumber = attrs.phone_number;
            }
            else if (isPnUser(jid) && isLidUser(attrs.lid)) {
                participant.lid = attrs.lid;
            }
            if (participant.lid && participant.id && sock) {
                sock.signalRepository.lidMapping
                    .storeLIDPNMappings([{ lid: participant.lid, pn: participant.id }])
                    .catch(err => {
                    sock.logger.warn({ err, lid: participant.lid, pn: participant.id }, 'failed to store lid mapping from group metadata');
                });
            }
            return participant;
        }),
        ephemeralDuration: eph ? +eph : undefined
    };
    return metadata;
};
//# sourceMappingURL=groups.js.map