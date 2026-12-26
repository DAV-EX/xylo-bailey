import { Boom } from '@hapi/boom';
import { QueryIds, XWAPaths } from '../Types/index.js';
import { generateProfilePicture } from '../Utils/messages-media.js';
import { getBinaryNodeChild, isHostedLidUser, isLidUser, jidNormalizedUser } from '../WABinary/index.js';
import { makeGroupsSocket } from './groups.js';
import { executeWMexQuery as genericExecuteWMexQuery } from './mex.js';
const toInt = (value) => {
    const parsed = typeof value === 'number' ? value : parseInt(value ?? '', 10);
    return isNaN(parsed) ? undefined : parsed;
};
/**
 * The newsletter of WAWebMexCreateNewsletterJobMutation / WAWebMexFetchNewsletterJobQuery as NewsletterMetadata:
 * the picture may be null, the viewer's mute is a MUTE_ADMIN_ACTIVITY entry of viewer_metadata.settings (no `mute`)
 */
const parseNewsletterCreateResponse = (response) => {
    const { id, thread_metadata: thread, viewer_metadata: viewer } = response;
    const name = thread?.name?.text;
    const description = thread?.description?.text;
    const creationTime = toInt(thread?.creation_time);
    const muteSetting = viewer?.settings?.find(setting => setting?.type === 'MUTE_ADMIN_ACTIVITY')?.value;
    const muteState = muteSetting ?? viewer?.mute;
    return {
        id: id,
        owner: undefined,
        name: name ?? '',
        creation_time: creationTime,
        description,
        invite: thread?.invite,
        subscribers: toInt(thread?.subscribers_count),
        verification: thread?.verification,
        picture: thread?.picture ? { id: thread.picture.id, directPath: thread.picture.direct_path } : undefined,
        mute_state: muteState === 'ON' || muteState === 'OFF' ? muteState : undefined,
        reaction_setting: thread?.settings?.reaction_codes?.value ?? undefined,
        thread_metadata: { creation_time: creationTime, name, description }
    };
};
const parseNewsletterMetadata = (result) => {
    if (typeof result !== 'object' || result === null) {
        return null;
    }
    if ('result' in result && typeof result.result === 'object' && result.result !== null) {
        return parseNewsletterMetadata(result.result);
    }
    if ('id' in result && typeof result.id === 'string') {
        return 'thread_metadata' in result && typeof result.thread_metadata === 'object' && result.thread_metadata
            ? parseNewsletterCreateResponse(result)
            : result;
    }
    return null;
};
/** WA Web WAWebMexJoinNewsletterJob / WAWebMexLeaveNewsletterJob: a deleted or missing newsletter is 404, a suspended 423 */
const assertNewsletterState = (response) => {
    const state = response?.state?.type;
    if (state === 'DELETED' || state === 'NON_EXISTING') {
        throw new Boom('newsletter-deleted-or-non-existing', { statusCode: 404, data: response });
    }
    if (state === 'SUSPENDED') {
        throw new Boom('newsletter-suspended', { statusCode: 423, data: response });
    }
    return response;
};
export const makeNewsletterSocket = (config) => {
    const sock = makeGroupsSocket(config);
    const { query, generateMessageTag } = sock;
    const executeWMexQuery = (variables, queryId, dataPath) => {
        return genericExecuteWMexQuery(variables, queryId, dataPath, query, generateMessageTag);
    };
    const newsletterUpdate = async (jid, updates) => {
        const variables = {
            newsletter_id: jid,
            updates: {
                ...updates,
                settings: null
            }
        };
        return executeWMexQuery(variables, QueryIds.UPDATE_METADATA, 'xwa2_newsletter_update');
    };
    /**
     * WA Web WAWebMexFetchNewsletterJob: JID or INVITE key, the full image only by JID, the viewer metadata, creation
     * time and pinned messages; the reply normalized to NewsletterMetadata
     */
    const newsletterMetadata = async (type, key) => {
        if (type === 'invite') {
            key = key.replace(/.*whatsapp\.com.*\//, '').replace(/\?.*/, '');
        }
        const variables = {
            input: {
                key,
                type: type === 'jid' ? 'JID' : 'INVITE'
            },
            fetch_viewer_metadata: true,
            fetch_full_image: type === 'jid',
            fetch_creation_time: true,
            fetch_wamo_sub: false,
            fetch_status_metadata: false,
            fetch_pinned_messages: true
        };
        const result = await executeWMexQuery(variables, QueryIds.METADATA, XWAPaths.xwa2_newsletter_metadata);
        return parseNewsletterMetadata(result);
    };
    /** WA Web WAWebNewsletterUpdateUserSettingJob: muting a followed newsletter is MUTE_ADMIN_ACTIVITY ON / OFF */
    const updateMuteSetting = (jid, value) => executeWMexQuery({ input: { newsletter_id: jid, type: 'MUTE_ADMIN_ACTIVITY', value } }, QueryIds.UPDATE_USER_SETTING, XWAPaths.xwa2_newsletter_update_user_setting);
    /** WA Web WAWebLidMigrationUtils.toUserLidOrThrow: owner and admin changes name the user by LID */
    const toUserLid = async (jid) => {
        if (isLidUser(jid) || isHostedLidUser(jid)) {
            return jidNormalizedUser(jid);
        }
        const lid = await sock.signalRepository?.lidMapping.getLIDForPN(jid);
        if (!lid) {
            throw new Boom(`newsletter admin changes need the LID of ${jid}`, { statusCode: 400 });
        }
        return jidNormalizedUser(lid);
    };
    return {
        ...sock,
        newsletterCreate: async (name, description) => {
            const variables = {
                input: {
                    name,
                    description: description ?? null
                }
            };
            const rawResponse = await executeWMexQuery(variables, QueryIds.CREATE, XWAPaths.xwa2_newsletter_create);
            if (!rawResponse) {
                // a null root without errors
                throw new Boom('Failed to create newsletter: no newsletter in the reply', { statusCode: 400 });
            }
            return parseNewsletterCreateResponse(rawResponse);
        },
        newsletterUpdate,
        /** the follower count (metadata subscribers_count): WA Web's subscribers query lists them instead */
        newsletterSubscribers: async (jid) => {
            const metadata = await newsletterMetadata('jid', jid);
            return { subscribers: metadata?.subscribers ?? 0 };
        },
        newsletterMetadata,
        newsletterFollow: async (jid) => {
            const response = await executeWMexQuery({ newsletter_id: jid }, QueryIds.FOLLOW, XWAPaths.xwa2_newsletter_join_v2);
            return assertNewsletterState(response);
        },
        newsletterUnfollow: async (jid) => {
            const response = await executeWMexQuery({ newsletter_id: jid }, QueryIds.UNFOLLOW, XWAPaths.xwa2_newsletter_leave_v2);
            return assertNewsletterState(response);
        },
        newsletterMute: (jid) => updateMuteSetting(jid, 'ON'),
        newsletterUnmute: (jid) => updateMuteSetting(jid, 'OFF'),
        newsletterUpdateName: async (jid, name) => {
            return await newsletterUpdate(jid, { name });
        },
        newsletterUpdateDescription: async (jid, description) => {
            return await newsletterUpdate(jid, { description });
        },
        newsletterUpdatePicture: async (jid, content) => {
            const { img } = await generateProfilePicture(content);
            return await newsletterUpdate(jid, { picture: img.toString('base64') });
        },
        newsletterRemovePicture: async (jid) => {
            return await newsletterUpdate(jid, { picture: '' });
        },
        newsletterReactMessage: async (jid, serverId, reaction) => {
            await query({
                tag: 'message',
                attrs: {
                    to: jid,
                    ...(reaction ? {} : { edit: '7' }),
                    type: 'reaction',
                    server_id: serverId,
                    id: generateMessageTag()
                },
                content: [
                    {
                        tag: 'reaction',
                        attrs: reaction ? { code: reaction } : {}
                    }
                ]
            });
        },
        newsletterMarkViewed: async (jid, serverIds) => {
            await query({
                tag: 'receipt',
                attrs: {
                    to: jid,
                    type: 'view',
                    id: generateMessageTag()
                },
                content: [
                    {
                        tag: 'list',
                        attrs: {},
                        content: serverIds.map(id => ({
                            tag: 'item',
                            attrs: { server_id: id }
                        }))
                    }
                ]
            });
        },
        newsletterFetchMessages: async (jid, count, since, after) => {
            const messageUpdateAttrs = {
                count: count.toString()
            };
            if (typeof since === 'number') {
                messageUpdateAttrs.since = since.toString();
            }
            if (after) {
                messageUpdateAttrs.after = after.toString();
            }
            const result = await query({
                tag: 'iq',
                attrs: {
                    id: generateMessageTag(),
                    type: 'get',
                    xmlns: 'newsletter',
                    to: jid
                },
                content: [
                    {
                        tag: 'message_updates',
                        attrs: messageUpdateAttrs
                    }
                ]
            });
            return result;
        },
        subscribeNewsletterUpdates: async (jid) => {
            const result = await query({
                tag: 'iq',
                attrs: {
                    id: generateMessageTag(),
                    type: 'set',
                    xmlns: 'newsletter',
                    to: jid
                },
                content: [{ tag: 'live_updates', attrs: {}, content: [] }]
            });
            const liveUpdatesNode = getBinaryNodeChild(result, 'live_updates');
            const duration = liveUpdatesNode?.attrs?.duration;
            return duration ? { duration: duration } : null;
        },
        newsletterAdminCount: async (jid) => {
            const response = await executeWMexQuery({ newsletter_id: jid }, QueryIds.ADMIN_COUNT, XWAPaths.xwa2_newsletter_admin_count);
            return response.admin_count;
        },
        /** the new owner by LID (a phone number is resolved to its LID; none known = 400) */
        newsletterChangeOwner: async (jid, newOwnerJid) => {
            await executeWMexQuery({ newsletter_id: jid, user_id: await toUserLid(newOwnerJid) }, QueryIds.CHANGE_OWNER, XWAPaths.xwa2_newsletter_change_owner);
        },
        /** the admin by LID (a phone number is resolved to its LID; none known = 400) */
        newsletterDemote: async (jid, userJid) => {
            await executeWMexQuery({ newsletter_id: jid, user_id: await toUserLid(userJid) }, QueryIds.DEMOTE, XWAPaths.xwa2_newsletter_demote);
        },
        newsletterDelete: async (jid) => {
            await executeWMexQuery({ newsletter_id: jid }, QueryIds.DELETE, XWAPaths.xwa2_newsletter_delete_v2);
        }
    };
};
//# sourceMappingURL=newsletter.js.map