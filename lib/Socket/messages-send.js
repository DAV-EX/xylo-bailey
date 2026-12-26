import NodeCache from '@cacheable/node-cache';
import { Boom } from '@hapi/boom';
import { promises as fs } from 'fs';
import { LRUCache } from 'lru-cache';
import { proto } from '../../WAProto/index.js';
import { DEFAULT_CACHE_TTLS, DEFAULT_ORIGIN, MEDIA_PATH_MAP, WA_DEFAULT_EPHEMERAL } from '../Defaults/index.js';
import { DisconnectReason, WAMessageStatus } from '../Types/index.js';
import { aggregateMessageKeysNotFromMe, assertMediaContent, assertMeId, bindWaitForEvent, decryptMediaRetryData, downloadContentFromMessage, encodeNewsletterMessage, encodeSignedDeviceIdentity, encodeWAMessage, encryptMediaRetryRequest, extractDeviceJids, generateCsToken, generateMessageIDV2, generateParticipantHashV2, generateWAMessage, generateWAMessageFromContent, getMediaType, getRawMediaUploadData, getStatusCodeForMediaRetry, getUrlFromDirectPath, getWAUploadToServer, isTcTokenExpired, makeRecentMessageCache, makeRecentStatusCache, MessageRetryManager, normalizeMessageContent, parseAndInjectE2ESessions, resolveIssuanceJid, resolveTcTokenJid, shouldSendNewTcToken, toPhashDeviceString, unixTimestampSeconds } from '../Utils/index.js';
import { assertGroupSendPermission } from '../Utils/group-permissions.js';
import { assertStatusMentions, generateStatusMentionMessage, getStatusMentionedUsersNode, getStatusMentionMetaAttrs, isGroupStatusAddon, wrapGroupStatusMessage } from '../Utils/group-status.js';
import { getBizNodeForMessage, getNativeFlowResponseName } from '../Utils/interactive-messages.js';
import { getUrlInfo } from '../Utils/link-preview.js';
import { makeKeyedMutex, makeMutex } from '../Utils/make-mutex.js';
import { encryptMessageEdit, lookupParentSecret } from '../Utils/message-addon.js';
import { associateMessage, makeMessageAckTracker, planMessageAssociation } from '../Utils/message-association.js';
import { newsletterMediaHandleFor, registerNewsletterMediaHandle } from '../Utils/newsletter-media.js';
import { buildNewsletterStanza, claimNewsletterAck, newsletterMediaPayloadOf, newsletterMediaTypeOf, newsletterMutationOf, newsletterStanzaShape } from '../Utils/newsletter-stanza.js';
import { getMessageReportingToken, shouldIncludeReportingToken } from '../Utils/reporting-utils.js';
import { areJidsSameUser, isHostedLidUser, isHostedPnUser, isJidGroup, isJidNewsletter, isJidStatusBroadcast, isLidUser, isPnUser, jidDecode, jidEncode, jidNormalizedUser, S_WHATSAPP_NET } from '../WABinary/index.js';
import { USyncQuery, USyncUser } from '../WAUSync/index.js';
import { makeGroupHistorySender } from './group-history.js';
import { makeNewsletterSocket } from './newsletter.js';
/** sent statuses per account (keyed by its creds, like socket.ts connectAttemptCounts), so they outlive a reconnect */
const recentStatusCaches = new WeakMap();
const recentStatusCacheOf = (creds) => {
    let cache = recentStatusCaches.get(creds);
    if (!cache) {
        cache = makeRecentStatusCache();
        recentStatusCaches.set(creds, cache);
    }
    return cache;
};
/** sent messages per account, the same way: a retry for a message the previous socket sent can still be answered */
const recentMessageCaches = new WeakMap();
const recentMessageCacheOf = (creds, max) => {
    let cache = recentMessageCaches.get(creds);
    if (!cache) {
        cache = makeRecentMessageCache(max);
        recentMessageCaches.set(creds, cache);
    }
    return cache;
};
/**
 * `nodes` with `attrs` merged into a copy of their first <meta>, or as a <meta> of its own: WA Web sends one <meta>
 * per stanza (WAWebSendMsgMetaNode.genMetaNode, WAWebEncryptAndSendStatusMsg re() for status_setting)
 */
const withMetaAttrs = (nodes, attrs) => {
    if (!Object.keys(attrs).length) {
        return nodes;
    }
    const at = nodes.findIndex(node => node.tag === 'meta');
    if (at < 0) {
        return [...nodes, { tag: 'meta', attrs }];
    }
    const meta = nodes[at];
    return [...nodes.slice(0, at), { ...meta, attrs: { ...meta.attrs, ...attrs } }, ...nodes.slice(at + 1)];
};
/**
 * `nodes` with `meta` merged into a copy of their first <meta> (its attrs, then its children after the first's), or
 * `meta` added as it is: one <meta> per stanza (WA Web WAWebSendMsgMetaNode.genMetaNode)
 */
const withMetaNode = (nodes, meta) => {
    const at = nodes.findIndex(node => node.tag === 'meta');
    if (at < 0) {
        return [...nodes, meta];
    }
    const first = nodes[at];
    const children = [first, meta].flatMap(node => (Array.isArray(node.content) ? node.content : []));
    const merged = { ...first, attrs: { ...first.attrs, ...meta.attrs } };
    if (children.length) {
        merged.content = children;
    }
    return [...nodes.slice(0, at), merged, ...nodes.slice(at + 1)];
};
/** WA Web mediaData.isViewOnce: view-once image / video / ptv / audio; a view-once wrapper around anything else is not */
const isViewOnceMedia = (message) => {
    const inner = message.ephemeralMessage?.message ?? message;
    const wrapped = (inner.viewOnceMessage || inner.viewOnceMessageV2 || inner.viewOnceMessageV2Extension)?.message;
    return !!(wrapped?.imageMessage || wrapped?.videoMessage || wrapped?.ptvMessage || wrapped?.audioMessage);
};
/**
 * WA Web WAWebSendMsgMetaNode (g): the polltype of a poll, a vote or a secret poll edit. A result snapshot is named only
 * with AB poll_result_snapshot_polltype_envelope_enabled (12258, default off), a poll v4 never
 */
const pollTypeOf = (content) => {
    if (content.pollCreationMessage ||
        content.pollCreationMessageV2 ||
        content.pollCreationMessageV3 ||
        content.pollCreationMessageV5 ||
        content.pollCreationMessageV6) {
        return 'creation';
    }
    if (content.pollUpdateMessage?.vote) {
        return 'vote';
    }
    return content.secretEncryptedMessage?.secretEncType === proto.Message.SecretEncryptedMessage.SecretEncType.POLL_EDIT
        ? 'edit'
        : undefined;
};
/** WA Web WAWebSendMsgMetaNode (y): the event_type of an event, an event response or a secret event edit */
const eventTypeOf = (content) => {
    if (content.eventMessage) {
        return 'creation';
    }
    if (content.encEventResponseMessage) {
        return 'response';
    }
    return content.secretEncryptedMessage?.secretEncType === proto.Message.SecretEncryptedMessage.SecretEncType.EVENT_EDIT
        ? 'edit'
        : undefined;
};
/**
 * The <meta> attrs WA Web WAWebSendMsgMetaNode.genMetaNode derives from the content itself, so a send and its retry
 * resend (which passes no additionalNodes, messages-recv sendMessagesAgain) carry the same ones: `view_once` for
 * view-once media (upstream Baileys eed7db52f1, #3026), `message_association_type` of an HD copy, `polltype`,
 * `event_type`, `context_source` of an event invitation, `appdata` (member_tag, default for an ephemeral sync response
 * and a peer message, group_history), `tag_reason` of a member tag and `content_type` of a status notification.
 * Read after one generic unwrap (getUnwrappedProtobufMessage), a group-status post's too: the meta is no stanza
 * classification, which keeps the post closed (CUSTOMIZATIONS §6), and a poll or an event post keeps its meta
 */
const contentMetaAttrs = (message, { isStatus = false, isPeer = false } = {}) => {
    const attrs = {};
    if (isViewOnceMedia(message)) {
        attrs.view_once = 'true';
    }
    // an HD copy, named by the association on the message itself (WAWebSendMsgMetaNode reads the top-level
    // messageContextInfo; hd_image_dual_upload is the only association it names, upstream Baileys 0a95efe0f1)
    if (message.messageContextInfo?.messageAssociation?.associationType ===
        proto.MessageAssociation.AssociationType.HD_IMAGE_DUAL_UPLOAD) {
        attrs.message_association_type = 'hd_image_dual_upload';
    }
    const content = unwrapOneLevel(message, { openGroupStatus: true });
    const polltype = pollTypeOf(content);
    if (polltype) {
        attrs.polltype = polltype;
    }
    const eventType = eventTypeOf(content);
    if (eventType) {
        attrs.event_type = eventType;
    }
    if (content.eventInviteMessage) {
        attrs.context_source = 'event_invitation';
    }
    // WAWebSendMsgMetaNode (C, v): a member tag names appdata=member_tag and why (an empty label deletes it, wa-rulings
    // R22); an ephemeral sync response and every peer message appdata=default (whatsmeow too); a group history notice
    // appdata=group_history
    const { Type } = proto.Message.ProtocolMessage;
    const protocol = content.protocolMessage;
    if (protocol?.type === Type.GROUP_MEMBER_LABEL_CHANGE) {
        attrs.appdata = 'member_tag';
        attrs.tag_reason = protocol.memberLabel?.label ? 'user_update' : 'user_delete';
    }
    else if (protocol?.type === Type.EPHEMERAL_SYNC_RESPONSE || isPeer) {
        attrs.appdata = 'default';
    }
    else if (normalizeMessageContent(message)?.messageHistoryNotice) {
        attrs.appdata = 'group_history';
    }
    // WAWebSendMsgMetaNode (m): a status notification on status@broadcast. content_type=add_on (knob 6915) not adopted
    if (isStatus && content.statusNotificationMessage) {
        attrs.content_type = 'status_notify';
    }
    return attrs;
};
/**
 * WA Web WAWebE2EProtoUtils.decryptFailAttributeFromProtobuf: what a recipient that cannot decrypt hides instead of
 * showing a "waiting for this message" placeholder, looked up after one generic unwrap
 * (WAWebVerifyProtobufMsgObjectKeys.getUnwrappedProtobufMessage). Poll creations and revokes show (upstream Baileys
 * af4cdec4e0, #3027)
 */
const isDecryptFailHidden = (message) => {
    const content = unwrapOneLevel(message);
    const { Type } = proto.Message.ProtocolMessage;
    const { SecretEncType } = proto.Message.SecretEncryptedMessage;
    const secretEncType = content.secretEncryptedMessage?.secretEncType;
    if (content.reactionMessage ||
        content.encReactionMessage ||
        content.pollUpdateMessage?.vote ||
        content.keepInChatMessage ||
        content.editedMessage ||
        content.pinInChatMessage ||
        content.botInvokeMessage?.message?.protocolMessage?.type === Type.REQUEST_WELCOME_MESSAGE ||
        content.encEventResponseMessage ||
        (typeof secretEncType === 'number' &&
            [
                SecretEncType.EVENT_EDIT,
                SecretEncType.MESSAGE_EDIT,
                SecretEncType.POLL_ADD_OPTION,
                SecretEncType.POLL_EDIT
            ].includes(secretEncType)) ||
        content.messageHistoryNotice ||
        content.conditionalRevealMessage ||
        content.statusNotificationMessage) {
        return true;
    }
    const protocol = content.protocolMessage;
    return (!!protocol &&
        (!!protocol.editedMessage ||
            [
                Type.EPHEMERAL_SYNC_RESPONSE,
                Type.REQUEST_WELCOME_MESSAGE,
                Type.GROUP_MEMBER_LABEL_CHANGE,
                Type.MESSAGE_UNSCHEDULE,
                Type.AI_METADATA_OPERATION,
                Type.GROUP_ROOT_KEY_REQUEST,
                Type.MEMBERSHIP_FORM_KEY_FINGERPRINT_VERIFICATION,
                Type.GROUP_ROOT_KEY_SHARE
            ].includes(protocol.type)));
};
/**
 * WA Web WAWebVerifyProtobufMsgObjectKeys.getUnwrappedProtobufMessage: the message inside the first envelope
 * (a field holding a `message`), else the message itself. A group-status post is opened only for the <meta>
 * (contentMetaAttrs), never for the stanza classification (CUSTOMIZATIONS §6)
 */
const unwrapOneLevel = (message, { openGroupStatus = false } = {}) => {
    for (const key of Object.keys(message)) {
        const value = message[key];
        if (key === 'messageContextInfo' || value === null || value === undefined) {
            continue;
        }
        const inner = value.message;
        const opens = openGroupStatus || key !== 'groupStatusMessageV2';
        return opens && inner && typeof inner === 'object' ? inner : message;
    }
    return message;
};
/**
 * WA Web WAWebSendMsgCommonApi.editAttribute of a resend, which keeps none of its first send's attrs: what sendMessage
 * names a revoke (7, or 8 for someone else's group message: an admin revoke), an edit (1) and a pin (2)
 */
const editAttributeOf = (message) => {
    const content = normalizeMessageContent(message);
    const protocol = content?.protocolMessage;
    if (protocol?.type === proto.Message.ProtocolMessage.Type.REVOKE) {
        return isJidGroup(protocol.key?.remoteJid || undefined) && protocol.key?.fromMe === false ? '8' : '7';
    }
    if (protocol?.type === proto.Message.ProtocolMessage.Type.MESSAGE_EDIT) {
        return '1';
    }
    // a sealed message, event or poll edit (WAWebSendMsgCommonApi: MESSAGE_EDIT_ENCRYPTED, EVENT_EDIT_ENCRYPTED,
    // POLL_EDIT_ENCRYPTED); an added poll option is no edit
    const { SecretEncType } = proto.Message.SecretEncryptedMessage;
    const secretEncType = content?.secretEncryptedMessage?.secretEncType;
    if (secretEncType === SecretEncType.MESSAGE_EDIT ||
        secretEncType === SecretEncType.EVENT_EDIT ||
        secretEncType === SecretEncType.POLL_EDIT) {
        return '1';
    }
    if (content?.pinInChatMessage) {
        return '2';
    }
    return undefined;
};
/**
 * A channel edit or delete names the post by its client id, in this channel; a delete also needs the post's server id
 * (WA Web WAWebNewsletterRevokeMsgAction cancels one without: "missing serverId"). Checked before anything is uploaded
 * or sent
 */
const assertNewsletterTarget = (jid, content) => {
    const op = 'delete' in content && content.delete ? 'delete' : 'edit' in content && content.edit ? 'edit' : undefined;
    const target = op === 'delete' ? content.delete : content.edit;
    if (!op || !target) {
        return;
    }
    if (!target.id) {
        throw new Boom(`A channel ${op} needs the post's id (key.id)`, { statusCode: 400 });
    }
    if (target.remoteJid && target.remoteJid !== jid) {
        throw new Boom(`A channel ${op} must name a post of this channel`, { statusCode: 400 });
    }
    if (op === 'delete' && !target.server_id) {
        throw new Boom("A channel delete needs the post's server id (key.server_id): sendMessage returns it, messages.update reports it", { statusCode: 400 });
    }
};
export const makeMessagesSocket = (config) => {
    const { logger, linkPreviewImageThumbnailWidth, generateHighQualityLinkPreview, options: httpRequestOptions, patchMessageBeforeSending, cachedGroupMetadata, enableRecentMessageCache, maxMsgRetryCount } = config;
    const sock = makeNewsletterSocket(config);
    const { ev, authState, messageMutex, signalRepository, upsertMessage, query, fetchPrivacySettings, sendNode, groupToggleEphemeral, 
    // the media_conn answer lives in the base socket, so app-state and history downloads share it
    refreshMediaConn, getMediaDownloadHosts, messageSecretStore } = sock;
    const userDevicesCache = config.userDevicesCache ||
        new NodeCache({
            stdTTL: DEFAULT_CACHE_TTLS.USER_DEVICES, // 5 minutes
            useClones: false
        });
    /** Serializes writes to userDevicesCache across USync refresh and device-notification handling. */
    const devicesMutex = makeMutex();
    const peerSessionsCache = new NodeCache({
        stdTTL: DEFAULT_CACHE_TTLS.USER_DEVICES,
        useClones: false
    });
    // In-memory throttle for OUR tctoken issuance (one per 7-day bucket per contact).
    // MUST be in-memory: issuance is fire-and-forget AFTER the send transaction commits,
    // so a key-store write there inherits the committed transaction's async context and
    // is silently dropped (never flushed). Mirrors whatsmeow tcTokenSenderTS.
    const tcTokenSenderTsCache = new NodeCache({
        stdTTL: 4 * 604800, // ~28 days (4 tctoken buckets)
        useClones: false
    });
    // Initialize message retry manager if enabled
    const messageRetryManager = enableRecentMessageCache
        ? new MessageRetryManager(logger, maxMsgRetryCount, recentStatusCacheOf(authState.creds), recentMessageCacheOf(authState.creds, config.maxRecentMessages))
        : null;
    // Prevent race conditions in Signal session encryption by user
    const encryptionMutex = makeKeyedMutex();
    /** the server acks of what this socket sends, for a child (an HD copy, an option image) waiting on its parent */
    const ackTracker = makeMessageAckTracker(sock.ws, 2 * (config.defaultQueryTimeoutMs || 60000), ev);
    /**
     * whether groups are community announcement groups (WA Web groupMetadata.isCag, the <default_sub_group> child,
     * WAWebIsCagGroupCache), true or false, from group metadata the socket sees anyway: its own sends, groupMetadata
     * results, groups.upsert / groups.update events; and from the app's cachedGroupMetadata answers. Bounded
     */
    const communityAnnounceGroups = new LRUCache({ max: 1000 });
    /** the groups the app's cachedGroupMetadata was asked about for the secret store: once per group per socket */
    const communityAnnounceAsked = new LRUCache({ max: 1000 });
    /** metadata that names the flag (a partial groups.update, e.g. a new subject, says nothing about it) */
    const learnCommunityAnnounce = (metadata) => {
        if (metadata?.id && isJidGroup(metadata.id) && typeof metadata.isCommunityAnnounce === 'boolean') {
            communityAnnounceGroups.set(metadata.id, metadata.isCommunityAnnounce);
        }
    };
    const groupMetadata = async (jid) => {
        const metadata = await sock.groupMetadata(jid);
        learnCommunityAnnounce(metadata);
        return metadata;
    };
    const onGroupsMetadata = (groups) => groups.forEach(learnCommunityAnnounce);
    ev.on('groups.upsert', onGroupsMetadata);
    ev.on('groups.update', onGroupsMetadata);
    sock.disposables.push(() => {
        ev.off('groups.upsert', onGroupsMetadata);
        ev.off('groups.update', onGroupsMetadata);
    });
    // a reaction in a community announcement group is an encReactionMessage sealed with the post's secret at any time
    // (WA Web WAWebReactionsMsgActionUtils, WAWebReactionEncryptMsgData): the secret store keeps those groups' secrets in
    // the key store like a poll's. A history-synced record is decided from what the socket knows; a live one in a group
    // it does not know asks the app's cachedGroupMetadata, once per group per socket (the store waits 2 s at most; a
    // later answer is kept for the next message). Never a query of our own
    messageSecretStore?.setLongLivedChatCheck((chatJid, { history = false } = {}) => {
        if (!isJidGroup(chatJid)) {
            return false;
        }
        const known = communityAnnounceGroups.get(chatJid);
        if (known !== undefined || history || !cachedGroupMetadata || communityAnnounceAsked.has(chatJid)) {
            return known;
        }
        communityAnnounceAsked.set(chatJid, true);
        return Promise.resolve(cachedGroupMetadata(chatJid)).then(metadata => {
            if (metadata) {
                communityAnnounceGroups.set(chatJid, !!metadata.isCommunityAnnounce);
            }
            return communityAnnounceGroups.get(chatJid);
        });
    });
    /**
     * generic send receipt function
     * used for receipts of phone call, read, delivery etc.
     * @param stanzaClass `class` attr: `status` on the receipts of a group status. Receipts to status@broadcast get
     * it without asking (WA Web sends class=status on every receipt of a status)
     * */
    const sendReceipt = async (jid, participant, messageIds, type, stanzaClass) => {
        if (!messageIds || messageIds.length === 0) {
            throw new Boom('missing ids in receipt');
        }
        const node = {
            tag: 'receipt',
            attrs: {
                id: messageIds[0]
            }
        };
        const isReadReceipt = type === 'read' || type === 'read-self';
        if (isReadReceipt) {
            node.attrs.t = unixTimestampSeconds().toString();
        }
        if (type === 'sender' && (isPnUser(jid) || isLidUser(jid))) {
            node.attrs.recipient = jid;
            node.attrs.to = participant;
        }
        else {
            node.attrs.to = jid;
            if (participant) {
                node.attrs.participant = participant;
            }
        }
        // WA Web WAWebSendReceiptJobCommon: a read receipt for a status posted by a LID keeps the LID in
        // `participant` and names the poster's phone number in `peer_participant_pn`. Without that attr the
        // view never registers for the poster. AB prop 19696 gates it.
        if (type === 'read' &&
            isJidStatusBroadcast(jid) &&
            participant &&
            isLidUser(participant) &&
            sock.serverProps.lidStatusNonSoakedClientSupport) {
            const pn = await signalRepository.lidMapping.getPNForLID(jidNormalizedUser(participant));
            if (pn) {
                node.attrs.peer_participant_pn = jidNormalizedUser(pn);
            }
            else {
                logger.debug({ participant }, 'no PN known for status LID; receipt sent without peer_participant_pn');
            }
        }
        // WA Web: a delivery receipt of a status is class=status whatever its type (WAWebSendDeliveryReceiptJob,
        // getDeliveryReceiptClass), as is any receipt to status@broadcast (WAWebSendReceiptJobCommon
        // sendAggregateReceipts). Retry receipts are built in sendRetryRequest and keep none, like WA Web's
        const receiptClass = stanzaClass ?? (isJidStatusBroadcast(jid) ? 'status' : undefined);
        if (receiptClass) {
            node.attrs.class = receiptClass;
        }
        if (type) {
            node.attrs.type = type;
        }
        const remainingMessageIds = messageIds.slice(1);
        if (remainingMessageIds.length) {
            node.content = [
                {
                    tag: 'list',
                    attrs: {},
                    content: remainingMessageIds.map(id => ({
                        tag: 'item',
                        attrs: { id }
                    }))
                }
            ];
        }
        logger.debug({ attrs: node.attrs, messageIds }, 'sending receipt for messages');
        await sendNode(node);
    };
    /** Correctly bulk send receipts to multiple chats, participants */
    const sendReceipts = async (keys, type) => {
        // WA Web markStatusRead / sendAggregateReceipts: a group status is receipted apart from the group's messages,
        // with class=status
        const groupStatusKeys = keys.filter(key => key.isGroupStatus);
        const otherKeys = groupStatusKeys.length ? keys.filter(key => !key.isGroupStatus) : keys;
        for (const { jid, participant, messageIds } of aggregateMessageKeysNotFromMe(otherKeys)) {
            await sendReceipt(jid, participant, messageIds, type);
        }
        for (const { jid, participant, messageIds } of aggregateMessageKeysNotFromMe(groupStatusKeys)) {
            await sendReceipt(jid, participant, messageIds, type, 'status');
        }
    };
    /** Bulk read messages. Keys can be from different chats & participants */
    const readMessages = async (keys) => {
        const privacySettings = await fetchPrivacySettings();
        // based on privacy settings, we have to change the read type
        const readType = privacySettings.readreceipts === 'all' ? 'read' : 'read-self';
        // WA Web markStatusRead reads a group status with type=read whatever the setting (its `to` is a group)
        const groupStatusKeys = keys.filter(key => key.isGroupStatus);
        await sendReceipts(groupStatusKeys.length ? keys.filter(key => !key.isGroupStatus) : keys, readType);
        if (groupStatusKeys.length) {
            await sendReceipts(groupStatusKeys, 'read');
        }
    };
    /** Fetch all the devices we've to send a message to */
    const getUSyncDevices = async (jids, useCache, ignoreZeroDevices) => {
        const deviceResults = [];
        if (!useCache) {
            logger.debug('not using cache for devices');
        }
        const toFetch = [];
        const jidsWithUser = jids
            .map(jid => {
            const decoded = jidDecode(jid);
            const user = decoded?.user;
            const device = decoded?.device;
            const isExplicitDevice = typeof device === 'number' && device >= 0;
            if (isExplicitDevice && user) {
                deviceResults.push({
                    user,
                    device,
                    jid
                });
                return null;
            }
            jid = jidNormalizedUser(jid);
            return { jid, user };
        })
            .filter(jid => jid !== null);
        let mgetDevices;
        if (useCache && userDevicesCache.mget) {
            const usersToFetch = jidsWithUser.map(j => j?.user).filter(Boolean);
            mgetDevices = await userDevicesCache.mget(usersToFetch);
        }
        const results = await Promise.all(jidsWithUser.map(async ({ jid, user }) => {
            if (useCache) {
                const devices = mgetDevices?.[user] ||
                    (userDevicesCache.mget ? undefined : (await userDevicesCache.get(user)));
                if (devices) {
                    const devicesWithJid = devices.map(d => ({
                        ...d,
                        jid: jidEncode(d.user, d.server, d.device)
                    }));
                    logger.trace({ user }, 'using cache for devices');
                    return devicesWithJid;
                }
            }
            return jid;
        }));
        for (const item of results) {
            if (typeof item === 'string') {
                toFetch.push(item);
            }
            else {
                deviceResults.push(...item);
            }
        }
        if (!toFetch.length) {
            return deviceResults;
        }
        const requestedLidUsers = new Set();
        for (const jid of toFetch) {
            if (isLidUser(jid) || isHostedLidUser(jid)) {
                const user = jidDecode(jid)?.user;
                if (user)
                    requestedLidUsers.add(user);
            }
        }
        const query = new USyncQuery().withContext('message').withDeviceProtocol().withLIDProtocol();
        for (const jid of toFetch) {
            query.withUser(new USyncUser().withId(jid)); // todo: investigate - the idea here is that <user> should have an inline lid field with the lid being the pn equivalent
        }
        const result = await sock.executeUSyncQuery(query);
        if (result) {
            // TODO: LID MAP this stuff (lid protocol will now return lid with devices)
            const lidResults = result.list.filter(a => !!a.lid);
            if (lidResults.length > 0) {
                logger.trace('Storing LID maps from device call');
                await signalRepository.lidMapping.storeLIDPNMappings(lidResults.map(a => ({ lid: a.lid, pn: a.id })));
                // Force-refresh sessions for newly mapped LIDs to align identity addressing
                try {
                    const lids = lidResults.map(a => a.lid);
                    if (lids.length) {
                        await assertSessions(lids);
                    }
                }
                catch (e) {
                    logger.warn({ e, count: lidResults.length }, 'failed to assert sessions for newly mapped LIDs');
                }
            }
            const extracted = extractDeviceJids(result?.list, authState.creds.me.id, authState.creds.me.lid, ignoreZeroDevices);
            const deviceMap = {};
            for (const item of extracted) {
                deviceMap[item.user] = deviceMap[item.user] || [];
                deviceMap[item.user]?.push(item);
            }
            // Process each user's devices as a group for bulk LID migration
            for (const [user, userDevices] of Object.entries(deviceMap)) {
                const isLidUser = requestedLidUsers.has(user);
                // Process all devices for this user
                for (const item of userDevices) {
                    const finalJid = isLidUser
                        ? jidEncode(user, item.server, item.device)
                        : jidEncode(item.user, item.server, item.device);
                    deviceResults.push({
                        ...item,
                        jid: finalJid
                    });
                    logger.debug({
                        user: item.user,
                        device: item.device,
                        finalJid,
                        usedLid: isLidUser
                    }, 'Processed device with LID priority');
                }
            }
            await devicesMutex.mutex(async () => {
                if (userDevicesCache.mset) {
                    // if the cache supports mset, we can set all devices in one go
                    await userDevicesCache.mset(Object.entries(deviceMap).map(([key, value]) => ({ key, value })));
                }
                else {
                    for (const key in deviceMap) {
                        if (deviceMap[key])
                            await userDevicesCache.set(key, deviceMap[key]);
                    }
                }
            });
            const userDeviceUpdates = {};
            for (const [userId, devices] of Object.entries(deviceMap)) {
                if (devices && devices.length > 0) {
                    userDeviceUpdates[userId] = devices.map(d => d.device?.toString() || '0');
                }
            }
            if (Object.keys(userDeviceUpdates).length > 0) {
                try {
                    await authState.keys.set({ 'device-list': userDeviceUpdates });
                    logger.debug({ userCount: Object.keys(userDeviceUpdates).length }, 'stored user device lists for bulk migration');
                }
                catch (error) {
                    logger.warn({ error }, 'failed to store user device lists');
                }
            }
        }
        return deviceResults;
    };
    /**
     * Update Member Label: sets our tag in a group, or removes it with an empty (or null) label
     */
    const updateMemberLabel = (jid, memberLabel) => {
        return relayMessage(jid, {
            protocolMessage: {
                type: proto.Message.ProtocolMessage.Type.GROUP_MEMBER_LABEL_CHANGE,
                memberLabel: {
                    label: memberLabel?.slice(0, 30) ?? '',
                    labelTimestamp: unixTimestampSeconds()
                }
            }
        }, 
        // relayMessage names <meta appdata="member_tag" tag_reason> from the content (WA Web WAWebSendMsgMetaNode,
        // wa-rulings R22: an empty or null label deletes the tag), on a resend too
        {});
    };
    const assertSessions = async (jids, force) => {
        let didFetchNewSession = false;
        const uniqueJids = [...new Set(jids)]; // Deduplicate JIDs
        const jidsRequiringFetch = [];
        logger.debug({ jids }, 'assertSessions call with jids');
        const sessionsToValidate = [];
        for (const jid of uniqueJids) {
            const signalId = signalRepository.jidToSignalProtocolAddress(jid);
            const cachedSession = peerSessionsCache.get(signalId);
            if (cachedSession !== undefined) {
                if (cachedSession && !force) {
                    continue; // Session exists in cache
                }
            }
            sessionsToValidate.push(jid);
        }
        if (sessionsToValidate.length > 0) {
            const validationResults = await signalRepository.validateSessions(sessionsToValidate);
            for (const jid of sessionsToValidate) {
                const result = validationResults[jid];
                const hasSession = !!result?.exists;
                const signalId = signalRepository.jidToSignalProtocolAddress(jid);
                peerSessionsCache.set(signalId, hasSession);
                if (hasSession && !force) {
                    continue;
                }
                jidsRequiringFetch.push(jid);
            }
        }
        if (jidsRequiringFetch.length) {
            // LID if mapped, otherwise original
            const wireJids = [
                ...jidsRequiringFetch.filter(jid => !!isLidUser(jid) || !!isHostedLidUser(jid)),
                ...((await signalRepository.lidMapping.getLIDsForPNs(jidsRequiringFetch.filter(jid => !!isPnUser(jid) || !!isHostedPnUser(jid)))) || []).map(a => a.lid)
            ];
            logger.debug({ jidsRequiringFetch, wireJids }, 'fetching sessions');
            const result = await query({
                tag: 'iq',
                attrs: {
                    xmlns: 'encrypt',
                    type: 'get',
                    to: S_WHATSAPP_NET
                },
                content: [
                    {
                        tag: 'key',
                        attrs: {},
                        content: wireJids.map(jid => {
                            const attrs = { jid };
                            if (force)
                                attrs.reason = 'identity';
                            return { tag: 'user', attrs };
                        })
                    }
                ]
            });
            // a device whose bundle could not become a session is skipped (WA Web WAWebProcessKeyBundle)
            const skipped = new Set((await parseAndInjectE2ESessions(result, signalRepository, logger)).map(jid => signalRepository.jidToSignalProtocolAddress(jid)));
            didFetchNewSession = true;
            // Cache fetched sessions using wire JIDs: not a skipped device, which has none -- the next send fetches its
            // keys again instead of leaving it out until the cache entry expires
            for (const wireJid of wireJids) {
                const signalId = signalRepository.jidToSignalProtocolAddress(wireJid);
                if (!skipped.has(signalId)) {
                    peerSessionsCache.set(signalId, true);
                }
            }
        }
        return didFetchNewSession;
    };
    /**
     * Send an arbitrary message to your own account (all your other devices), with
     * the `peer` category. Mirrors whatsmeow's SendMessage(ownID, msg, {Peer:true}).
     * Useful for app-state key resync, on-demand history sync, and other self-directed
     * protocol messages.
     */
    const sendPeerMessage = async (message, opts = {}) => {
        if (!authState.creds.me?.id) {
            throw new Boom('Not authenticated');
        }
        const meJid = jidNormalizedUser(authState.creds.me.id);
        return relayMessage(meJid, message, {
            additionalAttributes: {
                category: 'peer',
                push_priority: 'high_force',
                ...opts.additionalAttributes
            },
            additionalNodes: opts.additionalNodes
        });
    };
    const sendPeerDataOperationMessage = async (pdoMessage) => {
        const protocolMessage = {
            protocolMessage: {
                peerDataOperationRequestMessage: pdoMessage,
                type: proto.Message.ProtocolMessage.Type.PEER_DATA_OPERATION_REQUEST_MESSAGE
            }
        };
        return sendPeerMessage(protocolMessage, {
            // Marks history-sync on-demand peer messages so the server skips push-notification
            // delivery for them; mirrors whatsmeow's send.preparePeerMessageNode (5465030). relayMessage names
            // <meta appdata="default"> on every peer message (WA Web WAWebSendMsgMetaNode)
            additionalAttributes: { privacy_sensitive: '1' }
        });
    };
    /**
     * Whether a device jid is one of ours: a LID (or hosted LID) device of our LID, a phone-number (or hosted) device
     * of our number. The user part alone is not enough: a phone number can share its digits with our LID
     * (upstream Baileys 4036169f15 #3025, d80315e130)
     */
    const isOwnDevice = (deviceJid) => {
        const me = authState.creds.me;
        return isLidUser(deviceJid) || isHostedLidUser(deviceJid)
            ? !!me?.lid && areJidsSameUser(deviceJid, me.lid)
            : !!me?.id && areJidsSameUser(deviceJid, me.id);
    };
    const createParticipantNodes = async (recipientJids, message, extraAttrs, dsmMessage) => {
        if (!recipientJids.length) {
            return { nodes: [], shouldIncludeDeviceIdentity: false };
        }
        const patched = await patchMessageBeforeSending(message, recipientJids);
        const patchedMessages = Array.isArray(patched)
            ? patched
            : recipientJids.map(jid => ({ recipientJid: jid, message: patched }));
        let shouldIncludeDeviceIdentity = false;
        const meId = authState.creds.me.id;
        const meLid = authState.creds.me?.lid;
        const encryptionPromises = patchedMessages.map(async ({ recipientJid: jid, message: patchedMessage }) => {
            try {
                if (!jid)
                    return null;
                let msgToEncrypt = patchedMessage;
                const isExactSenderDevice = jid === meId || (meLid && jid === meLid);
                if (isExactSenderDevice) {
                    return null;
                }
                if (dsmMessage) {
                    if (isOwnDevice(jid)) {
                        msgToEncrypt = dsmMessage;
                        logger.debug({ jid }, 'Using DSM for own device');
                    }
                }
                const bytes = encodeWAMessage(msgToEncrypt);
                const mutexKey = jid;
                const node = await encryptionMutex.mutex(mutexKey, async () => {
                    const { type, ciphertext } = await signalRepository.encryptMessage({ jid, data: bytes });
                    if (type === 'pkmsg') {
                        shouldIncludeDeviceIdentity = true;
                    }
                    return {
                        tag: 'to',
                        attrs: { jid },
                        content: [
                            {
                                tag: 'enc',
                                attrs: { v: '2', type, ...(extraAttrs || {}) },
                                content: ciphertext
                            }
                        ]
                    };
                });
                return node;
            }
            catch (err) {
                logger.error({ jid, err }, 'Failed to encrypt for recipient');
                return null;
            }
        });
        const nodes = (await Promise.all(encryptionPromises)).filter(node => node !== null);
        if (recipientJids.length > 0 && nodes.length === 0) {
            throw new Boom('All encryptions failed', { statusCode: 500 });
        }
        return { nodes, shouldIncludeDeviceIdentity };
    };
    const getPrivacyTokens = async (jids, timestamp) => {
        const t = (timestamp ?? unixTimestampSeconds()).toString();
        const result = await query({
            tag: 'iq',
            attrs: {
                to: S_WHATSAPP_NET,
                type: 'set',
                xmlns: 'privacy'
            },
            content: [
                {
                    tag: 'tokens',
                    attrs: {},
                    content: jids.map(jid => ({
                        tag: 'token',
                        attrs: {
                            jid: jidNormalizedUser(jid),
                            t,
                            type: 'trusted_contact'
                        }
                    }))
                }
            ]
        });
        return result;
    };
    /**
     * The users a status goes to, fanned out like WA Web WAWebEncryptAndSendStatusMsg: the audience as LIDs, the LID we
     * know of a PN (WAWebLidMigrationUtils.toUserLid, a local lookup; an unknown PN stays a PN, and the device query
     * that follows stores its LID for the next post), plus our own LID, so our other devices get the post as well. A
     * reaction keeps its targets as given, a shape WA Web does not send, and only gains our own LID.
     */
    const statusFanout = async (audience, keepTargets) => {
        const { me } = authState.creds;
        const ownUsers = [me?.id, me?.lid].filter(jid => !!jid).map(jid => jidNormalizedUser(jid));
        const others = audience.filter(jid => !ownUsers.includes(jidNormalizedUser(jid)));
        if (!others.length) {
            logger.warn({ audience: audience.length }, 'status sent to none but our own devices');
        }
        let targets = others;
        if (!keepTargets) {
            try {
                const pns = others.filter(jid => isPnUser(jid) || isHostedPnUser(jid));
                const known = await signalRepository.lidMapping.getKnownLIDsForPNs(pns);
                const lidOf = new Map(known.map(({ pn, lid }) => [pn, lid]));
                targets = others.map(jid => lidOf.get(jid) ?? jid);
            }
            catch (error) {
                logger.warn({ error }, 'could not map the status audience to LIDs, sending to it as given');
            }
        }
        return [...new Set([...targets, jidNormalizedUser(me?.lid || me?.id)])];
    };
    /** one channel op per stanza id at a time, so every <ack> answers the op that waits for it */
    const newsletterOpMutex = makeKeyedMutex();
    /** how long a channel op waits for its <ack> when the app sets no query timeout */
    const NEWSLETTER_ACK_TIMEOUT_MS = 60000;
    /** what the last relay of a message to a channel got back, read by sendMessage (keyed by the message object) */
    const newsletterRelayResults = new WeakMap();
    /**
     * Sends a channel stanza and waits for its <ack>, which answers the stanza id (WA Web WASmaxMessagePublishNewsletterRPC
     * over WAComms.sendSmaxStanza). The wait watches frames as they arrive (the socket's `frame` event, like the
     * parent-ack tracker) and takes none off the stanza queue: every other frame with the same id (an echoed channel
     * message, a chat ack under the same id) is still processed and acked, and the ack it took is left to it by the CB:ack
     * handler. An ack of another op under the same id (a post's arriving late during its edit) is not this op's: it is
     * left to the late-ack handler. It runs outside the meId transaction, so a retry receipt queued behind it cannot hold
     * it up. Without an ack in time, or when the connection closes first, `ack` is undefined and `waitError` says why; a
     * failed send throws
     */
    const sendNewsletterStanza = (stanza) => newsletterOpMutex.mutex(stanza.attrs.id, async () => {
        const { id, to } = stanza.attrs;
        // WA Web WASmaxInMessagePublishAckAdminEditMixin / AdminRevokeMixin: the ack of an admin edit echoes edit=3, of
        // an admin revoke edit=8; a post's (or a reaction's) names neither
        const adminEditOf = (attrs) => attrs.edit === '3' || attrs.edit === '8' ? attrs.edit : undefined;
        const opEdit = adminEditOf(stanza.attrs);
        // bounded even when the app turned query timeouts off (defaultQueryTimeoutMs: undefined): a post must not wait
        // forever for an ack that never comes
        const timeoutMs = config.defaultQueryTimeoutMs || NEWSLETTER_ACK_TIMEOUT_MS;
        let stopWaiting = () => { };
        const waiting = new Promise((resolve, reject) => {
            const onFrame = (frame) => {
                const node = frame;
                if (!node || node instanceof Uint8Array || node.tag !== 'ack' || node.attrs?.id !== id) {
                    return;
                }
                // WA Web WASmaxInMessagePublishAckMixin: class=message, from the stanza's `to`, under its id
                if (node.attrs.from !== to || node.attrs.class !== 'message' || adminEditOf(node.attrs) !== opEdit) {
                    const { from, edit } = node.attrs;
                    logger.debug({ id, from, class: node.attrs.class, edit, opEdit }, 'not this channel op’s ack, waiting on');
                    return;
                }
                claimNewsletterAck(node);
                resolve(node);
            };
            const onClose = () => reject(new Boom('Connection Closed', { statusCode: DisconnectReason.connectionClosed }));
            // a local end() drops the websocket's listeners before its close: the socket's close event still comes
            const onConnectionUpdate = ({ connection }) => {
                if (connection === 'close') {
                    onClose();
                }
            };
            const timer = setTimeout(() => reject(new Boom(`Timed out waiting for the channel ack of ${id}`, {
                statusCode: DisconnectReason.timedOut,
                data: { msgId: id, timeoutMs }
            })), timeoutMs);
            sock.ws?.on('frame', onFrame);
            sock.ws?.on('close', onClose);
            ev.on('connection.update', onConnectionUpdate);
            stopWaiting = () => {
                clearTimeout(timer);
                sock.ws?.off('frame', onFrame);
                sock.ws?.off('close', onClose);
                ev.off('connection.update', onConnectionUpdate);
            };
        });
        const settled = waiting
            .then(ack => ({ ack, waitError: undefined }), (waitError) => ({ ack: undefined, waitError }))
            .finally(() => stopWaiting());
        try {
            await sendNode(stanza);
        }
        catch (error) {
            stopWaiting();
            throw error;
        }
        return settled;
    });
    /**
     * Channel media is not encrypted (WA Web WAWebMediaCryptoEligibilityUtils). A message whose media is end-to-end
     * encrypted (a forward of chat media, say) is downloaded and uploaded again as channel media; the rest of the payload
     * is kept. The media is found where newsletterMediaTypeOf classifies it (inside a spoiler, a group mention, a lottie
     * sticker...). Works on a copy: the caller's message is left as it is. Fork-only (WA Web re-prepares forwarded media)
     */
    const toNewsletterMedia = async (message) => {
        const mediatype = newsletterMediaTypeOf(message);
        const isFileMedia = ['image', 'video', 'gif', 'ptv', 'audio', 'ptt', 'sticker', 'document'].includes(mediatype);
        const originalPayload = newsletterMediaPayloadOf(message);
        if (!isFileMedia || !originalPayload?.mediaKey?.length) {
            return message;
        }
        const copy = proto.Message.decode(proto.Message.encode(message).finish());
        const payload = newsletterMediaPayloadOf(copy);
        const stream = await downloadContentFromMessage(payload, mediatype, await getMediaDownloadHosts());
        const { filePath, fileSha256, fileLength } = await getRawMediaUploadData({ stream }, mediatype, logger);
        let upload;
        try {
            upload = await waUploadToServer(filePath, {
                fileSha256B64: fileSha256.toString('base64'),
                mediaType: mediatype,
                isNewsletter: true
            });
        }
        finally {
            await fs.unlink(filePath).catch(() => { });
        }
        for (const field of [
            'mediaKey',
            'mediaKeyTimestamp',
            'fileEncSha256',
            'streamingSidecar',
            'firstFrameSidecar',
            'scansSidecar',
            'scanLengths',
            'midQualityFileSha256',
            'midQualityFileEncSha256',
            'thumbnailDirectPath',
            'thumbnailSha256',
            'thumbnailEncSha256',
            'staticUrl',
            'qrUrl'
        ]) {
            delete payload[field];
        }
        Object.assign(payload, { url: upload.mediaUrl, directPath: upload.directPath, fileSha256, fileLength });
        if (upload.handle) {
            registerNewsletterMediaHandle(payload, upload.handle);
        }
        logger.debug({ mediatype }, 'uploaded end-to-end encrypted media again as channel media');
        return copy;
    };
    /**
     * A channel (newsletter) post, edit, revoke or reaction, sent as WA Web sends it (WAWebNewsletterSendMessageJob,
     * WAWebNewsletterSendMessageQueryJob, WASmaxOutMessagePublishNewsletter*Mixin): the message in `<plaintext>`, never
     * encrypted. A revoke / edit protocol message becomes the channel op under the post's client id (`edit=8` with an
     * empty `<plaintext/>`, `edit=3` with the edited message). Waits for the <ack>: a post refused by the server is
     * reported as an ERROR update (like any refused send) and its server id as a SERVER_ACK update; a refused edit or
     * revoke throws (a 404 on a revoke means it is gone already: WA Web WAWebNewsletterRevokeMsgAction)
     */
    const relayNewsletterMessage = async (jid, message, msgId, { additionalAttributes, additionalNodes, newsletterSubscriberOnly }) => {
        const mutation = newsletterMutationOf(message);
        const id = mutation?.id ?? msgId;
        let content = mutation ? mutation.payload : message;
        // the media payload, by which the upload handle is kept (newsletter-media)
        const originalPayload = newsletterMediaPayloadOf(content);
        if (content) {
            const patched = patchMessageBeforeSending ? await patchMessageBeforeSending(content, []) : content;
            content = Array.isArray(patched) ? patched[0] || content : patched;
            content = await toNewsletterMedia(content);
        }
        let stanza;
        const reaction = !mutation ? normalizeMessageContent(content)?.reactionMessage : undefined;
        if (reaction) {
            // WA Web WASmaxOutMessagePublishNewsletterReactionMixin / ReactionRevokeMixin: the post's server_id, `<reaction
            // code>`, a removal `edit=7` with a bare `<reaction/>`
            const reactionKey = reaction.key;
            const serverId = reactionKey?.server_id ?? reactionKey?.serverId;
            stanza = {
                tag: 'message',
                attrs: {
                    to: jid,
                    id,
                    type: 'reaction',
                    ...(serverId ? { server_id: serverId } : {}),
                    ...(reaction.text ? {} : { edit: '7' }),
                    ...additionalAttributes
                },
                content: [{ tag: 'reaction', attrs: reaction.text ? { code: reaction.text } : {} }]
            };
        }
        else {
            const shape = newsletterStanzaShape(content, mutation?.kind, newsletterSubscriberOnly);
            stanza = buildNewsletterStanza({
                jid,
                id,
                shape,
                mutation: mutation?.kind,
                payload: content && mutation?.kind !== 'revoke' ? encodeNewsletterMessage(content) : undefined,
                mediaHandle: newsletterMediaHandleFor(newsletterMediaPayloadOf(content), originalPayload),
                nodes: withMetaAttrs(additionalNodes || [], shape.meta),
                additionalAttributes
            });
        }
        logger.debug({ msgId: id, jid, op: mutation?.kind }, 'sending channel message');
        const { ack, waitError } = await sendNewsletterStanza(stanza);
        const key = { remoteJid: jid, fromMe: true, id };
        if (!ack) {
            if (mutation) {
                throw waitError;
            }
            logger.warn({ jid, msgId: id, err: waitError?.message }, 'no channel ack in time (a late one is reported)');
            return {};
        }
        const error = ack.attrs.error;
        if (error) {
            if (mutation?.kind === 'revoke' && error === '404') {
                return {};
            }
            if (mutation) {
                throw new Boom(`The channel refused the ${mutation.kind} (${error})`, {
                    statusCode: Number(error) || 500,
                    data: ack.attrs
                });
            }
            logger.warn({ attrs: ack.attrs }, 'received error in ack');
            ev.emit('messages.update', [{ key, update: { status: WAMessageStatus.ERROR, messageStubParameters: [error] } }]);
            return { error };
        }
        const serverId = ack.attrs.server_id;
        if (serverId && !mutation) {
            ev.emit('messages.update', [
                { key, update: { key: { ...key, server_id: serverId }, status: WAMessageStatus.SERVER_ACK } }
            ]);
        }
        return { serverId: mutation ? undefined : serverId };
    };
    /** a message sendMessage sent to a channel gets what its op got back: the post's server id, or the refusal */
    const applyNewsletterResult = (msg) => {
        const result = msg.message && newsletterRelayResults.get(msg.message);
        if (result?.serverId) {
            msg.key.server_id = result.serverId;
            msg.status = WAMessageStatus.SERVER_ACK;
        }
        else if (result?.error) {
            msg.status = WAMessageStatus.ERROR;
            msg.messageStubParameters = [result.error];
        }
    };
    /**
     * what the send cache kept of a message we sent, for its retry resend: under its chat or, in a 1:1 chat, under the
     * chat of the device that asked (messages-recv sendMessagesAgain relays a 1:1 resend to that device, `user:2@…`),
     * then its PN/LID alternate (a send to a PN goes to the LID and is cached there; messages-recv findSent1on1 finds
     * the message the same way). The local mapping only, never a USync
     */
    const recentSendOf = async (jid, id) => {
        const found = messageRetryManager?.getRecentMessage(jid, id);
        if (found || !messageRetryManager || isJidGroup(jid) || isJidStatusBroadcast(jid) || isJidNewsletter(jid)) {
            return found;
        }
        const user = jidNormalizedUser(jid);
        const ofUser = user && user !== jid ? messageRetryManager.getRecentMessage(user, id) : undefined;
        if (ofUser || !user) {
            return ofUser;
        }
        const alt = isLidUser(user)
            ? await signalRepository.lidMapping.getPNForLID(user)
            : isPnUser(user)
                ? (await signalRepository.lidMapping.getKnownLIDsForPNs([user]))[0]?.lid
                : undefined;
        const altChat = alt ? jidNormalizedUser(alt) : undefined;
        return altChat && altChat !== user ? messageRetryManager.getRecentMessage(altChat, id) : undefined;
    };
    /**
     * WA Web WAWebSendMessageEditAction.addAndSendMessageEdit (opt-in here, SocketConfig.encryptMessageEdits): an edit
     * sealed with its original's secret (the one the socket kept, else the app's getMessage, under the key and its
     * alternate), or undefined when none is known or the edit is not one WA Web seals: it then goes plain, as WA Web's
     * does when createEncryptedMessageEditMsgData fails. Both senders by their LID when known (WAWebAddonEncryption)
     */
    const sealMessageEdit = async (edit, target, kept) => {
        const me = authState.creds.me;
        const parent = kept ||
            (await lookupParentSecret(target, {
                me,
                lidMapping: signalRepository.lidMapping,
                getMessage: config.getMessage,
                logger
            }));
        if (!parent) {
            return undefined;
        }
        const meUser = jidNormalizedUser(me.lid || me.id);
        const author = target.fromMe ? undefined : jidNormalizedUser(target.participant || target.remoteJid);
        const authorLid = author && isPnUser(author) ? (await signalRepository.lidMapping.getKnownLIDsForPNs([author]))[0]?.lid : undefined;
        return encryptMessageEdit(edit, {
            messageSecret: parent.messageSecret,
            originalSender: authorLid || author || meUser,
            addonSender: meUser
        });
    };
    const relayMessage = async (jid, message, { messageId: msgId, participant, additionalAttributes, additionalNodes, useUserDevicesCache, useCachedGroupMetadata, statusJidList, statusSetting, newsletterSubscriberOnly, groupStatus }) => {
        const meId = assertMeId(authState.creds);
        const meLid = authState.creds.me?.lid;
        msgId = msgId || generateMessageIDV2(meId);
        // a channel op is plaintext and needs no signal work: it goes outside the meId transaction, so its ack can be
        // awaited without blocking a retry receipt queued behind it
        if (isJidNewsletter(jid)) {
            const result = await relayNewsletterMessage(jid, message, msgId, {
                additionalAttributes,
                additionalNodes,
                newsletterSubscriberOnly
            });
            newsletterRelayResults.set(message, result);
            return msgId;
        }
        // Logging infrastructure for tracking relayMessage performance
        const shouldLog = process.env.BAILEYS_RELAY_LOGGING === 'true' || process.env.BAILEYS_RELAY_LOGGING === '1';
        const startMs = Date.now();
        const logSteps = [];
        const addLogStep = (name) => {
            if (shouldLog)
                logSteps.push({ name, time: Date.now() - startMs });
        };
        let isCompleted = false;
        const logDetailedCycle = (status) => {
            if (!shouldLog || isCompleted)
                return;
            const totalTime = Date.now() - startMs;
            logger.error({ msgId, jid, status, totalTime, steps: logSteps }, `relayMessage ${status}`);
        };
        const timeout = shouldLog ? setTimeout(() => logDetailedCycle('timeout'), 30000) : undefined;
        addLogStep('start');
        try {
            const isRetryResend = Boolean(participant?.jid);
            const statusJid = 'status@broadcast';
            // WA Web WAWebResendStatusMsg: a status resend carries device-identity only with a pkmsg sender key, which
            // createParticipantNodes reports below
            let shouldIncludeDeviceIdentity = isRetryResend && jid !== statusJid;
            let { user, server } = jidDecode(jid);
            const isPn = server === 's.whatsapp.net';
            // WA Web WAWebSendMsgCreateFanoutStanza (whatsmeow 4f8f64e0): a LID-migrated client sends 1:1
            // messages to the LID and names the phone number in peer_recipient_pn; PN chats stay PN.
            // Peer messages always go to our own LID (WA Web October WAWebUserPrefsMeUser
            // .getMyPrimaryForOutgoingPeerMessage = meLid device 0; WAWebStanzaValidation flags a PN peer stanza
            // as a leak) — the July AB prop 24184 gate is gone. They never carry peer_recipient_pn.
            const isPeerCategory = additionalAttributes?.category === 'peer';
            let peerRecipientPn;
            if (isPn && !isRetryResend && !isJidGroup(jid) && jid !== statusJid) {
                // a peer message targets our own account: WA Web reads meLid from the creds (never the mapping
                // store); without it the message stays on our PN, so no bogus `<pnUser>@lid` device is built
                const lid = isPeerCategory
                    ? meLid && areJidsSameUser(jid, meId)
                        ? jidEncode(jidDecode(meLid).user, 'lid')
                        : undefined
                    : await signalRepository.lidMapping.getLIDForPN(jid);
                if (lid) {
                    const decoded = jidDecode(lid);
                    if (decoded) {
                        logger.debug({ pn: jid, lid }, 'translated PN to LID for message');
                        if (!isPeerCategory) {
                            peerRecipientPn = jidNormalizedUser(jid);
                        }
                        user = decoded.user;
                        server = decoded.server;
                        jid = lid;
                    }
                }
            }
            else if (server === 'lid' && !isPeerCategory && !isRetryResend) {
                const pn = await signalRepository.lidMapping.getPNForLID(jid);
                if (pn) {
                    peerRecipientPn = jidNormalizedUser(pn);
                }
            }
            addLogStep('jid_decode_and_lid_mapping');
            const isGroup = server === 'g.us';
            const isStatus = jid === statusJid;
            const isLid = server === 'lid';
            const isNewsletter = server === 'newsletter';
            const isGroupOrStatus = isGroup || isStatus;
            const finalJid = jid;
            /** a resend: what the send cache kept of the first send (its <meta is_group_status>, the caller's <biz>) */
            const cachedSend = isRetryResend && msgId ? await recentSendOf(finalJid, msgId) : undefined;
            // a group status the caller marks, or the resend of a send that named <meta is_group_status> (WA Web
            // WAWebAddonRetryRequestUtils). A post is typed by its content only then (the 'meta' shape); by default it
            // stays typed text without <meta is_group_status> (CUSTOMIZATIONS §6)
            const cachedGroupStatus = isGroup ? cachedSend?.groupStatus : undefined;
            const isGroupStatusSend = isGroup && (!!groupStatus || !!cachedGroupStatus);
            const groupStatusPost = isGroupStatusSend
                ? normalizeMessageContent(message)?.groupStatusMessageV2?.message
                : undefined;
            const typedByContent = !!groupStatusPost && (isRetryResend ? !!cachedGroupStatus?.typedByContent : true);
            /** what the stanza type and enc mediatype are read from */
            const classified = typedByContent ? groupStatusPost : message;
            msgId = msgId || generateMessageIDV2(meId);
            useUserDevicesCache = useUserDevicesCache !== false;
            useCachedGroupMetadata = useCachedGroupMetadata !== false && !isStatus;
            const participants = [];
            const destinationJid = !isStatus ? finalJid : statusJid;
            const binaryNodeContent = [];
            const devices = [];
            let reportingMessage;
            /** the identity the message is sent under: the sender its reporting token names */
            let reportingSender;
            /** a status post: the users it goes to, kept with it for its viewers' retries */
            let statusAudience;
            const meMsg = {
                deviceSentMessage: {
                    destinationJid,
                    message
                },
                messageContextInfo: message.messageContextInfo
            };
            const extraAttrs = {};
            if (participant) {
                if (!isGroup && !isStatus) {
                    additionalAttributes = { ...additionalAttributes, device_fanout: 'false' };
                }
                // a retry keeps none of the first send's attrs: WA Web names the edit of a resend from its content
                // (WAWebSendMsgCreateDeviceStanza, WAWebResendStatusMsg)
                const resendEdit = editAttributeOf(message);
                if (resendEdit) {
                    additionalAttributes = { ...additionalAttributes, edit: resendEdit };
                }
                const { user: decodedUser, device } = jidDecode(participant.jid);
                devices.push({
                    user: decodedUser,
                    device,
                    jid: participant.jid
                });
            }
            await authState.keys.transaction(async () => {
                // WA Web WAWebBackendJobsCommon.mediaTypeFromProtobuf (zapo 27ed73cd): unwrap view-once /
                // ephemeral / document-with-caption first, and send `gif` for gif-playback video; an album parent is a
                // `collection` (zapo c02165a7)
                const mediaType = getMediaType(getStanzaClassificationContent(classified) ?? classified);
                if (mediaType && ENC_MEDIA_TYPES.includes(mediaType)) {
                    extraAttrs['mediatype'] = mediaType;
                }
                const msgContent = normalizeMessageContent(message);
                if (isDecryptFailHidden(message)) {
                    extraAttrs['decrypt-fail'] = 'hide';
                }
                // WA Web WAWebResendStatusMsg: a status resend goes the sender-key way too, to the device that asked only
                // (in `devices` already): a fresh SKDM for it and the post re-encrypted as skmsg under the same sender key
                const isStatusResend = isStatus && isRetryResend;
                if (isGroupOrStatus && (!isRetryResend || isStatusResend)) {
                    const groupData = await (async () => {
                        let groupData = useCachedGroupMetadata && cachedGroupMetadata ? await cachedGroupMetadata(jid) : undefined;
                        if (groupData && Array.isArray(groupData?.participants)) {
                            logger.trace({ jid, participants: groupData.participants.length }, 'using cached group metadata');
                        }
                        else if (!isStatus) {
                            groupData = await groupMetadata(jid);
                        }
                        addLogStep('group_metadata_resolve');
                        return groupData;
                    })();
                    if (isGroup && groupData) {
                        communityAnnounceGroups.set(jid, !!groupData.isCommunityAnnounce);
                    }
                    // opt-in: a member who is not an admin sends only add-ons to an announcement group (WA Web
                    // WAWebSendGroupMsgJob, whatsmeow 4cf8bc8e0a); checked before anything is encrypted
                    if (config.checkGroupPermissions && isGroup && groupData && !isRetryResend) {
                        assertGroupSendPermission(groupData, message, authState.creds.me);
                    }
                    if (!isStatusResend) {
                        const participantsList = groupData ? groupData.participants.map(p => p.id) : [];
                        if (isStatus) {
                            participantsList.push(...(await statusFanout(statusJidList || [], !!msgContent?.reactionMessage)));
                            statusAudience = participantsList.map(jidNormalizedUser);
                        }
                        const additionalDevices = await getUSyncDevices(participantsList, !!useUserDevicesCache, false);
                        devices.push(...additionalDevices);
                        addLogStep('usync_devices_fetch');
                        logger.debug({ jid, participantsList: participantsList.length, deviceCount: devices.length }, 'group devices resolved');
                    }
                    if (groupData?.ephemeralDuration && groupData.ephemeralDuration > 0) {
                        additionalAttributes = {
                            ...additionalAttributes,
                            expiration: groupData.ephemeralDuration.toString()
                        };
                    }
                    const groupAddressingMode = additionalAttributes?.['addressing_mode'] || groupData?.addressingMode || 'lid';
                    const groupSenderIdentity = groupAddressingMode === 'lid' && meLid ? meLid : meId;
                    const senderKeyMemoryId = `${jid}:${groupSenderIdentity}`;
                    const phashList = devices.map(d => toPhashDeviceString(d.jid));
                    if (isGroup) {
                        additionalAttributes = {
                            ...additionalAttributes,
                            addressing_mode: groupAddressingMode,
                            phash: generateParticipantHashV2(phashList)
                        };
                        logger.debug({ jid, deviceCount: devices.length, phash: additionalAttributes.phash }, 'generated phash for group');
                    }
                    const senderKeyMap = await (async () => {
                        if (!participant && !isStatus) {
                            const result = await authState.keys.get('sender-key-memory', [senderKeyMemoryId]);
                            return result[senderKeyMemoryId] || {};
                        }
                        return {};
                    })();
                    const senderKeyRecipients = [];
                    const seenRecipients = new Set();
                    // our sending device under our LID even when creds.me.lid lacks its device number
                    const meDevice = jidDecode(meId)?.device;
                    const meLidDevice = meLid && meDevice ? jidEncode(jidDecode(meLid).user, 'lid', meDevice) : undefined;
                    for (const device of devices) {
                        const deviceJid = device.jid;
                        const hasKey = !!senderKeyMap[deviceJid];
                        const isExactSenderDevice = deviceJid === meId || (meLid && deviceJid === meLid) || deviceJid === meLidDevice;
                        if ((!hasKey || !!participant) &&
                            !isExactSenderDevice &&
                            !isHostedLidUser(deviceJid) &&
                            !isHostedPnUser(deviceJid) &&
                            device.device !== 99 &&
                            !seenRecipients.has(deviceJid)) {
                            seenRecipients.add(deviceJid);
                            senderKeyRecipients.push(deviceJid);
                        }
                    }
                    // the asking device is one we never hand the key to (hosted): a bare skmsg would help no one
                    if (isStatusResend && !senderKeyRecipients.length) {
                        logger.warn({ msgId, participant: participant.jid }, 'not resending a status to this device');
                        return;
                    }
                    if (senderKeyRecipients.length) {
                        await assertSessions(senderKeyRecipients);
                    }
                    await authState.keys.transaction(async () => {
                        const patched = await patchMessageBeforeSending(message);
                        if (Array.isArray(patched)) {
                            throw new Boom('Per-jid patching is not supported in groups');
                        }
                        const bytes = encodeWAMessage(patched);
                        reportingMessage = patched;
                        reportingSender = groupSenderIdentity;
                        logger.debug({ destinationJid, groupAddressingMode, groupSenderIdentity }, 'encrypting group message');
                        const { ciphertext, senderKeyDistributionMessage } = await signalRepository.encryptGroupMessage({
                            group: destinationJid,
                            data: bytes,
                            meId: groupSenderIdentity
                        });
                        if (senderKeyRecipients.length) {
                            logger.debug({ senderKeyJids: senderKeyRecipients }, 'sending new sender key');
                            const senderKeyMsg = {
                                senderKeyDistributionMessage: {
                                    axolotlSenderKeyDistributionMessage: senderKeyDistributionMessage,
                                    groupId: destinationJid
                                }
                            };
                            const result = await createParticipantNodes(senderKeyRecipients, senderKeyMsg, extraAttrs);
                            shouldIncludeDeviceIdentity = shouldIncludeDeviceIdentity || result.shouldIncludeDeviceIdentity;
                            participants.push(...result.nodes);
                        }
                        binaryNodeContent.push({
                            tag: 'enc',
                            attrs: { v: '2', type: 'skmsg', ...extraAttrs },
                            content: ciphertext
                        });
                        // Update sender key memory with newly sent keys (a status resend leaves it as the post left it)
                        if (!isStatusResend) {
                            for (const recipient of senderKeyRecipients) {
                                senderKeyMap[recipient] = true;
                            }
                            await authState.keys.set({ 'sender-key-memory': { [senderKeyMemoryId]: senderKeyMap } });
                        }
                    }, jid);
                }
                else {
                    // ADDRESSING CONSISTENCY: Match own identity to conversation context
                    // TODO: investigate if this is true
                    let ownId = meId;
                    if (isLid && meLid) {
                        ownId = meLid;
                        logger.debug({ to: jid, ownId }, 'Using LID identity for @lid conversation');
                    }
                    else {
                        logger.debug({ to: jid, ownId }, 'Using PN identity for @s.whatsapp.net conversation');
                    }
                    const { user: ownUser } = jidDecode(ownId);
                    if (!participant) {
                        const patchedForReporting = await patchMessageBeforeSending(message, [jid]);
                        reportingMessage = Array.isArray(patchedForReporting)
                            ? patchedForReporting.find(item => item.recipientJid === jid) || patchedForReporting[0]
                            : patchedForReporting;
                        reportingSender = ownId;
                    }
                    else if (!isOwnDevice(participant.jid)) {
                        // a resend carries the message's token (WA Web WAWebSendMsgCreateDeviceStanza; none to our own devices),
                        // named for the identity it went under: in a group our LID for a LID device, the group's sender key
                        reportingMessage = message;
                        reportingSender = isGroup ? (meLid && isLidUser(participant.jid) ? meLid : meId) : ownId;
                    }
                    if (!isRetryResend) {
                        const targetUserServer = isLid ? 'lid' : 's.whatsapp.net';
                        devices.push({
                            user: jidDecode(jid).user,
                            device: 0,
                            jid: jidEncode(jidDecode(jid).user, targetUserServer, 0)
                        });
                        if (user !== ownUser) {
                            const ownUserServer = isLid ? 'lid' : 's.whatsapp.net';
                            const ownUserForAddressing = isLid && meLid ? jidDecode(meLid).user : jidDecode(meId).user;
                            devices.push({
                                user: ownUserForAddressing,
                                device: 0,
                                jid: jidEncode(ownUserForAddressing, ownUserServer, 0)
                            });
                        }
                        if (additionalAttributes?.['category'] !== 'peer') {
                            // Clear placeholders and enumerate actual devices
                            devices.length = 0;
                            // Use conversation-appropriate sender identity
                            const senderIdentity = isLid && meLid
                                ? jidEncode(jidDecode(meLid)?.user, 'lid', undefined)
                                : jidEncode(jidDecode(meId)?.user, 's.whatsapp.net', undefined);
                            // Enumerate devices for sender and target with consistent addressing
                            const sessionDevices = await getUSyncDevices([senderIdentity, jid], !!useUserDevicesCache, false);
                            devices.push(...sessionDevices);
                            addLogStep('usync_devices_fetch');
                            logger.debug({
                                deviceCount: devices.length,
                                devices: devices.map(d => `${d.user}:${d.device}@${jidDecode(d.jid)?.server}`)
                            }, 'Device enumeration complete with unified addressing');
                        }
                    }
                    // a resend is encrypted once, below, for the device that asked: WA Web WAWebSendMsgCreateDeviceStanza
                    // sends one <enc> and no <participants>, which here handed that device a second copy
                    if (!isRetryResend) {
                        const allRecipients = [];
                        const meRecipients = [];
                        const otherRecipients = [];
                        for (const { jid: deviceJid } of devices) {
                            const isExactSenderDevice = deviceJid === meId || (meLid && deviceJid === meLid);
                            if (isExactSenderDevice) {
                                logger.debug({ jid: deviceJid, meId, meLid }, 'Skipping exact sender device (whatsmeow pattern)');
                                continue;
                            }
                            if (isOwnDevice(deviceJid)) {
                                meRecipients.push(deviceJid);
                            }
                            else {
                                otherRecipients.push(deviceJid);
                            }
                            allRecipients.push(deviceJid);
                        }
                        await assertSessions(allRecipients);
                        // WA Web WAWebSendMsgCreateFanoutStanza: a reply to a native flow names the flow on each <enc> of the
                        // fanout (WAWebBackendJobsCommon.nativeFlowNameTypeFromProtobuf); a group skmsg send and a resend
                        // name none (upstream Baileys 33fbc9c3b9)
                        const nativeFlowName = getNativeFlowResponseName(message);
                        const fanoutAttrs = nativeFlowName ? { ...extraAttrs, native_flow_name: nativeFlowName } : extraAttrs;
                        const [{ nodes: meNodes, shouldIncludeDeviceIdentity: s1 }, { nodes: otherNodes, shouldIncludeDeviceIdentity: s2 }] = await Promise.all([
                            // For own devices: use DSM if available (1:1 chats only)
                            createParticipantNodes(meRecipients, meMsg || message, fanoutAttrs),
                            createParticipantNodes(otherRecipients, message, fanoutAttrs, meMsg)
                        ]);
                        participants.push(...meNodes);
                        participants.push(...otherNodes);
                        shouldIncludeDeviceIdentity = shouldIncludeDeviceIdentity || s1 || s2;
                        addLogStep('encryption');
                    }
                }
                // a status resend got its sender key and skmsg above (WA Web WAWebResendStatusMsg)
                if (isRetryResend && !isStatus) {
                    const isMe = isOwnDevice(participant.jid);
                    // On a group retry resend, re-embed the sender-key distribution
                    // message so a requester who lost our sender key can decrypt (#2506).
                    let messageToSend = message;
                    // a group history bundle went pairwise to its receivers (a group-direct send): its resend carries no
                    // sender key (WA Web WAWebGroupHistorySendGroupMsgJobUtils)
                    if (isGroupOrStatus && !msgContent?.messageHistoryBundle) {
                        let groupSenderIdentity;
                        if (meLid && (await signalRepository.hasSenderKey({ group: destinationJid, meId: meLid }))) {
                            groupSenderIdentity = meLid;
                        }
                        else if (await signalRepository.hasSenderKey({ group: destinationJid, meId })) {
                            groupSenderIdentity = meId;
                        }
                        if (groupSenderIdentity) {
                            try {
                                const skdm = await signalRepository.getSenderKeyDistributionMessage({
                                    group: destinationJid,
                                    meId: groupSenderIdentity
                                });
                                messageToSend = {
                                    ...message,
                                    senderKeyDistributionMessage: {
                                        groupId: destinationJid,
                                        axolotlSenderKeyDistributionMessage: skdm
                                    }
                                };
                            }
                            catch (err) {
                                logger.warn({ err, jid: destinationJid }, 'failed to build SKDM for retry, sending without it');
                            }
                        }
                    }
                    const encodedMessageToSend = isMe
                        ? encodeWAMessage({
                            deviceSentMessage: {
                                destinationJid,
                                message: messageToSend
                            }
                        })
                        : encodeWAMessage(messageToSend);
                    await assertSessions([participant.jid]);
                    const { type, ciphertext: encryptedContent } = await signalRepository.encryptMessage({
                        data: encodedMessageToSend,
                        jid: participant.jid
                    });
                    // WA Web WAWebSendMsgCreateDeviceStanza: the resend's <enc> names its count, mediatype and decrypt-fail
                    binaryNodeContent.push({
                        tag: 'enc',
                        attrs: {
                            v: '2',
                            type,
                            count: participant.count.toString(),
                            ...extraAttrs
                        },
                        content: encryptedContent
                    });
                }
                if (participants.length) {
                    if (additionalAttributes?.['category'] === 'peer') {
                        const peerNode = participants[0]?.content?.[0];
                        if (peerNode) {
                            binaryNodeContent.push(peerNode); // push only enc
                        }
                    }
                    else {
                        binaryNodeContent.push({
                            tag: 'participants',
                            attrs: {},
                            content: participants
                        });
                    }
                }
                const stanza = {
                    tag: 'message',
                    attrs: {
                        id: msgId,
                        to: jid,
                        type: getMessageType(classified),
                        ...(peerRecipientPn ? { peer_recipient_pn: peerRecipientPn } : {}),
                        ...(additionalAttributes || {})
                    },
                    content: binaryNodeContent
                };
                // if the participant to send to is explicitly specified (generally retry recp)
                // ensure the message is only sent to that person
                // if a retry receipt is sent to everyone -- it'll fail decryption for everyone else who received the msg
                // (a status resend stays to status@broadcast; its <participants> name the device, WA Web WAWebResendStatusMsg)
                if (participant && !isStatus) {
                    if (isJidGroup(jid)) {
                        stanza.attrs.to = jid;
                        stanza.attrs.participant = participant.jid;
                    }
                    else if (isOwnDevice(participant.jid)) {
                        // our other devices learn the chat from recipient, whether addressed by PN or LID (upstream Baileys
                        // 4036169f15, #3025)
                        stanza.attrs.to = participant.jid;
                        stanza.attrs.recipient = jid;
                    }
                    else {
                        stanza.attrs.to = participant.jid;
                    }
                }
                if (shouldIncludeDeviceIdentity) {
                    ;
                    stanza.content.push({
                        tag: 'device-identity',
                        attrs: {},
                        content: encodeSignedDeviceIdentity(authState.creds.account, true)
                    });
                    logger.debug({ jid }, 'adding device identity');
                }
                // WA Web WAWebSendMsgCreateFanoutStanza / WAWebSendGroupSkmsgJob / WAWebEncryptAndSendStatusMsg: the <reporting>
                // of WAWebReportingTokenUtils.genReportingTokenBody, for the protobuf as encrypted minus its random padding,
                // named for the identity we send under (WA Web msg.from) and the chat; none for a peer message
                // (WAWebSendMsgCreateDeviceStanza). Resends carry it too (WAWebSendMsgCreateDeviceStanza, not to our own
                // devices; WAWebResendStatusMsg). A group-status post goes without: WA Web never posts one, and the post shape
                // phones were seen to show (2026-10-30) has none
                if (!isNewsletter &&
                    !isPeerCategory &&
                    reportingSender &&
                    reportingMessage?.messageContextInfo?.messageSecret &&
                    !normalizeMessageContent(reportingMessage)?.groupStatusMessageV2 &&
                    // a bundle carries a token per bundled message instead (WAWebGroupHistoryReportingTokenGenerator)
                    !normalizeMessageContent(reportingMessage)?.messageHistoryBundle &&
                    shouldIncludeReportingToken(reportingMessage)) {
                    try {
                        const reportingKey = {
                            id: msgId,
                            fromMe: true,
                            remoteJid: destinationJid,
                            participant: reportingSender
                        };
                        const reportingNode = await getMessageReportingToken(proto.Message.encode(reportingMessage).finish(), reportingMessage, reportingKey);
                        if (reportingNode) {
                            ;
                            stanza.content.push(reportingNode);
                            logger.trace({ jid }, 'added reporting token to message');
                        }
                    }
                    catch (error) {
                        logger.warn({ jid, trace: error?.stack }, 'failed to attach reporting token');
                    }
                }
                const is1on1Send = !isGroup && !isRetryResend && !isStatus && !isNewsletter;
                // Resolve destination to LID for tctoken storage — matches Signal session key pattern
                const tcTokenJid = is1on1Send
                    ? await resolveTcTokenJid(destinationJid, signalRepository.lidMapping.getLIDForPN.bind(signalRepository.lidMapping))
                    : destinationJid;
                const contactTcTokenData = is1on1Send ? await authState.keys.get('tctoken', [tcTokenJid]) : {};
                const existingTokenEntry = contactTcTokenData[tcTokenJid];
                let tcTokenBuffer = existingTokenEntry?.token;
                // Treat expired tokens the same as missing — clear the stored token; our
                // token is re-issued by the throttled fire-and-forget below when the bucket rolls.
                if (tcTokenBuffer?.length && isTcTokenExpired(existingTokenEntry?.timestamp)) {
                    logger.debug({ jid: destinationJid, timestamp: existingTokenEntry?.timestamp }, 'tctoken expired, will re-fetch');
                    tcTokenBuffer = undefined;
                    // Opportunistic cleanup: drop the expired token but KEEP senderTimestamp so the
                    // durable issuance throttle survives (matches buildTcTokenFromJid; else this contact
                    // re-issues once after the token expires).
                    try {
                        await authState.keys.set({
                            tctoken: {
                                [tcTokenJid]: existingTokenEntry?.senderTimestamp
                                    ? { senderTimestamp: existingTokenEntry.senderTimestamp }
                                    : null
                            }
                        });
                    }
                    catch {
                        /* ignore cleanup errors */
                    }
                }
                // AB prop 10518 (privacy_token_sending_on_all_1_on_1_messages) gates whether
                // we attach the tctoken to outbound 1:1 messages. Default true to avoid
                // server error 463 on accounts where the prop hasn't yet been pushed.
                if (tcTokenBuffer?.length && sock.serverProps.privacyTokenOn1to1) {
                    ;
                    stanza.content.push({
                        tag: 'tctoken',
                        attrs: {},
                        content: tcTokenBuffer
                    });
                }
                else if (is1on1Send && authState.creds.nctSalt?.length) {
                    // Fallback when no tctoken is available: attach a locally-derived
                    // cstoken so the send still carries a privacy token and doesn't count
                    // as a "reach out" (issue #2441). Mirrors whatsmeow's send path.
                    const csToken = await generateCsToken({
                        jid: destinationJid,
                        nctSalt: authState.creds.nctSalt,
                        getLIDForPN: signalRepository.lidMapping.getLIDForPN.bind(signalRepository.lidMapping)
                    });
                    if (csToken?.length) {
                        ;
                        stanza.content.push({
                            tag: 'cstoken',
                            attrs: {},
                            content: csToken
                        });
                    }
                }
                // WA Web buildStatusMetaNode: a post names its privacy setting in <meta status_setting>, merged into the meta
                // the post has (WAWebEncryptAndSendStatusMsg re()); a resend, a revoke and a reaction name none
                const isStatusPost = isStatus &&
                    !isRetryResend &&
                    !msgContent?.reactionMessage &&
                    msgContent?.protocolMessage?.type !== proto.Message.ProtocolMessage.Type.REVOKE;
                // the <biz> a buttons, list or native flow message needs (WAWebHandleMsgValidate drops a list without it),
                // derived from the content so the caller's relays and a resend carry it; a caller's own <biz> is kept, and a
                // resend carries the one its first send had (upstream Baileys 33fbc9c3b9, e5f75fa8c2)
                const callerBiz = additionalNodes?.find(node => node.tag === 'biz');
                const bizNode = callerBiz ? undefined : cachedSend?.biz || getBizNodeForMessage(message);
                // one <meta> (WAWebSendMsgMetaNode): the caller's, plus what the content implies — on a resend too, which
                // passes no additionalNodes — plus a post's status setting
                const nodesToAdd = withMetaAttrs([...(additionalNodes || []), ...(bizNode ? [bizNode] : [])], {
                    ...contentMetaAttrs(message, { isStatus, isPeer: isPeerCategory }),
                    ...(statusSetting && isStatusPost ? { status_setting: statusSetting } : {}),
                    ...(isGroupStatusSend ? { is_group_status: 'true' } : {})
                });
                if (nodesToAdd.length > 0) {
                    ;
                    stanza.content.push(...nodesToAdd);
                }
                logger.debug({ msgId, destinationJid, participants: participants.length, devices: devices.length, meId, meLid }, 'sending message to devices');
                // a first send: a child sent after it may wait for its ack (a resend is acked under the same id)
                if (!participant) {
                    ackTracker.track(msgId);
                }
                await sendNode(stanza);
                addLogStep('send_node');
                // Fire-and-forget: issue OUR token to the contact after send (WA Web sendTcToken).
                // Throttle to one issuance per 7-day bucket (WA Web tctoken_duration_sender=604800,
                // tctoken_num_buckets_sender=4). The last-issued time comes from a race-safe in-memory
                // stamp, falling back to the DURABLE senderTimestamp on the tctoken entry — WA Web
                // persists tcTokenSenderTimestamp on the Conversation record, so the throttle survives a
                // restart. The in-memory stamp sits on top and also prevents a rapid double-issue.
                const lastIssuedTs = tcTokenSenderTsCache.get(tcTokenJid) ?? existingTokenEntry?.senderTimestamp;
                // Server-corrected time: WA Web keys the tctoken issuance buckets to server time,
                // so a skewed local clock must not shift which 7-day bucket we consider current.
                const nowSeconds = Math.floor((sock.getServerTime?.() ?? Date.now()) / 1000);
                if (is1on1Send && shouldSendNewTcToken(lastIssuedTs, nowSeconds)) {
                    const issueTimestamp = nowSeconds;
                    // Stamp the in-memory cache SYNCHRONOUSLY (before the async IQ) so the very next send,
                    // even in the same tick, is suppressed. AB prop 14303 controls LID-vs-PN issuance target.
                    tcTokenSenderTsCache.set(tcTokenJid, issueTimestamp);
                    const getLIDForPN = signalRepository.lidMapping.getLIDForPN.bind(signalRepository.lidMapping);
                    const getPNForLID = signalRepository.lidMapping.getPNForLID.bind(signalRepository.lidMapping);
                    resolveIssuanceJid(destinationJid, sock.serverProps.lidTrustedTokenIssueToLid, getLIDForPN, getPNForLID)
                        .then(issueJid => getPrivacyTokens([issueJid], issueTimestamp))
                        .then(() => {
                        // Persist senderTimestamp DURABLY after a successful issue (WA Web merges
                        // tcTokenSenderTimestamp onto the chat record, regardless of token presence). MUST run
                        // OUTSIDE the committed send transaction, else the write lands in it and is dropped.
                        return authState.keys
                            .exitTransaction?.(async () => {
                            const cur = (await authState.keys.get('tctoken', [tcTokenJid]))[tcTokenJid];
                            await authState.keys.set({
                                tctoken: { [tcTokenJid]: { ...cur, senderTimestamp: issueTimestamp } }
                            });
                        })
                            ?.catch((err) => logger.debug({ jid: destinationJid, err: err?.message }, 'failed to persist tctoken senderTimestamp'));
                    })
                        .catch(err => {
                        // Issuance IQ failed - drop the optimistic in-memory stamp so the next send retries
                        // instead of staying blocked for the whole bucket.
                        if (tcTokenSenderTsCache.get(tcTokenJid) === issueTimestamp) {
                            tcTokenSenderTsCache.del(tcTokenJid);
                        }
                        logger.debug({ jid: destinationJid, err: err?.message }, 'fire-and-forget tctoken issuance failed');
                    });
                }
                // Add message to retry cache if enabled. A status post goes to the status cache with its audience, so a
                // viewer's retry finds it all its life; a reaction to a status is no post and stays in the general cache
                if (messageRetryManager && !participant) {
                    if (statusAudience && !msgContent?.reactionMessage) {
                        messageRetryManager.addRecentStatus(msgId, message, statusAudience);
                    }
                    else {
                        // a send that named <meta is_group_status> (the caller's, or groupStatus) names it on its resends
                        const namedGroupStatus = isGroup && nodesToAdd.some(node => node.tag === 'meta' && node.attrs.is_group_status === 'true');
                        messageRetryManager.addRecentMessage(destinationJid, msgId, message, undefined, {
                            ...(namedGroupStatus ? { groupStatus: { typedByContent } } : {}),
                            // WA Web WAWebApiMessageInfoStore.createOrMergeReceiptRecords: the fan-out, for the retry check
                            recipients: devices.map(({ jid }) => jid),
                            ...(callerBiz ? { biz: callerBiz } : {})
                        });
                    }
                }
            }, meId);
            isCompleted = true;
            clearTimeout(timeout);
            // the secret of a message we sent, for the add-ons to come (a retry resend is no new message)
            if (!participant) {
                messageSecretStore?.remember({
                    key: { remoteJid: jid, fromMe: true, id: msgId },
                    message,
                    messageTimestamp: unixTimestampSeconds()
                });
            }
            return msgId;
        }
        catch (error) {
            logDetailedCycle('failed');
            clearTimeout(timeout);
            throw error;
        }
    };
    /**
     * A notice to each target a status mentions (opt-in, unverified): a group gets groupStatusMentionMessage with
     * <meta is_group_status_mention>, a user statusMentionMessage with <meta is_status_mention>
     * (WASmaxInMessageDeliverGroupStatusMentionMessageMixin / ...StatusMentionMessageMixin; upstream Baileys
     * ce1818d228). A notice that fails is logged; the status is out already
     */
    const sendStatusMentionNotices = async (statusKey, targets) => {
        const userJid = authState.creds.me.id;
        const results = await Promise.allSettled(targets.map(async (target) => {
            const notice = generateWAMessageFromContent(target, generateStatusMentionMessage(statusKey, target), {
                userJid
            });
            await relayMessage(target, notice.message, {
                messageId: notice.key.id,
                additionalNodes: [{ tag: 'meta', attrs: getStatusMentionMetaAttrs(target) }]
            });
        }));
        results.forEach((result, index) => {
            if (result.status === 'rejected') {
                logger.warn({ err: result.reason, target: targets[index], statusId: statusKey.id }, 'failed to send a status mention notice');
            }
        });
    };
    const waUploadToServer = getWAUploadToServer(config, refreshMediaConn);
    const sendGroupHistory = makeGroupHistorySender({
        authState,
        logger,
        groupMetadata,
        cachedGroupMetadata,
        getUSyncDevices,
        assertSessions,
        createParticipantNodes,
        isOwnDevice,
        sendNode,
        // the bundle's ack is watched on the frames, so it still reaches the CB:ack handler (watchBundleAck)
        ws: sock.ws,
        ev,
        defaultQueryTimeoutMs: config.defaultQueryTimeoutMs,
        upload: waUploadToServer,
        relayMessage,
        messageRetryManager,
        emitOwnMessage: msg => {
            if (config.emitOwnEvents) {
                process.nextTick(() => messageMutex.mutex(() => upsertMessage(msg, 'append')));
            }
        }
    });
    const waitForMsgMediaUpdate = bindWaitForEvent(ev, 'messages.media-update');
    /**
     * In-flight media re-upload requests by message id. WA Web WAWebRequestMediaReuploadManager keys them by
     * msg.id.id and hands a second request the same promise without sending another server-error receipt.
     */
    const mediaReuploadRequests = new Map();
    /** sends the server-error receipt and resolves with the primary's decrypted, successful answer */
    const requestMediaReupload = async (node, msgId, mediaKey) => {
        let reply = undefined;
        let error = undefined;
        await Promise.all([
            sendNode(node),
            waitForMsgMediaUpdate(async (update) => {
                const result = update.find(c => c.key.id === msgId);
                if (!result) {
                    return false;
                }
                if (result.error) {
                    error = result.error;
                }
                else {
                    try {
                        // a reply sealed for another message id rejects. Deviation: WA Web nacks it and keeps the
                        // request pending, but nothing here times out (only a closed connection ends the wait)
                        const media = decryptMediaRetryData(result.media, mediaKey, msgId);
                        if (media.result !== proto.MediaRetryNotification.ResultType.SUCCESS) {
                            const resultStr = proto.MediaRetryNotification.ResultType[media.result];
                            throw new Boom(`Media re-upload failed by device (${resultStr})`, {
                                data: media,
                                statusCode: getStatusCodeForMediaRetry(media.result) || 404
                            });
                        }
                        reply = media;
                    }
                    catch (err) {
                        error = err;
                    }
                }
                return true;
            })
        ]);
        if (error) {
            throw error;
        }
        return reply;
    };
    /**
     * Delete media from WhatsApp servers at the given direct path.
     * Used for things like history-sync attachments that should be cleaned up
     * after processing. Mirrors whatsmeow's Client.DeleteMedia (02ec817).
     */
    const deleteMedia = async (appInfo, directPath, encFileHash, encHandle) => {
        // whatsmeow 6723e556: inline payloads leave nothing on the CDN
        if (!directPath) {
            return;
        }
        const mediaConn = await refreshMediaConn(false);
        const host = mediaConn.hosts[0]?.hostname;
        if (!host) {
            throw new Boom('No media host available');
        }
        // Strip any query string from the direct path before encoding
        const queryStart = directPath.indexOf('?');
        const cleanPath = queryStart > 0 ? directPath.slice(0, queryStart) : directPath;
        // WA Web WABase64UrlSafe.urlSafeBase64 / whatsmeow base64.URLEncoding: URL-safe alphabet, padding kept
        const token = Buffer.from(encFileHash).toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
        const params = {
            token,
            d_md: Buffer.from(cleanPath).toString('base64url'),
            auth: mediaConn.auth
        };
        if (encHandle) {
            params.e_handle = encHandle;
        }
        // history/app-state blobs are deleted from their own /mms/<type> path (WA Web
        // WAWebMmsClientFormatHashUrl, whatsmeow mediaTypeToMMSType), not the upload path in MEDIA_PATH_MAP
        const mmsSegment = appInfo === 'md-msg-hist' || appInfo === 'md-app-state'
            ? appInfo
            : (MEDIA_PATH_MAP[appInfo] || `/mms/${appInfo}`).replace(/^\/mms\//, '');
        const url = `https://${host}/mms/${mmsSegment}/${token}?${new URLSearchParams(params).toString()}`;
        // Send the companion meta nonce for companion-uploaded media, matching whatsmeow (6723e55):
        // only when both the nonce and an encryption handle are present.
        const companionMetaNonce = authState.creds.companionMetaNonce;
        const headers = {
            Origin: DEFAULT_ORIGIN,
            Referer: `${DEFAULT_ORIGIN}/`
        };
        if (companionMetaNonce && encHandle) {
            headers.Companion_User_Secret = companionMetaNonce;
        }
        // the same proxy as media downloads (options.dispatcher) / uploads (undici-style fetchAgent), and bounded:
        // history blobs are deleted automatically, so a proxied or offline host must not leak or hang here
        const agentDispatcher = typeof config.fetchAgent?.dispatch === 'function'
            ? config.fetchAgent
            : undefined;
        const dispatcher = httpRequestOptions?.dispatcher ?? agentDispatcher;
        const response = await fetch(url, {
            ...(dispatcher ? { dispatcher } : {}),
            method: 'DELETE',
            headers,
            signal: AbortSignal.timeout(config.defaultQueryTimeoutMs ?? 60000)
        });
        if (!response.ok) {
            throw new Boom(`media delete failed: ${response.status} ${response.statusText}`, {
                statusCode: response.status
            });
        }
    };
    // WA Web (WAWebHandleHistorySyncChunk) / whatsmeow: delete a downloaded history blob once processed
    sock.setHistorySyncBlobProcessedHandler(notification => {
        deleteMedia('md-msg-hist', notification.directPath, notification.fileEncSha256, notification.encHandle || undefined).catch(err => logger.warn({ err }, 'failed to delete history sync media from server'));
    });
    return {
        ...sock,
        groupMetadata,
        userDevicesCache,
        devicesMutex,
        assertSessions,
        getPrivacyTokens,
        relayMessage,
        sendReceipt,
        sendReceipts,
        readMessages,
        refreshMediaConn,
        waUploadToServer,
        deleteMedia,
        fetchPrivacySettings,
        sendPeerMessage,
        sendPeerDataOperationMessage,
        createParticipantNodes,
        getUSyncDevices,
        messageRetryManager,
        sendGroupHistory,
        updateMemberLabel,
        updateMediaMessage: async (message) => {
            const content = assertMediaContent(message.message);
            const mediaKey = content.mediaKey;
            const meId = authState.creds.me.id;
            // a message without a media key fails here (no retry key), before the in-flight lookup and before any
            // receipt is sent: where WA Web WAWebRequestMediaReuploadManager throws RMRWithoutMediaKeyError
            const node = encryptMediaRetryRequest(message.key, mediaKey, meId);
            const msgId = message.key.id;
            let request = mediaReuploadRequests.get(msgId);
            if (!request) {
                request = requestMediaReupload(node, msgId, mediaKey).finally(() => mediaReuploadRequests.delete(msgId));
                mediaReuploadRequests.set(msgId, request);
            }
            // every caller applies the answer to its own message (WA Web WAWebMediaObject swaps only directPath/url)
            const media = await request;
            content.directPath = media.directPath;
            content.url = getUrlFromDirectPath(content.directPath);
            logger.debug({ directPath: media.directPath, key: message.key }, 'media update successful');
            ev.emit('messages.update', [{ key: message.key, update: { message: message.message } }]);
            return message;
        },
        sendMessage: async (jid, content, options = {}) => {
            const userJid = authState.creds.me.id;
            if (typeof content === 'object' &&
                'disappearingMessagesInChat' in content &&
                typeof content['disappearingMessagesInChat'] !== 'undefined' &&
                isJidGroup(jid)) {
                const { disappearingMessagesInChat } = content;
                const value = typeof disappearingMessagesInChat === 'boolean'
                    ? disappearingMessagesInChat
                        ? WA_DEFAULT_EPHEMERAL
                        : 0
                    : disappearingMessagesInChat;
                await groupToggleEphemeral(jid, value);
            }
            else {
                if (isJidNewsletter(jid)) {
                    assertNewsletterTarget(jid, content);
                }
                // a group status (upstream Baileys ce1818d228; WA Web never posts one: `true` is the 'meta' shape, which
                // showed on phones in a live test on 2026-12-10) and status mentions (opt-in, unverified: WA Web has no send
                // path for them)
                const groupStatusShape = options.groupStatus === true ? 'meta' : options.groupStatus || undefined;
                if (groupStatusShape && !isJidGroup(jid)) {
                    throw new Boom('A group status goes to a group', { statusCode: 400 });
                }
                const statusMentions = [...new Set(options.statusMentions ?? [])];
                if (statusMentions.length) {
                    if (!isJidStatusBroadcast(jid)) {
                        throw new Boom('Status mentions go with a status@broadcast status', { statusCode: 400 });
                    }
                    assertStatusMentions(statusMentions);
                }
                // an HD copy or an option image goes out once its parent is acked (WA Web WAWebSendHdImagePair), before
                // anything is uploaded; the wait holds no lock (upstream Baileys 0a95efe0f1, e8fddc8dad). Bounded even
                // when the app turned query timeouts off
                const association = planMessageAssociation(jid, content, options);
                if (association?.waitForParentAck) {
                    await ackTracker.waitForAck(association.parentKey.id, config.defaultQueryTimeoutMs || 60000);
                }
                const fullMsg = await generateWAMessage(jid, content, {
                    logger,
                    userJid,
                    getUrlInfo: text => getUrlInfo(text, {
                        thumbnailWidth: linkPreviewImageThumbnailWidth,
                        fetchOpts: {
                            timeout: 3000,
                            ...(httpRequestOptions || {})
                        },
                        logger,
                        uploadImage: generateHighQualityLinkPreview ? waUploadToServer : undefined
                    }),
                    //TODO: CACHE
                    getProfilePicUrl: sock.profilePictureUrl,
                    getCallLink: sock.createCallLink,
                    upload: waUploadToServer,
                    mediaCache: config.mediaCache,
                    options: config.options,
                    messageId: generateMessageIDV2(sock.user?.id),
                    ...options
                });
                if (association) {
                    fullMsg.message = associateMessage(fullMsg.message, association);
                }
                // a post is wrapped in the shape asked for: 'meta' (the default) with <meta is_group_status> and typed by its
                // content, 'legacy' as CUSTOMIZATIONS §6 describes (no is_group_status meta, typed text); an add-on is only
                // marked. A poll or an event keeps its polltype / event_type meta in either shape
                let relayAsGroupStatus = false;
                if (groupStatusShape) {
                    if (isGroupStatusAddon(fullMsg.message)) {
                        relayAsGroupStatus = true;
                    }
                    else {
                        fullMsg.message = wrapGroupStatusMessage(fullMsg.message, { shape: groupStatusShape });
                        relayAsGroupStatus = groupStatusShape === 'meta';
                    }
                }
                const isDeleteMsg = 'delete' in content && !!content.delete;
                const isEditMsg = 'edit' in content && !!content.edit;
                const isPinMsg = 'pin' in content && !!content.pin;
                // WA Web WAWebSendMessageEditAction: an edit carries its original's messageSecret, none when it is not known
                const editedSecret = isEditMsg ? await messageSecretStore?.get(content.edit) : undefined;
                if (editedSecret) {
                    fullMsg.message.messageContextInfo = {
                        ...fullMsg.message.messageContextInfo,
                        messageSecret: editedSecret.messageSecret
                    };
                }
                // opt-in: the edit goes sealed with its original's secret (secretEncryptedMessage MESSAGE_EDIT), the way WA
                // Web sends it; the caller still gets the plain edit back
                const relayedMessage = (isEditMsg && config.encryptMessageEdits && !isJidNewsletter(jid)
                    ? await sealMessageEdit(fullMsg.message, content.edit, editedSecret)
                    : undefined) || fullMsg.message;
                const additionalAttributes = {};
                let additionalNodes = [];
                // required for delete
                if (isDeleteMsg) {
                    // if the chat is a group, and I am not the author, then delete the message as an admin
                    if (isJidGroup(content.delete?.remoteJid) && !content.delete?.fromMe) {
                        additionalAttributes.edit = '8';
                    }
                    else {
                        additionalAttributes.edit = '7';
                    }
                }
                else if (isEditMsg) {
                    additionalAttributes.edit = '1';
                }
                else if (isPinMsg) {
                    additionalAttributes.edit = '2';
                }
                // a poll's <meta polltype> and an event's <meta event_type> come from relayMessage, derived from the content
                // (WA Web WAWebSendMsgMetaNode), so their resends carry them too
                // WA Web WAWebAddonSendProcess: an add-on to a group status (a reaction, a pin) is marked isGroupStatus,
                // so WAWebSendMsgMetaNode sends it with <meta is_group_status="true">. A revoke is no add-on: no WA Web
                // revoke path sets isGroupStatus, so it goes without (upstream Baileys ce1818d228 marks it; not taken)
                const addonTarget = 'react' in content ? content.react?.key : 'pin' in content ? content.pin : undefined;
                if (addonTarget?.isGroupStatus) {
                    additionalNodes = withMetaNode(additionalNodes, { tag: 'meta', attrs: { is_group_status: 'true' } });
                }
                if (statusMentions.length) {
                    // WASmaxStatusPublishPostBroadcastStatusRPC: <meta><mentioned_users><to jid/>...</mentioned_users></meta>, in
                    // the one <meta> a poll or an event already has
                    additionalNodes = withMetaNode(additionalNodes, getStatusMentionedUsersNode(statusMentions));
                }
                await relayMessage(jid, relayedMessage, {
                    messageId: fullMsg.key.id,
                    useCachedGroupMetadata: options.useCachedGroupMetadata,
                    additionalAttributes,
                    statusJidList: options.statusJidList,
                    statusSetting: options.statusSetting,
                    additionalNodes,
                    useUserDevicesCache: options.useUserDevicesCache,
                    newsletterSubscriberOnly: options.newsletterSubscriberOnly,
                    groupStatus: relayAsGroupStatus
                });
                applyNewsletterResult(fullMsg);
                if (config.emitOwnEvents) {
                    process.nextTick(async () => {
                        await messageMutex.mutex(() => upsertMessage(fullMsg, 'append'));
                    });
                }
                if (statusMentions.length) {
                    await sendStatusMentionNotices(fullMsg.key, statusMentions);
                }
                return fullMsg;
            }
        }
    };
};
/**
 * Content classified for the stanza `type` and enc `mediatype` attrs. WA Web's send-side classifiers
 * (WAWebE2EProtoUtils.typeAttributeFromProtobuf via getUnwrappedProtobufMessage, and October's
 * WAWebBackendJobsCommon.mediaTypeFromProtobuf) also look inside a spoiler; the content itself keeps the
 * wrapper (normalizeMessageContent does not unwrap it, like WA Web's maybeGetFutureproofMessage), so forwards
 * and quotes stay spoilers. Both also open a group mention, an associated child (HD copy) and a poll option image
 * (WAWebBackendJobsCommon.mediaTypeFromProtobuf; whatsmeow d3594f79) and a bot invocation (mediaTypeFromProtobuf,
 * typeAttributeFromProtobuf): the inner message decides. A lottie / audio sticker stays wrapped and is a sticker
 * (getMediaType). A group-status post is never opened (CUSTOMIZATIONS §6).
 */
const getStanzaClassificationContent = (message) => {
    let content = normalizeMessageContent(message);
    for (let i = 0; i < 5; i++) {
        const inner = content?.spoilerMessage?.message ||
            content?.groupMentionedMessage?.message ||
            content?.associatedChildMessage?.message ||
            content?.pollCreationOptionImageMessage?.message ||
            content?.botInvokeMessage?.message;
        if (!inner) {
            break;
        }
        content = normalizeMessageContent(inner);
    }
    return content;
};
/**
 * The media types the stanza names (enc `mediatype`, stanza `type=media`); vcard, location, url and the other
 * non-blob kinds stay `text` (fork 5bf89895). A list and the replies to a business list, buttons or native flow go
 * the way WA Web sends them (WAWebE2EProtoUtils.typeAttributeFromProtobuf, WAWebBackendJobsCommon
 * .mediaTypeFromProtobuf; upstream Baileys 33fbc9c3b9)
 */
const ENC_MEDIA_TYPES = [
    'image',
    'video',
    'gif',
    'audio',
    'ptt',
    'document',
    'sticker',
    'collection',
    'list',
    'list_response',
    'buttons_response',
    'native_flow_response',
    'group_history'
];
const MEDIA_STANZA_TYPES = [...ENC_MEDIA_TYPES, 'product'];
/**
 * The content the stanza `type` is read from: the classification content, opened again through a bot forward (WA Web
 * typeAttributeFromProtobuf recurses into ephemeral, groupMentioned, botInvoke, botForwarded and deviceSent envelopes;
 * mediaTypeFromProtobuf does not open a bot forward, so its enc names no mediatype)
 */
const getStanzaTypeContent = (message) => {
    let content = getStanzaClassificationContent(message);
    for (let i = 0; i < 5; i++) {
        const inner = content?.botForwardedMessage?.message;
        if (!inner) {
            break;
        }
        content = getStanzaClassificationContent(inner);
    }
    return content;
};
/**
 * The stanza `type`, as WA Web WAWebE2EProtoUtils.typeAttributeFromProtobuf names it (also on a resend): `reaction`
 * (reaction, encReaction), `event` (event, encEventResponse, secret EVENT_EDIT), `text` for a secret MESSAGE_EDIT,
 * `poll` (poll v1/v2/v3/v5/v6, pollUpdate, secret POLL_EDIT / POLL_ADD_OPTION; a result snapshot only with AB 12258,
 * default off). Everything else follows the fork's blob-only rule (5bf89895): `media` for the media types the stanza
 * names, `text` for the rest, where WA Web types a link text, a contact, a location, buttons, a poll v4 or an event
 * invitation `media`
 */
const getMessageType = (message) => {
    const normalizedMessage = getStanzaTypeContent(message);
    if (!normalizedMessage) {
        return 'text';
    }
    const { SecretEncType } = proto.Message.SecretEncryptedMessage;
    const secretEncType = normalizedMessage.secretEncryptedMessage?.secretEncType;
    if (normalizedMessage.reactionMessage || normalizedMessage.encReactionMessage) {
        return 'reaction';
    }
    if (normalizedMessage.eventMessage ||
        normalizedMessage.encEventResponseMessage ||
        secretEncType === SecretEncType.EVENT_EDIT) {
        return 'event';
    }
    if (secretEncType === SecretEncType.MESSAGE_EDIT) {
        return 'text';
    }
    if (normalizedMessage.pollCreationMessage ||
        normalizedMessage.pollCreationMessageV2 ||
        normalizedMessage.pollCreationMessageV3 ||
        normalizedMessage.pollCreationMessageV5 ||
        normalizedMessage.pollCreationMessageV6 ||
        normalizedMessage.pollUpdateMessage ||
        secretEncType === SecretEncType.POLL_EDIT ||
        secretEncType === SecretEncType.POLL_ADD_OPTION) {
        return 'poll';
    }
    // an album parent is media too (WA Web typeAttributeFromProtobuf, zapo c02165a7)
    const mediaType = getMediaType(normalizedMessage);
    if (mediaType && MEDIA_STANZA_TYPES.includes(mediaType)) {
        return 'media';
    }
    return 'text';
};
//# sourceMappingURL=messages-send.js.map