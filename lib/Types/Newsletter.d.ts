/** MEX response roots of the newsletter operations (WA Web WAWebMex*Newsletter*.graphql, snapshot 2.3000.1058042461) */
export declare enum XWAPaths {
    xwa2_newsletter_create = "xwa2_newsletter_create",
    xwa2_newsletter_subscribers = "xwa2_newsletter_subscribers",
    xwa2_newsletter_followers = "xwa2_newsletter_followers",
    /** no WA Web root */
    xwa2_newsletter_view = "xwa2_newsletter_view",
    xwa2_newsletter_metadata = "xwa2_newsletter",
    xwa2_newsletter_admin_count = "xwa2_newsletter_admin",
    /** gone from WA Web: mute / unmute is xwa2_newsletter_update_user_setting */
    xwa2_newsletter_mute_v2 = "xwa2_newsletter_mute_v2",
    /** gone from WA Web: mute / unmute is xwa2_newsletter_update_user_setting */
    xwa2_newsletter_unmute_v2 = "xwa2_newsletter_unmute_v2",
    xwa2_newsletter_update_user_setting = "xwa2_newsletter_update_user_setting",
    /** no WA Web root */
    xwa2_newsletter_follow = "xwa2_newsletter_follow",
    /** no WA Web root */
    xwa2_newsletter_unfollow = "xwa2_newsletter_unfollow",
    xwa2_newsletter_join_v2 = "xwa2_newsletter_join_v2",
    xwa2_newsletter_leave_v2 = "xwa2_newsletter_leave_v2",
    xwa2_newsletter_change_owner = "xwa2_newsletter_change_owner",
    xwa2_newsletter_demote = "xwa2_newsletter_admin_demote",
    xwa2_newsletter_delete_v2 = "xwa2_newsletter_delete_v2"
}
/** MEX query ids of the newsletter operations (WA Web WAWebMex*Newsletter*.graphql params.id, snapshot 2.3000.1058042461) */
export declare enum QueryIds {
    /** WAWebMexCreateNewsletterJobMutation */
    CREATE = "25149874324715067",
    /** WAWebMexUpdateNewsletterJobMutation */
    UPDATE_METADATA = "24250201037901610",
    /** WAWebMexFetchNewsletterJobQuery */
    METADATA = "27456920720571478",
    /** WAWebMexFetchNewsletterSubscribersJobQuery: a list of subscribers, not a count */
    SUBSCRIBERS = "9537574256318798",
    /** WAWebMexFetchNewsletterFollowersJobQuery */
    FOLLOWERS = "27472091235714801",
    /** WAWebMexJoinNewsletterJobMutation */
    FOLLOW = "24404358912487870",
    /** WAWebMexLeaveNewsletterJobMutation */
    UNFOLLOW = "9767147403369991",
    /** WAWebMexUpdateNewsletterUserSettingJobMutation (MUTE_ADMIN_ACTIVITY ON / OFF) */
    UPDATE_USER_SETTING = "31938993655691868",
    /** WAWebMexUpdateNewsletterUserSettingJobMutation, value ON */
    MUTE = "31938993655691868",
    /** WAWebMexUpdateNewsletterUserSettingJobMutation, value OFF */
    UNMUTE = "31938993655691868",
    /** WAWebMexFetchNewsletterAdminCountJobQuery */
    ADMIN_COUNT = "29186079397702825",
    /** WAWebMexChangeNewsletterOwnerJobMutation */
    CHANGE_OWNER = "9546742745432473",
    /** WAWebMexDemoteNewsletterAdminJobMutation */
    DEMOTE = "9880997548630971",
    /** WAWebMexDeleteNewsletterJobMutation */
    DELETE = "30062808666639665"
}
export type NewsletterUpdate = {
    name?: string;
    description?: string;
    picture?: string;
};
type NewsletterPicture = {
    direct_path: string;
    id: string;
    type: string;
};
/** the newsletter of WAWebMexCreateNewsletterJobMutation / WAWebMexFetchNewsletterJobQuery */
export interface NewsletterCreateResponse {
    id: string;
    state: {
        type: string;
    };
    thread_metadata: {
        creation_time: string;
        description?: {
            id: string;
            text: string;
            update_time: string;
        } | null;
        handle: string | null;
        invite: string;
        name: {
            id: string;
            text: string;
            update_time: string;
        };
        picture: NewsletterPicture | null;
        preview: NewsletterPicture | null;
        subscribers_count: string;
        verification: 'VERIFIED' | 'UNVERIFIED';
        settings?: {
            reaction_codes?: {
                value?: string;
            } | null;
        } | null;
        pinned_messages?: {
            message_id?: string;
            expiry_ts?: string;
        }[] | null;
    };
    viewer_metadata?: {
        /** WA Web: the viewer's settings, e.g. { type: 'MUTE_ADMIN_ACTIVITY', value: 'ON' } */
        settings?: {
            type: string;
            value: string;
        }[] | null;
        /** gone from WA Web's selections; read when a reply still has it */
        mute?: 'ON' | 'OFF';
        role: NewsletterViewRole;
    } | null;
}
export type NewsletterViewRole = 'ADMIN' | 'GUEST' | 'OWNER' | 'SUBSCRIBER';
export interface NewsletterMetadata {
    id: string;
    owner?: string;
    name: string;
    description?: string;
    invite?: string;
    creation_time?: number;
    subscribers?: number;
    picture?: {
        url?: string;
        directPath?: string;
        mediaKey?: string;
        id?: string;
    };
    verification?: 'VERIFIED' | 'UNVERIFIED';
    reaction_codes?: {
        code: string;
        count: number;
    }[];
    mute_state?: 'ON' | 'OFF';
    /** which reactions the channel accepts (WA Web thread_metadata.settings.reaction_codes.value): ALL, BASIC, NONE, ... */
    reaction_setting?: string;
    thread_metadata?: {
        creation_time?: number;
        name?: string;
        description?: string;
    };
}
export {};
//# sourceMappingURL=Newsletter.d.ts.map