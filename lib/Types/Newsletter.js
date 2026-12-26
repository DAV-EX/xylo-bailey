/** MEX response roots of the newsletter operations (WA Web WAWebMex*Newsletter*.graphql, snapshot 2.3000.1058042461) */
export var XWAPaths;
(function (XWAPaths) {
    XWAPaths["xwa2_newsletter_create"] = "xwa2_newsletter_create";
    XWAPaths["xwa2_newsletter_subscribers"] = "xwa2_newsletter_subscribers";
    XWAPaths["xwa2_newsletter_followers"] = "xwa2_newsletter_followers";
    /** no WA Web root */
    XWAPaths["xwa2_newsletter_view"] = "xwa2_newsletter_view";
    XWAPaths["xwa2_newsletter_metadata"] = "xwa2_newsletter";
    XWAPaths["xwa2_newsletter_admin_count"] = "xwa2_newsletter_admin";
    /** gone from WA Web: mute / unmute is xwa2_newsletter_update_user_setting */
    XWAPaths["xwa2_newsletter_mute_v2"] = "xwa2_newsletter_mute_v2";
    /** gone from WA Web: mute / unmute is xwa2_newsletter_update_user_setting */
    XWAPaths["xwa2_newsletter_unmute_v2"] = "xwa2_newsletter_unmute_v2";
    XWAPaths["xwa2_newsletter_update_user_setting"] = "xwa2_newsletter_update_user_setting";
    /** no WA Web root */
    XWAPaths["xwa2_newsletter_follow"] = "xwa2_newsletter_follow";
    /** no WA Web root */
    XWAPaths["xwa2_newsletter_unfollow"] = "xwa2_newsletter_unfollow";
    XWAPaths["xwa2_newsletter_join_v2"] = "xwa2_newsletter_join_v2";
    XWAPaths["xwa2_newsletter_leave_v2"] = "xwa2_newsletter_leave_v2";
    XWAPaths["xwa2_newsletter_change_owner"] = "xwa2_newsletter_change_owner";
    XWAPaths["xwa2_newsletter_demote"] = "xwa2_newsletter_admin_demote";
    XWAPaths["xwa2_newsletter_delete_v2"] = "xwa2_newsletter_delete_v2";
})(XWAPaths || (XWAPaths = {}));
/** MEX query ids of the newsletter operations (WA Web WAWebMex*Newsletter*.graphql params.id, snapshot 2.3000.1058042461) */
export var QueryIds;
(function (QueryIds) {
    /** WAWebMexCreateNewsletterJobMutation */
    QueryIds["CREATE"] = "25149874324715067";
    /** WAWebMexUpdateNewsletterJobMutation */
    QueryIds["UPDATE_METADATA"] = "24250201037901610";
    /** WAWebMexFetchNewsletterJobQuery */
    QueryIds["METADATA"] = "27456920720571478";
    /** WAWebMexFetchNewsletterSubscribersJobQuery: a list of subscribers, not a count */
    QueryIds["SUBSCRIBERS"] = "9537574256318798";
    /** WAWebMexFetchNewsletterFollowersJobQuery */
    QueryIds["FOLLOWERS"] = "27472091235714801";
    /** WAWebMexJoinNewsletterJobMutation */
    QueryIds["FOLLOW"] = "24404358912487870";
    /** WAWebMexLeaveNewsletterJobMutation */
    QueryIds["UNFOLLOW"] = "9767147403369991";
    /** WAWebMexUpdateNewsletterUserSettingJobMutation (MUTE_ADMIN_ACTIVITY ON / OFF) */
    QueryIds["UPDATE_USER_SETTING"] = "31938993655691868";
    /** WAWebMexUpdateNewsletterUserSettingJobMutation, value ON */
    QueryIds["MUTE"] = "31938993655691868";
    /** WAWebMexUpdateNewsletterUserSettingJobMutation, value OFF */
    QueryIds["UNMUTE"] = "31938993655691868";
    /** WAWebMexFetchNewsletterAdminCountJobQuery */
    QueryIds["ADMIN_COUNT"] = "29186079397702825";
    /** WAWebMexChangeNewsletterOwnerJobMutation */
    QueryIds["CHANGE_OWNER"] = "9546742745432473";
    /** WAWebMexDemoteNewsletterAdminJobMutation */
    QueryIds["DEMOTE"] = "9880997548630971";
    /** WAWebMexDeleteNewsletterJobMutation */
    QueryIds["DELETE"] = "30062808666639665";
})(QueryIds || (QueryIds = {}));
//# sourceMappingURL=Newsletter.js.map