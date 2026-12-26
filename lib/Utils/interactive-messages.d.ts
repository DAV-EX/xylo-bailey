import { proto } from '../../WAProto/index.js';
import type { InteractiveMessageOptions, InteractiveResponse, ListOptions, ListSection, NativeFlowButton, NativeFlowResponseOptions, ReplyButton, ReplyButtonsOptions, TemplateButton, TemplateOptions, WAMediaUpload, WAMessage, WAMessageContent } from '../Types/index.js';
import type { BinaryNode } from '../WABinary/index.js';
import type { ILogger } from './logger.js';
/** Uploads one media item and returns the message content holding it */
export type InteractiveMediaPreparer = (media: {
    image: WAMediaUpload;
} | {
    video: WAMediaUpload;
} | {
    document: WAMediaUpload;
    mimetype: string;
    fileName?: string;
}) => Promise<WAMessageContent>;
/** Builds the proto of one native flow button */
export declare const buildNativeFlowButton: (button: NativeFlowButton) => proto.Message.InteractiveMessage.NativeFlowMessage.INativeFlowButton;
/** Builds an `interactiveMessage` the way WA Web expects to render it */
export declare const buildInteractiveMessage: (options: InteractiveMessageOptions, prepareMedia: InteractiveMediaPreparer, logger?: ILogger) => Promise<proto.Message.IInteractiveMessage>;
/** Builds a `buttonsMessage` with reply buttons */
export declare const buildButtonsMessage: (options: ReplyButtonsOptions, prepareMedia: InteractiveMediaPreparer) => Promise<proto.Message.IButtonsMessage>;
/** Builds a `templateMessage` with a hydrated four-row template */
export declare const buildTemplateMessage: (options: TemplateOptions, prepareMedia: InteractiveMediaPreparer) => Promise<proto.Message.ITemplateMessage>;
/** Builds a single-select `listMessage` */
export declare const buildListMessage: (options: ListOptions) => proto.Message.IListMessage;
/** Builds `buttonsMessage.buttons` from reply buttons */
export declare const buildReplyButtons: (buttons: ReplyButton[]) => proto.Message.ButtonsMessage.IButton[];
/** Builds `hydratedButtons` from template buttons */
export declare const buildTemplateButtons: (buttons: TemplateButton[]) => proto.IHydratedTemplateButton[];
/** Builds `listMessage.sections` from list sections */
export declare const buildListSections: (sections: ListSection[]) => proto.Message.ListMessage.ISection[];
/** Builds an `interactiveResponseMessage` answering a native flow */
export declare const buildNativeFlowResponse: (options: NativeFlowResponseOptions) => proto.Message.IInteractiveResponseMessage;
/**
 * Native flow name WA Web derives from a message (WAWebE2EProtoUtils.getBizNativeFlowName): the flow of the first
 * native flow button, the flow of a buttons message's only button, or `mixed` for an interactive message without
 * buttons. A button WA Web does not know (such as `single_select`) maps to `mixed`, which receivers accept for any
 * button (WA Web itself would name it `String(undefined)`, which no receiver accepts)
 */
export declare const getNativeFlowName: (content: WAMessageContent | null | undefined) => string | undefined;
/**
 * The `<biz>` child a receiver needs on a buttons, list or interactive message. WA Web WAWebHandleMsgValidate drops a
 * list without <biz><list/> and a buttons message without <biz><buttons/> or a native flow name, and
 * WAWebParseInteractiveMessageProto ignores native flow buttons whose flow name does not match it. A native flow is
 * named the way WA Web's fanout names it (WAWebSendMsgCreateFanoutStanza:
 * <biz><interactive type="native_flow" v="1"><native_flow name/></interactive></biz>). `undefined` for every other
 * message (a group-status post is never opened, CUSTOMIZATIONS §6)
 */
export declare const getBizNodeForMessage: (message: WAMessageContent | null | undefined) => BinaryNode | undefined;
/**
 * Reads the choice a user made on buttons, a list, a template, a carousel or a native flow.
 * Accepts a full message (from `messages.upsert`, history sync or any `WebMessageInfo`) or its `message` content.
 * Returns `undefined` when the message is not such a reply.
 */
export declare const getInteractiveResponse: (message: WAMessage | proto.IWebMessageInfo | WAMessageContent | null | undefined) => InteractiveResponse | undefined;
/**
 * The `native_flow_name` a reply to a native flow names on its <enc> (WA Web WAWebBackendJobsCommon
 * .nativeFlowNameTypeFromProtobuf, set by WAWebSendMsgCreateFanoutStanza), so the receiver can match it to the flow
 */
export declare const getNativeFlowResponseName: (content: WAMessageContent | null | undefined) => string | undefined;
//# sourceMappingURL=interactive-messages.d.ts.map