import type { EventEmitter } from 'events';
import { proto } from '../../WAProto/index.js';
import type { AnyMessageContent, BaileysEventEmitter, MiscMessageGenerationOptions } from '../Types/index.js';
export type MessageAssociationPlan = {
    associationType: proto.MessageAssociation.AssociationType;
    /** the parent's key as the child names it (WA Web WAWebProtobufMsgKeyUtils.msgKeyToProtobuf) */
    parentKey: proto.IMessageKey;
    /**
     * the child goes out once the server acked its parent: an HD copy waits for its standard image
     * (WAWebSendHdImagePair drops the child when the parent's send did not land), an option image for its poll
     * (upstream Baileys 0a95efe0f1). An album item never waited and does not (upstream Baileys e8fddc8dad)
     */
    waitForParentAck: boolean;
};
/**
 * The association a `sendMessage` content asks for, validated like WA Web: an HD copy is a plain image
 * (WAWebSendHdImagePair: no view-once, an image) in a chat that can carry one (WAWebDualUploadsSendPolicy
 * .canChatCarryHdImagePair: no channel, no broadcast or status); an option image is an image; neither is an edit.
 * No association goes with a group status (`groupStatus`; fork-only: the legacy wrap keeps only the secret of the
 * context info, so an HD copy would go out as a second full post). `undefined` without one
 */
export declare const planMessageAssociation: (jid: string, content: AnyMessageContent, options?: MiscMessageGenerationOptions) => MessageAssociationPlan | undefined;
/**
 * The child message as WA Web builds it (WAWebE2EProtoGenerator, getValidatedOutgoingMessageAssociationContextInfo):
 * `messageContextInfo.messageAssociation` names the type and the parent; an option image is wrapped in
 * `pollCreationOptionImageMessage` and an HD copy in `associatedChildMessage` (WA Web with
 * `wa_web_wrap_associated_child_message_enabled`, WAWebAssociationProtoUtils.shouldWrapAssociatedChildForType), so a
 * client that does not know the association skips it; the context info stays outside the wrapper. An album item keeps
 * its content as it is
 */
export declare const associateMessage: (message: proto.IMessage, plan: MessageAssociationPlan) => proto.IMessage;
/**
 * WA Web WAWebPollOptionHashUtils.generatePollOptionHash: an image poll names each option by
 * hex(sha256(hex(sha256(option name)) + base64(sha256 of its image))), which is how a receiver finds the option of an
 * image sent with a MEDIA_POLL association (da0398977a)
 */
export declare const getPollOptionImageHash: (optionName: string, imageSha256: Uint8Array) => string;
/**
 * The server acks of the messages this socket sent, so a child can wait for its parent's. It watches every frame as it
 * arrives (the socket's `frame` event), before the serial stanza queue and without taking the ack from it: the ack
 * still reaches its CB:ack handler (error 463 recovery, 479 sender-key reset, the ERROR status update). A wait by tag
 * (`waitForMessage`) would consume it, and a wait on the queue could stall behind the handler that is sending.
 * A wait fails with 428 when the websocket closes, or, given the socket's `ev`, when the connection closes: a local
 * `end()` drops the websocket's listeners before it closes, and only its `connection.update` says so
 */
export declare const makeMessageAckTracker: (ws: EventEmitter | undefined, retentionMs: number, ev?: Pick<BaileysEventEmitter, "on">) => {
    /** a message about to be sent: its ack is waited for if a child asks before it arrives */
    track(id: string): void;
    /**
     * resolves once the server acked message `id`, at once when it is not waiting for one (acked already, or not sent
     * by this socket); rejects when the ack carries an error, on a timeout (Boom 408) or when the socket closes
     */
    waitForAck(id: string, timeoutMs: number | undefined): Promise<void>;
};
export type MessageAckTracker = ReturnType<typeof makeMessageAckTracker>;
//# sourceMappingURL=message-association.d.ts.map