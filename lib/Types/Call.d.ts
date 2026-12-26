import type { BinaryNode } from '../WABinary/index.js';
export type WACallUpdateType = 'offer' | 'ringing' | 'preaccept' | 'transport' | 'relaylatency' | 'timeout' | 'reject' | 'accept' | 'terminate';
export type WACallEvent = {
    chatId: string;
    from: string;
    callerPn?: string;
    isGroup?: boolean;
    groupJid?: string;
    id: string;
    date: Date;
    isVideo?: boolean;
    status: WACallUpdateType;
    /**
     * raw `<terminate reason>`, e.g. `accepted_elsewhere` / `rejected_elsewhere` (answered or declined on another
     * device of this account), `timeout`, `group_call_ended`; WA Web WAWebVoipActionWebHandleIncomingSignalingMessage
     */
    reason?: string;
    offline: boolean;
    latencyMs?: number;
};
/**
 * What a {@link CallStanzaHandler} decided about acking a `<call>` stanza:
 * - `'baileys'`: Baileys sends its usual `<ack>` once it has processed the stanza;
 * - `'handled'`: the handler sends its own (typed) ack, and Baileys sends none.
 */
export type CallStanzaAck = 'baileys' | 'handled';
export type CallStanzaDecision = {
    ack: CallStanzaAck;
};
/**
 * Sees every `<call>` stanza as it arrives, before Baileys processes it, and may take over its ack (upstream Baileys
 * d45f949541, 26213df647; for calling plugins whose engine answers some call stanzas with typed acks). Register one
 * with `sock.setCallStanzaHandler(handler)` or `SocketConfig.callStanzaHandler`.
 *
 * It is called synchronously in arrival order, live and offline stanzas alike (an offline one before it waits in the
 * offline queue). Baileys does not wait for it to process the stanza: it parses it and emits `call` as before. Before
 * acking, Baileys waits for the returned decision:
 * - `{ ack: 'handled' }`: Baileys sends no ack; the handler must send one;
 * - `{ ack: 'baileys' }`, nothing, a throw or a rejection: Baileys acks as it does without a handler.
 *
 * The decision must come within `SocketConfig.callStanzaHandlerTimeoutMs` (default 5 s) of the call: Baileys processes
 * stanzas one at a time, so every later stanza, the offline queue and the event buffer wait for it. After that Baileys
 * acks the stanza itself and ignores a later decision (logged); a handler that acks after that sends a second ack.
 * A stanza `shouldIgnoreJid` drops is acked without reaching the handler.
 */
export type CallStanzaHandler = (node: BinaryNode) => CallStanzaDecision | undefined | void | Promise<CallStanzaDecision | undefined | void>;
//# sourceMappingURL=Call.d.ts.map