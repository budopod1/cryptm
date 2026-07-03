import { WebSocketServer } from "ws";

import { ClientBacking, DataBacking, DataSource, DataUser, GenericRequest, GenericResponse, MEvent, ServerSynchronizer, UpdateMEvent, UserRecord } from "./cryptm";
import { decryptData, encryptData, KeyInfo, randomString } from "./crypto";
import { deserializeToMData, MData, serializeMData } from "./utils";

export class WSUserRecord extends UserRecord {
    wantsEventTunnel: boolean;
    challenge: string | undefined;

    constructor(uid: string, request: GenericRequest) {
        super(uid, request);
        this.wantsEventTunnel = request.params.eventTunnel === "true";
        this.challenge = request.params.challenge;
    }
}

export interface ServerWSConn {
    ws: WebSocket,
    userList: WSUserRecord[]
}

export interface WSRequest {
    request: GenericRequest,
    mid: string
}

export interface InProgressWSRequest {
    wsRequest: WSRequest,
    resolve: (response: GenericResponse) => void,
    reject: (reason?: string) => void,
}

export interface WSResponse {
    response: GenericResponse,
    mid: string
}

export interface WSEventMessage {
    event: MEvent | null,
    encryptedEvent: Uint8Array | null,
    mid: null,
    eid?: string,
    challenge?: string,
    signature?: Uint8Array,
}

export type WSServerMessage = WSResponse | WSEventMessage;

export function byteSignatureOfWSEventMsg(msg: WSEventMessage): Uint8Array<ArrayBuffer> {
    return serializeMData([msg.event, msg.eid, msg.challenge] as MData);
}

export class WSServerSynchronizer extends ServerSynchronizer<WSUserRecord> implements DataUser {
    server: WebSocketServer | undefined;

    conns: Set<ServerWSConn> = new Set();

    options: {
        authKey: KeyInfo | undefined,
        tunnelingKey: KeyInfo | undefined,
        serverAuthKey: KeyInfo | undefined,
        logMessages: boolean,
        port: number,
    };

    users: Map<string, WSUserRecord> = new Map();

    constructor(upstream: DataSource, options: {
        authKey?: KeyInfo | undefined,
        tunnelingKey?: KeyInfo | undefined,
        serverAuthKey?: KeyInfo | undefined,
        keyinfo?: KeyInfo | undefined,
        logMessages?: boolean,
        port?: number,
    }={}) {
        super(upstream);
        this.options = Object.assign({}, {
            authKey: undefined,
            tunnelingKey: undefined,
            serverAuthKey: undefined,
            logMessages: true,
            port: 1913,
        }, options);
    }

    makeUser(uid: string, request: GenericRequest): WSUserRecord {
        throw new Error("Cannot makeUser on non-proxied WSServerSynchronizer");
    }

    withUserList(userList: WSUserRecord[]): WSServerSynchronizer {
        let makeUserWrapped = (uid: string, request: GenericRequest) => {
            let user = new WSUserRecord(uid, request);
            userList.push(user);
            return user;
        }
        return new Proxy(this, {
            get(target, prop, reciever) {
                if (prop === "makeUser") {
                    return makeUserWrapped;
                }
                return Reflect.get(target, prop, reciever);
            }
        });
    }

    handleConnection(ws: WebSocket) {
        if (this.options.logMessages) {
            console.log("New incoming connection...");
        }

        ws.binaryType = "arraybuffer";

        let userList: WSUserRecord[] = [];
        let handleRequest = this.handleRequest.bind(this.withUserList(userList));

        let conn = {
            ws, userList
        };
        this.conns.add(conn);

        ws.addEventListener("message", async e => {
            let data = new Uint8Array(e.data);
            let request = deserializeToMData(data) as unknown as WSRequest;
            let response = await handleRequest(request.request);
            let wsResponse: WSResponse = {mid: request.mid, response};
            ws.send(serializeMData(wsResponse as unknown as MData));
        });

        ws.addEventListener("close", () => {
            for (let user of userList) {
                this.removeUser(user);
            }

            this.conns.delete(conn);
        });
    }

    async start(): Promise<boolean> {
        this.server = new WebSocketServer({port: this.options.port});
        this.server.on("connection", this.handleConnection.bind(this));
        if (this.options.logMessages) {
            console.log(`Server listening on port ${this.options.port}...`);
        }
        return true;
    }

    async sendEventMsg(conn: ServerWSConn, event: UpdateMEvent): Promise<void> {
        if (this.options.authKey !== undefined && conn.userList.length === 0) {
            // do not provide updates to unauthenticated connections if
            // auth is enabled
            return;
        }

        if (this.options.logMessages) {
            console.log(`Sending ${event.type} event message`);
        }

        let msg: WSEventMessage = {event, encryptedEvent: null, mid: null};

        if (conn.userList.some(user => user.wantsServerAuth)) {
            if (this.options.serverAuthKey === undefined) {
                console.log("Cannot provide server auth without key");
                return;
            }
            msg.eid = randomString(16);
            msg.challenge = conn.userList[0].challenge;
            let signature = await crypto.subtle.sign(
                "HMAC", await this.options.serverAuthKey.forHMAC(),
                byteSignatureOfWSEventMsg(msg)
            );
            msg.signature = new Uint8Array(signature);
        }

        if (conn.userList.some(user => user.wantsEventTunnel)) {
            if (this.options.tunnelingKey === undefined) {
                console.log("Cannot provide tunneling without key");
                return;
            }
            msg.encryptedEvent = await encryptData(
                event as unknown as MData, this.options.tunnelingKey
            );
            msg.event = null;
        }

        conn.ws.send(serializeMData(msg as unknown as MData));
    }

    async update(event: UpdateMEvent): Promise<boolean> {
        for (let conn of this.conns) {
            this.sendEventMsg(conn, event);
        }
        return true;
    }

    async end(): Promise<boolean> {
        this.server!.close();
        return true;
    }
}

export class WSClientBacking extends ClientBacking implements DataBacking {
    url: string;

    options: {
        authKey: KeyInfo,
        tunnelingKey: KeyInfo | undefined,
        serverAuthKey: KeyInfo | undefined,
        repeatServerAuth: boolean,
        maxRetires: number,
        counterVerification: boolean,
        processUpdates: boolean,
    };

    ws: WebSocket | null = null;
    openPromise: Promise<void> | null = null;

    issuedChallenges: Set<string> = new Set();
    seenEIDs: Set<string> = new Set();

    inProgress: Map<string, InProgressWSRequest> = new Map();

    constructor(url: string, options: {
        authKey: KeyInfo,
        tunnelingKey?: KeyInfo | undefined,
        serverAuthKey?: KeyInfo | undefined,
        repeatServerAuth?: boolean,
        maxRetires?: number,
        counterVerification?: boolean,
        processUpdates?: boolean,
    }) {
        super();
        this.url = url;
        this.options = Object.assign({}, {
            tunnelingKey: undefined,
            serverAuthKey: undefined,
            repeatServerAuth: false,
            maxRetires: 1,
            counterVerification: false,
            processUpdates: false,
        }, options);
    }

    makeRegistrationRequest(): GenericRequest {
        let request = super.makeRegistrationRequest();
        if (request.params.challenge) {
            this.issuedChallenges.add(request.params.challenge);
        }
        if (this.options.tunnelingKey !== undefined) {
            request.params.eventTunnel = "true";
        }
        return request;
    }

    handleResponse(msg: WSResponse) {
        let request = this.inProgress.get(msg.mid);
        if (request === undefined) {
            throw new Error("Recieved invalid message id in response");
        }
        this.inProgress.delete(msg.mid);
        request.resolve(msg.response);
    }

    voidWebSocket() {
        this.openPromise = null;
        this.ws = null;
        this.voidRegistration();
        for (let request of this.inProgress.values()) {
            request.reject("Websocket voided before request completion");
        }
        this.inProgress.clear();
    }

    async handleEventMessage(msg: WSEventMessage): Promise<void> {
        let {event, encryptedEvent, eid, challenge, signature} = msg;

        if (event === null) {
            if (encryptedEvent === null) {
                throw new Error("Server provided no event in message");
            }
            if (this.options.tunnelingKey === undefined) {
                throw new Error("Cannot decrypted event without key");
            }
            event = await decryptData(
                encryptedEvent, this.options.tunnelingKey
            ) as unknown as MEvent;
            // store the decrypted event for byteSignatureOfWSEventMsg
            msg.event = event;
        }

        if (this.options.repeatServerAuth) {
            if (!eid || !challenge || !signature) {
                throw new Error("Server did not provide required server auth for event message");
            }
            if (!this.issuedChallenges.has(challenge)) {
                throw new Error("Event message cannot use challenge not issued");
            }
            if (this.seenEIDs.has(eid)) {
                throw new Error("Event message with repeat event id is illegal");
            }
            this.seenEIDs.add(eid);
            let success = await crypto.subtle.verify(
                "HMAC", await this.options.serverAuthKey!.forHMAC(),
                new Uint8Array(signature).buffer,
                byteSignatureOfWSEventMsg(msg)
            );
            if (!success) {
                throw new Error("Event message has invalid signature");
            }
        }

        if (event.type === "update" && this.options.processUpdates
            && this.updateCallback !== null) {
            this.updateCallback(event.path);
        }
    }

    ensureOpen(): Promise<void> {
        if (this.openPromise !== null) {
            return this.openPromise;
        }

        let {resolve, reject, promise} = Promise.withResolvers<void>();
        this.openPromise = promise;

        this.ws = new WebSocket(this.url);
        this.ws.binaryType = "arraybuffer";

        this.ws.addEventListener("message", e => {
            let data = new Uint8Array(e.data);
            let msg = deserializeToMData(data) as unknown as WSServerMessage;
            if (msg.mid === null) {
                this.handleEventMessage(msg);
            } else {
                this.handleResponse(msg);
            }
        });

        this.ws.addEventListener("open", () => resolve());
        this.ws.addEventListener("error", () => reject("Websocket error"));
        this.ws.addEventListener("close", () => {
            this.voidWebSocket();
        });

        return promise;
    }

    async sendRequestDirect(request: GenericRequest): Promise<GenericResponse> {
        while (this.ws === null) await this.ensureOpen();
        let {promise, resolve, reject} = Promise.withResolvers<GenericResponse>();
        let mid = ("mid" in request.params) ? request.params.mid : randomString(16)+"!";
        let wsRequest: WSRequest = {request, mid};
        this.ws.send(serializeMData(wsRequest as unknown as MData));
        this.inProgress.set(mid, {wsRequest, resolve, reject});
        return promise;
    }

    async end(): Promise<void> {
        if (this.uid !== null) {
            this.ws?.close();
            this.voidWebSocket();
        }
    }
}
