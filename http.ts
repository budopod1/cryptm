import http from "http";
import { ClientBacking, DataBacking, DataSource, DataUser, GenericRequest, GenericResponse, MEvent, ServerSynchronizer, UpdateMEvent, UserRecord } from "./cryptm";
import { KeyInfo, Keyset } from "./crypto";
import { mergeUint8Arrays } from "./utils";

export class HTTPUserRecord extends UserRecord {
    refreshTime: number;
    deregisterFn: (user: HTTPUserRecord) => void;
    deregisterTimeout: ReturnType<typeof setTimeout> | undefined;

    events: MEvent[] = [];

    constructor(
        uid: string, request: GenericRequest, refreshTime: number,
        deregisterFn: (user: HTTPUserRecord) => void
    ) {
        super(uid, request);
        this.refreshTime = refreshTime;
        this.deregisterFn = deregisterFn;
        this.refreshTimeout();
    }

    refreshTimeout() {
        if (this.refreshTime < 0) return;
        clearTimeout(this.deregisterTimeout);
        this.deregisterTimeout = setTimeout(() => this.deregisterFn(this), this.refreshTime);
    }

    registrationData(): object {
        return {refreshTime: this.refreshTime};
    }

    onRequest(request: GenericRequest) {
        super.onRequest(request);
        this.refreshTimeout();
    }

    recordEvent(event: MEvent) {
        this.events.push(event);
    }

    takeUpdates(): any {
        let result = this.events;
        this.events = [];
        return result;
    }

    close() {
        clearTimeout(this.deregisterTimeout);
    }
}

export class HTTPServerSynchronizer extends ServerSynchronizer<HTTPUserRecord> implements DataUser {
    server: http.Server;
    options: {
        authKeys: Keyset,
        tunnelingKeys: Keyset,
        serverAuthKeys: Keyset,
        logMessages: boolean,
        refreshTime: number,
        port: number,
    };

    users: Map<string, HTTPUserRecord> = new Map();

    constructor(upstream: DataSource, options: {
        authKeys?: Keyset,
        tunnelingKeys?: Keyset,
        serverAuthKeys?: Keyset,
        logMessages?: boolean,
        refreshTime?: number,
        port?: number,
    }={}) {
        super(upstream);
        this.server = http.createServer(this._serveFn.bind(this));
        this.options = Object.assign({}, {
            authKeys: Keyset.EMPTY,
            tunnelingKeys: Keyset.EMPTY,
            serverAuthKeys: Keyset.EMPTY,
            logMessages: true,
            refreshTime: 1000 * 60,
            port: 1912,
        }, options);
    }

    makeUser(uid: string, request: GenericRequest): HTTPUserRecord {
        return new HTTPUserRecord(
            uid, request, this.options.refreshTime,
            this.removeUser.bind(this)
        );
    }

    async handleRequestPastAuth(request: GenericRequest, user: HTTPUserRecord | undefined): Promise<GenericResponse> {
        if (user !== undefined && request.action === "/updates") {
            return {
                status: 200,
                body: JSON.stringify(user.takeUpdates())
            };
        }
        return super.handleRequestPastAuth(request, user);
    }

    async _serveFn(req: http.IncomingMessage, res: http.ServerResponse) {
        let url = new URL(`http://localhost${req.url!}`);
        let request = {
            action: url.pathname,
            method: req.method!,
            params: Object.fromEntries(url.searchParams),
            body: await this._getRequestBody(req)
        };
        let response = await this.handleRequest(request);
        this._produceResponse(res, response.status, response.body);
    }

    _produceResponse(res: http.ServerResponse, code: number, msg: string | Uint8Array) {
        res.writeHead(code, {
            "content-type": msg instanceof Uint8Array ? "application/octet-stream" : "text/plain"
        });
        res.end(msg);
    }

    _getRequestBody(req: http.IncomingMessage): Promise<Uint8Array<ArrayBuffer>> {
        return new Promise((resolve, reject) => {
            let parts: ArrayLike<number>[] = [];
            req.on("data", data => {
                parts.push(data);
            });
            req.on("end", () => {
                resolve(mergeUint8Arrays(parts));
            });
            req.on("error", error => {
                reject(error);
            });
        });
    }

    async start(): Promise<boolean> {
        this.server.listen(this.options.port);
        if (this.options.logMessages) {
            console.log(`Server listening on port ${this.options.port}...`);
        }
        return true;
    }

    async update(event: UpdateMEvent): Promise<boolean> {
        for (let user of this.users.values()) {
            user.recordEvent(event);
        }
        return true;
    }

    async end(): Promise<boolean> {
        this.server.close();
        return true;
    }
}

export class HTTPClientBacking extends ClientBacking implements DataBacking {
    baseURL: string;

    options: {
        keysname: string | undefined,
        authKey: KeyInfo | undefined,
        tunnelingKey: KeyInfo | undefined,
        serverAuthKey: KeyInfo | undefined,
        repeatServerAuth: boolean,
        maxRetires: number,
        counterVerification: boolean,
        refreshFraction: number,
        updateIntervalTime: number | undefined,
    };

    refreshTime: number | undefined;
    refreshTimeout: ReturnType<typeof setTimeout> | undefined;

    constructor(baseURL: string, options: {
        keysname?: string | undefined,
        authKey?: KeyInfo | undefined,
        tunnelingKey?: KeyInfo | undefined,
        serverAuthKey?: KeyInfo | undefined,
        repeatServerAuth?: boolean,
        maxRetires?: number,
        counterVerification?: boolean,
        refreshFraction?: number,
        updateIntervalTime?: number | undefined,
    }={}) {
        super();
        this.baseURL = baseURL;
        this.options = Object.assign({}, {
            keysname: undefined,
            authKey: undefined,
            tunnelingKey: undefined,
            serverAuthKey: undefined,
            repeatServerAuth: false,
            maxRetires: 1,
            counterVerification: false,
            refreshFraction: 0.75,
            updateIntervalTime: undefined
        }, options);
    }

    resetRefreshTimeout() {
        clearTimeout(this.refreshTimeout);
        if (this.uid === null) return;
        if (this.refreshTime === undefined || this.refreshTime < 0) return;
        let time = this.refreshTime * this.options.refreshFraction;
        this.refreshTimeout = setTimeout(this.sendNoop.bind(this), time);
    }

    handleRegistrationData(data: any) {
        super.handleRegistrationData(data);
        this.refreshTime = data.refreshTime;
        this.resetRefreshTimeout();
    }

    async sendRequestDirect(request: GenericRequest): Promise<GenericResponse> {
        this.resetRefreshTimeout();
        let fullURL = (this.baseURL + request.action + "?"
            + new URLSearchParams(request.params).toString());
        let response = await fetch(fullURL, {
            method: request.method, body: request.body.length > 0 ? request.body : null
        });
        let isText = response.headers.get("Content-Type")?.startsWith("text/");
        let genericResponse = {
            status: response.status,
            body: isText ? await response.text() : await response.bytes()
        };
        return genericResponse;
    }

    async _updateFetcher(): Promise<void> {
        let response = await this.sendRequestWrapped({
            action: "/updates",
            method: "POST",
            params: {},
            body: new Uint8Array(),
        });
        let events: MEvent[] = JSON.parse(response.body as string);
        for (let event of events) {
            if (event.type === "update" && this.updateCallback !== null) {
                await this.updateCallback(event.path);
            }
        }
    }

    async start(): Promise<void> {
        await super.start();
        if (this.options.updateIntervalTime !== undefined) {
            setInterval(this._updateFetcher.bind(this),
                this.options.updateIntervalTime);
        }
    }

    async end(): Promise<void> {
        if (this.uid !== null) {
            await this.sendRequestWrapped({
                action: "/deregister",
                method: "POST",
                params: {},
                body: new Uint8Array()
            });
        }
    }
}
