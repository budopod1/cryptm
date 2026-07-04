import * as fs from "node:fs";
import node_path from "node:path";
import { stdin, stdout } from "node:process";
import * as readlinePromises from "node:readline/promises";

import { alterDataWithPath, commonPath, dataPathFromFSPath, deserializeToMData, fromBase64, getDataWithPath, isPathEncompassed, MData, mergeUint8Arrays, MPath, serializeMData, toBase64 } from "./utils";
import { FileItem, FSItem, loadFSItem, saveFSItem, shredRecursive } from "./fs";
import { decryptData, encryptData, KeyInfo, Keyset, randomString } from "./crypto";

export enum SourceStatus {
    UNINIT = "uninit",
    INIT = "init"
}

export interface DataBacking {
    updateCallback: ((path: MPath) => Promise<void>) | null;
    getStatus(): Promise<SourceStatus>;
    loadData(path: MPath): Promise<MData>;
    saveData(path: MPath, value: MData): Promise<void>;
    start?(): Promise<void>;
    end?(): Promise<void>;
}

export class MemoryDataBacking implements DataBacking {
    updateCallback: ((path: MPath) => Promise<void>) | null = null;

    data: MData | undefined;

    async getStatus(): Promise<SourceStatus> {
        return this.data === undefined ? SourceStatus.UNINIT : SourceStatus.INIT;
    }

    async loadData(path: MPath): Promise<MData> {
        if (this.data === undefined) {
            throw new Error("MemoryDataBacking has not been initialized");
        }
        return getDataWithPath(this.data, path);
    }

    async saveData(path: MPath, value: MData): Promise<void> {
        // @ts-ignore
        this.data = alterDataWithPath(this.data, path, value);
    }
}

export class FileSystemBacking implements DataBacking {
    updateCallback: ((path: MPath) => Promise<void>) | null = null;

    basePath: string;
    options: {
        ephemeral: boolean,
        ignoreInitial: boolean,
        watch: boolean,
        selfUpdatesTime: number,
    };

    _diskModified: boolean = false
    _watcher: fs.FSWatcher | null = null;
    _selfUpdated: MPath[] = [];

    constructor(basePath: string, options: {
        ephemeral?: boolean,
        ignoreInitial?: boolean,
        watch?: boolean,
        selfUpdatesTime?: number,
    }={}) {
        this.basePath = basePath;
        this.options = Object.assign({}, {
            ephemeral: false,
            ignoreInitial: false,
            watch: true,
            selfUpdatesTime: 50,
        }, options);
    }

    _existsOnDisk(): boolean {
        return fs.existsSync(this.basePath);
    }

    _addSelfUpdated(path: MPath) {
        this._selfUpdated.push(path);
        setTimeout(() => {
            this._selfUpdated.splice(this._selfUpdated.indexOf(path), 1);
        }, this.options.selfUpdatesTime);
    }

    _fsEvent(eventType: string, filename: string | null) {
        let dataPath: MPath = [];
        if (filename !== null) {
            let actionPath = filename;
            if (eventType === "rename") {
                actionPath = node_path.dirname(actionPath);
            }
            dataPath = dataPathFromFSPath(this.basePath, actionPath);
        }
        if (this._selfUpdated.some(ignored => isPathEncompassed(dataPath, ignored))) {
            return;
        }
        void this.updateCallback?.(dataPath);
    }

    _ensureWatching() {
        if (this.options.watch && this._existsOnDisk() && this._watcher === null) {
            this._watcher = fs.watch(
                this.basePath, {recursive: true},
                this._fsEvent.bind(this)
            );
        }
    }

    async start(): Promise<void> {
        this._ensureWatching();
    }

    async end(): Promise<void> {
        if (this._watcher !== null) {
            this._watcher.close();
        }
        if (this.options.ephemeral) {
            await shredRecursive(this.basePath);
        }
    }

    async getStatus(): Promise<SourceStatus> {
        if (this.options.ignoreInitial) {
            return this._diskModified ? SourceStatus.INIT : SourceStatus.UNINIT;
        } else {
            return this._existsOnDisk() ? SourceStatus.INIT : SourceStatus.UNINIT;
        }
    }

    _reducePath(dataPath: MPath, filePath: string): [MPath, MPath, string] {
        let dirDataPath: MPath = [];
        dataPath = [...dataPath];
        while (dataPath[0] === "contents" && dataPath.length >= 2) {
            dataPath.shift(); // remove the "contents"
            let name = dataPath.shift()!.toString();
            filePath = node_path.join(filePath, name);
            dirDataPath.push("contents", name);
        }
        return [dataPath, dirDataPath, filePath];
    }

    async loadData(path: MPath): Promise<MData> {
        let [subPath, _, filePath] = this._reducePath(path, this.basePath);
        let data = await loadFSItem(filePath) as unknown as MData;
        return getDataWithPath(data, subPath);
    }

    async saveData(path: MPath, value: MData): Promise<void> {
        this._diskModified = true;
        let [subPath, dirDataPath, filePath] = this._reducePath(path, this.basePath);
        this._addSelfUpdated(dirDataPath);
        let dirData: MData = value;
        if (subPath.length > 0) {
            let oldData = await this.loadData(dirDataPath);
            dirData = alterDataWithPath(oldData, subPath, value);
        }
        await saveFSItem(filePath, dirData as unknown as FSItem);
        this._ensureWatching();
    }
}

export class ResponseStatusError {
    response: GenericResponse;

    constructor(response: GenericResponse) {
        this.response = response;
    }
}

export abstract class ClientBacking implements DataBacking {
    updateCallback: ((path: MPath) => Promise<void>) | null = null;

    abstract options: {
        keysname: string | undefined,
        authKey: KeyInfo | undefined,
        tunnelingKey: KeyInfo | undefined,
        serverAuthKey: KeyInfo | undefined,
        repeatServerAuth: boolean,
        maxRetires: number,
        counterVerification: boolean,
    };

    status: SourceStatus | undefined;

    registrationPromise: Promise<void> | null = null;
    uid: string | null = null;
    counter: number = 0;

    abstract sendRequestDirect(request: GenericRequest): Promise<GenericResponse>;

    async start(): Promise<void> {
        if (this.options.authKey !== undefined) this.ensureRegistration();
    }

    checkResponseStatus(response: GenericResponse) {
        if (response.status < 200 || response.status >= 300) {
            throw new ResponseStatusError(response);
        }
    }

    ensureRegistration(): Promise<void> {
        if (this.registrationPromise === null) {
            this.registrationPromise = this._register();
        }
        return this.registrationPromise;
    }

    makeRegistrationRequest(): GenericRequest {
        let request: GenericRequest = {
            action: "/register",
            method: "POST",
            params: {},
            body: new Uint8Array()
        };
        if (this.options.keysname !== undefined) {
            request.params.keysname = this.options.keysname;
        }
        if (this.options.serverAuthKey !== undefined) {
            request.params.challenge = randomString(16);
        }
        if (this.options.repeatServerAuth) {
            request.params.repeatServerAuth = "true";
        }
        return request;
    }

    async _register(): Promise<void> {
        let request = this.makeRegistrationRequest();
        let response = await this.sendRequestDirect(request);
        this.checkResponseStatus(response);
        let registrationData = JSON.parse(response.body as string);

        if (this.options.serverAuthKey !== undefined) {
            if (registrationData.signature === undefined) {
                throw new Error("Server did not prove authenticity");
            }
            let signature = fromBase64(registrationData.signature);
            if (signature === null) {
                throw new Error("Malformed server signature");
            }
            let success = await crypto.subtle.verify(
                "HMAC", await this.options.serverAuthKey.forHMAC(),
                new Uint8Array(signature).buffer,
                byteSignatureOfRegistration(registrationData, request.params.challenge)
            );
            if (!success) {
                throw new Error("Invalid server signature");
            }
        }

        if (registrationData.keysname !== undefined
            && registrationData.keysname !== request.params.keysname) {
            // this check here is to stop a MitM attack where the attacker
            // modifies the keysname sent in the request to /register
            // (this initial request is not authenticated and signed)
            // the response from the server has serverAuth, so we can be
            // sure that `registrationData.keysname` actually matches
            // what the server recieved, thereby allowing the connection
            // to be aborted, thwarting the attack 
            throw new Error("Server keysname does not match requested keysname");
        }

        this.handleRegistrationData(registrationData);
    }

    handleRegistrationData(data: any) {
        this.uid = data.uid;
        this.counter = 0;
    }

    async wrapRequest(request: GenericRequest): Promise<GenericRequest> {
        if (this.options.tunnelingKey !== undefined) {
            let innerData = request as unknown as MData;
            request = {
                action: "/tunnel",
                method: "POST",
                params: {},
                body: await encryptData(innerData, this.options.tunnelingKey)
            };
        }
        if (this.options.authKey !== undefined) {
            request = {...request};
            request.params = {...request.params};
            if (this.uid === null) await this.ensureRegistration();
            if (this.options.counterVerification) {
                request.params.counter = this.counter.toString();
            }
            request.params.uid = this.uid!;
            request.params.mid = randomString(16);
            let sigBuffer = await crypto.subtle.sign(
                "HMAC", await this.options.authKey.forHMAC(),
                byteSignatureOfRequest(request)
            );
            request.params.signature = toBase64(new Uint8Array(sigBuffer));
        }
        return request;
    }

    async unwrapResponse(request: GenericRequest, response: GenericResponse): Promise<GenericResponse> {
        if (this.options.repeatServerAuth) {
            if (!(response.body instanceof Uint8Array)) {
                throw new Error("Expected binary response for repeatServerAuth");
            }
            let ogBody = response.body as Uint8Array;
            if (ogBody.length === 0) {
                throw new Error("Unexpected empty response with repeatServerAuth");
            }
            let infoByte = ogBody[0];
            let isBinBody = (infoByte & 1) === 1;
            let signatureByteLen = infoByte >> 1;
            if (ogBody.length < signatureByteLen + 1) {
                throw new Error("Response not long enough for server auth signature");
            }
            let signature = ogBody.slice(1, 1 + signatureByteLen);
            let bodyBytes = ogBody.slice(1 + signatureByteLen);
            let body = isBinBody ? bodyBytes : new TextDecoder().decode(bodyBytes);
            response = {status: response.status, body};
            let success = await crypto.subtle.verify(
                "HMAC", await this.options.serverAuthKey!.forHMAC(),
                signature, byteSignatureOfResponse(response, request.params.mid)
            );
            if (!success) {
                throw new Error("Server response has invalid signature");
            }
        }
        if (request.action === "/tunnel" && response.status === 200) {
            return await decryptData(
                response.body as Uint8Array, this.options.tunnelingKey!
            ) as unknown as GenericResponse;
        }
        return response;
    }

    voidRegistration() {
        this.registrationPromise = null;
        this.uid = null;
        this.counter = 0;
    }

    async sendRequestWrapped(request: GenericRequest): Promise<GenericResponse> {
        let retries = 0;
        while (true) {
            let wrappedRequest = await this.wrapRequest(request);
            let wrappedResponse = await this.sendRequestDirect(wrappedRequest);
            let response = await this.unwrapResponse(wrappedRequest, wrappedResponse);
            if (this.options.authKey !== undefined && response.status === 401) {
                // 401 Unauthorized
                // serveral things could have happened
                // therefore void the current registration
                this.voidRegistration();
                if (retries++ < this.options.maxRetires)
                    continue;
            }
            this.checkResponseStatus(response);
            this.counter++;
            return response;
        }
    }

    async getStatus(): Promise<SourceStatus> {
        if (this.status !== SourceStatus.INIT) {
            let response = await this.sendRequestWrapped({
                action: "/status", method: "GET", params: {},
                body: new Uint8Array(),
            });
            this.status = response.body as SourceStatus;
        }
        return this.status;
    }

    async loadData(path: MPath): Promise<MData> {
        let response = await this.sendRequestWrapped({
            action: "/get", method: "GET",
            params: {path: JSON.stringify(path)},
            body: new Uint8Array(),
        });
        return deserializeToMData(response.body as Uint8Array);
    }

    async saveData(path: MPath, value: MData): Promise<void> {
        await this.sendRequestWrapped({
            action: "/set", method: "POST",
            params: {path: JSON.stringify(path)},
            body: serializeMData(value),
        });
    }

    async sendNoop(): Promise<void> {
        await this.sendRequestWrapped({
            action: "/noop", method: "POST", params: {},
            body: new Uint8Array(),
        });
    }
}

export enum EventAction {
    CHILD_FIRST,
    CHILD_AFTER,
    HALT
}

export interface EventPolicy {
    [eventType: string]: EventAction
}

export interface StartMEvent {type: "start"};
export interface InitMEvent {type: "init"};
export interface UpdateMEvent {type: "update", path: MPath};
export interface PreEndMEvent {type: "preEnd"};
export interface EndMEvent {type: "end"};
export type MEvent = StartMEvent | InitMEvent | UpdateMEvent | PreEndMEvent | EndMEvent;

export async function sendEvent(from: DataSource, event: MEvent) {
    for (let user of from.subscribers) {
        await user.events.recieve(event);
    }
}

export class EventReciever {
    user: DataUser;
    proxy: DataProxy | null = null;
    policy: EventPolicy;

    constructor(user: DataUser | DataProxy, policy: EventPolicy={}) {
        if ("subscribers" in user) {
            this.proxy = user;
        }
        this.user = user;
        user.upstream.subscribers.push(user);
        this.policy = Object.assign({}, {
            start: EventAction.CHILD_AFTER,
            init: EventAction.CHILD_AFTER,
            update: EventAction.CHILD_AFTER,
            preEnd: EventAction.CHILD_AFTER,
            end: EventAction.CHILD_FIRST,
        }, policy);
    }

    async recieve(event: MEvent): Promise<void> {
        let action = this.policy[event.type];
        if (this.proxy !== null && action === EventAction.CHILD_FIRST) {
            await sendEvent(this.proxy, event);
        }
        // @ts-ignore
        if (await this.user[event.type]?.(event)) {
            return;
        }
        if (this.proxy !== null && action === EventAction.CHILD_AFTER) {
            await sendEvent(this.proxy, event);
        }
    }
}

export interface DataSource {
    subscribers: DataUser[];
    getStatus(): Promise<SourceStatus>;
    initialize(data: MData): Promise<void>;
    getData(path: MPath): Promise<MData>;
    setData(path: MPath, value: MData): Promise<void>;
}

export interface DataUser {
    upstream: DataSource;
    events: EventReciever;
    start?(): Promise<boolean>;
    init?(): Promise<boolean>;
    preEnd?(): Promise<boolean>;
    end?(): Promise<boolean>;
    update?(event: UpdateMEvent): Promise<boolean>;
}

export type DataProxy = DataSource & DataUser;

export abstract class WrapperProxy implements DataProxy {
    upstream: DataSource;
    events: EventReciever;
    subscribers: DataUser[] = [];

    constructor(upstream: DataSource) {
        this.upstream = upstream;
        this.events = new EventReciever(this);
    }

    getStatus(): Promise<SourceStatus> {
        return this.upstream.getStatus();
    }

    abstract _toUpstream(data: MData): Promise<MData>;

    abstract _fromUpstream(data: MData): Promise<MData>;

    _fromUpstreamPath(path: MPath): MPath | null {
        return [];
    }

    async initialize(data: MData): Promise<void> {
        await this.upstream.initialize(await this._toUpstream(data));
    }

    async getData(path: MPath): Promise<MData> {
        let fullData = await this._fromUpstream(await this.upstream.getData([]));
        return getDataWithPath(fullData, path);
    }

    async setData(path: MPath, value: MData): Promise<void> {
        if (path.length === 0) {
            await this.upstream.setData([], await this._toUpstream(value));
        } else {
            let fullData = await this._fromUpstream(await this.upstream.getData([]));
            let newData = alterDataWithPath(fullData, path, value);
            await this.upstream.setData([], await this._toUpstream(newData));
        }
    }

    async update(event: UpdateMEvent): Promise<boolean> {
        let newPath = this._fromUpstreamPath(event.path);
        if (newPath !== null) {
            await sendEvent(this, {type: "update", path: newPath});
        }
        return true;
    }
}

export class EncryptionProxy extends WrapperProxy implements DataProxy {
    keyinfo: KeyInfo;

    constructor(upstream: DataSource, keyinfo: KeyInfo) {
        super(upstream);
        this.keyinfo = keyinfo;
    }

    _toUpstream(data: MData): Promise<MData> {
        return decryptData(data as Uint8Array, this.keyinfo);
    }

    _fromUpstream(data: MData): Promise<MData> {
        return encryptData(data, this.keyinfo);
    }
}

export class DecryptionProxy extends WrapperProxy implements DataProxy {
    keyinfo: KeyInfo;

    constructor(upstream: DataSource, keyinfo: KeyInfo) {
        super(upstream);
        this.keyinfo = keyinfo;
    }

    _toUpstream(data: MData): Promise<MData> {
        return encryptData(data, this.keyinfo);
    }

    _fromUpstream(data: MData): Promise<MData> {
        return decryptData(data as Uint8Array, this.keyinfo);
    }
}

export class CacheProxy implements DataProxy {
    upstream: DataSource;
    events: EventReciever;
    subscribers: DataUser[] = [];

    data: MData = null;
    dirty: boolean = true;
    options: {
        useCacheForWrites: boolean,
        clearAtEnd: boolean
    };

    constructor(upstream: DataSource, options: {
        useCacheForWrites?: boolean,
        clearAtEnd?: boolean
    }={}) {
        this.upstream = upstream;
        this.events = new EventReciever(this);
        this.options = Object.assign({}, {
            useCacheForWrites: false,
            clearAtEnd: true
        }, options);
    }

    getStatus(): Promise<SourceStatus> {
        return this.upstream.getStatus();
    }

    async initialize(data: MData): Promise<void> {
        await this.upstream.initialize(data);
    }

    async _ensureCleanData(): Promise<void> {
        if (this.dirty) {
            this.data = await this.upstream.getData([]);
            this.dirty = false;
        }
    }

    async getData(path: MPath): Promise<MData> {
        await this._ensureCleanData();
        return getDataWithPath(this.data, path);
    }

    async setData(path: MPath, value: MData): Promise<void> {
        if (this.options.useCacheForWrites) {
            await this._ensureCleanData();
            let newData = alterDataWithPath(this.data, path, value);
            this.dirty = true;
            await this.upstream.setData([], newData);
        } else {
            this.dirty = true;
            await this.upstream.setData(path, value);
        }
    }

    async preEnd(): Promise<boolean> {
        if (this.options.clearAtEnd) {
            this.dirty = true;
        }
        return false;
    }
    
    async update(): Promise<boolean> {
        this.dirty = true;
        return false;
    }
}

export class DebouncerProxy implements DataProxy {
    upstream: DataSource;
    events: EventReciever;
    subscribers: DataUser[] = [];

    debounceTime: number;

    _timeout: ReturnType<typeof setTimeout> | null = null;
    _path: MPath | null = null;
    
    constructor(upstream: DataSource, debounceTime: number=200) {
        this.upstream = upstream;
        this.events = new EventReciever(this);
        this.debounceTime = debounceTime;
    }

    getStatus(): Promise<SourceStatus> {
        return this.upstream.getStatus();
    }

    initialize(data: MData): Promise<void> {
        return this.upstream.initialize(data);
    }

    getData(path: MPath): Promise<MData> {
        return this.upstream.getData(path);
    }

    setData(path: MPath, value: MData): Promise<void> {
        return this.upstream.setData(path, value);
    }

    async update(event: UpdateMEvent): Promise<boolean> {
        if (this._timeout !== null) {
            clearTimeout(this._timeout);
            this._timeout = null;
        }
        if (this._path === null) {
            this._path = event.path;
        } else {
            this._path = commonPath(this._path, event.path);
        }
        this._timeout = setTimeout(() => {
            this._timeout = null;
            void sendEvent(this, {type: "update", path: this._path!});
            this._path = null;
        }, this.debounceTime);
        return true;
    }
}

export class ToSingleFileProxy extends WrapperProxy implements DataProxy {
    constructor(upstream: DataSource) {
        super(upstream);
    }

    async _toUpstream(data: MData): Promise<MData> {
        let bytes = (data as unknown as FileItem).bytes;
        return deserializeToMData(bytes);
    }

    async _fromUpstream(data: MData): Promise<MData> {
        let bytes = serializeMData(data);
        return {type: "file", executable: false, bytes};
    }

    _fromUpstreamPath(path: MPath): MPath | null {
        return ["bytes", ...path];
    }
}

export class BackingSynchronizer implements DataUser {
    upstream: DataSource;
    events: EventReciever;

    backing: DataBacking;
    options: {
        initializationSource: boolean,
        saveOnInit: boolean,
        saveOnUpdate: boolean,
        saveAtEnd: boolean,
        updateFromBacking: boolean,
    };

    constructor(upstream: DataSource, backing: DataBacking, options: {
        initializationSource?: boolean,
        saveOnInit?: boolean,
        saveOnUpdate?: boolean,
        saveAtEnd?: boolean,
        updateFromBacking?: boolean,
    }={}) {
        this.upstream = upstream;
        this.events = new EventReciever(this);
        this.backing = backing;
        this.options = Object.assign({}, {
            initializationSource: false,
            saveOnInit: true,
            saveOnUpdate: true,
            saveAtEnd: true,
            updateFromBacking: false,
        }, options);
        if (this.options.updateFromBacking) {
            this.backing.updateCallback = this._backingUpdate.bind(this);
        }
    }

    async _backingUpdate(path: MPath): Promise<void> {
        await this.upstream.setData(path, await this.backing.loadData(path));
    }

    async start(): Promise<boolean> {
        await this.backing.start?.();
        if (this.options.initializationSource
            && await this.upstream.getStatus() === SourceStatus.UNINIT
            && await this.backing.getStatus() === SourceStatus.INIT) {
            let data = await this.backing.loadData([]);
            await this.upstream.initialize(data);
        }
        return true;
    }

    async init(): Promise<boolean> {
        if (this.options.saveOnInit) {
            await this.backing.saveData([], await this.upstream.getData([]));
        }
        return true;
    }

    async preEnd(): Promise<boolean> {
        this.backing.updateCallback = null;
        if (this.options.saveAtEnd) {
            await this.backing.saveData([], await this.upstream.getData([]));
        }
        return true;
    }

    async end(): Promise<boolean> {
        await this.backing.end?.();
        return true;
    }

    async update(event: UpdateMEvent): Promise<boolean> {
        if (this.options.saveOnUpdate) {
            let updatePath = event.path;
            if (await this.backing.getStatus() === SourceStatus.UNINIT) updatePath = [];
            let updateData = await this.upstream.getData(updatePath);
            await this.backing.saveData(updatePath, updateData);
        }
        return true;
    }
}

export interface GenericRequest {
    action: string,
    method: string,
    params: {[paramName: string]: string},
    body: Uint8Array<ArrayBuffer>
}

export interface GenericResponse {
    status: number,
    body: Uint8Array<ArrayBuffer> | string
}

// converts a GenericRequest to a unique Uint8Array
// not for serialization, but instead as the data for HMAC
export function byteSignatureOfRequest(request: GenericRequest): Uint8Array<ArrayBuffer> {
    let params = Object.keys(request.params)
        .filter(key => key !== "signature")
        .toSorted()
        .map(key => [key, request.params[key]]);
    return serializeMData({
        action: request.action, method: request.method, params, body: request.body
    });
}

export function byteSignatureOfRegistration(data: any, challenge: string): Uint8Array<ArrayBuffer> {
    data = {...data};
    delete data.signature;
    return serializeMData({data, challenge});
}

export function byteSignatureOfResponse(response: GenericResponse, mid: string): Uint8Array<ArrayBuffer> {
    return serializeMData({...response, mid});
}

export abstract class UserRecord {
    uid: string;

    keysname: string;

    wantsServerAuth: boolean;

    mids: Set<string> = new Set();

    counter: number = 0;

    constructor(uid: string, request: GenericRequest) {
        this.uid = uid;
        this.keysname = request.params.keysname || "default";
        this.wantsServerAuth = request.params.repeatServerAuth === "true";
    }

    registrationData(): object {
        return {keysname: this.keysname};
    }

    onRequest(request: GenericRequest) {
        this.counter++;
    }

    recordEvent(event: MEvent) {}

    close() {}
}

export abstract class ServerSynchronizer<TUser extends UserRecord> implements DataUser {
    upstream: DataSource;
    events: EventReciever;

    abstract options: {
        authKeys: Keyset,
        tunnelingKeys: Keyset,
        serverAuthKeys: Keyset,
        logMessages: boolean,
    };

    users: Map<string, TUser> = new Map();

    constructor(upstream: DataSource) {
        this.upstream = upstream;
        this.events = new EventReciever(this);
    }

    abstract makeUser(uid: string, request: GenericRequest): TUser;

    removeUser(user: TUser) {
        if (this.users.delete(user.uid)) {
            user.close();
        }
    }

    async handleUnauthorizedRequest(request: GenericRequest): Promise<GenericResponse | null> {
        if (request.action === "/register") {
            let uid = randomString(16);
            let user = this.makeUser(uid, request);
            let responseData: any = {uid};
            Object.assign(responseData, user.registrationData());

            if ("challenge" in request.params) {
                let serverAuthKey = this.options.serverAuthKeys.get(user.keysname);
                if (serverAuthKey === undefined) {
                    return {status: 400, body: "Specified keyname does not allow server auth"};
                }
                let challenge = request.params.challenge;
                let sigBuffer = await crypto.subtle.sign(
                    "HMAC", await serverAuthKey.forHMAC(),
                    byteSignatureOfRegistration(responseData, challenge)
                );
                responseData.signature = toBase64(new Uint8Array(sigBuffer));
            }

            this.users.set(uid, user);

            return {status: 200, body: JSON.stringify(responseData)};
        } else {
            return null;
        }
    }

    async handleRequestPastAuth(request: GenericRequest, user: TUser | undefined): Promise<GenericResponse> {
        if (request.action === "/status") {
            return {status: 200, body: await this.upstream.getStatus()};
        } else if (request.action === "/get") {
            if (!("path" in request.params)) {
                return {status: 400, body: "Expected path query parameter"};
            }
            let path: MPath;
            try {
                path = JSON.parse(request.params.path);
            } catch {
                return {status: 400, body: "Invalid path JSON"};
            }
            let data = await this.upstream.getData(path);
            return {status: 200, body: serializeMData(data)};
        } else if (request.action === "/set") {
            if (!("path" in request.params)) {
                return {status: 400, body: "Expected path query parameter"};
            }
            let path: MPath;
            try {
                path = JSON.parse(request.params.path);
            } catch {
                return {status: 400, body: "Invalid path JSON"};
            }
            if (request.body === null) {
                return {status: 400, body: "Required body not found"};
            }
            let value = deserializeToMData(request.body);
            await this.upstream.setData(path, value);
            return {status: 200, body: "Success"};
        } else if (request.action === "/noop") {
            return {status: 200, body: "Success"};
        } else if (user !== undefined && request.action === "/deregister") {
            this.removeUser(user);
            return {status: 200, body: "Success"};
        } else if (user !== undefined && request.action === "/tunnel") {
            let tunnelingKey = this.options.tunnelingKeys.get(user.keysname);
            if (tunnelingKey === undefined) {
                return {status: 400, body: "Specified keyname does not allow tunneling"};
            }
            let innerRequest = await decryptData(
                request.body, tunnelingKey
            ) as unknown as GenericRequest;
            let innerResponse = await this.handleRequestPastAuth(innerRequest, user);
            let responseData = await encryptData(
                innerResponse as unknown as MData, tunnelingKey
            );
            return {status: 200, body: responseData};
        } else {
            return {status: 404, body: "Invalid path"};
        }
    }
    
    async handleRequest(request: GenericRequest): Promise<GenericResponse> {
        if (this.options.logMessages) {
            console.log(request.method + " " + request.action
                + "?" + new URLSearchParams(request.params).toString());
        }

        let user: TUser | undefined;
        if (this.options.authKeys.any()) {
            let response = await this.handleUnauthorizedRequest(request);
            if (response !== null) return response;

            if (!("uid" in request.params)) {
                return {status: 401, body: "User id required"};
            }
            let uid = request.params.uid;
            user = this.users.get(uid);
            if (user === undefined) {
                return {status: 401, body: "Requested user id not found"};
            }

            if (!("mid" in request.params)) {
                return {status: 400, body: "Message id required"};
            }
            let mid = request.params.mid;
            if (user.mids.has(mid)) {
                return {status: 401, body: "Repeat message id is not allowed"};
            }
            user.mids.add(mid);

            if (!("signature" in request.params)) {
                return {status: 401, body: "Message signature is required"};
            }
            let signatureStr = request.params.signature;
            let signature = fromBase64(signatureStr);
            if (signature === null) {
                return {status: 400, body: "Malformed signature"};
            }

            let authKey = this.options.authKeys.get(user.keysname);
            if (authKey === undefined) {
                return {status: 400, body: "Specified keyname does not allow authentication"};
            }
            let success = await crypto.subtle.verify(
                "HMAC", await authKey.forHMAC(),
                new Uint8Array(signature).buffer,
                byteSignatureOfRequest(request)
            );
            if (!success) {
                return {status: 401, body: "Invalid signature"};
            }

            if ("counter" in request.params) {
                let counter = parseInt(request.params.counter);
                if (Number.isNaN(counter)) {
                    return {status: 400, body: "Counter must be an integer"};
                }
                if (user.counter < counter) {
                    return {status: 400, body: "Counter indicates dropped messages"};
                }
            }

            user.onRequest(request);
        }

        let response = await this.handleRequestPastAuth(request, user);
        if (user?.wantsServerAuth) {
            let serverAuthKey = this.options.serverAuthKeys.get(user.keysname);
            if (serverAuthKey === undefined) {
                throw new Error("Specified keyname does not allow server auth");
            }

            let signature = await crypto.subtle.sign(
                "HMAC", await serverAuthKey.forHMAC(),
                byteSignatureOfResponse(response, request.params.mid)
            );
            let isBinBody = response.body instanceof Uint8Array;
            let bodyBytes: Uint8Array;
            if (isBinBody) {
                bodyBytes = response.body as Uint8Array;
            } else {
                bodyBytes = new TextEncoder().encode(response.body as string);
            }
            response.body = mergeUint8Arrays([
                [(isBinBody ? 1 : 0) + (signature.byteLength << 1)],
                new Uint8Array(signature),
                bodyBytes
            ]);
        }
        return response;
    }
}

export class DefaultInitializer implements DataUser {
    upstream: DataSource;
    events: EventReciever;

    value: MData;

    constructor(upstream: DataSource, value: MData) {
        this.upstream = upstream;
        this.events = new EventReciever(this);
        this.value = value;
    }

    async start(): Promise<boolean> {
        if (await this.upstream.getStatus() == SourceStatus.UNINIT) {
            await this.upstream.initialize(this.value);
        }
        return false;
    }
}

export class DataRoot implements DataSource {
    subscribers: DataUser[] = [];

    backing: DataBacking;

    _startFinished: boolean = false;

    constructor(backing: DataBacking) {
        this.backing = backing;
        backing.updateCallback = this.triggerUpdate.bind(this);
    }
    
    triggerUpdate(path: MPath): Promise<void> {
        return sendEvent(this, {type: "update", path});
    }

    async start(): Promise<boolean> {
        await this.backing.start?.();
        await sendEvent(this, {type: "start"});
        if (await this.getStatus() === SourceStatus.INIT) {
            await sendEvent(this, {type: "init"});
        }
        this._startFinished = true;
        return false;
    }

    async end(): Promise<boolean> {
        if (await this.getStatus() === SourceStatus.INIT) {
            await sendEvent(this, {type: "preEnd"});
        }
        await sendEvent(this, {type: "end"});
        await this.backing.end?.();
        return false;
    }

    getStatus(): Promise<SourceStatus> {
        return this.backing.getStatus();
    }

    async initialize(data: MData): Promise<void> {
        if (await this.backing.getStatus() !== SourceStatus.UNINIT) {
            throw new Error("Cannot initialize DataRoot with initialized DataBacking");
        }
        await this.backing.saveData([], data);
        if (this._startFinished) {
            await sendEvent(this, {type: "init"});
        }
    }

    getData(path: MPath): Promise<MData> {
        return this.backing.loadData(path);
    }

    async setData(path: MPath, value: MData): Promise<void> {
        await this.backing.saveData(path, value);
        await this.triggerUpdate(path);
    }
}

export async function runCLI(root: DataRoot): Promise<void> {
    let rl = readlinePromises.createInterface({input: stdin, output: stdout});

    await root.start();
    
    await rl.question("press enter to exit...\n");

    await root.end();

    rl.close();

    process.exit();
}
