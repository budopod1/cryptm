let crypto: Crypto;
if ("crypto" in globalThis) {
    crypto = globalThis.crypto;
} else {
    // @ts-ignore
    crypto = (await import("node:crypto")).webcrypto;
}

import http from "http";
import * as fs from "node:fs";
import node_path from "node:path";
import { WebSocketServer } from "ws";
import { stdin, stdout } from "node:process";
import * as readlinePromises from "node:readline/promises";
import * as fs_promises from "node:fs/promises";
import * as child_process from "node:child_process";

interface SaltKey {
    key: CryptoKey,
    salt: Uint8Array
}

interface DirItem {
    type: "dir",
    contents: {[key: string]: FSItem}
}

interface FileItem {
    type: "file",
    executable: boolean,
    bytes: Uint8Array
}

type FSItem = DirItem | FileItem;

async function loadFSItem(path: string): Promise<FSItem> {
    let stat = await fs_promises.stat(path);
    if (stat.isDirectory()) {
        let contents: {[key: string]: FSItem} = {};
        await Promise.all((await fs_promises.readdir(path)).map(async filename => {
            contents[filename] = await loadFSItem(node_path.join(path, filename));
        }));
        let dirItem: DirItem = {
            type: "dir",
            contents
        };
        return dirItem;
    } else if (stat.isFile()) {
        let fileItem: FileItem = {
            type: "file",
            executable: (stat.mode & fs_promises.constants.S_IXUSR) !== 0,
            bytes: new Uint8Array(await fs_promises.readFile(path))
        };
        return fileItem;
    } else {
        throw new Error(`Cannot load FS item ${path}`);
    }
}

async function saveFSItem(path: string, item: FSItem): Promise<void> {
    let stat;
    try {
        stat = await fs_promises.stat(path);
    } catch {/* the file cannot be found */}
    if (item.type === "dir") {
        if (stat === undefined) {
            await fs_promises.mkdir(path);
        } else if (!stat.isDirectory()) {
            await fs_promises.rm(path);
            await fs_promises.mkdir(path);
        }
        let childNames = Object.keys(item.contents);
        await Promise.all((await fs_promises.readdir(path)).map(async name => {
            if (!childNames.includes(name)) {
                await fs_promises.rm(node_path.join(path, name), {recursive: true});
            }
        }));
        await Promise.all(Object.entries(item.contents).map(([name, item]) => 
            saveFSItem(node_path.join(path, name), item)
        ));
    } else if (item.type === "file") {
        if (stat !== undefined && !stat.isFile()) {
            await fs_promises.rm(path, {recursive: true});
        }
        await fs_promises.writeFile(path, item.bytes);
        let mode = stat ? stat.mode : 0o100664;
        if (item.executable) {
            mode |= fs_promises.constants.S_IXUSR;
        } else {
            mode &= ~fs_promises.constants.S_IXUSR;
        }
        await fs_promises.chmod(path, mode);
    }
}

async function shredFile(file: string): Promise<void> {
    let proc = child_process.spawn("shred", ["-u", file]);
    return new Promise((resolve, reject) => {
        proc.on("close", (code) => {
            if (code === 0) {
                resolve();
            } else {
                reject("shred did not finish successfully");
            }
        });
    });
}

async function shredRecursive(path: string): Promise<void> {
    let stat;
    try {
        stat = await fs_promises.stat(path);
    } catch {
        // does not exist
        return;
    }
    if (stat.isDirectory()) {
        await Promise.all(
            (await fs_promises.readdir(path)).map(
                filename => shredRecursive(node_path.join(path, filename))
            )
        );
        await fs_promises.rmdir(path);
    } else if (stat.isFile()) {
        await shredFile(path);
    } else {
        throw new Error(`Cannot shred FS item ${path}`);
    }
}

class KeyInfo {
    rawdata: Uint8Array<ArrayBuffer>;
    baseKey: CryptoKey | null = null;

    constructor(keytext: string) {
        this.rawdata = new TextEncoder().encode(keytext);
    }

    async getBaseKey(): Promise<CryptoKey> {
        if (this.baseKey === null) {
            this.baseKey = await crypto.subtle.importKey(
                "raw", this.rawdata, {name: "PBKDF2"},
                false, ["deriveBits", "deriveKey"]
            );
        }
        return this.baseKey;
    }

    async forEncryption(salt: Uint8Array<ArrayBuffer> | null=null): Promise<SaltKey> {
        // https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/deriveKey#pbkdf2_derive_aes_key_from_password
        if (salt === null) {
            salt = crypto.getRandomValues(new Uint8Array(16));
        }
        let derivedKey = await crypto.subtle.deriveKey(
            {name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256"},
            await this.getBaseKey(), {name: "AES-GCM", length: 256},
            false, ["encrypt", "decrypt"]
        );
        return {key: derivedKey, salt};
    }

    async forHMAC(): Promise<CryptoKey> {
        let salt = new TextEncoder().encode("constantsalt");
        return crypto.subtle.deriveKey(
            {name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256"},
            await this.getBaseKey(), {name: "HMAC", hash: "SHA-256"},
            false, ["sign", "verify"]
        );
    }
}

class Keyring {
    keytexts: Map<string, KeyInfo> = new Map();

    constructor(keys: {[keyName: string]: string}) {
        for (let [name, keytext] of Object.entries(keys)) {
            this.keytexts.set(name, new KeyInfo(keytext));
        }
    }

    get(name: string): KeyInfo | undefined {
        return this.keytexts.get(name);
    }
}

async function encryptBytes(cleartext: Uint8Array, keyinfo: KeyInfo): Promise<Uint8Array<ArrayBuffer>> {
    let saltkey = await keyinfo.forEncryption();
    let iv = crypto.getRandomValues(new Uint8Array(16));
    let cyphertext = await crypto.subtle.encrypt(
        {name: "AES-GCM", iv}, saltkey.key, Buffer.from(cleartext)
    );
    let fulldata = Buffer.concat([saltkey.salt, iv, Buffer.from(cyphertext)]);
    return new Uint8Array(fulldata);
}

async function decryptBytes(fulldata: Uint8Array<ArrayBuffer>, keyinfo: KeyInfo): Promise<Uint8Array<ArrayBuffer>> {
    if (fulldata.length < 32) {
        throw new Error("Data not long enough")
    }
    let salt = fulldata.subarray(0, 16);
    let iv = fulldata.subarray(16, 32);
    let cyphertext = fulldata.subarray(32);
    let saltkey = await keyinfo.forEncryption(salt);
    return new Uint8Array(await crypto.subtle.decrypt(
        {name: "AES-GCM", iv}, saltkey.key, cyphertext
    ));
}

// function toHex(arr: Uint8Array): string {
//     return Array.from(arr, b => b.toString(16).padStart(2, "0")).join("");
// }

// function fromHex(str: string): number[] | null {
//     if (str.length % 2 === 1) {
//         return null;
//     }
//     let arr = [];
//     for (let i = 0; i < str.length; i += 2) {
//         let hexByte = str.slice(i, i + 2);
//         try {
//             arr.push(parseInt(hexByte, 16));
//         } catch {
//             return null;
//         }
//     }
//     return arr;
// }

function toBase64(arr: Uint8Array): string {
    return btoa(Array.from(arr, b => String.fromCodePoint(b)).join(""))
        .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function fromBase64(str: string): Uint8Array | null {
    try {
        while (str.length % 4 !== 0) str += "=";
        str = str.replaceAll("-", "+").replaceAll("_", "/")
        return Uint8Array.from(atob(str), b => b.codePointAt(0)!);
    } catch {
        return null;
    }
}

function randomString(bytes: number): string {
    let arr = new Uint8Array(bytes);
    crypto.getRandomValues(arr);
    return toBase64(arr);
}

type MData = {[key: string]: MData} | MData[] | string | number | boolean | null | Uint8Array; 
type MPath = (string | number)[];

function isPathEncompassed(a: MPath, b: MPath) {
    return a.length >= b.length && b.every((val, i) => val === a[i]);
}

function commonPath(a: MPath, b: MPath): MPath {
    let common: MPath = [];
    for (let i = 0; i < Math.min(a.length, b.length); i++) {
        if (a[i] === b[i]) {
            common.push(a[i]);
        } else {
            break;
        }
    }
    return common;
}

function dataPathFromFSPath(base: string, path: string): MPath {
    let relPath = node_path.relative(node_path.dirname(base), path);
    if (relPath.startsWith("..") || relPath === "") return [];
    return relPath
        .split(node_path.sep)
        .filter(part => part !== ".")
        .flatMap(part => ["contents", part]);
}

function mergeUint8Arrays(arrays: ArrayLike<number>[]): Uint8Array<ArrayBuffer> {
    let totalLen = arrays.map(array => array.length).reduce((a, b) => a + b, 0);
    let result = new Uint8Array(totalLen);
    let offset = 0;
    for (let array of arrays) {
        result.set(array, offset);
        offset += array.length;
    }
    return result;
}

function numberTo4Bytes(num: number): Uint8Array<ArrayBuffer> {
    let result = new Uint8Array(4);
    new DataView(result.buffer, 0, 4).setUint32(0, num);
    return result;
}

function numberFrom4Bytes(bytes: Uint8Array): number {
    return new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0);
}

function serializeMData(data: MData): Uint8Array<ArrayBuffer> {
    let buffers: Uint8Array[] = [];
    let str = JSON.stringify(data, (key, value) => {
        if (value instanceof Uint8Array) {
            buffers.push(value);
            return {_buffer: buffers.length - 1};
        }
        return value;
    });
    let strBytes = new TextEncoder().encode(str);
    let arrays: Uint8Array[] = [numberTo4Bytes(strBytes.length), strBytes];
    for (let buffer of buffers) {
        arrays.push(numberTo4Bytes(buffer.length));
        arrays.push(buffer);
    }
    return mergeUint8Arrays(arrays);
}

function deserializeToMData(serialized: Uint8Array): MData {
    let rest = serialized;
    let buffers: Uint8Array[] = [];
    while (rest.length > 0) {
        let bufferLen = numberFrom4Bytes(rest);
        let buffer = rest.subarray(4, 4 + bufferLen);
        buffers.push(buffer)
        rest = rest.subarray(4 + bufferLen);
    }
    let str = new TextDecoder().decode(buffers.shift());
    return JSON.parse(str, (key, value) => {
        if (typeof value == "object" && value != null) {
            if (value._buffer !== undefined) {
                return buffers[value._buffer];
            }
        }
        return value;
    });
}

enum SourceStatus {
    UNINIT = "uninit",
    INIT = "init"
}

interface DataBacking {
    updateCallback: ((path: MPath) => Promise<void>) | null;
    getStatus(): Promise<SourceStatus>;
    loadData(path: MPath): Promise<MData>;
    saveData(path: MPath, value: MData): Promise<void>;
    start?(): Promise<void>;
    end?(): Promise<void>;
}

class MemoryDataBacking implements DataBacking {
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

class FileSystemBacking implements DataBacking {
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

class ResponseStatusError {
    response: GenericResponse;

    constructor(response: GenericResponse) {
        this.response = response;
    }
}

abstract class ClientBacking implements DataBacking {
    updateCallback: ((path: MPath) => Promise<void>) | null = null;

    abstract options: {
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
        if (response.status < 200 && response.status >= 300) {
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

class HTTPClientBacking extends ClientBacking implements DataBacking {
    baseURL: string;

    options: {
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

interface WSRequest {
    request: GenericRequest,
    mid: string
}

interface InProgressWSRequest {
    wsRequest: WSRequest,
    resolve: (response: GenericResponse) => void,
    reject: (reason?: string) => void,
}

interface WSResponse {
    response: GenericResponse,
    mid: string
}

interface WSEventMessage {
    event: MEvent | null,
    encryptedEvent: Uint8Array | null,
    mid: null,
    eid?: string,
    challenge?: string,
    signature?: Uint8Array,
}

type WSServerMessage = WSResponse | WSEventMessage;

class WSClientBacking extends ClientBacking implements DataBacking {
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

enum EventAction {
    CHILD_FIRST,
    CHILD_AFTER,
    HALT
}

interface EventPolicy {
    [eventType: string]: EventAction
}

interface StartMEvent {type: "start"};
interface InitMEvent {type: "init"};
interface UpdateMEvent {type: "update", path: MPath};
interface PreEndMEvent {type: "preEnd"};
interface EndMEvent {type: "end"};
type MEvent = StartMEvent | InitMEvent | UpdateMEvent | PreEndMEvent | EndMEvent;

async function sendEvent(from: DataSource, event: MEvent) {
    for (let user of from.subscribers) {
        await user.events.recieve(event);
    }
}

class EventReciever {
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

interface DataSource {
    subscribers: DataUser[];
    getStatus(): Promise<SourceStatus>;
    initialize(data: MData): Promise<void>;
    getData(path: MPath): Promise<MData>;
    setData(path: MPath, value: MData): Promise<void>;
}

interface DataUser {
    upstream: DataSource;
    events: EventReciever;
    start?(): Promise<boolean>;
    init?(): Promise<boolean>;
    preEnd?(): Promise<boolean>;
    end?(): Promise<boolean>;
    update?(event: UpdateMEvent): Promise<boolean>;
}

type DataProxy = DataSource & DataUser;

function getDataWithPath(data: MData, path: MPath): MData {
    for (let component of path) {
        // @ts-ignore
        data = data[component];
    }
    return data;
}

function alterDataWithPath(data: MData, path: MPath, value: MData): MData {
    if (path.length === 0) return value;
    let base = getDataWithPath(data, path.slice(0, -1));
    // @ts-ignore
    base[path.at(-1)] = value;
    return data;
}

function encryptData(data: MData, keyinfo: KeyInfo): Promise<Uint8Array<ArrayBuffer>> {
    let serialized = serializeMData(data);
    return encryptBytes(serialized, keyinfo);
}

async function decryptData(data: Uint8Array, keyinfo: KeyInfo): Promise<MData> {
    let decrypted = await decryptBytes(new Uint8Array(data), keyinfo);
    return deserializeToMData(decrypted);
}

abstract class WrapperProxy implements DataProxy {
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

class EncryptionProxy extends WrapperProxy implements DataProxy {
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

class DecryptionProxy extends WrapperProxy implements DataProxy {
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

class CacheProxy implements DataProxy {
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

class DebouncerProxy implements DataProxy {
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

class ToSingleFileProxy extends WrapperProxy implements DataProxy {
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

class BackingSynchronizer implements DataUser {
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

interface GenericRequest {
    action: string,
    method: string,
    params: {[paramName: string]: string},
    body: Uint8Array<ArrayBuffer>
}

interface GenericResponse {
    status: number,
    body: Uint8Array<ArrayBuffer> | string
}

// converts a GenericRequest to a unique Uint8Array
// not for serialization, but instead as the data for HMAC
function byteSignatureOfRequest(request: GenericRequest): Uint8Array<ArrayBuffer> {
    let params = Object.keys(request.params)
        .filter(key => key !== "signature")
        .toSorted()
        .map(key => [key, request.params[key]]);
    return serializeMData({
        action: request.action, method: request.method, params, body: request.body
    });
}

function byteSignatureOfRegistration(data: any, challenge: string): Uint8Array<ArrayBuffer> {
    data = {...data};
    delete data.signature;
    return serializeMData({data, challenge});
}

function byteSignatureOfResponse(response: GenericResponse, mid: string): Uint8Array<ArrayBuffer> {
    return serializeMData({...response, mid});
}

function byteSignatureOfWSEventMsg(msg: WSEventMessage): Uint8Array<ArrayBuffer> {
    return serializeMData([msg.event, msg.eid, msg.challenge] as MData);
}

abstract class UserRecord {
    uid: string;

    wantsServerAuth: boolean;

    mids: Set<string> = new Set();

    counter: number = 0;

    constructor(uid: string, request: GenericRequest) {
        this.uid = uid;
        this.wantsServerAuth = request.params.repeatServerAuth === "true";
    }

    registrationData(): object {
        return {};
    }

    onRequest(request: GenericRequest) {
        this.counter++;
    }

    recordEvent(event: MEvent) {}

    close() {}
}

class HTTPUserRecord extends UserRecord {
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

abstract class ServerSynchronizer<TUser extends UserRecord> implements DataUser {
    upstream: DataSource;
    events: EventReciever;

    abstract options: {
        authKey: KeyInfo | undefined,
        tunnelingKey: KeyInfo | undefined,
        serverAuthKey: KeyInfo | undefined,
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
                if (this.options.serverAuthKey === undefined) {
                    return {status: 400, body: "Server does not support server auth"};
                }
                let challenge = request.params.challenge;
                let sigBuffer = await crypto.subtle.sign(
                    "HMAC", await this.options.serverAuthKey.forHMAC(),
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
        } else if (this.options.tunnelingKey !== undefined && request.action === "/tunnel") {
            let innerRequest = await decryptData(
                request.body, this.options.tunnelingKey
            ) as unknown as GenericRequest;
            let innerResponse = await this.handleRequestPastAuth(innerRequest, user);
            let responseData = await encryptData(
                innerResponse as unknown as MData, this.options.tunnelingKey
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
        if (this.options.authKey !== undefined) {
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
            let success = await crypto.subtle.verify(
                "HMAC", await this.options.authKey.forHMAC(),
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
            if (this.options.serverAuthKey === undefined) {
                throw new Error("Cannot provide server auth without key");
            }
            let signature = await crypto.subtle.sign(
                "HMAC", await this.options.serverAuthKey.forHMAC(),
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

class HTTPServerSynchronizer extends ServerSynchronizer<HTTPUserRecord> implements DataUser {
    server: http.Server;
    options: {
        authKey: KeyInfo | undefined,
        tunnelingKey: KeyInfo | undefined,
        serverAuthKey: KeyInfo | undefined,
        logMessages: boolean,
        refreshTime: number,
        port: number,
    };

    users: Map<string, HTTPUserRecord> = new Map();

    constructor(upstream: DataSource, options: {
        authKey?: KeyInfo | undefined,
        tunnelingKey?: KeyInfo | undefined,
        serverAuthKey?: KeyInfo | undefined,
        keyinfo?: KeyInfo | undefined,
        logMessages?: boolean,
        refreshTime?: number,
        port?: number,
    }={}) {
        super(upstream);
        this.server = http.createServer(this._serveFn.bind(this));
        this.options = Object.assign({}, {
            authKey: undefined,
            tunnelingKey: undefined,
            serverAuthKey: undefined,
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

class WSUserRecord extends UserRecord {
    wantsEventTunnel: boolean;
    challenge: string | undefined;

    constructor(uid: string, request: GenericRequest) {
        super(uid, request);
        this.wantsEventTunnel = request.params.eventTunnel === "true";
        this.challenge = request.params.challenge;
    }
}

interface ServerWSConn {
    ws: WebSocket,
    userList: WSUserRecord[]
}

class WSServerSynchronizer extends ServerSynchronizer<WSUserRecord> implements DataUser {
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

class DefaultInitializer implements DataUser {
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

class DataRoot implements DataSource {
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

async function runCLI(root: DataRoot): Promise<void> {
    let rl = readlinePromises.createInterface({input: stdin, output: stdout});

    await root.start();
    
    await rl.question("press enter to exit...\n");

    await root.end();

    rl.close();

    process.exit();
}

export {
    DirItem,
    FileItem,
    FSItem,
    loadFSItem,
    saveFSItem,
    shredFile,
    shredRecursive,
    KeyInfo,
    Keyring,
    encryptBytes,
    decryptBytes,
    randomString,
    MData,
    MPath,
    isPathEncompassed,
    commonPath,
    dataPathFromFSPath,
    mergeUint8Arrays,
    numberTo4Bytes,
    numberFrom4Bytes,
    serializeMData as serializeStoredData,
    deserializeToMData as deserializeToStoredData,
    SourceStatus,
    DataBacking,
    MemoryDataBacking,
    FileSystemBacking,
    HTTPClientBacking,
    WSClientBacking,
    EventAction,
    EventPolicy,
    StartMEvent,
    InitMEvent,
    UpdateMEvent,
    PreEndMEvent,
    EndMEvent,
    MEvent,
    sendEvent,
    EventReciever,
    DataSource,
    DataUser,
    DataProxy,
    getDataWithPath,
    alterDataWithPath,
    encryptData,
    decryptData,
    WrapperProxy,
    EncryptionProxy,
    DecryptionProxy,
    CacheProxy,
    DebouncerProxy,
    ToSingleFileProxy,
    ServerSynchronizer,
    HTTPServerSynchronizer,
    WSServerSynchronizer,
    BackingSynchronizer,
    DefaultInitializer,
    DataRoot,
    runCLI
};
