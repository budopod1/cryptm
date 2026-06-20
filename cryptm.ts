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
import { stdin, stdout } from "node:process";
import * as readlinePromises from "node:readline/promises";
import * as fs_promises from "node:fs/promises";
import * as child_process from "node:child_process";
import { ServerResponse } from "node:http";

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

async function getKey(password: string, salt: Uint8Array<ArrayBuffer> | null=null): Promise<SaltKey> {
    // https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/deriveKey#pbkdf2_derive_aes_key_from_password
    let encoded = new TextEncoder().encode(password);
    let baseKey = await crypto.subtle.importKey(
        "raw", encoded, {name: "PBKDF2"},
        false, ["deriveBits", "deriveKey"]
    );
    if (salt === null) {
        salt = crypto.getRandomValues(new Uint8Array(16));
    }
    let derivedKey = await crypto.subtle.deriveKey(
        {name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256"},
        baseKey, {name: "AES-GCM", length: 256},
        false, ["encrypt", "decrypt"]
    );
    return {key: derivedKey, salt};
}

async function encryptBytes(cleartext: Uint8Array, password: string): Promise<Uint8Array<ArrayBuffer>> {
    let key = await getKey(password);
    let iv = crypto.getRandomValues(new Uint8Array(16));
    let cyphertext = await crypto.subtle.encrypt(
        {name: "AES-GCM", iv}, key.key, Buffer.from(cleartext)
    );
    let fulldata = Buffer.concat([key.salt, iv, Buffer.from(cyphertext)]);
    return new Uint8Array(fulldata);
}

async function decryptBytes(fulldata: Uint8Array<ArrayBuffer>, password: string): Promise<Uint8Array<ArrayBuffer>> {
    if (fulldata.length < 32) {
        throw new Error("Data not long enough")
    }
    let salt = fulldata.subarray(0, 16);
    let iv = fulldata.subarray(16, 32);
    let cyphertext = fulldata.subarray(32);
    let key = await getKey(password, salt);
    return new Uint8Array(await crypto.subtle.decrypt(
        {name: "AES-GCM", iv}, key.key, cyphertext
    ));
}

type SData = {[key: string]: SData} | SData[] | string | number | boolean | null | Uint8Array; 
type DataPath = (string | number)[];

function isPathEncompassed(a: DataPath, b: DataPath) {
    return a.length >= b.length && b.every((val, i) => val === a[i]);
}

function commonPath(a: DataPath, b: DataPath): DataPath {
    let common: DataPath = [];
    for (let i = 0; i < Math.min(a.length, b.length); i++) {
        if (a[i] === b[i]) {
            common.push(a[i]);
        } else {
            break;
        }
    }
    return common;
}

function dataPathFromFSPath(base: string, path: string): DataPath {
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

function serializeStoredData(data: SData): Uint8Array<ArrayBuffer> {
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

function deserializeToStoredData(serialized: Uint8Array): SData {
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

enum BubbleMode {
    NO_BUBBLE,
    CHILD_FIRST,
    CHILD_AFTER
}

class EventDispatcher {
    users: {[key: string]: any, events?: EventDispatcher}[] = [];

    async call(method: string, bubbling: BubbleMode, ...args: any[]): Promise<void> {
        for (let user of this.users) {
            if (bubbling === BubbleMode.CHILD_FIRST && user.events !== undefined) {
                await user.events.call(method, bubbling, ...args);
            }
            if (method in user) {
                let stopPropagation: boolean = await user[method](...args);
                if (stopPropagation) continue;
            }
            if (bubbling === BubbleMode.CHILD_AFTER && user.events !== undefined) {
                await user.events.call(method, bubbling, ...args);
            }
        }
    }
}

interface DataBacking {
    knownUpdateCallback: ((path: DataPath) => Promise<void>) | null;
    getStatus(): Promise<SourceStatus>;
    loadData(path: DataPath): Promise<SData>;
    saveData(path: DataPath, value: SData): Promise<void>;
    start?(): Promise<void>;
    end?(): Promise<void>;
}

class MemoryDataBacking implements DataBacking {
    knownUpdateCallback: ((path: DataPath) => Promise<void>) | null = null;

    data: SData | undefined;

    async getStatus(): Promise<SourceStatus> {
        return this.data === undefined ? SourceStatus.UNINIT : SourceStatus.INIT;
    }

    async loadData(path: DataPath): Promise<SData> {
        if (this.data === undefined) {
            throw new Error("MemoryDataBacking has not been initialized");
        }
        return getDataWithPath(this.data, path);
    }

    async saveData(path: DataPath, value: SData): Promise<void> {
        // @ts-ignore
        this.data = alterDataWithPath(this.data, path, value);
    }
}

class FileSystemBacking implements DataBacking {
    knownUpdateCallback: ((path: DataPath) => Promise<void>) | null = null;

    basePath: string;
    options: {
        ephemeral: boolean,
        ignoreInitial: boolean,
        watch: boolean,
        selfUpdatesTime: number,
    };

    _diskModified: boolean = false
    _watcher: fs.FSWatcher | null = null;
    _selfUpdated: DataPath[] = [];

    constructor(basePath: string, options: object={}) {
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

    _addSelfUpdated(path: DataPath) {
        this._selfUpdated.push(path);
        setTimeout(() => {
            this._selfUpdated.splice(this._selfUpdated.indexOf(path), 1);
        }, this.options.selfUpdatesTime);
    }

    _fsEvent(eventType: string, filename: string | null) {
        let dataPath: DataPath = [];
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
        void this.knownUpdateCallback?.(dataPath);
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

    _reducePath(dataPath: DataPath, filePath: string): [DataPath, DataPath, string] {
        let dirDataPath: DataPath = [];
        dataPath = [...dataPath];
        while (dataPath[0] === "contents" && dataPath.length >= 2) {
            dataPath.shift(); // remove the "contents"
            let name = dataPath.shift() as string;
            filePath = node_path.join(filePath, name);
            dirDataPath.push("contents", name);
        }
        return [dataPath, dirDataPath, filePath];
    }

    async loadData(path: DataPath): Promise<SData> {
        let [subPath, _, filePath] = this._reducePath(path, this.basePath);
        let data = await loadFSItem(filePath) as unknown as SData;
        return getDataWithPath(data, subPath);
    }

    async saveData(path: DataPath, value: SData): Promise<void> {
        this._diskModified = true;
        let [subPath, dirDataPath, filePath] = this._reducePath(path, this.basePath);
        this._addSelfUpdated(dirDataPath);
        let dirData: SData = value;
        if (subPath.length > 0) {
            let oldData = await this.loadData(dirDataPath);
            dirData = alterDataWithPath(oldData, subPath, value);
        }
        await saveFSItem(filePath, dirData as unknown as FSItem);
        this._ensureWatching();
    }
}

class HTTPClientBacking implements DataBacking {
    knownUpdateCallback: ((path: DataPath) => Promise<void>) | null = null;

    baseURL: string;

    constructor(baseURL: string) {
        this.baseURL = baseURL;
    }

    async getStatus(): Promise<SourceStatus> {
        let response = await fetch(this.baseURL + "/status");
        return (await response.text()) as SourceStatus;
    }

    async loadData(path: DataPath): Promise<SData> {
        let params = new URLSearchParams({path: JSON.stringify(path)});
        let response = await fetch(this.baseURL + "/get?" + params.toString());
        let bytes = new Uint8Array(await response.arrayBuffer());
        return deserializeToStoredData(bytes);
    }

    async saveData(path: DataPath, value: SData): Promise<void> {
        let params = new URLSearchParams({path: JSON.stringify(path)});
        let body = serializeStoredData(value);
        await fetch(this.baseURL + "/set?" + params.toString(), {
            body, method: "POST"
        });
    }
}

interface DataSource {
    events: EventDispatcher;
    getStatus(): Promise<SourceStatus>;
    initialize(data: SData): Promise<void>;
    getData(path: DataPath): Promise<SData>;
    setData(path: DataPath, value: SData): Promise<void>;
}

interface DataUser {
    upstream: DataSource;
    start?(): Promise<boolean>;
    init?(): Promise<boolean>;
    preEnd?(): Promise<boolean>;
    end?(): Promise<boolean>;
    knownUpdate?(path: DataPath): Promise<boolean>;
}

type DataProxy = DataSource & DataUser;

function getDataWithPath(data: SData, path: DataPath): SData {
    for (let component of path) {
        // @ts-ignore
        data = data[component];
    }
    return data;
}

function alterDataWithPath(data: SData, path: DataPath, value: SData): SData {
    if (path.length === 0) return value;
    let base = getDataWithPath(data, path.slice(0, -1));
    // @ts-ignore
    base[path.at(-1)] = value;
    return data;
}

function encryptData(data: SData, key: string): Promise<SData> {
    let serialized = serializeStoredData(data);
    return encryptBytes(serialized, key);
}

async function decryptData(data: SData, key: string): Promise<SData> {
    let decrypted = await decryptBytes(new Uint8Array(data as Uint8Array), key);
    return deserializeToStoredData(decrypted);
}

abstract class WrapperProxy implements DataProxy {
    events = new EventDispatcher();

    upstream: DataSource;

    constructor(upstream: DataSource) {
        this.upstream = upstream;
        upstream.events.users.push(this);
    }

    getStatus(): Promise<SourceStatus> {
        return this.upstream.getStatus();
    }

    abstract _toUpstream(data: SData): Promise<SData>;

    abstract _fromUpstream(data: SData): Promise<SData>;

    _fromUpstreamPath(path: DataPath): DataPath | null {
        return [];
    }

    async initialize(data: SData): Promise<void> {
        await this.upstream.initialize(await this._toUpstream(data));
    }

    async getData(path: DataPath): Promise<SData> {
        let fullData = await this._fromUpstream(await this.upstream.getData([]));
        return getDataWithPath(fullData, path);
    }

    async setData(path: DataPath, value: SData): Promise<void> {
        if (path.length === 0) {
            await this.upstream.setData([], await this._toUpstream(value));
        } else {
            let fullData = await this._fromUpstream(await this.upstream.getData([]));
            let newData = alterDataWithPath(fullData, path, value);
            await this.upstream.setData([], await this._toUpstream(newData));
        }
    }

    async knownUpdate(path: DataPath): Promise<boolean> {
        let newPath = this._fromUpstreamPath(path);
        if (newPath !== null) {
            await this.events.call("knownUpdate", BubbleMode.CHILD_AFTER, newPath);
        }
        return true;
    }
}

class EncryptionProxy extends WrapperProxy {
    key: string;

    constructor(upstream: DataSource, key: string) {
        super(upstream);
        this.key = key;
    }

    _toUpstream(data: SData): Promise<SData> {
        return decryptData(data, this.key);
    }

    _fromUpstream(data: SData): Promise<SData> {
        return encryptData(data, this.key);
    }
}

class DecryptionProxy extends WrapperProxy {
    key: string;

    constructor(upstream: DataSource, key: string) {
        super(upstream);
        this.key = key;
    }

    _toUpstream(data: SData): Promise<SData> {
        return encryptData(data, this.key);
    }

    _fromUpstream(data: SData): Promise<SData> {
        return decryptData(data, this.key);
    }
}

class CacheProxy implements DataProxy {
    events = new EventDispatcher();

    upstream: DataSource;
    data: SData = null;
    dirty: boolean = true;
    options: {
        useCacheForWrites: boolean,
        clearAtEnd: boolean
    };

    constructor(upstream: DataSource, options: object={}) {
        this.upstream = upstream;
        upstream.events.users.push(this);
        this.options = Object.assign({}, {
            useCacheForWrites: true,
            clearAtEnd: true
        }, options);
    }

    getStatus(): Promise<SourceStatus> {
        return this.upstream.getStatus();
    }

    async initialize(data: SData): Promise<void> {
        await this.upstream.initialize(data);
    }

    async _ensureCleanData(): Promise<void> {
        if (this.dirty) {
            this.data = await this.upstream.getData([]);
            this.dirty = false;
        }
    }

    async getData(path: DataPath): Promise<SData> {
        await this._ensureCleanData();
        return getDataWithPath(this.data, path);
    }

    async setData(path: DataPath, value: SData): Promise<void> {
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
    
    async knownUpdate(path: DataPath): Promise<boolean> {
        this.dirty = true;
        return false;
    }
}

class DebouncerProxy implements DataProxy {
    events = new EventDispatcher();

    upstream: DataSource;

    debounceTime: number;

    _timeout: ReturnType<typeof setTimeout> | null = null;
    _path: DataPath | null = null;
    
    constructor(upstream: DataSource, debounceTime: number=200) {
        this.upstream = upstream;
        this.upstream.events.users.push(this);
        this.debounceTime = debounceTime;
    }

    getStatus(): Promise<SourceStatus> {
        return this.upstream.getStatus();
    }

    initialize(data: SData): Promise<void> {
        return this.upstream.initialize(data);
    }

    getData(path: DataPath): Promise<SData> {
        return this.upstream.getData(path);
    }

    setData(path: DataPath, value: SData): Promise<void> {
        return this.upstream.setData(path, value);
    }

    async knownUpdate(path: DataPath): Promise<boolean> {
        if (this._timeout !== null) {
            clearTimeout(this._timeout);
            this._timeout = null;
        }
        if (this._path === null) {
            this._path = path;
        } else {
            this._path = commonPath(this._path, path);
        }
        this._timeout = setTimeout((() => {
            this._timeout = null;
            void this.events.call("knownUpdate", BubbleMode.CHILD_AFTER, this._path);
            this._path = null;
        }).bind(this), this.debounceTime);
        return true;
    }
}

class ToSingleFileProxy extends WrapperProxy {
    constructor(upstream: DataSource) {
        super(upstream);
    }

    async _toUpstream(data: SData): Promise<SData> {
        let bytes = (data as unknown as FileItem).bytes;
        return deserializeToStoredData(bytes);
    }

    async _fromUpstream(data: SData): Promise<SData> {
        let bytes = serializeStoredData(data);
        return {type: "file", executable: false, bytes};
    }

    _fromUpstreamPath(path: DataPath): DataPath | null {
        return ["bytes", ...path];
    }
}

class BackingSynchronizer implements DataUser {
    upstream: DataSource;

    backing: DataBacking;
    options: {
        initializationSource: boolean,
        saveOnInit: boolean,
        saveOnUpdate: boolean,
        saveAtEnd: boolean
    };

    constructor(upstream: DataSource, backing: DataBacking, options: object={}) {
        this.upstream = upstream;
        this.backing = backing;
        this.options = Object.assign({}, {
            initializationSource: false,
            saveOnInit: true,
            saveOnUpdate: true,
            saveAtEnd: true
        }, options);
        this.upstream.events.users.push(this);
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
        if (this.options.saveAtEnd) {
            await this.backing.saveData([], await this.upstream.getData([]));
        }
        return true;
    }

    async end(): Promise<boolean> {
        await this.backing.end?.();
        return true;
    }

    async knownUpdate(path: DataPath): Promise<boolean> {
        if (this.options.saveOnUpdate) {
            let updatePath = path;
            if (await this.backing.getStatus() === SourceStatus.UNINIT) updatePath = [];
            let updateData = await this.upstream.getData(updatePath);
            await this.backing.saveData(updatePath, updateData);
        }
        return true;
    }
}

class HTTPServerSynchronizer implements DataUser {
    upstream: DataSource;

    server: http.Server;
    options: {
        port: number
    };

    constructor(upstream: DataSource, options: object={}) {
        this.upstream = upstream;
        this.upstream.events.users.push(this);
        this.server = http.createServer(this._serveFn.bind(this));
        this.options = Object.assign({}, {
            port: 1912
        }, options);
    }

    async _serveFn(req: http.IncomingMessage, res: http.ServerResponse) {
        let url = new URL(`http://localhost/${req.url as string}`);
        let action = url.pathname.slice(1);
        if (action === "/status") {
            this._produceResponse(res, 200, await this.upstream.getStatus());
        } else if (action == "/get") {
            let params = url.searchParams;
            if (!params.has("path")) {
                this._produceResponse(res, 400, "Expected path query parameter");
                return;
            }
            let path: DataPath;
            try {
                path = JSON.parse(params.get("path") as string);
            } catch {
                this._produceResponse(res, 400, "Invalid path JSON");
                return;
            }
            let data = await this.upstream.getData(path);
            this._produceResponse(res, 200, serializeStoredData(data));
        } else if (action == "/set") {
            let params = url.searchParams;
            if (!params.has("path")) {
                this._produceResponse(res, 400, "Expected path query parameter");
                return;
            }
            let path: DataPath;
            try {
                path = JSON.parse(params.get("path") as string);
            } catch {
                this._produceResponse(res, 400, "Invalid path JSON");
                return;
            }
            let value = deserializeToStoredData(await this._getRequestBody(req));
            await this.upstream.setData(path, value);
            this._produceResponse(res, 200, "Success");
        } else {
            this._produceResponse(res, 404, "Invalid path");
        }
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
        return true;
    }

    async end(): Promise<boolean> {
        this.server.close();
        return true;
    }
}

class DefaultInitializer implements DataUser {
    upstream: DataSource;

    value: SData;

    constructor(upstream: DataSource, value: SData) {
        this.upstream = upstream;
        upstream.events.users.push(this);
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
    events = new EventDispatcher();

    backing: DataBacking;

    _startFinished: boolean = false;

    constructor(backing: DataBacking) {
        this.backing = backing;
        backing.knownUpdateCallback = this.triggerKnownUpdate.bind(this);
    }
    
    triggerKnownUpdate(path: DataPath): Promise<void> {
        return this.events.call("knownUpdate", BubbleMode.CHILD_AFTER, path);
    }

    async start(): Promise<boolean> {
        await this.backing.start?.();
        await this.events.call("start", BubbleMode.CHILD_AFTER);
        if (await this.getStatus() === SourceStatus.INIT) {
            await this.events.call("init", BubbleMode.CHILD_AFTER);
        }
        this._startFinished = true;
        return false;
    }

    async end(): Promise<boolean> {
        if (await this.getStatus() === SourceStatus.INIT) {
            await this.events.call("preEnd", BubbleMode.CHILD_AFTER);
        }
        await this.events.call("end", BubbleMode.CHILD_FIRST);
        await this.backing.end?.();
        return false;
    }

    getStatus(): Promise<SourceStatus> {
        return this.backing.getStatus();
    }

    async initialize(data: SData): Promise<void> {
        if (await this.backing.getStatus() !== SourceStatus.UNINIT) {
            throw new Error("Cannot initialize DataRoot with initialized DataBacking");
        }
        await this.backing.saveData([], data);
        if (this._startFinished) {
            await this.events.call("init", BubbleMode.CHILD_AFTER);
        }
    }

    getData(path: DataPath): Promise<SData> {
        return this.backing.loadData(path);
    }

    async setData(path: DataPath, value: SData): Promise<void> {
        await this.backing.saveData(path, value);
        await this.triggerKnownUpdate(path);
    }
}

async function runCLI(root: DataRoot): Promise<void> {
    let rl = readlinePromises.createInterface({input: stdin, output: stdout});

    await root.start();
    
    await rl.question("press enter to exit...\n");

    await root.end();

    rl.close();
}

export {
    DirItem,
    FileItem,
    FSItem,
    loadFSItem,
    saveFSItem,
    shredFile,
    shredRecursive,
    getKey,
    encryptBytes,
    decryptBytes,
    SData,
    DataPath,
    isPathEncompassed,
    commonPath,
    dataPathFromFSPath,
    mergeUint8Arrays,
    numberTo4Bytes,
    numberFrom4Bytes,
    serializeStoredData,
    deserializeToStoredData,
    SourceStatus,
    BubbleMode,
    EventDispatcher,
    DataBacking,
    MemoryDataBacking,
    FileSystemBacking,
    HTTPClientBacking,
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
    HTTPServerSynchronizer,
    BackingSynchronizer,
    DefaultInitializer,
    DataRoot,
    runCLI
};
