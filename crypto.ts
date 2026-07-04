import { deserializeToMData, MData, serializeMData, toBase64 } from "./utils";

export let crypto: Crypto;
if ("crypto" in globalThis) {
    crypto = globalThis.crypto;
} else {
    // @ts-ignore
    crypto = (await import("node:crypto")).webcrypto;
}

export function randomString(bytes: number): string {
    let arr = new Uint8Array(bytes);
    crypto.getRandomValues(arr);
    return toBase64(arr);
}

interface SaltKey {
    key: CryptoKey,
    salt: Uint8Array
}

export class KeyInfo {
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

export type KeyAliases = {[oldName: string]: string[]};

export class Keyset {
    keys: Map<string, KeyInfo>;

    static EMPTY = new Keyset(new Map());

    constructor(keys: {[keyName: string]: string} | Map<string, KeyInfo>) {
        if (keys instanceof Map) {
            this.keys = keys;
        } else {
            this.keys = new Map();
            for (let [name, keytext] of Object.entries(keys)) {
                this.keys.set(name, new KeyInfo(keytext));
            }
        }
    }

    get(name: string): KeyInfo | undefined {
        return this.keys.get(name);
    }

    any(): boolean {
        return this.keys.size > 0;
    }

    subset(names: string[]): Keyset {
        let keys = this.keys.entries()
            .filter(([name, key]) => names.includes(name));
        return new Keyset(new Map(keys));
    }

    aliased(aliases: KeyAliases, keepRest: boolean=false) {
        let keys = this.keys.entries().flatMap((
            ([oldName, key]) => (oldName in aliases)
                ? aliases[oldName].map(newName => [newName, key] as [string, KeyInfo])
                : (keepRest ? [[oldName, key] as [string, KeyInfo]] : [])
        ));
        return new Keyset(new Map(keys));
    }
}

export async function encryptBytes(cleartext: Uint8Array, keyinfo: KeyInfo): Promise<Uint8Array<ArrayBuffer>> {
    let saltkey = await keyinfo.forEncryption();
    let iv = crypto.getRandomValues(new Uint8Array(16));
    let cyphertext = await crypto.subtle.encrypt(
        {name: "AES-GCM", iv}, saltkey.key, Buffer.from(cleartext)
    );
    let fulldata = Buffer.concat([saltkey.salt, iv, Buffer.from(cyphertext)]);
    return new Uint8Array(fulldata);
}

export async function decryptBytes(fulldata: Uint8Array<ArrayBuffer>, keyinfo: KeyInfo): Promise<Uint8Array<ArrayBuffer>> {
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

export function encryptData(data: MData, keyinfo: KeyInfo): Promise<Uint8Array<ArrayBuffer>> {
    let serialized = serializeMData(data);
    return encryptBytes(serialized, keyinfo);
}

export async function decryptData(data: Uint8Array, keyinfo: KeyInfo): Promise<MData> {
    let decrypted = await decryptBytes(new Uint8Array(data), keyinfo);
    return deserializeToMData(decrypted);
}
