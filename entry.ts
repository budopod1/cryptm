let crypto: Crypto;
if ("crypto" in globalThis) {
    crypto = globalThis.crypto;
} else {
    // @ts-ignore
    crypto = (await import("node:crypto")).webcrypto;
}

import node_path from 'node:path';
import { argv } from 'node:process';
import * as fs_promises from "node:fs/promises";
import * as child_process from "node:child_process";

interface SaltKey {
    key: CryptoKey,
    salt: Uint8Array<ArrayBuffer>
}

/*
interface FSItem {
    name: string
}

interface DirItem extends FSItem {
    contents: FSItem[]
}

interface FileItem extends FSItem {
    executable: boolean,
    content: Uint8Array
}

interface JSONWBuffers {
    str: string,
    buffers: Uint8Array[]
}

async function loadFSItem(path: string): Promise<FSItem> {
    let stat = await fs_promises.stat(path);
    let basename = node_path.basename(path);
    if (stat.isDirectory()) {
        let dirItem: DirItem = {
            name: basename,
            contents: await Promise.all(
                (await fs_promises.readdir(path)).map(
                    filename => loadFSItem(node_path.join(path, filename))
                )
            )
        };
        return dirItem;
    } else if (stat.isFile()) {
        let fileItem: FileItem = {
            name: basename,
            executable: (stat.mode & fs_promises.constants.X_OK) != 0,
            content: await fs_promises.readFile(path)
        };
        return fileItem;
    } else {
        throw new Error(`Cannot load FS item ${path}`);
    }
}

function serializeWithBuffers(item: any): JSONWBuffers {
    let buffers: Uint8Array[] = [];
    return {
        str: JSON.stringify(item, (key, value) => {
            if (value instanceof Uint8Array) {
                buffers.push(value);
                return buffers.length - 1;
            }
            return value;
        }),
        buffers: buffers
    };
}
*/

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
        baseKey, {"name": "AES-GCM", "length": 256},
        false, ["encrypt", "decrypt"]
    );
    return {key: derivedKey, salt: salt};
}

async function doEncryptFile(src: string, password: string, dest: string) {
    let key = await getKey(password);
    let cleartext = await fs_promises.readFile(src);
    let iv = crypto.getRandomValues(new Uint8Array(16));
    let cyphertext = await crypto.subtle.encrypt(
        {name: "AES-GCM", iv}, key.key, cleartext
    );
    let fulldata = Buffer.concat([key.salt, iv, Buffer.from(cyphertext)]);
    await fs_promises.writeFile(dest, fulldata);
}

async function doDecryptFile(src: string, password: string, dest: string) {
    let fulldata = await fs_promises.readFile(src);
    if (fulldata.length < 32) {
        throw new Error("File not long enough")
    }
    let salt = fulldata.subarray(0, 16);
    let iv = fulldata.subarray(16, 32);
    let cyphertext = fulldata.subarray(32);
    let key = await getKey(password, salt);
    let cleartext = await crypto.subtle.decrypt(
        {name: "AES-GCM", iv: iv}, key.key, cyphertext
    );
    await fs_promises.writeFile(dest, Buffer.from(cleartext));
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

async function main() {
    let [opt, ...rest] = argv.slice(2);
    if (opt === "encrypt") {
        let [src, key, dest] = rest;
        await doEncryptFile(src, key, dest);
        await shredFile(src);
    } else if (opt == "decrypt") {
        let [src, key, dest] = rest;
        await doDecryptFile(src, key, dest);
    } else {
        throw new Error(`Invalid operation ${opt}`);
    }
}

await main();

export {};
