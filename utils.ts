import node_path from "node:path";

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

export function toBase64(arr: Uint8Array): string {
    return btoa(Array.from(arr, b => String.fromCodePoint(b)).join(""))
        .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function fromBase64(str: string): Uint8Array | null {
    try {
        while (str.length % 4 !== 0) str += "=";
        str = str.replaceAll("-", "+").replaceAll("_", "/")
        return Uint8Array.from(atob(str), b => b.codePointAt(0)!);
    } catch {
        return null;
    }
}

export type MData = {[key: string]: MData} | MData[] | string | number | boolean | null | Uint8Array; 
export type MPath = (string | number)[];

export function isPathEncompassed(a: MPath, b: MPath) {
    return a.length >= b.length && b.every((val, i) => val === a[i]);
}

export function commonPath(a: MPath, b: MPath): MPath {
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

export function dataPathFromFSPath(base: string, path: string): MPath {
    let relPath = node_path.relative(node_path.dirname(base), path);
    if (relPath.startsWith("..") || relPath === "") return [];
    return relPath
        .split(node_path.sep)
        .filter(part => part !== ".")
        .flatMap(part => ["contents", part]);
}

export function mergeUint8Arrays(arrays: ArrayLike<number>[]): Uint8Array<ArrayBuffer> {
    let totalLen = arrays.map(array => array.length).reduce((a, b) => a + b, 0);
    let result = new Uint8Array(totalLen);
    let offset = 0;
    for (let array of arrays) {
        result.set(array, offset);
        offset += array.length;
    }
    return result;
}

export function numberTo4Bytes(num: number): Uint8Array<ArrayBuffer> {
    let result = new Uint8Array(4);
    new DataView(result.buffer, 0, 4).setUint32(0, num);
    return result;
}

export function numberFrom4Bytes(bytes: Uint8Array): number {
    return new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0);
}

export function serializeMData(data: MData): Uint8Array<ArrayBuffer> {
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

export function deserializeToMData(serialized: Uint8Array): MData {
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

export function getDataWithPath(data: MData, path: MPath): MData {
    for (let component of path) {
        // @ts-ignore
        data = data[component];
    }
    return data;
}

export function alterDataWithPath(data: MData, path: MPath, value: MData): MData {
    if (path.length === 0) return value;
    let base = getDataWithPath(data, path.slice(0, -1));
    // @ts-ignore
    base[path.at(-1)] = value;
    return data;
}
