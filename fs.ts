import node_path from "node:path";
import * as fs_promises from "node:fs/promises";
import * as child_process from "node:child_process";

export interface DirItem {
    type: "dir",
    contents: {[key: string]: FSItem}
}

export interface FileItem {
    type: "file",
    executable: boolean,
    bytes: Uint8Array
}

export type FSItem = DirItem | FileItem;

export async function loadFSItem(path: string): Promise<FSItem> {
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

export async function saveFSItem(path: string, item: FSItem): Promise<void> {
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

export async function shredFile(file: string): Promise<void> {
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

export async function shredRecursive(path: string): Promise<void> {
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
