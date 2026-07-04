import { argv } from "node:process";

import {
    FileSystemBacking,
    DataRoot,
    runCLI,
} from "./cryptm";
import { HTTPServerSynchronizer } from "./http";
import { Keyset } from "./crypto";

async function main() {
    let keyring = new Keyset({main: "test1"});

    let rootBacking = new FileSystemBacking("serverdata");
    let root = new DataRoot(rootBacking);
    let server = new HTTPServerSynchronizer(root, {
        authKeys: keyring, serverAuthKeys: keyring
    });

    await runCLI(root);
}

await main();
