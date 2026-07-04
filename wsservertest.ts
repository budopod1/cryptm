import { argv } from "node:process";

import {
    FileSystemBacking,
    DataRoot,
    runCLI,
} from "./cryptm";
import { WSServerSynchronizer } from "./ws";
import { Keyset } from "./crypto";

async function main() {
    let keyring = new Keyset({main: "test1"});

    let rootBacking = new FileSystemBacking("serverdata");
    let root = new DataRoot(rootBacking);
    let server = new WSServerSynchronizer(root, {
        authKeys: keyring.aliased({main: ["public"]}),
        serverAuthKeys: keyring.aliased({main: ["public"]}),
        tunnelingKeys: keyring.aliased({main: ["public"]}),
    });

    await runCLI(root);
}

await main();
