import { argv } from "node:process";

import {
    FileSystemBacking,
    DataRoot,
    runCLI,
} from "./cryptm";
import { WSServerSynchronizer } from "./ws";
import { Keyring } from "./crypto";

async function main() {
    let keyring = new Keyring({main: "test1"});

    let rootBacking = new FileSystemBacking("serverdata");
    let root = new DataRoot(rootBacking);
    let server = new WSServerSynchronizer(root, {
        authKey: keyring.get("main"), serverAuthKey: keyring.get("main")
    });

    await runCLI(root);
}

await main();
