import { argv } from "node:process";

import {
    FileSystemBacking,
    DataRoot,
    runCLI,
    BackingSynchronizer
} from "./cryptm";
import { Keyring } from "./crypto";
import { HTTPClientBacking } from "./http";

async function main() {
    let keyring = new Keyring({main: "test1"});

    let rootBacking = new FileSystemBacking("clientdata", {ephemeral: true, ignoreInitial: true});
    let root = new DataRoot(rootBacking);
    let clientBacking = new HTTPClientBacking("http://127.0.0.1:1912", {
        authKey: keyring.get("main"), serverAuthKey: keyring.get("main"),
        repeatServerAuth: true, counterVerification: true,
    });
    let server = new BackingSynchronizer(root, clientBacking,
        {initializationSource: true});

    await runCLI(root);
}

await main();
