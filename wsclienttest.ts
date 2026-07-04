import { argv } from "node:process";

import {
    FileSystemBacking,
    DataRoot,
    runCLI,
    BackingSynchronizer,
} from "./cryptm";
import { WSClientBacking } from "./ws";
import { Keyset } from "./crypto";

async function main() {
    let keyring = new Keyset({main: "test1"});

    let rootBacking = new FileSystemBacking("clientdata", {ephemeral: true, ignoreInitial: true});
    let root = new DataRoot(rootBacking);
    let clientBacking = new WSClientBacking("http://127.0.0.1:1913", {
        keysname: "public",
        authKey: keyring.get("main")!, 
        serverAuthKey: keyring.get("main")!,
        repeatServerAuth: true,
        counterVerification: true,
        getsEvents: true,
    });
    let server = new BackingSynchronizer(root, clientBacking,
        {initializationSource: true});

    await runCLI(root);
}

await main();
