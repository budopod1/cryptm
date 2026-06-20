import { argv } from "node:process";

import {
    FileSystemBacking,
    DataRoot,
    runCLI,
    BackingSynchronizer,
    HTTPClientBacking
} from "./cryptm";

async function main() {
    let rootBacking = new FileSystemBacking("clientdata", {ephemeral: true, ignoreInitial: true});
    let root = new DataRoot(rootBacking);
    let clientBacking = new HTTPClientBacking("http://127.0.0.1:1912");
    let server = new BackingSynchronizer(root, clientBacking, {initializationSource: true});

    await runCLI(root);

    console.log("finished...");
}

await main();
