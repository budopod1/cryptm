import { argv } from "node:process";

import {
    FileSystemBacking,
    DataRoot,
    runCLI,
    HTTPServerSynchronizer
} from "./cryptm";

async function main() {
    let rootBacking = new FileSystemBacking("serverdata");
    let root = new DataRoot(rootBacking);
    let server = new HTTPServerSynchronizer(root);

    await runCLI(root);

    console.log("finished...");
}

await main();
