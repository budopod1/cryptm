import { argv } from "node:process";

import {
    FileSystemBacking,
    DataRoot,
    EncryptionProxy,
    CacheProxy,
    DebouncerProxy,
    ToSingleFileProxy,
    BackingSynchronizer,
    DefaultInitializer,
    runCLI
} from "./cryptm";

async function main() {
    let password = argv[2] || "defaulttestkey";

    let rootBacking = new FileSystemBacking("testdata", {ephemeral: true, ignoreInitial: true});
    let root = new DataRoot(rootBacking);
    let encrypted = new EncryptionProxy(root, password);
    let encryptedCache = new CacheProxy(encrypted);
    let debouncedEncryptedCache = new DebouncerProxy(encryptedCache);
    let encryptedFile = new ToSingleFileProxy(debouncedEncryptedCache, "enc1.bin");
    let secondaryBacking = new FileSystemBacking("enc1.bin", {watch: false});
    let secondarySync = new BackingSynchronizer(encryptedFile, secondaryBacking, {
        initializationSource: true
    });
    let defaultInit = new DefaultInitializer(root, {
        type: "dir", name: "testdata", contents: {}
    });

    await runCLI(root);

    console.log("finished...");
}

await main();
