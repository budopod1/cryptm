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
import { Keyring } from "./crypto";

async function main() {
    let keyring = new Keyring({main: argv[2] || "defaulttestkey"});

    let rootBacking = new FileSystemBacking("testdata", {ephemeral: true, ignoreInitial: true});
    let root = new DataRoot(rootBacking);
    let encrypted = new EncryptionProxy(root, keyring.get("main")!);
    let encryptedCache = new CacheProxy(encrypted);
    let debouncedEncryptedCache = new DebouncerProxy(encryptedCache);
    let encryptedFile = new ToSingleFileProxy(debouncedEncryptedCache);
    let secondaryBacking = new FileSystemBacking("enc1.bin", {watch: false});
    let secondarySync = new BackingSynchronizer(encryptedFile, secondaryBacking, {
        initializationSource: true
    });
    let defaultInit = new DefaultInitializer(root, {
        type: "dir", contents: {}
    });

    await runCLI(root);
}

await main();
