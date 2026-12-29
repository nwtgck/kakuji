// Extract the Linux guest program without importing or executing npm code.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { brotliDecompressSync } from "node:zlib";

const archive = new URL("./node_modules/wland/dist/wlandr-linux-arm64.br", import.meta.url);
if (!existsSync(archive)) {
  throw new Error("Missing wlandr. Run npm ci --prefix assets/gui --ignore-scripts from the repository root.");
}
const relay = brotliDecompressSync(readFileSync(archive), { maxOutputLength: 2 << 20 });
const expected = "deaacbf7a3f6cdca8062a577e9fd28f00014487c141373d331f8ccf145c02cf6";
if (createHash("sha256").update(relay).digest("hex") !== expected) {
  throw new Error("Unexpected wlandr binary. Check the locked wland package and assets/gui/NOTICE.");
}
writeFileSync(process.argv[2], relay, { flag: "wx" });
