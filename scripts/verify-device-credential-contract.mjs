// Device credential wire-v1/v2/v3 parity. Canonical writer: catalog-sync. Copy the
// files and this gate after review; do not reimplement them in each Lambda.
// Support's issuer is intentionally JavaScript and shares the public vector.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
const SELF_PIN = "809f2f00a8d6ebfff753e3be765235f62ce08b5258587851d885088ead7d3c3e";
const PINS = {
  "src/test/cloud-issued-credential.test.ts": "cd0e3676b64c9620af3e69b1a520b2833616b33677e50063784d7aa374d0c2a5",
  "src/lib/cloud-issued-credential.ts": "d4ae140e8c020da678493967c57ce2b412c1383443cadb3f6a08e77f9023b8a8",
  "src/lib/device-credential.ts": "3730c9a7b3e7951127f8833a08a1cf775b2d9a35bb9bf6c6f4a61ae801526c2f",
  "src/lib/shared-bearer-authorizer.ts": "6f26957e5c6a96198df7104670a1e2342e1ff19ff84cf6daa794eb405b7e7965",
  "src/test/device-credential.test.ts": "42ecb7c532440778b17f5002951b79ed372bf0c8343d487eec69830721c1e748",
  "contracts/device-credential-v1.fixture.json": "4ab73b4bcbef3adc220ea22c112fe51833d32fe2244897c6de0fbbc1799a9e35",
  "src/test/device-credential-migration.test.ts": "3f06e6a50d6986a03c3e9867c861df1ffc729956b9f93b65f98bac88cb26a181",
  "contracts/device-credential-v2.fixture.json": "cd8baa764690f97d2313489a800e71a668d2c4b1bbb3b47f0405efba459310ad"
};
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const consumerName = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).name;
const consumers = [
  "label-printer-cloud-catalog-sync",
  "label-printer-cloud-printjob-sync",
  "label-printer-cloud-device-command-claim",
  "label-printer-cloud-device-command-complete",
  "label-printer-cloud-customer-pairing",
  "dmsupport-api-plugin",
];
if (!consumers.includes(consumerName)) throw new Error("Unknown device-credential contract consumer: " + consumerName);
const normalized = file => fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
const sha = text => createHash("sha256").update(text).digest("hex");
function check(label, actual, expected) {
  if (actual !== expected) throw new Error(label + " drift: actual SHA256=" + actual + "; review the canonical source before replacing its pin.");
}
const ownSource = normalized(fileURLToPath(import.meta.url));
const mask = /^const SELF_PIN = "[a-f0-9]{64}";$/gm;
if ([...ownSource.matchAll(mask)].length !== 1) throw new Error("The parity self-pin line is missing or ambiguous.");
check("parity gate", sha(ownSource.replace(mask, 'const SELF_PIN = "MASKED";')), SELF_PIN);
for (const [relative, pin] of Object.entries(PINS)) {
  if (consumerName === "dmsupport-api-plugin" && relative.startsWith("src/")) continue;
  check(relative, sha(normalized(path.join(root, relative))), pin);
}
console.log("Device credential contract verified for " + consumerName);
