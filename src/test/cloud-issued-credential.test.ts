import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import assert from "node:assert/strict";
import test from "node:test";
import { CLOUD_DEVICE_PREFIX, readCloudCredential, verifyCloudDevice, type CloudDevice } from "../lib/cloud-issued-credential";

test("the private issuer's public key and current KDS revision bind the device to exactly one store", async () => {
  const keys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pub = keys.publicKey.export({ format: "der", type: "spki" }).toString("base64");
  const installationId = randomUUID();
  const claims: CloudDevice = {
    version: 3,
    group: "group-a",
    storeCode: "store-a",
    serverId: "server-a",
    revision: randomUUID(),
    installationId,
    deviceCode: "installation-" + installationId,
    credentialId: randomUUID(),
  };
  const issue = (value: object) => {
    const message = CLOUD_DEVICE_PREFIX + Buffer.from(JSON.stringify(value)).toString("base64url");
    return message + "." + sign("sha256", Buffer.from(message), keys.privateKey).toString("base64url");
  };
  const token = issue(claims);
  const row = {
    group: { S: "group-a" },
    active: { BOOL: true },
    applicationFamily: { S: "kds" },
    dm_support_device: { M: { revision: { S: claims.revision } } },
  };
  assert.deepEqual(await verifyCloudDevice(token, pub, async () => row), claims);
  assert.equal(await verifyCloudDevice(token, pub, async () => ({ ...row, active: { BOOL: false } })), undefined);
  assert.equal(await verifyCloudDevice(token, pub, async () => ({ ...row, group: { S: "other" } })), undefined);
  assert.equal(await verifyCloudDevice(token, pub, async () => ({ ...row, dm_support_device: { M: { revision: { S: randomUUID() } } } })), undefined);
  assert.equal(readCloudCredential(token, undefined), undefined);
  assert.equal(readCloudCredential(token, "other"), undefined);
  assert.equal(readCloudCredential(issue({ ...claims, deviceCode: "unrelated" }), pub), undefined);
  assert.equal(readCloudCredential(issue({ ...claims, extra: true }), pub), undefined);
  assert.equal(readCloudCredential(token.replace("ln-device-v3", "ln-device-v1"), pub), undefined);
});
