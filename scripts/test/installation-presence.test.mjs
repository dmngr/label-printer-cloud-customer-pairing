import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, randomUUID } from "node:crypto";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { announce } = require("../../enrollment-verifier");
const { processConsent } = require("../../enrollment-issuer");
const { verifyCloudDevice } = require("../../dist/lib/cloud-issued-credential");
const now = 1800000000;
const ec = () => generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const b64 = key => key.export({ type: "spki", format: "der" }).toString("base64");
test("a managed installation advertises a fresh signed process key, receives one consent and keeps its store through a rename", async () => {
  const managed = ec(),
    process = generateKeyPairSync("rsa", { modulusLength: 2048 }),
    issuer = ec();
  const installationId = randomUUID(),
    keyId = createHash("sha256")
      .update(Buffer.from(b64(managed.publicKey), "base64"))
      .digest("hex");
  const node = "node//" + "R".repeat(64),
    hardware = randomUUID(),
    revision = randomUUID();
  const body = { installationId, keyId, challengeId: "f".repeat(64), publicKey: b64(process.publicKey), expiresAt: now + 120 };
  const payload = ["label-ninja/installation-presence/v1", installationId, keyId, body.challengeId, body.publicKey, body.expiresAt].join("\n");
  body.signature = sign("sha256", Buffer.from(payload), managed.privateKey).toString("base64");
  /** @type {Map<string, Record<string, unknown>>} */
  const rows = new Map([["KEY#" + keyId, { NodeId: node, HardwareUuid: hardware, PublicSpki: b64(managed.publicKey) }]]);
  const row = {
    store_id: "store",
    server_id: "server-2",
    group: "group",
    hostname: "renamed-kds",
    applicationFamily: "kds",
    active: true,
    dm_support_device: { node_id: node, hardware_uuid: hardware, revision },
  };
  const writes = [];
  const db = {
    get: async (t, k) =>
      t === "DMKdsManagedDeviceClaims" ? { store_id: row.store_id, server_id: row.server_id } : t === "localservers" ? row : rows.get(k.PartitionKey),
    commit: async tx => {
      writes.push(tx);
      for (const op of tx) if (op.Put) rows.set(op.Put.Item.PartitionKey, op.Put.Item);
    },
  };
  await announce({ ...body, challengeId: "d".repeat(64) }, db, now);
  await announce({ ...body, serverId: "wrong" }, db, now);
  await announce(body, db, now + 120);
  row.dm_support_device.hardware_uuid = randomUUID();
  await announce(body, db, now);
  assert.equal(writes.length, 0);
  row.dm_support_device.hardware_uuid = hardware;
  await announce(body, db, now);
  assert.equal(writes.length, 1);
  assert.equal(writes[0][0].ConditionCheck.ExpressionAttributeValues[":key"], keyId);
  const offer = rows.get("OFFER#group");
  assert.equal(offer.ComputerName, "renamed-kds");
  assert.equal(offer.ServerId, "server-2");
  assert.equal(offer.ChallengeId, undefined);
  assert.equal(offer.PublicKey, undefined);
  rows.set("CONSENT#group", { ...offer, MembershipHash: "a".repeat(64), ExpiresAt: now + 600 });
  let signed;
  await processConsent(
    "group",
    installationId,
    db,
    msg => {
      const sig = sign("sha256", msg, issuer.privateKey);
      signed = msg.toString() + "." + sig.toString("base64url");
      return sig;
    },
    () => now,
  );
  assert.equal(writes.length, 2);
  assert.equal(writes[1].at(-1).Put.Item.InstallationId, installationId);
  const valid = await verifyCloudDevice(signed, b64(issuer.publicKey), async () => ({
    group: { S: "group" },
    active: { BOOL: true },
    applicationFamily: { S: "kds" },
    dm_support_device: { M: { revision: { S: revision } } },
  }));
  assert.equal(valid.storeCode, "store");
});
