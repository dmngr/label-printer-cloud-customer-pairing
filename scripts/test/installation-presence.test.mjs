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
  const localIps = ["192.168.1.12", "fd00::12"];
  const v2 = [
    "label-ninja/installation-presence/v2",
    installationId,
    keyId,
    body.challengeId,
    body.publicKey,
    body.expiresAt,
    "test-pc",
    localIps.join(","),
  ].join("\n");
  const presence = {
    ...body,
    hostname: "test-pc",
    observedIp: "203.0.113.20",
    localIps,
    signature: sign("sha256", Buffer.from(v2), managed.privateKey).toString("base64"),
  };
  assert.equal(await announce({ ...presence, localIps: ["192.168.1.15"] }, db, now), "bad_signature");
  assert.equal(await announce(presence, db, now, installationId), "accepted");
  assert.deepEqual(rows.get("OFFER#group").LocalIps, localIps);
  assert.equal(rows.get("OFFER#group").ExternalIp, "203.0.113.20");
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
  assert.equal(writes.length, 3);
  assert.equal(writes[2].at(-1).Put.Item.InstallationId, installationId);
  const valid = await verifyCloudDevice(signed, b64(issuer.publicKey), async () => ({
    group: { S: "group" },
    active: { BOOL: true },
    applicationFamily: { S: "kds" },
    dm_support_device: { M: { revision: { S: revision } } },
  }));
  const unassigned = {
    ...db,
    confirmedChain: async () => "group",
    get: async (table, key) => (table === "DMKdsManagedDeviceClaims" ? undefined : db.get(table, key)),
  };
  assert.equal(await announce(presence, unassigned, now, randomUUID()), "no_device_claim");
  assert.equal(await announce(presence, unassigned, now, installationId), "accepted");
  assert.equal(await announce(presence, { ...unassigned, confirmedChain: async () => undefined }, now, installationId), "no_device_claim");
  const pending = rows.get("UNASSIGNED#group");
  assert.equal(pending.ComputerName, "test-pc");
  assert.equal(pending.ExpiresAt, presence.expiresAt);
  assert.deepEqual(pending.LocalIps, localIps);
  assert.equal(pending.StoreCode, undefined);
  assert.equal(pending.PublicKey, undefined);
  assert.equal(writes.at(-1).filter(op => op.Put).length, 2);
  const { confirmCandidate } = require("../../enrollment-verifier");
  const check = { operation: "confirm-managed-chain", installationId, generation: pending.Generation, group: "group" };
  const registry = {
    ...unassigned,
    get: async (t, k) =>
      k.PartitionKey === "NODEKEY#" + node
        ? { ManagedInstallationId: installationId, ManagedKeyId: keyId, HardwareUuid: hardware }
        : unassigned.get(t, k),
  };
  assert.equal(await confirmCandidate(check, registry, now), true);
  assert.equal(await confirmCandidate({ ...check, group: "other" }, registry, now), false);
  assert.equal(await confirmCandidate(check, { ...registry, confirmedChain: async () => "different" }, now), false);
  assert.equal(await confirmCandidate(check, registry, now + 120), false);
  const scoped = { ...registry, confirmedChain: async () => ({ group: "group", store: "123456" }) };
  assert.equal(await announce(presence, scoped, now, installationId), "accepted");
  const limited = rows.get("UNASSIGNED#group");
  assert.notEqual(limited.Generation, pending.Generation);
  assert.equal(limited.RestrictedStoreCode, "123456");
  assert.equal(rows.get("CHAIN-ATTEST#group").RestrictedStoreCode, "123456");
  const request = { ...check, generation: limited.Generation };
  assert.equal(await confirmCandidate(request, scoped, now), false);
  assert.equal(await confirmCandidate({ ...request, store: "654321" }, scoped, now), false);
  assert.equal(await confirmCandidate({ ...request, store: "123456" }, scoped, now), true);
  assert.equal(await confirmCandidate({ ...request, store: "123456" }, registry, now), false);
  assert.equal(await confirmCandidate({ ...check, store: "123456" }, scoped, now), false);
  assert.equal(await confirmCandidate({ ...request, store: "123456" }, { ...scoped, confirmedChain: async () => undefined }, now), false);
  assert.equal(await announce(presence, unassigned, now, installationId), "accepted");
  assert.equal(await confirmCandidate(check, registry, now), true);
  rows.set("CONSENT#group", {
    InstallationId: installationId,
    Generation: pending.Generation,
    StoreCode: "193624",
    ServerId: pending.ServerId,
    AuthorityKind: "panel-chain-v1",
    CommissionScope: "commission:unassigned:" + installationId,
    GrantRevision: 1,
    IntegrationHash: "a".repeat(64),
    PanelUserId: "account",
    RequestedAt: now,
    ExpiresAt: now + 90,
  });
  let confirmed = false;
  const dispatch = async () =>
    processConsent(
      "group",
      installationId,
      { ...registry, confirmChain: async () => confirmed },
      msg => sign("sha256", msg, issuer.privateKey),
      () => now,
    );
  const before = writes.length;
  await dispatch();
  assert.equal(writes.length, before);
  confirmed = true;
  await dispatch();
  assert.equal(writes.length, before + 1);
  const tx = writes.at(-1),
    binding = tx.find(op => op.Put?.Item.PartitionKey === "LABEL-ALLOCATION#" + installationId);
  assert.equal(binding.Put.Item.StoreCode, "193624");
  assert.equal(binding.Put.Item.GroupId, "group");
  assert.equal(binding.Put.ConditionExpression, "attribute_not_exists(PartitionKey)");
  assert.ok(tx.find(op => op.ConditionCheck?.TableName === "DMKdsManagedDeviceClaims"));
  assert.equal(
    tx.find(op => op.ConditionCheck?.TableName === "DMLabelPrinterCloudSystemsGrants").ConditionCheck.ExpressionAttributeValues[":scope"],
    "commission:unassigned:" + installationId,
  );
  assert.ok(tx.find(op => op.Put?.Item.Envelope));
  assert.equal(valid.storeCode, "store");

});

test("the chain reader binds both hardware identifiers to the management server response", async () => {
  const { confirmedChain } = require("../../enrollment-verifier/support-chain");
  const node = "node//" + "A".repeat(64),
    hardware = randomUUID();
  const answer = { nodeId: node, hardwareUuid: hardware, confirmedGroup: "crats" };
  const lookup = (reply, status = 200) =>
    confirmedChain(
      node,
      hardware,
      async () => "fixture",
      async (url, options) => {
        assert.equal(new URL(String(url)).hostname, "dmsupport.gr");
        assert.equal(options.redirect, "error");
        return Response.json(reply, { status });
      },
    );
  assert.equal(await lookup(answer), "crats");
  const confirmedLabelStore = { group: "demo", store: "123456" };
  const restricted = { nodeId: node, hardwareUuid: hardware, confirmedLabelStore };
  assert.deepEqual(await lookup(restricted), confirmedLabelStore);
  for (const bad of [{ confirmedGroup: "demo" }, { hardwareUuid: randomUUID() }, { nodeId: "other" },
    { confirmedLabelStore: { group: "demo", store: "*" } }, { confirmedLabelStore: { group: "demo" } }])
    assert.equal(await lookup({ ...restricted, ...bad }), undefined);
  assert.equal(await lookup({ ...answer, nodeId: "node//" + "B".repeat(64) }), undefined);
  assert.equal(await lookup({ ...answer, hardwareUuid: randomUUID() }), undefined);
  assert.equal(await lookup({ ...answer, confirmedGroup: "other/crats" }), undefined);
  assert.equal(await lookup({}, 409), undefined);
  await assert.rejects(lookup({}, 503), /managed_inventory_unavailable/);
});

test("network listing and pairing require the same live managed KDS claim and attestation", async () => {
  const { confirmStore } = require("../../enrollment-verifier");
  const installationId = randomUUID(),
    generation = randomUUID(),
    rev = randomUUID(),
    hw = randomUUID(),
    node = "node//" + "Z".repeat(64);
  const req = { operation: "confirm-managed-store", group: "group-a", store: "654321", installationId, generation };
  const proof = {
    Generation: generation,
    StoreCode: req.store,
    ServerId: "kds",
    NodeId: node,
    HardwareUuid: hw,
    ManagedKeyId: "b".repeat(64),
    Revision: rev,
    ComputerName: "pc",
    ExpiresAt: now + 60,
  };
  const records = {
    "ATTEST#group-a": proof,
    ["NODEKEY#" + node]: { ManagedInstallationId: installationId, ManagedKeyId: proof.ManagedKeyId, HardwareUuid: hw },
    DMKdsManagedDeviceClaims: { store_id: req.store, server_id: "kds" },
    localservers: {
      group: req.group,
      applicationFamily: "kds",
      active: true,
      hostname: "pc",
      dm_support_device: { node_id: node, hardware_uuid: hw, revision: rev },
    },
  };
  const allocation = "LABEL-ALLOCATION#" + installationId;
  let allocated = false;
  const db = { get: async (table, key) => (key.PartitionKey === allocation ? (allocated ? {} : undefined) : records[key.PartitionKey ?? table]) };
  const confirm = (body = req, scope = "managed-fleet") => confirmStore(body, db, now, scope);
  assert.equal(await confirm(), true);
  assert.equal(await confirm(req, installationId), true);
  assert.equal(await confirm(req, ""), false);
  assert.equal(await confirm({ ...req, store: "123456" }), false);
  assert.equal(await confirm({ ...req, group: "group-b" }), false);
  assert.equal(await confirm({ ...req, generation: randomUUID() }), false);
  assert.equal(await confirm({ ...req, ip: "203.0.113.1" }), false);
  /** @type {Array<[Record<string, unknown>,string,unknown]>} */
  const changes = [
    [proof, "ExpiresAt", now],
    [records.localservers, "active", false],
    [records.localservers.dm_support_device, "revision", randomUUID()],
    [records.DMKdsManagedDeviceClaims, "server_id", "other"],
    [records["NODEKEY#" + node], "HardwareUuid", randomUUID()],
  ];
  for (const [row, key, value] of changes) {
    const before = row[key];
    row[key] = value;
    assert.equal(await confirm(), false);
    row[key] = before;
  }
  allocated = true;
  assert.equal(await confirm(), false);
});
