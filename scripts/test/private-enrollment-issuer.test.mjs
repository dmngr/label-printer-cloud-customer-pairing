import test from "node:test";
import assert from "node:assert/strict";
import { createDecipheriv, generateKeyPairSync, privateDecrypt, sign, randomUUID, constants } from "node:crypto";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { processConsent, handler } = require("../../enrollment-issuer");
const { verifyCloudDevice } = require("../../dist/lib/cloud-issued-credential");
const proc = generateKeyPairSync("rsa", { modulusLength: 2048 }),
  issuer = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const publicKey = issuer.publicKey.export({ format: "der", type: "spki" }).toString("base64");

function setup(panel = false) {
  const group = panel ? "crats" : "group-a";
  const installationId = panel ? "e21d23cf-b9d7-47ad-a8d4-087cc48b71d5" : randomUUID(),
    revision = randomUUID(),
    now = panel ? 1800000000 : 100000;
  const target = {
    InstallationId: installationId,
    StoreCode: panel ? "193624" : "store-a",
    ServerId: panel ? "kds-crats-aristot-kds2-193624" : "kds-2",
    Generation: randomUUID(),
    ExpiresAt: now + 60,
  };
  /** @type {typeof target & { MembershipHash: string, DispatchedAt?: number }} */
  const consent = { ...target, MembershipHash: "a".repeat(64) };
  const offer = { ...target, ...(panel && { ComputerName: "crats-aristot-kds2" }), SourceKey: "b".repeat(64) };
  const proof = {
    ManagedKeyId: "e".repeat(64),
    ...offer,
    NodeId: "node//" + "A".repeat(64),
    HardwareUuid: randomUUID(),
    Revision: revision,
    ComputerName: panel ? "crats-aristot-kds2" : "KDS2",
    ChallengeId: "c".repeat(64),
    PublicKey: proc.publicKey.export({ format: "pem", type: "spki" }),
  };
  /** @type {Map<string, object>} */
  const rows = new Map();
  rows.set("CONSENT#" + group, consent);
  rows.set("OFFER#" + group, offer);
  rows.set("ATTEST#" + group, proof);
  const commits = [];
  const db = {
    get: async (_, key) => rows.get(key.PartitionKey),
    commit: async tx => {
      commits.push(tx);
      consent.DispatchedAt = now;
    },
  };
  const dispatch = () =>
    processConsent(
      group,
      installationId,
      db,
      msg => sign("sha256", msg, issuer.privateKey),
      () => now,
    );
  return { db, rows, dispatch, consent, offer, proof, commits, installationId, revision };
}
test("a single consent delivers only a process-sealed device credential and all final conditions are present", async () => {
  const f = setup();
  await f.dispatch();
  await f.dispatch();
  assert.equal(f.commits.length, 1);
  const [member, activeKey, registered, device, offer, attest, consent, mail] = f.commits[0];
  assert.equal(activeKey.ConditionCheck.ExpressionAttributeValues[":key"], f.proof.ManagedKeyId);
  assert.equal(member.ConditionCheck.Key.TokenHash, f.consent.MembershipHash);
  assert.equal(registered.ConditionCheck.ExpressionAttributeValues[":rev"], f.revision);
  assert.equal(registered.ConditionCheck.ExpressionAttributeValues[":n"], f.proof.NodeId);
  assert.equal(registered.ConditionCheck.ExpressionAttributeValues[":u"], f.proof.HardwareUuid);
  assert.equal(device.ConditionCheck.ConditionExpression, "attribute_not_exists(DeviceCode)");
  assert.match(offer.ConditionCheck.ConditionExpression, /ExpiresAt > :now/);
  assert.equal(attest.ConditionCheck.ExpressionAttributeValues[":pk"], f.proof.PublicKey);
  assert.match(consent.Update.ConditionExpression, /attribute_not_exists\(DispatchedAt\)/);
  assert.equal(mail.Put.Item.InstallationId, f.installationId);
  assert.equal(mail.Put.ConditionExpression, "attribute_not_exists(PartitionKey)");
  const envelope = JSON.parse(mail.Put.Item.Envelope);
  const key = privateDecrypt(
    { key: proc.privateKey, oaepHash: "sha256", padding: constants.RSA_PKCS1_OAEP_PADDING },
    Buffer.from(envelope.key, "base64"),
  );
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.nonce, "base64"));
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
  decipher.setAAD(Buffer.from("label-ninja/enrollment/v1"));
  const grant = JSON.parse(Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, "base64")), decipher.final()]).toString("utf8"));
  assert.equal(grant.challengeId, f.proof.ChallengeId);
  assert.equal(grant.installationId, f.installationId);
  assert.equal(grant.deviceCode, "installation-" + f.installationId);
  assert.equal(JSON.stringify(f.commits).includes(grant.credential), false);
  assert.equal(
    (
      await verifyCloudDevice(grant.credential, publicKey, async () => ({
        group: { S: "group-a" },
        active: { BOOL: true },
        applicationFamily: { S: "kds" },
        dm_support_device: { M: { revision: { S: f.revision } } },
      }))
    ).storeCode,
    "store-a",
  );
});
test("stale, missing, expired or changed proof cannot deliver", async () => {
  for (const change of [
    f => delete f.consent.StoreCode,
    f => delete f.consent.MembershipHash,
    f => (f.offer.Generation = randomUUID()),
    f => (f.proof.SourceKey = "d".repeat(64)),
    f => (f.proof.ExpiresAt = 99999),
    f => (f.proof.ServerId = "other"),
    f => (f.proof.Revision = ""),
  ]) {
    const f = setup();
    change(f);
    await f.dispatch();
    assert.equal(f.commits.length, 0);
  }
  assert.deepEqual(await handler({ Records: [{ eventSource: "aws:apigateway", eventName: "INSERT" }] }), {
    batchItemFailures: [],
  });
});
test("workforce dispatch requires both the original group membership and the same store assignment at commit", async () => {
  const f = setup();
  const c = f.consent;
  Object.assign(c, {
    AuthorityKind: "workforce-v1",
    GrantScope: "installation",
    ParentMember: c.MembershipHash,
    SubjectId: "b".repeat(64),
    GrantRevision: randomUUID(),
  });
  delete c.MembershipHash;
  await f.dispatch();
  assert.equal(f.commits.length, 1);
  const tx = f.commits[0];
  assert.equal(tx[0].ConditionCheck.Key.TokenHash, c.ParentMember);
  const assignment = tx[1].ConditionCheck;
  assert.deepEqual(assignment.Key, { PartitionKey: "TECH#group-a", InstallationId: c.StoreCode + "/" + c.SubjectId });
  assert.equal(assignment.ExpressionAttributeValues[":r"], c.GrantRevision);
  assert.equal(assignment.ExpressionAttributeValues[":i"], f.installationId);
  const write = tx.find(item => item.Update).Update;
  assert.match(write.ConditionExpression, /GrantRevision = :revision/);
  assert.match(write.ConditionExpression, /ExpiresAt > :when/);
  assert.match(write.ConditionExpression, /attribute_not_exists\(MembershipHash\)/);
});
test("an unknown, mixed, unowned or expired workforce consent cannot reach dispatch", async () => {
  for (const diff of [{ AuthorityKind: "other" }, { AuthorityKind: "workforce-v1" }, { ParentMember: "a".repeat(64) }]) {
    const f = setup();
    Object.assign(f.consent, diff);
    await f.dispatch();
    assert.equal(f.commits.length, 0);
  }
  const f = setup();
  Object.assign(f.consent, {
    AuthorityKind: "workforce-v1",
    ParentMember: f.consent.MembershipHash,
    SubjectId: "b".repeat(64),
    GrantRevision: randomUUID(),
    ExpiresAt: 99999,
  });
  delete f.consent.MembershipHash;
  await f.dispatch();
  assert.equal(f.commits.length, 0);
});

test("a store-scoped grant is evaluated against the attested store at dispatch", async () => {
  const f = setup();
  Object.assign(f.consent, {
    AuthorityKind: "workforce-v1",
    GrantScope: "store",
    ParentMember: f.consent.MembershipHash,
    SubjectId: "b".repeat(64),
    GrantRevision: randomUUID(),
  });
  delete f.consent.MembershipHash;
  await f.dispatch();
  const assignment = f.commits[0][1].ConditionCheck;
  assert.equal(assignment.ExpressionAttributeValues[":scope"], "store");
  assert.equal(assignment.ExpressionAttributeValues[":store"], f.consent.StoreCode);
  assert.match(assignment.ConditionExpression, /StoreCode = :store/);
  assert.ok(!assignment.ConditionExpression.includes("AllowedInstallation"));
  assert.equal(f.commits[0].find(x => x.Update).Update.ExpressionAttributeValues[":scope"], "store");
});

test("Panel consent dispatch atomically requires both the office approval and current store administrator", async () => {
  const f = setup(true);
  delete f.consent.MembershipHash;
  Object.assign(f.consent, { AuthorityKind: "panel-office-v2", PanelRequest: "office2.1800000200." + "b".repeat(64), PanelUserId: "pilot-fixture" });
  await f.dispatch();
  assert.equal(f.commits.length, 1);
  const checks = f.commits[0].map(item => item.ConditionCheck).filter(Boolean);
  const panel = checks.find(c => c.TableName === "paneldelivery_users"),
    office = checks.find(c => c.TableName === "DMPanelLabelNinjaOfficeApprovals");
  assert.deepEqual(panel.Key, { group: "crats", user_id: "pilot-fixture" });
  assert.match(panel.ConditionExpression, /superadmin=:yes/);
  assert.match(office.ConditionExpression, /attribute_not_exists\(RevokedAt\)/);
  assert.equal(office.Key.Office, "DM-SOFT#193624");
  assert.equal(office.ExpressionAttributeValues[":i"], f.installationId);
  assert.equal(
    checks.some(c => c.TableName === "DMLabelPrinterCloudCustomerTokens"),
    false,
  );
  f.consent.StoreCode = "303985";
  await f.dispatch();
  assert.equal(f.commits.length, 1);
  f.consent.StoreCode = "193624";
  f.consent.ParentMember = "b".repeat(64);
  await f.dispatch();
  assert.equal(f.commits.length, 1);
});

test("store Panel dispatch is fenced by the independent integration revision, live role and device evidence", async () => {
  function storeFixture() {
    const f = setup(true);
    delete f.consent.MembershipHash;
    Object.assign(f.consent, {
      AuthorityKind: "panel-store-v1",
      PanelUserId: "store-admin",
      IntegrationHash: "f".repeat(64),
      GrantRevision: 7,
      RequestedAt: 1800000000,
    });
    return f;
  }
  const f = storeFixture();
  await f.dispatch();
  await f.dispatch();
  assert.equal(f.commits.length, 1);
  const checks = f.commits[0].map(i => i.ConditionCheck).filter(Boolean);
  const grant = checks.find(i => i.TableName === "DMLabelPrinterCloudSystemsGrants");
  assert.deepEqual(grant.Key, { TokenHash: "f".repeat(64) });
  assert.equal(grant.ExpressionAttributeValues[":scope"], "commission:kds:" + f.installationId);
  assert.equal(grant.ExpressionAttributeValues[":rev"], 7);
  assert.match(grant.ConditionExpression, /Enabled=:yes/);
  assert.equal(checks.find(i => i.TableName === "paneldelivery_users").Key.user_id, "store-admin");
  assert.ok(checks.some(i => i.TableName === "localservers"));
  assert.equal(
    checks.some(i => i.TableName === "DMPanelLabelNinjaOfficeApprovals"),
    false,
  );
  for (const patch of [
    { GrantRevision: 0 },
    { MembershipHash: "a".repeat(64) },
    { PanelRequest: "unexpected" },
    { StoreCode: "303985" },
    { ServerId: "other" },
    { IntegrationHash: "unregistered" },
    { ExpiresAt: 1800000300 },
  ]) {
    const x = storeFixture();
    Object.assign(x.consent, patch);
    await x.dispatch();
    assert.equal(x.commits.length, 0);
  }
  const x = storeFixture();
  x.proof.ComputerName = "different";
  await x.dispatch();
  assert.equal(x.commits.length, 0);
});

test("an inventory pairing binds the selected installation, store, principal and independent product scope at issuance", async () => {
  const f = setup();
  delete f.consent.MembershipHash;
  Object.assign(f.consent, {
    AuthorityKind: "panel-inventory-v1",
    PanelUserId: "store-admin",
    IntegrationHash: "f".repeat(64),
    GrantRevision: 7,
    RequestedAt: 100000,
    ExpiresAt: 100090,
  });
  f.offer.ComputerName = f.proof.ComputerName;
  await f.dispatch();
  assert.equal(f.commits.length, 1);
  const grant = f.commits[0].map(x => x.ConditionCheck).find(x => x?.TableName === "DMLabelPrinterCloudSystemsGrants");
  assert.equal(grant.ExpressionAttributeValues[":scope"], "commission:kds:" + f.installationId);
  assert.deepEqual(grant.ExpressionAttributeValues[":stores"], [f.consent.StoreCode]);
  assert.equal(f.commits[0].find(x => x.Update).Update.ExpressionAttributeValues[":kind"], "panel-inventory-v1");
});

function sessionFixture(chain = false) {
  const f = setup();
  delete f.consent.MembershipHash;
  Object.assign(f.consent, {
    PanelUserId: "store-admin",
    AuthorityKind: chain ? "panel-session-chain-v1" : "panel-session-kds-v1",
    StoreCode: "654321",
    RequestedAt: 100000,
    ExpiresAt: 100055,
  });
  f.offer.ComputerName = f.proof.ComputerName;
  if (chain) {
    for (const row of [f.offer, f.proof]) {
      delete row.StoreCode;
      row.ServerId = f.consent.ServerId = "label-ninja:" + f.installationId;
    }
    f.rows.delete("OFFER#group-a");
    f.rows.delete("ATTEST#group-a");
    f.rows.set("UNASSIGNED#group-a", f.offer);
    f.rows.set("CHAIN-ATTEST#group-a", f.proof);
  } else f.proof.StoreCode = f.offer.StoreCode = f.consent.StoreCode;
  const deliver = (scope = "managed-fleet") =>
    processConsent(
      "group-a",
      f.installationId,
      f.db,
      msg => sign("sha256", msg, issuer.privateKey),
      () => 100000,
      scope,
    );
  return { ...f, deliver };
}
test("a verified Panel session requires live store authority and exact physical KDS at the atomic handoff, without a grant", async () => {
  const f = sessionFixture();
  await f.deliver("");
  await f.deliver(randomUUID());
  assert.equal(f.commits.length, 0);
  await f.deliver(f.installationId);
  await f.deliver();
  assert.equal(f.commits.length, 1);
  const tx = f.commits[0],
    checks = tx.filter(t => t.ConditionCheck).map(t => t.ConditionCheck);
  assert.deepEqual(checks[0].Key, { group: "group-a", user_id: "store-admin" });
  assert.equal(checks[0].TableName, "paneldelivery_users");
  assert.match(checks[0].ConditionExpression, /superadmin=:yes/);
  assert.equal(checks[0].ExpressionAttributeValues[":store"], "654321");
  assert.ok(!checks.some(c => c.TableName.includes("SystemsGrants")));
  const claim = checks.find(c => c.TableName === "DMKdsManagedDeviceClaims");
  assert.equal(claim.Key.IdentityKey, "NODE#" + f.proof.NodeId);
  assert.equal(claim.ExpressionAttributeValues[":server"], f.proof.ServerId);
  assert.equal(checks.find(c => c.TableName === "localservers").ExpressionAttributeValues[":rev"], f.revision);
  assert.ok(checks.some(c => c.Key.PartitionKey === "LABEL-ALLOCATION#" + f.installationId));
  const update = tx.find(t => t.Update).Update;
  assert.match(update.ConditionExpression, /attribute_not_exists\(IntegrationHash\)/);
  assert.equal(update.ExpressionAttributeValues[":requested"], 100000);
  assert.equal(tx.filter(t => t.Put).length, 1);
  assert.ok(tx.at(-1).Put.Item.PartitionKey.startsWith("PICKUP#"));
});
test("no session crossover, stale decision or mixed authority can issue a credential", async () => {
  for (const fragment of [
    { GrantRevision: 1 },
    { IntegrationHash: "a".repeat(64) },
    { CommissionScope: "commission:unassigned" },
    { PanelRequest: "unexpected" },
    { MembershipHash: "a".repeat(64) },
    { RequestedAt: 99000 },
    { RequestedAt: 100001 },
    { ExpiresAt: 100061 },
    { PanelUserId: "" },
    { PanelUserId: "x".repeat(129) },
    { StoreCode: "999999" },
    { Generation: randomUUID() },
  ]) {
    const f = sessionFixture();
    Object.assign(f.consent, fragment);
    await f.deliver();
    assert.equal(f.commits.length, 0);
  }
});
test("unassigned selection requires a new managed chain check and a single allocation with no KDS claim", async () => {
  const f = sessionFixture(true);
  f.db.confirmChain = async () => false;
  await f.deliver();
  assert.equal(f.commits.length, 0);
  f.db.confirmChain = async (group, id, generation, store) =>
    group === "group-a" && id === f.installationId && generation === f.consent.Generation && store === f.consent.StoreCode;
  await f.deliver();
  assert.equal(f.commits.length, 1);
  const tx = f.commits[0],
    allocation = tx.find(t => t.Put?.Item.GroupId).Put;
  assert.equal(allocation.Item.GrantedBy, "store-admin");
  assert.equal(allocation.Item.StoreCode, "654321");
  assert.match(allocation.ConditionExpression, /attribute_not_exists/);
  assert.equal(
    tx.find(t => t.ConditionCheck?.TableName === "DMKdsManagedDeviceClaims").ConditionCheck.ConditionExpression,
    "attribute_not_exists(IdentityKey)",
  );
});
