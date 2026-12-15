"use strict";
const { isIP } = require("node:net");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const table = "DMLabelPrinterCloudEnrollments";
const hash = data => crypto.createHash("sha256").update(data).digest("hex");
const id = /^[\w.:-]{1,128}$/;
const uuid4 = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const hex = /^[a-f0-9]{64}$/;
function decode(value, max) {
  if (typeof value !== "string" || value.length > max || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return;
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") === value) return bytes;
}
async function announce(body, db, now = Math.floor(Date.now() / 1000), inventoryScope = process.env.PANEL_INVENTORY_INSTALLATION) {
  if (!body || typeof body !== "object") return "invalid_request";
  const { observedIp, ...signed } = body;
  const hasNetwork = Object.hasOwn(signed, "localIps");
  const fields = hasNetwork
    ? "challengeId,expiresAt,hostname,installationId,keyId,localIps,publicKey,signature"
    : "challengeId,expiresAt,installationId,keyId,publicKey,signature";
  if (Object.keys(signed).sort().join(",") !== fields || (observedIp !== undefined && (typeof observedIp !== "string" || !isIP(observedIp))))
    return "invalid_request";
  if (
    hasNetwork &&
    (typeof signed.hostname !== "string" ||
      !/^[\w.-]{1,63}$/.test(signed.hostname) ||
      !Array.isArray(signed.localIps) ||
      signed.localIps.length > 8 ||
      !signed.localIps.every(ip => typeof ip === "string" && ip.length <= 45 && isIP(ip)))
  )
    return "invalid_request";
  const { installationId, keyId, challengeId, publicKey, expiresAt, signature } = body;
  if (!uuid4.test(installationId) || !hex.test(keyId) || !hex.test(challengeId) || !Number.isSafeInteger(expiresAt)) return "invalid_request";
  if (expiresAt <= now + 10 || expiresAt > now + 305) return "expiry_out_of_window";
  const rsaDer = decode(publicKey, 400),
    sig = decode(signature, 100);
  if (!rsaDer || !sig) return "invalid_request";
  const includeNetwork = inventoryScope === installationId || inventoryScope === "managed-fleet";
  const boundKey = { PartitionKey: "KEY#" + keyId, InstallationId: installationId };
  const receipt = await db.get(table, boundKey);
  const der = decode(receipt?.PublicSpki, 150);
  if (!der || hash(der) !== keyId) return "unknown_key";
  let rsa;
  try {
    const key = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
    if (
      key.asymmetricKeyType !== "ec" ||
      key.asymmetricKeyDetails.namedCurve !== "prime256v1" ||
      !crypto.verify(
        "sha256",
        Buffer.from(
          [
            hasNetwork ? "label-ninja/installation-presence/v2" : "label-ninja/installation-presence/v1",
            installationId,
            keyId,
            challengeId,
            publicKey,
            expiresAt,
            ...(hasNetwork ? [signed.hostname, signed.localIps.join(",")] : []),
          ].join("\n"),
        ),
        key,
        sig,
      )
    )
      return "bad_signature";
    rsa = crypto.createPublicKey({ key: rsaDer, format: "der", type: "spki" });
    if (
      rsa.asymmetricKeyType !== "rsa" ||
      rsa.asymmetricKeyDetails.modulusLength !== 2048 ||
      !rsa.export({ type: "spki", format: "der" }).equals(rsaDer)
    )
      return "invalid_process_key";
  } catch {
    return "invalid_key_material";
  }
  const node = receipt.NodeId,
    hw = receipt.HardwareUuid;
  if (typeof node !== "string" || !/^node\/[^/]*\/[A-Za-z0-9@$]{64}$/.test(node) || typeof hw !== "string") return "invalid_registration";
  const claimKey = { IdentityKey: "NODE#" + node };
  const claim = await db.get("DMKdsManagedDeviceClaims", claimKey);
  // A managed identity may have no store yet. Publish only short-lived inventory;
  // neither this record nor its network addresses are issuer evidence or consent.
  if (!claim) {
    if (!includeNetwork) return "no_device_claim";
    const scope = await db.confirmedChain(node, hw);
    const group = typeof scope === "string" ? scope : scope?.group;
    const restricted = typeof scope === "string" ? undefined : scope?.store;
    if (!group || (typeof scope !== "string" && !restricted)) return "no_device_claim";
    const source = hash(JSON.stringify([node, hw, keyId, group, ...(restricted ? [restricted] : [])]));
    const digest = hash(JSON.stringify([source, challengeId, publicKey, expiresAt]));
    const gen = [digest.slice(0, 8), digest.slice(8, 12), digest.slice(12, 16), digest.slice(16, 20), digest.slice(20, 32)].join("-");
    const candidate = {
      InstallationId: installationId,
      ServerId: "label-ninja:" + installationId,
      ...(restricted && { RestrictedStoreCode: restricted }),
      Generation: gen,
      ComputerName: hasNetwork ? signed.hostname : installationId,
      SeenAt: now,
      ExpiresAt: expiresAt,
      SourceKey: source,
      NodeId: node,
      HardwareUuid: hw,
      ManagedKeyId: keyId,
      ...(observedIp && { ExternalIp: observedIp }),
      ...(hasNetwork && { LocalIps: signed.localIps }),
    };
    const written = await db.commit([
      {
        ConditionCheck: {
          TableName: table,
          Key: { PartitionKey: "NODEKEY#" + node, InstallationId: "ACTIVE" },
          ConditionExpression: "ManagedKeyId=:k AND ManagedInstallationId=:i AND HardwareUuid=:h",
          ExpressionAttributeValues: { ":k": keyId, ":i": installationId, ":h": hw },
        },
      },
      {
        ConditionCheck: {
          TableName: table,
          Key: { PartitionKey: "LABEL-ALLOCATION#" + installationId, InstallationId: "ACTIVE" },
          ConditionExpression: "attribute_not_exists(PartitionKey)",
        },
      },
      { ConditionCheck: { TableName: "DMKdsManagedDeviceClaims", Key: claimKey, ConditionExpression: "attribute_not_exists(IdentityKey)" } },
      {
        ConditionCheck: {
          TableName: "DMLabelPrinterCloudDevices",
          Key: { DeviceCode: "installation-" + installationId },
          ConditionExpression: "attribute_not_exists(DeviceCode)",
        },
      },
      {
        Put: {
          TableName: table,
          Item: { ...candidate, PartitionKey: "UNASSIGNED#" + group },
          ConditionExpression: "attribute_not_exists(PartitionKey) OR ExpiresAt <= :expiry",
          ExpressionAttributeValues: { ":expiry": expiresAt },
        },
      },
      {
        Put: {
          TableName: table,
          Item: {
            ...candidate,
            PartitionKey: "CHAIN-ATTEST#" + group,
            PublicKey: rsa.export({ type: "spki", format: "pem" }),
            ChallengeId: challengeId,
          },
          ConditionExpression: "attribute_not_exists(PartitionKey) OR ExpiresAt <= :expiry",
          ExpressionAttributeValues: { ":expiry": expiresAt },
        },
      },
    ]);
    return written === false ? "conflict" : "accepted";
  }
  if (![claim.store_id, claim.server_id].every(v => typeof v === "string" && id.test(v))) return "no_device_claim";
  const localKey = { store_id: claim.store_id, server_id: claim.server_id };
  const row = await db.get("localservers", localKey),
    managed = row?.dm_support_device;
  if (
    row?.active !== true ||
    row.applicationFamily !== "kds" ||
    typeof row.group !== "string" ||
    !id.test(row.group) ||
    !managed ||
    managed.node_id !== node ||
    managed.hardware_uuid !== hw ||
    !uuid4.test(managed.revision) ||
    typeof row.hostname !== "string" ||
    !/^[\w.-]{1,63}$/.test(row.hostname)
  )
    return "not_managed_kds";
  const group = row.group,
    rev = managed.revision;
  const owner = hash(JSON.stringify([node, hw, claim.store_id, claim.server_id, rev]));
  const digest = hash(JSON.stringify(["label-ninja/managed-presence/v1", owner, group, installationId, keyId, challengeId, hash(rsaDer), expiresAt]));
  const gen = [digest.slice(0, 8), digest.slice(8, 12), digest.slice(12, 16), digest.slice(16, 20), digest.slice(20, 32)].join("-");
  const offer = {
    PartitionKey: "OFFER#" + group,
    InstallationId: installationId,
    StoreCode: claim.store_id,
    ServerId: claim.server_id,
    Generation: gen,
    ComputerName: row.hostname,
    SourceKey: owner,
    ...(includeNetwork && { SeenAt: now, ...(observedIp && { ExternalIp: observedIp }), ...(hasNetwork && { LocalIps: signed.localIps }) }),
    ExpiresAt: expiresAt,
  };
  const evidence = {
    ...offer,
    PartitionKey: "ATTEST#" + group,
    Revision: rev,
    HardwareUuid: hw,
    NodeId: node,
    PublicKey: rsa.export({ format: "pem", type: "spki" }),
    ChallengeId: challengeId,
    ManagedKeyId: keyId,
  };
  const written = await db.commit([
    {
      ConditionCheck: {
        TableName: table,
        Key: { PartitionKey: "NODEKEY#" + node, InstallationId: "ACTIVE" },
        ConditionExpression: "ManagedKeyId = :key AND ManagedInstallationId = :installation AND HardwareUuid = :hw",
        ExpressionAttributeValues: { ":key": keyId, ":installation": installationId, ":hw": hw },
      },
    },
    {
      ConditionCheck: {
        TableName: "localservers",
        Key: localKey,
        ConditionExpression:
          "#g = :g AND #a = :on AND applicationFamily = :kds AND dm_support_device.revision = :rev AND dm_support_device.node_id = :n AND dm_support_device.hardware_uuid = :u",
        ExpressionAttributeNames: { "#g": "group", "#a": "active" },
        ExpressionAttributeValues: { ":g": group, ":on": true, ":kds": "kds", ":rev": rev, ":n": node, ":u": hw },
      },
    },
    {
      Put: {
        TableName: table,
        Item: offer,
        ConditionExpression:
          "attribute_not_exists(PartitionKey) OR ExpiresAt <= :now OR (SourceKey = :owner AND (Generation = :gen OR ExpiresAt < :exp))",
        ExpressionAttributeValues: { ":owner": owner, ":now": now, ":exp": expiresAt, ":gen": gen },
      },
    },
    { Put: { TableName: table, Item: evidence } },
  ]);
  return written === false ? "conflict" : "accepted";
}
let store;
function runtime() {
  if (store) return store;
  const { DynamoDBClient } = require("@aws-sdk/client-dynamodb");
  const { DynamoDBDocumentClient, GetCommand, TransactWriteCommand } = require("@aws-sdk/lib-dynamodb");
  const client = DynamoDBDocumentClient.from(new DynamoDBClient({}));
  store = {
    confirmedChain: (node, hardware) => require("./support-chain").confirmedChain(node, hardware),
    get: async (TableName, Key) => {
      const projection =
        TableName === "localservers"
          ? {
              ProjectionExpression: "hostname,#g,#a,applicationFamily,dm_support_device",
              ExpressionAttributeNames: { "#g": "group", "#a": "active" },
            }
          : {};
      return (await client.send(new GetCommand({ TableName, Key, ConsistentRead: true, ...projection }))).Item;
    },
    commit: async TransactItems => {
      try {
        await client.send(new TransactWriteCommand({ TransactItems }));
      } catch (e) {
        if (
          e.name === "TransactionCanceledException" &&
          Array.isArray(e.CancellationReasons) &&
          e.CancellationReasons.some(r => r.Code === "ConditionalCheckFailed") &&
          e.CancellationReasons.every(r => !r.Code || ["None", "ConditionalCheckFailed"].includes(r.Code))
        )
          return false;
        throw e;
      }
    },
  };
  return store;
}
// This function is packaged from its own directory, so it reads the copy of the repository's custom_errors.policy.json kept
// beside this file; a test keeps the copy identical to the root file. Without it no handled error is suppressed.
let policy;
function policySuppresses(code) {
  if (policy === undefined) {
    try {
      policy = JSON.parse(fs.readFileSync(path.join(__dirname, "custom_errors.policy.json"), "utf8"));
    } catch {
      policy = null;
    }
  }
  const rule = policy?.errors?.[code]?.emit_requestid_success;
  return typeof rule === "boolean" ? rule : policy?.defaults?.emit_requestid_success === true;
}
function logHandledError(code, suppressed) {
  const payload = { v: 2, error_code: code, suppressed, policy_suppressed: suppressed };
  if (suppressed) payload.suppression_reason = "policy";
  console.log(`ACTION:SLACK_HANDLED_ERROR_HE1=${code}|${Buffer.from(JSON.stringify(payload)).toString("base64url")}`);
}
// Invoked only by the Customer API and the private issuer. Public adapter accepts signed announcement fields only.
async function confirmCandidate(body, db, now = Math.floor(Date.now() / 1000)) {
  if (
    !body ||
    !["generation,group,installationId,operation", "generation,group,installationId,operation,store"].includes(Object.keys(body).sort().join()) ||
    ("store" in body && (typeof body.store !== "string" || !id.test(body.store))) ||
    body.operation !== "confirm-managed-chain" ||
    typeof body.group !== "string" ||
    !/^[a-zA-Z0-9_-]{1,64}$/.test(body.group) ||
    !uuid4.test(body.installationId) ||
    !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(body.generation)
  )
    return false;
  const row = await db.get(table, { PartitionKey: "UNASSIGNED#" + body.group, InstallationId: body.installationId });
  if (
    !row ||
    row.Generation !== body.generation ||
    !Number.isSafeInteger(row.ExpiresAt) ||
    row.ExpiresAt <= now + 5 ||
    row.ExpiresAt > now + 305 ||
    !row.NodeId ||
    !row.HardwareUuid ||
    !hex.test(row.ManagedKeyId)
  )
    return false;
  const [active, kds, allocation, scope] = await Promise.all([
    db.get(table, { PartitionKey: "NODEKEY#" + row.NodeId, InstallationId: "ACTIVE" }),
    db.get("DMKdsManagedDeviceClaims", { IdentityKey: "NODE#" + row.NodeId }),
    db.get(table, { PartitionKey: "LABEL-ALLOCATION#" + body.installationId, InstallationId: "ACTIVE" }),
    db.confirmedChain(row.NodeId, row.HardwareUuid),
  ]);
  return (
    !allocation &&
    !kds &&
    active?.ManagedInstallationId === body.installationId &&
    active?.ManagedKeyId === row.ManagedKeyId &&
    active?.HardwareUuid === row.HardwareUuid &&
    (typeof scope === "string"
      ? scope === body.group && row.RestrictedStoreCode === undefined
      : scope?.group === body.group && !!scope.store && scope.store === body.store && row.RestrictedStoreCode === body.store)
  );
}
// A still-fresh announcement is not sufficient after a PC changes stores.
// Return a boolean only. Hardware, support identifiers and proof keys stay private.
async function confirmStore(body, db, now = Math.floor(Date.now() / 1000), scope = process.env.PANEL_INVENTORY_INSTALLATION) {
  if (
    !body ||
    Object.keys(body).sort().join() !== "generation,group,installationId,operation,store" ||
    body.operation !== "confirm-managed-store" ||
    typeof body.group !== "string" ||
    !/^[a-zA-Z0-9_-]{1,64}$/.test(body.group) ||
    typeof body.store !== "string" ||
    !/^[0-9]{1,20}$/.test(body.store) ||
    !uuid4.test(body.installationId) ||
    !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(body.generation) ||
    (scope !== "managed-fleet" && scope !== body.installationId)
  )
    return false;
  const proof = await db.get(table, { PartitionKey: "ATTEST#" + body.group, InstallationId: body.installationId });
  if (
    !proof ||
    proof.Generation !== body.generation ||
    proof.StoreCode !== body.store ||
    !Number.isSafeInteger(proof.ExpiresAt) ||
    proof.ExpiresAt <= now + 5 ||
    proof.ExpiresAt > now + 305 ||
    !proof.ServerId ||
    !proof.NodeId ||
    !proof.HardwareUuid ||
    !hex.test(proof.ManagedKeyId) ||
    !proof.ComputerName ||
    !uuid4.test(proof.Revision)
  )
    return false;
  const [active, claim, row, allocation] = await Promise.all([
    db.get(table, { PartitionKey: "NODEKEY#" + proof.NodeId, InstallationId: "ACTIVE" }),
    db.get("DMKdsManagedDeviceClaims", { IdentityKey: "NODE#" + proof.NodeId }),
    db.get("localservers", { store_id: body.store, server_id: proof.ServerId }),
    db.get(table, { PartitionKey: "LABEL-ALLOCATION#" + body.installationId, InstallationId: "ACTIVE" }),
  ]);
  return (
    !allocation &&
    active?.ManagedInstallationId === body.installationId &&
    active.ManagedKeyId === proof.ManagedKeyId &&
    active.HardwareUuid === proof.HardwareUuid &&
    claim?.store_id === body.store &&
    claim.server_id === proof.ServerId &&
    row?.group === body.group &&
    row.active === true &&
    row.applicationFamily === "kds" &&
    row.hostname === proof.ComputerName &&
    row.dm_support_device?.revision === proof.Revision &&
    row.dm_support_device.node_id === proof.NodeId &&
    row.dm_support_device.hardware_uuid === proof.HardwareUuid
  );
}
exports.confirmStore = confirmStore;
exports.confirmCandidate = confirmCandidate;
exports.handler = async body => {
  if (body?.operation === "confirm-managed-store") return { confirmed: await confirmStore(body, runtime()) };
  if (body?.operation === "confirm-managed-chain") {
    const scope = process.env.PANEL_INVENTORY_INSTALLATION;
    return { confirmed: (scope === "managed-fleet" || scope === body.installationId) && (await confirmCandidate(body, runtime())) };
  }
  let outcome;
  try {
    outcome = await announce(body, runtime());
  } catch (e) {
    // A DynamoDB failure is named and stays loud; any other error is a crash and stays loud without a code.
    if (e?.$metadata) logHandledError("installation_presence_dynamodb_failed", false);
    console.error(
      "installation_presence_failed",
      JSON.stringify({
        name: e?.name,
        status: e?.$metadata?.httpStatusCode,
        reasons: e?.CancellationReasons?.map(r => r.Code),
        stack: e?.$metadata ? undefined : String(e?.stack),
      }),
    );
    console.log("RequestId FAILED");
    return { accepted: false };
  }
  if (outcome !== "accepted") {
    const code = "installation_presence_" + outcome;
    const suppressed = policySuppresses(code);
    logHandledError(code, suppressed);
    if (suppressed) console.log("RequestId SUCCESS");
    return { accepted: true };
  }
  console.log("RequestId SUCCESS");
  const scope = process.env.PANEL_INVENTORY_INSTALLATION;
  return { accepted: true, ...((scope === "managed-fleet" || scope === body.installationId) && { managed: true }) };
};
exports.announce = announce;
