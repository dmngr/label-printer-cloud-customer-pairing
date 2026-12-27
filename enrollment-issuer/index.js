"use strict";
const crypto = require("node:crypto");

const TABLE = "DMLabelPrinterCloudEnrollments";
const PREFIX = "ln-device-v3.";
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const generation = /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const identifier = /^[\w.:-]{1,128}$/;
const hex = /^[a-f0-9]{64}$/;
const seconds = () => Math.floor(Date.now() / 1000);
function seal(proof, claims, credential, expires) {
  const publicKey = crypto.createPublicKey(proof.PublicKey);
  if (publicKey.asymmetricKeyType !== "rsa" || publicKey.asymmetricKeyDetails.modulusLength !== 2048) throw new Error("invalid_process_key");
  const key = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const plaintext = Buffer.from(
    JSON.stringify({
      version: 1,
      challengeId: proof.ChallengeId,
      expiresAtUtc: new Date(expires * 1000).toISOString(),
      installationId: claims.installationId,
      deviceCode: claims.deviceCode,
      group: claims.group,
      storeCode: claims.storeCode,
      deviceName: proof.ComputerName + " Label Ninja",
      credential,
    }),
  );
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from("label-ninja/enrollment/v1"));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return {
      version: 1,
      key: crypto.publicEncrypt({ key: publicKey, oaepHash: "sha256", padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, key).toString("base64"),
      nonce: nonce.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
      ciphertext: ciphertext.toString("base64"),
    };
  } finally {
    key.fill(0);
    plaintext.fill(0);
  }
}

const panelTarget = {
  group: "crats",
  store: "193624",
  server: "kds-crats-aristot-kds2-193624",
  hostname: "crats-aristot-kds2",
  installation: "e21d23cf-b9d7-47ad-a8d4-087cc48b71d5",
  office: "DM-SOFT#193624",
};
function panelChecks(consent, now) {
  return [
    {
      ConditionCheck: {
        TableName: "DMPanelLabelNinjaOfficeApprovals",
        Key: { Office: panelTarget.office, RequestId: consent.PanelRequest },
        ConditionExpression:
          "attribute_not_exists(RevokedAt) AND PanelUserId=:user AND SessionUntil=:expiry AND SessionUntil>:now AND StoreCode=:store AND GroupId=:g AND ServerId=:server AND InstallationId=:i",
        ExpressionAttributeValues: {
          ":user": consent.PanelUserId,
          ":expiry": consent.ExpiresAt,
          ":now": now,
          ":store": panelTarget.store,
          ":g": panelTarget.group,
          ":server": panelTarget.server,
          ":i": panelTarget.installation,
        },
      },
    },
    panelRoleCheck(consent),
  ];
}

/** @param {{ PanelUserId: string }} consent @param {{group: string, store: string}} [target] */
function panelRoleCheck(consent, target = panelTarget) {
  return {
    ConditionCheck: {
      TableName: "paneldelivery_users",
      Key: { group: target.group, user_id: consent.PanelUserId },
      ConditionExpression: "store_id=:store AND superadmin=:yes AND (attribute_not_exists(pos) OR pos=:no)",
      ExpressionAttributeValues: { ":store": target.store, ":yes": true, ":no": false },
    },
  };
}

function storePanelChecks(consent, now, target) {
  return [
    {
      ConditionCheck: {
        TableName: "DMLabelPrinterCloudSystemsGrants",
        Key: { TokenHash: consent.IntegrationHash },
        ConditionExpression:
          "Enabled=:yes AND SystemId=:sys AND #grp=:g AND StoreCodes=:stores AND contains(Scopes,:scope) AND Revision=:rev AND ExpiresAtUtc>:now",
        ExpressionAttributeNames: { "#grp": "Group" },
        ExpressionAttributeValues: {
          ":yes": true,
          ":sys": "dm-panel-kds-tp61myc63b",
          ":g": target.group,
          ":stores": [target.store],
          ":scope": consent.AuthorityKind === "panel-chain-v1" ? consent.CommissionScope : "commission:kds:" + target.installation,
          ":rev": consent.GrantRevision,
          ":now": new Date(now * 1000).toISOString().slice(0, 19) + "Z",
        },
      },
    },
    panelRoleCheck(consent, target),
  ];
}

async function processConsent(group, installationId, db, sign, clock = seconds, scope = process.env.PANEL_INVENTORY_INSTALLATION) {
  if (typeof group !== "string" || !identifier.test(group) || typeof installationId !== "string" || !uuid.test(installationId)) return;
  const key = prefix => ({ PartitionKey: prefix + "#" + group, InstallationId: installationId });
  const read = prefix => db.get(TABLE, key(prefix));
  const consent = await read("CONSENT");
  if (!consent || consent.DispatchedAt) return;
  const direct = ["panel-session-kds-v1", "panel-session-chain-v1"].includes(consent.AuthorityKind);
  if (direct && scope !== "managed-fleet" && scope !== installationId) return;
  const chain = consent.AuthorityKind === "panel-chain-v1" || consent.AuthorityKind === "panel-session-chain-v1";
  if (chain && !direct && !["commission:unassigned", "commission:unassigned:" + installationId].includes(consent.CommissionScope)) return;
  const [offer, proof] = await Promise.all([read(chain ? "UNASSIGNED" : "OFFER"), read(chain ? "CHAIN-ATTEST" : "ATTEST")]);
  const now = clock();
  // Workforce consent always references the authenticating group member. The older
  // issuer ignores this format because it deliberately omits MembershipHash.
  const workforce = consent?.AuthorityKind === "workforce-v1";
  const memberHash = workforce ? consent.ParentMember : consent?.MembershipHash;
  const inventoryPanel = direct || chain || consent?.AuthorityKind === "panel-inventory-v1";
  const storePanel = inventoryPanel || consent?.AuthorityKind === "panel-store-v1";
  const panel = storePanel || consent?.AuthorityKind === "panel-office-v2";
  if (panel) {
    const m = typeof consent.PanelRequest === "string" && /^office2\.([1-9][0-9]{9})\.[a-f0-9]{64}$/.exec(consent.PanelRequest);
    if (
      (storePanel
        ? (direct
            ? consent.IntegrationHash !== undefined ||
              consent.GrantRevision !== undefined ||
              consent.CommissionScope !== undefined ||
              !/^[a-zA-Z0-9_-]{1,64}$/.test(group) ||
              !/^[0-9]{1,20}$/.test(consent.StoreCode) ||
              consent.PanelUserId?.length > 128 ||
              consent.ExpiresAt > (offer?.ExpiresAt ?? 0)
            : !hex.test(consent.IntegrationHash ?? "") || !Number.isSafeInteger(consent.GrantRevision) || consent.GrantRevision < 1) ||
          consent.PanelRequest !== undefined ||
          !Number.isSafeInteger(consent.RequestedAt) ||
          consent.RequestedAt > now ||
          consent.ExpiresAt > consent.RequestedAt + 120
        : !m || consent.ExpiresAt > +m[1] + 900 || consent.IntegrationHash !== undefined || consent.GrantRevision !== undefined) ||
      (!inventoryPanel &&
        (group !== panelTarget.group ||
          installationId !== panelTarget.installation ||
          consent.StoreCode !== panelTarget.store ||
          consent.ServerId !== panelTarget.server ||
          proof?.ComputerName?.toLowerCase() !== panelTarget.hostname ||
          offer?.ComputerName?.toLowerCase() !== panelTarget.hostname)) ||
      typeof proof?.ComputerName !== "string" ||
      proof.ComputerName !== offer?.ComputerName ||
      typeof consent.PanelUserId !== "string" ||
      !consent.PanelUserId ||
      !Number.isSafeInteger(consent.ExpiresAt) ||
      consent.ExpiresAt <= now ||
      [consent.MembershipHash, consent.GrantScope, consent.ParentMember, consent.SubjectId].some(v => v !== undefined)
    )
      return;
  } else if (consent?.IntegrationHash !== undefined) return;
  else if (workforce) {
    if (
      consent.PanelRequest !== undefined ||
      consent.PanelUserId !== undefined ||
      consent.MembershipHash !== undefined ||
      !["store", "installation"].includes(consent.GrantScope) ||
      !hex.test(consent.SubjectId) ||
      !uuid.test(consent.GrantRevision) ||
      !Number.isSafeInteger(consent.ExpiresAt) ||
      consent.ExpiresAt <= now
    )
      return;
  } else if (
    consent &&
    [
      consent.AuthorityKind,
      consent.SubjectId,
      consent.ParentMember,
      consent.GrantRevision,
      consent.GrantScope,
      consent.PanelRequest,
      consent.PanelUserId,
    ].some(v => v !== undefined)
  )
    return;
  if (
    !consent ||
    consent.DispatchedAt ||
    !offer ||
    !proof ||
    (!panel && !hex.test(memberHash)) ||
    !generation.test(consent.Generation) ||
    ![consent.StoreCode, consent.ServerId].every(value => typeof value === "string" && identifier.test(value))
  )
    return;
  if (
    ![offer, proof].every(
      row =>
        row.Generation === consent.Generation &&
        (chain ? row.StoreCode === undefined && row.ServerId === "label-ninja:" + installationId : row.StoreCode === consent.StoreCode) &&
        row.ServerId === consent.ServerId &&
        row.InstallationId === installationId &&
        Number.isSafeInteger(row.ExpiresAt) &&
        row.ExpiresAt > now + 5 &&
        row.ExpiresAt <= now + 305,
    ) ||
    proof.SourceKey !== offer.SourceKey ||
    !hex.test(proof.SourceKey) ||
    !hex.test(proof.ManagedKeyId) ||
    !hex.test(proof.ChallengeId) ||
    (!chain && !uuid.test(proof.Revision)) ||
    typeof proof.PublicKey !== "string" ||
    proof.PublicKey.length > 1024 ||
    !/^node\/[^/]*\/[A-Za-z0-9@$]{64}$/.test(proof.NodeId) ||
    !generation.test(proof.HardwareUuid) ||
    typeof proof.ComputerName !== "string" ||
    !/^[\w.-]{1,63}$/.test(proof.ComputerName)
  )
    return;
  if (chain && (offer.RestrictedStoreCode !== proof.RestrictedStoreCode || (offer.RestrictedStoreCode && offer.RestrictedStoreCode !== consent.StoreCode)))
    return;
  if (chain && !(await db.confirmChain(group, installationId, consent.Generation, consent.StoreCode))) return;
  const claims = {
    version: 3,
    group,
    storeCode: consent.StoreCode,
    serverId: consent.ServerId,
    revision: chain ? crypto.randomUUID() : proof.Revision,
    ...(chain && { registration: "label-ninja" }),
    installationId,
    deviceCode: "installation-" + installationId,
    credentialId: crypto.randomUUID(),
  };
  const message = PREFIX + Buffer.from(JSON.stringify(claims)).toString("base64url");
  // Only the private function can call KMS Sign. No signed grant leaves this
  // invocation until the final transaction confirms ownership and membership.
  const signature = await sign(Buffer.from(message));
  const expires = Math.min(offer.ExpiresAt, proof.ExpiresAt, workforce || panel ? consent.ExpiresAt : Infinity, clock() + 120);
  if (expires <= clock() + 2) return;
  const envelope = seal(proof, claims, message + "." + Buffer.from(signature).toString("base64url"), expires);
  const target = { ":gen": consent.Generation, ":store": consent.StoreCode, ":server": consent.ServerId };
  const match = "Generation = :gen AND StoreCode = :store AND ServerId = :server";
  const proofMatch = chain ? "Generation=:gen AND attribute_not_exists(StoreCode) AND ServerId=:server" : match;
  const proofTarget = chain ? { ":gen": consent.Generation, ":server": consent.ServerId } : target;
  const membership = {
    TableName: "DMLabelPrinterCloudCustomerTokens",
    Key: { TokenHash: memberHash },
    ConditionExpression: "contains(StoreIds, :group)",
    ExpressionAttributeValues: { ":group": group },
  };
  const registered = {
    TableName: "localservers",
    Key: { store_id: claims.storeCode, server_id: claims.serverId },
    ConditionExpression:
      "#g = :g AND applicationFamily = :kds AND #a = :on AND dm_support_device.revision = :rev AND dm_support_device.node_id = :n AND dm_support_device.hardware_uuid = :u",
    ExpressionAttributeNames: { "#g": "group", "#a": "active" },
    ExpressionAttributeValues: {
      ":g": group,
      ":kds": "kds",
      ":on": true,
      ":rev": proof.Revision,
      ":n": proof.NodeId,
      ":u": proof.HardwareUuid,
    },
  };
  const selector =
    "PICKUP#" +
    crypto
      .createHash("sha256")
      .update("label-ninja/pickup/v1:" + proof.ChallengeId)
      .digest("hex");
  // Only session consents originate from the verified DM Panel store route.
  // Legacy office, Systems and workforce decisions keep their original checks.
  const boundSession = direct
    ? " AND RequestedAt=:requested AND attribute_not_exists(IntegrationHash) AND attribute_not_exists(GrantRevision)" +
      " AND attribute_not_exists(CommissionScope) AND attribute_not_exists(ParentMember) AND attribute_not_exists(SubjectId) AND attribute_not_exists(GrantScope)"
    : " AND IntegrationHash=:hash AND GrantRevision=:rev";
  await db.commit([
    ...(direct
      ? [panelRoleCheck(consent, { group, store: consent.StoreCode })]
      : storePanel
        ? storePanelChecks(consent, clock(), { group, store: consent.StoreCode, installation: installationId })
        : panel
          ? panelChecks(consent, clock())
          : [{ ConditionCheck: membership }]),
    ...(workforce
      ? [
          {
            ConditionCheck: {
              TableName: TABLE,
              Key: { PartitionKey: "TECH#" + group, InstallationId: consent.StoreCode + "/" + consent.SubjectId },
              ConditionExpression:
                "GrantScope = :scope AND GrantRevision = :r AND ParentMember = :m AND SubjectId = :s AND StoreCode = :store" +
                (consent.GrantScope === "installation" ? " AND AllowedInstallation = :i AND ServerId = :server" : ""),
              ExpressionAttributeValues: {
                ":r": consent.GrantRevision,
                ":m": memberHash,
                ":scope": consent.GrantScope,
                ...(consent.GrantScope === "installation" && { ":i": installationId, ":server": consent.ServerId }),
                ":s": consent.SubjectId,
                ":store": consent.StoreCode,
              },
            },
          },
        ]
      : []),
    {
      ConditionCheck: {
        TableName: TABLE,
        Key: { PartitionKey: "NODEKEY#" + proof.NodeId, InstallationId: "ACTIVE" },
        ConditionExpression: "ManagedKeyId = :key AND ManagedInstallationId = :id AND HardwareUuid = :hw",
        ExpressionAttributeValues: { ":key": proof.ManagedKeyId, ":id": installationId, ":hw": proof.HardwareUuid },
      },
    },
    ...(direct && !chain
      ? [
          {
            ConditionCheck: {
              TableName: "DMKdsManagedDeviceClaims",
              Key: { IdentityKey: "NODE#" + proof.NodeId },
              ConditionExpression: "store_id=:store AND server_id=:server",
              ExpressionAttributeValues: { ":store": consent.StoreCode, ":server": consent.ServerId },
            },
          },
          {
            ConditionCheck: {
              TableName: TABLE,
              Key: { PartitionKey: "LABEL-ALLOCATION#" + installationId, InstallationId: "ACTIVE" },
              ConditionExpression: "attribute_not_exists(PartitionKey)",
            },
          },
        ]
      : []),
    ...(chain
      ? [
          {
            ConditionCheck: {
              TableName: "DMKdsManagedDeviceClaims",
              Key: { IdentityKey: "NODE#" + proof.NodeId },
              ConditionExpression: "attribute_not_exists(IdentityKey)",
            },
          },
          {
            Put: {
              TableName: TABLE,
              Item: {
                PartitionKey: "LABEL-ALLOCATION#" + installationId,
                InstallationId: "ACTIVE",
                GroupId: group,
                StoreCode: consent.StoreCode,
                Revision: claims.revision,
                Enabled: true,
                ManagedKeyId: proof.ManagedKeyId,
                NodeId: proof.NodeId,
                GrantedBy: consent.PanelUserId,
                CreatedAt: clock(),
              },
              ConditionExpression: "attribute_not_exists(PartitionKey)",
            },
          },
        ]
      : [{ ConditionCheck: registered }]),
    {
      ConditionCheck: {
        TableName: "DMLabelPrinterCloudDevices",
        Key: { DeviceCode: claims.deviceCode },
        ConditionExpression: "attribute_not_exists(DeviceCode)",
      },
    },
    {
      ConditionCheck: {
        TableName: TABLE,
        Key: key(chain ? "UNASSIGNED" : "OFFER"),
        ConditionExpression: proofMatch + " AND ExpiresAt > :now AND SourceKey = :owner",
        ExpressionAttributeValues: { ...proofTarget, ":now": clock(), ":owner": offer.SourceKey },
      },
    },
    {
      ConditionCheck: {
        TableName: TABLE,
        Key: key(chain ? "CHAIN-ATTEST" : "ATTEST"),
        ConditionExpression:
          proofMatch +
          (chain ? "" : " AND Revision = :rev") +
          " AND ExpiresAt > :now AND ChallengeId = :c AND PublicKey = :pk AND ManagedKeyId = :keyId AND NodeId = :node AND HardwareUuid = :hw AND SourceKey = :owner",
        ExpressionAttributeValues: {
          ...proofTarget,
          ":now": clock(),
          ...(!chain && { ":rev": proof.Revision }),
          ":c": proof.ChallengeId,
          ":pk": proof.PublicKey,
          ":keyId": proof.ManagedKeyId,
          ":node": proof.NodeId,
          ":hw": proof.HardwareUuid,
          ":owner": proof.SourceKey,
        },
      },
    },
    {
      Update: {
        TableName: TABLE,
        Key: key("CONSENT"),
        UpdateExpression: "SET DispatchedAt = :when, CredentialId = :id",
        ConditionExpression:
          match +
          (storePanel
            ? " AND AuthorityKind=:kind" +
              boundSession +
              " AND PanelUserId=:user AND ExpiresAt=:expiry AND attribute_not_exists(PanelRequest) AND attribute_not_exists(MembershipHash)"
            : panel
              ? " AND AuthorityKind = :kind AND PanelRequest = :request AND PanelUserId = :user AND ExpiresAt = :expiry AND attribute_not_exists(MembershipHash) AND attribute_not_exists(ParentMember)"
              : workforce
                ? " AND AuthorityKind = :kind AND GrantScope = :scope AND ParentMember = :member AND SubjectId = :subject AND GrantRevision = :revision AND attribute_not_exists(MembershipHash)"
                : " AND MembershipHash = :member AND attribute_not_exists(AuthorityKind)") +
          (chain && !direct ? " AND CommissionScope=:commission" : "") +
          " AND attribute_not_exists(DispatchedAt) AND ExpiresAt > :when",
        ExpressionAttributeValues: {
          ...target,
          ...(storePanel
            ? {
                ":kind": consent.AuthorityKind,
                ...(direct ? { ":requested": consent.RequestedAt } : { ":hash": consent.IntegrationHash, ":rev": consent.GrantRevision }),
                ":user": consent.PanelUserId,
                ":expiry": consent.ExpiresAt,
              }
            : panel
              ? { ":kind": "panel-office-v2", ":request": consent.PanelRequest, ":user": consent.PanelUserId, ":expiry": consent.ExpiresAt }
              : { ":member": memberHash }),
          ...(workforce
            ? { ":kind": "workforce-v1", ":scope": consent.GrantScope, ":subject": consent.SubjectId, ":revision": consent.GrantRevision }
            : {}),
          ...(chain && !direct && { ":commission": consent.CommissionScope }),
          ":when": clock(),
          ":id": claims.credentialId,
        },
      },
    },
    {
      Put: {
        TableName: TABLE,
        Item: {
          PartitionKey: selector,
          InstallationId: installationId,
          Envelope: JSON.stringify(envelope),
          ExpiresAt: expires,
        },
        ConditionExpression: "attribute_not_exists(PartitionKey)",
      },
    },
  ]);
}

let deps;
function runtime() {
  if (deps) return deps;
  const { DynamoDBClient } = require("@aws-sdk/client-dynamodb");
  const { DynamoDBDocumentClient, GetCommand, TransactWriteCommand } = require("@aws-sdk/lib-dynamodb");
  const { KMSClient, SignCommand } = require("@aws-sdk/client-kms");
  const db = DynamoDBDocumentClient.from(new DynamoDBClient({}));
  const kms = new KMSClient({});
  const arn = process.env.ISSUER_KEY_ARN;
  if (!/^arn:aws:kms:eu-west-1:787324535455:key\/[a-f0-9-]{36}$/.test(arn || "")) throw new Error("issuer_configuration");
  deps = {
    db: {
      confirmChain: async (group, installationId, generation, store) => {
        const { LambdaClient, InvokeCommand } = require("@aws-sdk/client-lambda");
        const response = await new LambdaClient({}).send(
          new InvokeCommand({
            FunctionName: "label-printer-cloud-private-installation-verifier",
            Payload: Buffer.from(JSON.stringify({ operation: "confirm-managed-chain", group, installationId, generation, store })),
          }),
        );
        if (response.FunctionError || !response.Payload) throw new Error("managed_verifier_unavailable");
        return JSON.parse(Buffer.from(response.Payload).toString()).confirmed === true;
      },
      get: async (TableName, Key) => (await db.send(new GetCommand({ TableName, Key, ConsistentRead: true }))).Item,
      commit: async TransactItems => {
        try {
          await db.send(new TransactWriteCommand({ TransactItems }));
        } catch (e) {
          const reasons = e.CancellationReasons;
          if (
            e.name === "TransactionCanceledException" &&
            Array.isArray(reasons) &&
            reasons.some(r => r.Code === "ConditionalCheckFailed") &&
            reasons.every(r => !r.Code || ["ConditionalCheckFailed", "None"].includes(r.Code))
          )
            return;
          throw e;
        }
      },
    },
    sign: async Message => {
      const result = await kms.send(new SignCommand({ KeyId: arn, Message, MessageType: "RAW", SigningAlgorithm: "ECDSA_SHA_256" }));
      if (!result.Signature || result.KeyId !== arn || result.SigningAlgorithm !== "ECDSA_SHA_256") throw new Error("issuer_signature_unavailable");
      return result.Signature;
    },
  };
  return deps;
}

exports.handler = async event => {
  const failed = [];
  for (const record of event.Records || []) {
    if (
      record.eventSource !== "aws:dynamodb" ||
      !process.env.ENROLLMENT_STREAM_ARN ||
      record.eventSourceARN !== process.env.ENROLLMENT_STREAM_ARN ||
      !["INSERT", "MODIFY"].includes(record.eventName)
    )
      continue;
    const pk = record.dynamodb?.Keys?.PartitionKey?.S,
      id = record.dynamodb?.Keys?.InstallationId?.S;
    if (typeof pk !== "string" || !pk.startsWith("CONSENT#") || typeof id !== "string") continue;
    try {
      const { db, sign } = runtime();
      await processConsent(pk.slice(8), id, db, sign);
    } catch {
      failed.push({ itemIdentifier: record.dynamodb.SequenceNumber });
      break;
    }
  }
  if (failed.length === 0) console.log("RequestId SUCCESS");
  return { batchItemFailures: failed };
};
exports.processConsent = processConsent;
