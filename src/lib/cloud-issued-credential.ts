import { createPublicKey, verify } from "node:crypto";

export const CLOUD_DEVICE_PREFIX = "ln-device-v3.";
export interface CloudDevice {
  version: 3;
  registration?: "label-ninja";
  group: string;
  storeCode: string;
  serverId: string;
  revision: string;
  installationId: string;
  deviceCode: string;
  credentialId: string;
}
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const id = /^[A-Za-z0-9_.:-]{1,128}$/;
export function validCloudDevice(input: unknown): input is CloudDevice {
  if (!input || typeof input !== "object") return false;
  const row = input as Record<string, unknown>;
  const isLabel = row.registration === "label-ninja";
  const fields = isLabel
    ? "credentialId,deviceCode,group,installationId,registration,revision,serverId,storeCode,version"
    : "credentialId,deviceCode,group,installationId,revision,serverId,storeCode,version";
  return (
    Object.keys(row).sort().join(",") === fields &&
    (!isLabel || row.serverId === "label-ninja:" + row.installationId) &&
    row.version === 3 &&
    [row.installationId, row.credentialId, row.revision].every(value => typeof value === "string" && uuid.test(value)) &&
    [row.group, row.serverId, row.storeCode].every(value => typeof value === "string" && id.test(value)) &&
    row.deviceCode === "installation-" + row.installationId
  );
}
export function readCloudCredential(token: string, publicSpki: string | undefined): CloudDevice | undefined {
  if (!publicSpki || publicSpki.length > 512 || token.length > 2048 || !token.startsWith(CLOUD_DEVICE_PREFIX)) return;
  const parts = token.split(".");
  if (parts.length !== 3 || !/^[\w-]+$/.test(parts[1]) || !/^[\w-]{10,96}$/.test(parts[2])) return;
  try {
    const key = createPublicKey({ key: Buffer.from(publicSpki, "base64"), type: "spki", format: "der" });
    if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") return;
    const payload = Buffer.from(parts[1], "base64url"),
      signature = Buffer.from(parts[2], "base64url");
    if (
      signature.toString("base64url") !== parts[2] ||
      payload.toString("base64url") !== parts[1] ||
      !verify("sha256", Buffer.from(CLOUD_DEVICE_PREFIX + parts[1]), key, signature)
    )
      return;
    const claims: unknown = JSON.parse(payload.toString("utf8"));
    return validCloudDevice(claims) ? claims : undefined;
  } catch {
    return;
  }
}

interface Registration {
  Enabled?: { BOOL?: boolean };
  Revision?: { S?: string };
  StoreCode?: { S?: string };
  GroupId?: { S?: string };
  group?: { S?: string };
  active?: { BOOL?: boolean };
  applicationFamily?: { S?: string };
  dm_support_device?: { M?: { revision?: { S?: string } } };
}
interface DynamoSdk {
  DynamoDBClient: new (options: object) => { send(command: unknown): Promise<{ Item?: Registration }> };
  GetItemCommand: new (options: object) => unknown;
}
let dynamo: { sdk: DynamoSdk; client: InstanceType<DynamoSdk["DynamoDBClient"]> } | undefined;
async function readRegistration(claims: CloudDevice): Promise<Registration | undefined> {
  if (!dynamo) {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const sdk = require("@aws-sdk/client-dynamodb") as DynamoSdk;
    dynamo = { sdk, client: new sdk.DynamoDBClient({}) };
  }
  const reply = await dynamo.client.send(
    new dynamo.sdk.GetItemCommand({
      ...(claims.registration === "label-ninja"
        ? {
            TableName: "DMLabelPrinterCloudEnrollments",
            Key: { PartitionKey: { S: "LABEL-ALLOCATION#" + claims.installationId }, InstallationId: { S: "ACTIVE" } },
            ProjectionExpression: "GroupId,StoreCode,Revision,Enabled",
          }
        : {
            TableName: "localservers",
            Key: { store_id: { S: claims.storeCode }, server_id: { S: claims.serverId } },
            ProjectionExpression: "#group,#active,applicationFamily,dm_support_device.revision",
            ExpressionAttributeNames: { "#group": "group", "#active": "active" },
          }),
      ConsistentRead: true,
    }),
  );
  return reply.Item;
}
// The public key travels as reviewed service configuration. The signing key
// stays in KMS. A machine replacement retires the old registration revision.
export async function verifyCloudDevice(
  token: string,
  spki = process.env.LABEL_NINJA_ISSUER_PUBLIC_SPKI,
  lookup = readRegistration,
): Promise<CloudDevice | undefined> {
  const claims = readCloudCredential(token, spki);
  if (!claims) return;
  const row = await lookup(claims);
  if (claims.registration === "label-ninja") {
    return row?.Enabled?.BOOL === true &&
      row.GroupId?.S === claims.group &&
      row.StoreCode?.S === claims.storeCode &&
      row.Revision?.S === claims.revision
      ? claims
      : undefined;
  }
  if (
    row?.group?.S === claims.group &&
    row.active?.BOOL === true &&
    row.applicationFamily?.S === "kds" &&
    row.dm_support_device?.M?.revision?.S === claims.revision
  )
    return claims;
  return undefined;
}
