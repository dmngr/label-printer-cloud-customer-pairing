import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, randomUUID } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import Module from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

// The Lambda runtime provides the AWS SDK; here a fake client answers its two commands.
class GetCommand {
  constructor(input) {
    this.input = input;
  }
}
class TransactWriteCommand {
  constructor(input) {
    this.input = input;
  }
}
let send;
const loader = /** @type {{ _load: (request: string, ...rest: unknown[]) => unknown }} */ (/** @type {unknown} */ (Module));
const load = loader._load;
loader._load = function (request, ...rest) {
  if (request === "@aws-sdk/client-dynamodb") return { DynamoDBClient: class {} };
  if (request === "@aws-sdk/lib-dynamodb")
    return { DynamoDBDocumentClient: { from: () => ({ send: command => send(command) }) }, GetCommand, TransactWriteCommand };
  return load.call(this, request, ...rest);
};
const verifier = require("../../enrollment-verifier");

const b64 = key => key.export({ type: "spki", format: "der" }).toString("base64");
function fixture() {
  const managed = generateKeyPairSync("ec", { namedCurve: "prime256v1" }),
    process = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const installationId = randomUUID(),
    keyId = createHash("sha256")
      .update(Buffer.from(b64(managed.publicKey), "base64"))
      .digest("hex");
  const node = "node//" + "R".repeat(64),
    hardware = randomUUID();
  const body = {
    installationId,
    keyId,
    challengeId: "f".repeat(64),
    publicKey: b64(process.publicKey),
    expiresAt: Math.floor(Date.now() / 1000) + 120,
  };
  const payload = ["label-ninja/installation-presence/v1", installationId, keyId, body.challengeId, body.publicKey, body.expiresAt].join("\n");
  body.signature = sign("sha256", Buffer.from(payload), managed.privateKey).toString("base64");
  const tables = {
    DMLabelPrinterCloudEnrollments: { NodeId: node, HardwareUuid: hardware, PublicSpki: b64(managed.publicKey) },
    DMKdsManagedDeviceClaims: { store_id: "store", server_id: "server-2" },
    localservers: {
      group: "group",
      hostname: "kds-2",
      applicationFamily: "kds",
      active: true,
      dm_support_device: { node_id: node, hardware_uuid: hardware, revision: randomUUID() },
    },
  };
  return { body, tables };
}
/** @param {Record<string, unknown>} tables @param {(input: unknown) => unknown} [commit] */
function dynamo(tables, commit = () => ({})) {
  return command => (command instanceof GetCommand ? { Item: tables[command.input.TableName] } : commit(command.input));
}
async function run(handler, event) {
  const lines = [];
  const { log, error } = console;
  console.log = (...args) => lines.push(args.join(" "));
  console.error = (...args) => lines.push("ERROR " + args.join(" "));
  try {
    return { result: await handler(event), lines };
  } finally {
    Object.assign(console, { log, error });
  }
}
function markers(lines) {
  return lines
    .filter(line => line.startsWith("ACTION:SLACK_HANDLED_ERROR_HE1="))
    .map(line => {
      const [code, encoded] = line.slice("ACTION:SLACK_HANDLED_ERROR_HE1=".length).split("|");
      return { code, payload: JSON.parse(Buffer.from(encoded, "base64url").toString()) };
    });
}

test("an accepted presence ends with RequestId SUCCESS and no handled-error marker", async () => {
  const { body, tables } = fixture();
  let writes = 0;
  send = dynamo(tables, () => (writes++, {}));
  const { result, lines } = await run(verifier.handler, body);
  assert.deepEqual(result, { accepted: true });
  assert.equal(writes, 1);
  assert.deepEqual(lines, ["RequestId SUCCESS"]);
});

test("only an accepted in-scope presence may request signed network details", async () => {
  const prior = process.env.PANEL_INVENTORY_INSTALLATION;
  try {
    const { body, tables } = fixture();
    send = dynamo(tables, () => ({}));
    process.env.PANEL_INVENTORY_INSTALLATION = randomUUID();
    assert.deepEqual((await run(verifier.handler, body)).result, { accepted: true });
    process.env.PANEL_INVENTORY_INSTALLATION = "managed-fleet";
    assert.deepEqual((await run(verifier.handler, body)).result, { accepted: true, managed: true });
    assert.deepEqual((await run(verifier.handler, { ...body, signature: "invalid" })).result, { accepted: true });
  } finally {
    if (prior === undefined) delete process.env.PANEL_INVENTORY_INSTALLATION;
    else process.env.PANEL_INVENTORY_INSTALLATION = prior;
  }
});

test("a rejected presence prints its suppressed code, then RequestId SUCCESS, and still answers accepted", async () => {
  const { body, tables } = fixture();
  send = dynamo(tables);
  const cases = [
    [{}, "installation_presence_invalid_request"],
    [{ ...body, expiresAt: Math.floor(Date.now() / 1000) - 1 }, "installation_presence_expiry_out_of_window"],
    [{ ...body, signature: Buffer.from("not a signature").toString("base64") }, "installation_presence_bad_signature"],
  ];
  for (const [event, code] of cases) {
    const { result, lines } = await run(verifier.handler, event);
    assert.deepEqual(result, { accepted: true });
    assert.deepEqual(markers(lines), [
      { code, payload: { v: 2, error_code: code, suppressed: true, policy_suppressed: true, suppression_reason: "policy" } },
    ]);
    assert.equal(lines.at(-1), "RequestId SUCCESS");
    for (const value of [body.installationId, body.keyId, body.challengeId]) assert.ok(!lines.join("\n").includes(value));
  }
});

test("a write refused by its conditions is the suppressed conflict code", async () => {
  const { body, tables } = fixture();
  send = dynamo(tables, () => {
    throw Object.assign(new Error("cancelled"), {
      name: "TransactionCanceledException",
      CancellationReasons: [{ Code: "None" }, { Code: "None" }, { Code: "ConditionalCheckFailed" }, { Code: "None" }],
      $metadata: { httpStatusCode: 400 },
    });
  });
  const { result, lines } = await run(verifier.handler, body);
  assert.deepEqual(result, { accepted: true });
  assert.equal(markers(lines)[0].code, "installation_presence_conflict");
  assert.equal(lines.at(-1), "RequestId SUCCESS");
});

test("a DynamoDB failure is named, unsuppressed and never ends with RequestId SUCCESS", async () => {
  const { body, tables } = fixture();
  send = dynamo(tables, () => {
    throw Object.assign(new Error("denied"), { name: "AccessDeniedException", $metadata: { httpStatusCode: 400 } });
  });
  const { result, lines } = await run(verifier.handler, body);
  assert.deepEqual(result, { accepted: false });
  assert.deepEqual(markers(lines), [
    {
      code: "installation_presence_dynamodb_failed",
      payload: { v: 2, error_code: "installation_presence_dynamodb_failed", suppressed: false, policy_suppressed: false },
    },
  ]);
  assert.ok(lines.includes('ERROR installation_presence_failed {"name":"AccessDeniedException","status":400}'));
  assert.equal(lines.at(-1), "RequestId FAILED");
  assert.ok(!lines.includes("RequestId SUCCESS"));
});

test("a crash stays loud: no marker, no RequestId SUCCESS, and the error with its stack", async () => {
  const { body } = fixture();
  send = () => {
    throw new TypeError("boom");
  };
  const { result, lines } = await run(verifier.handler, body);
  assert.deepEqual(result, { accepted: false });
  assert.deepEqual(markers(lines), []);
  assert.equal(lines.at(-1), "RequestId FAILED");
  assert.ok(!lines.includes("RequestId SUCCESS"));
  assert.match(lines.join("\n"), /^ERROR installation_presence_failed \{"name":"TypeError","stack":"TypeError: boom/m);
});

test("without the policy file beside it, a rejection is not suppressed", async () => {
  const dir = path.join(mkdtempSync(path.join(tmpdir(), "verifier-")), "enrollment-verifier");
  mkdirSync(dir);
  copyFileSync(path.join(root, "enrollment-verifier", "index.js"), path.join(dir, "index.js"));
  const bare = require(dir);
  const { result, lines } = await run(bare.handler, {});
  assert.deepEqual(result, { accepted: true });
  assert.equal(markers(lines)[0].payload.suppressed, false);
  assert.ok(!lines.includes("RequestId SUCCESS"));
});

test("the policy copy packaged with the verifier is identical to the repository's policy", () => {
  assert.equal(
    readFileSync(path.join(root, "enrollment-verifier", "custom_errors.policy.json"), "utf8"),
    readFileSync(path.join(root, "custom_errors.policy.json"), "utf8"),
    "enrollment-verifier/custom_errors.policy.json must be a copy of custom_errors.policy.json",
  );
});

test("every code the verifier can print has an explicit decision in custom_errors.policy.json", () => {
  const source = readFileSync(path.join(root, "enrollment-verifier", "index.js"), "utf8");
  const outcomes = [...source.matchAll(/return "([a-z_]+)"|\? "([a-z_]+)" : "([a-z_]+)"/g)].flatMap(m => m.slice(1).filter(Boolean));
  const codes = [...new Set(outcomes)].filter(o => o !== "accepted").map(o => "installation_presence_" + o);
  codes.push("installation_presence_dynamodb_failed");
  const policy = JSON.parse(readFileSync(path.join(root, "custom_errors.policy.json"), "utf8"));
  assert.equal(codes.length, 11);
  for (const code of codes) assert.equal(typeof policy.errors[code]?.emit_requestid_success, "boolean", code);
  assert.equal(policy.errors.installation_presence_dynamodb_failed.emit_requestid_success, false);
});
