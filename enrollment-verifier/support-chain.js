"use strict";
const parameter = "/dm/kds/registration/dm-support-inventory-read-key";
async function readKey() {
  const { SSMClient, GetParameterCommand } = require("@aws-sdk/client-ssm");
  const reply = await new SSMClient({}).send(new GetParameterCommand({ Name: parameter, WithDecryption: true }));
  if (reply.Parameter?.Name !== parameter || reply.Parameter.Type !== "SecureString" || !reply.Parameter.Value)
    throw new Error("inventory_reader_unavailable");
  return reply.Parameter.Value;
}
async function confirmedChain(node, hardware, key = readKey, request = fetch) {
  const match = /^node\/\/([A-Za-z0-9@$]{64})$/.exec(node);
  if (!match) return;
  const res = await request("https://dmsupport.gr/api/dmsupport/v1/kds/registration-identity/" + encodeURIComponent(match[1]), {
    headers: { "X-Api-Key": await key() },
    redirect: "error",
    signal: AbortSignal.timeout(3500),
  });
  if (res.status === 404 || res.status === 409) return;
  if (!res.ok) throw new Error("managed_inventory_unavailable");
  const data = await res.json();
  if (data && typeof data === "object" && "confirmedLabelStore" in data) {
    const target = data.confirmedLabelStore;
    if (
      !("confirmedGroup" in data) &&
      "nodeId" in data &&
      "hardwareUuid" in data &&
      data.nodeId === node &&
      data.hardwareUuid === hardware &&
      target &&
      typeof target === "object" &&
      Object.keys(target).sort().join() === "group,store" &&
      "group" in target &&
      "store" in target &&
      typeof target.group === "string" &&
      /^[a-zA-Z0-9_-]{1,64}$/.test(target.group) &&
      typeof target.store === "string" &&
      /^[0-9]{6}$/.test(target.store)
    )
      return { group: target.group, store: target.store };
    return;
  }
  if (
    data &&
    typeof data === "object" &&
    "nodeId" in data &&
    "hardwareUuid" in data &&
    "confirmedGroup" in data &&
    data.nodeId === node &&
    data.hardwareUuid === hardware &&
    typeof data.confirmedGroup === "string" &&
    /^[a-zA-Z0-9_-]{1,64}$/.test(data.confirmedGroup)
  )
    return data.confirmedGroup;
}
module.exports = { confirmedChain };
