# label-printer-cloud-customer-pairing

Customer-pairing Lambdas for the DM Label Printer customer web app at
[app.label.ninja](https://app.label.ninja). One reviewed Node.js 24 TypeScript
bundle supplies two Lambda Function URL handlers:

| Endpoint                | Method | Side   | Authentication                                |
| ----------------------- | ------ | ------ | --------------------------------------------- |
| `/api/v1/pairing/codes` | POST   | device | Shared bearer loaded from DM AWS SSM          |
| `/api/v1/pairing/claim` | POST   | web    | Optional customer bearer used to merge stores |

Both live functions run in DM account `787324535455`, region `eu-west-1`, on
`nodejs24.x` and `arm64`. No .NET runtime or .NET deployment artifact is used.

## Layout

- `src/handlers/pairing-codes.ts`: device-side handler.
- `src/handlers/pairing-claim.ts`: web-side handler.
- `src/storage/dynamo-store.ts`: DynamoDB persistence.
- `src/lib/bearer-authorizer.ts`: SSM-backed shared bearer authorization.
- `src/lib/customer-token.ts`: customer bearer generation and hashing.
- `infra/pairing-codes-execution-policy.json`: exact SSM, Devices,
  PairingCodes, and log permissions.
- `infra/pairing-claim-execution-policy.json`: exact PairingCodes,
  CustomerTokens, and log permissions.
- `scripts/deploy-prod.mjs`: account-gated dual-function deployment.
- `cloudformation/stack.json`: Node.js 24 ARM64 infrastructure contract.

## DynamoDB

The following existing `eu-west-1` tables are used and must not be recreated:

- `DMLabelPrinterCloudDevices`, partition key `DeviceCode` (S).
- `DMLabelPrinterCloudPairingCodes`, partition key `Code` (S), TTL
  `ExpiresAtUtc` (N).
- `DMLabelPrinterCloudCustomerTokens`, partition key `TokenHash` (S).

All Label Printer tables use DynamoDB on-demand billing (`PAY_PER_REQUEST`).
The pairing-code TTL is fixed at 900 seconds to preserve the API contract.

## Configuration

| Variable                                            | Default                                       | Notes                                                                                   |
| --------------------------------------------------- | --------------------------------------------- | --------------------------------------------------------------------------------------- |
| `DM_LABEL_PRINTER_CLOUD_BEARER_TOKEN_SSM_PARAMETER` | `/dm/label-printer/cloud/shared-bearer-token` | SecureString parameter name; the token is never stored in Lambda environment variables. |
| `DM_LABEL_PRINTER_CLOUD_DEVICES_TABLE`              | `DMLabelPrinterCloudDevices`                  | Devices table.                                                                          |
| `DM_LABEL_PRINTER_CLOUD_PAIRING_CODES_TABLE`        | `DMLabelPrinterCloudPairingCodes`             | Pairing-code table.                                                                     |
| `DM_LABEL_PRINTER_CLOUD_CUSTOMER_TOKENS_TABLE`      | `DMLabelPrinterCloudCustomerTokens`           | Customer-token table.                                                                   |

## Build And Test

```powershell
npm ci
npm run lint:check
npm run format:check
npm run typecheck
npm test
npm run deploy:prod:check
```

## Hardened Deploy

Deployments must run through the `crp-repos-harden-deploy` workflow. The repo
contains two handlers, so `npm run deploy:prod` deliberately performs a
dual-function deployment instead of deriving one Lambda name from
`package.json.name`.

The deployment process:

1. Builds and packages one reviewed bundle without changing its committed version.
2. Refuses any AWS account other than `787324535455` or region other than `eu-west-1`.
3. Verifies that the shared bearer parameter exists as a SecureString.
4. Creates or verifies separate `pairing-codes` and `pairing-claim` execution
   roles; it never modifies `lambda_dynamo_2`.
5. Rejects a dedicated role if another Lambda consumes it or it has an
   unexpected managed or inline policy.
6. Switches each function independently and runs non-writing SSM/DynamoDB
   canaries; any failure restores both previous roles and environments.
7. Uploads the same ZIP to `label-printer-cloud-customer-pairing-claim` and
   `label-printer-cloud-customer-pairing-codes`.
8. Enforces `nodejs24.x`, `arm64`, and each exact Node handler.
9. Removes `DM_LABEL_PRINTER_CLOUD_BEARER_TOKEN`; only the codes handler keeps
   the SSM parameter name because the claim handler does not read that secret.
10. Reads back both configurations and requires an identical `CodeSha256`.

The handlers use these entries:

- `dist/handlers/pairing-codes.handler`
- `dist/handlers/pairing-claim.handler`

## Handled Errors

`custom_errors.policy.json` covers validation, pairing state, authorization, and
SSM authorization-configuration failures. Known failures emit the canonical
`ACTION:SLACK_HANDLED_ERROR_HE1=` marker. Unexpected failures emit
`RequestId FAILED`; successful requests emit `RequestId SUCCESS`.

The private installation verifier prints `RequestId SUCCESS` when it publishes
an offer. A rejected announcement prints `installation_presence_<reason>`. The
policy suppresses that code, so it appears only in the daily handled-errors
report. A DynamoDB failure prints the unsuppressed
`installation_presence_dynamodb_failed` code. Any other error prints only its
name and stack. Both print `RequestId FAILED` and keep alerting. The verifier is
packaged from its own directory, so `enrollment-verifier/custom_errors.policy.json`
is a copy of the root policy. A test keeps the two identical: change both
together.

## Managed installation enrollment

The private functions in `cloudformation/private-enrollment-issuer.yaml` support
the Devices page in Label Ninja Cloud. The existing browser pairing handlers
retain their original roles and packages. Each private function has its own code
directory and execution role. Neither function has a Function URL.

1. An ordinary, authenticated, successful managed installation or version upgrade
   reports the public Windows installation key for the observed PC. DM Support
   stores the key fingerprint, installation ID and physical identity. The normal
   KDS registration associates the physical PC with its store and server ID.
   These events can arrive in either order. The public key contains no tenant grant.
2. The Windows application signs a short-lived RSA process challenge with its
   non-exportable Windows installation key. The catalog endpoint passes this
   bounded announcement to the private verifier. The verifier checks the public
   installation key, current physical registration, active store and revision
   before publishing an offer. The browser sees the computer and store.
3. **Connect** records the existing group member's consent. The enrollment table's
   keys-only stream wakes the private issuer. A dedicated P-256 KMS key signs a
   device-scoped v3 credential. The transaction that publishes its one-use
   process envelope rechecks membership, installation key, KDS revision, offer,
   private attestation and existing cloud ownership. A duplicate stream record
   cannot publish a second grant. Windows verifies the grant with catalog-sync,
   commits the settings, then starts its normal authenticated synchronization.
4. The device-facing cloud handlers verify the v3 signature using the reviewed
   public key and read the current KDS revision. An inactive, moved or replaced
   KDS cannot use its stale registration. Existing v1 and v2 credentials retain
   their existing behavior.

### Piloting a reviewed release

Create the KDS claims and enrollment tables first and capture the enrollment
table's exact stream ARN. Validate and package the private SAM template using
its two separate code directories. Deploy it with `ConsumeConsents=false`.
The private key stays in KMS. Obtain the DER public key using KMS GetPublicKey
on the stack's exact SigningKeyArn, then set the base64 DER value as
`LABEL_NINJA_ISSUER_PUBLIC_SPKI` on catalog-sync, printjob-sync, command-claim,
command-complete, pairing-codes and integration-api. Verify that every consumer
rejects an unsigned or obsolete registration and still accepts existing v1/v2
credentials. The receipt writer uses a dedicated DM Support service role and
the two restricted transaction partitions. This service role has no signing
permission. Recheck the stack's effective roles, the catalog verifier invoke
permission, and group membership conditions in DEV before enabling the stream.

For a pilot, use the signed managed-enrollment build only on the intended PC.
Verify the successful managed release receipt, fresh Windows announcement, the
browser request and the first authenticated sync before assigning any printer.
Turning off stream consumption stops new issuance. A warehouse or customer login
and the Windows credential stores require no changes during this rollback.


### Store-scoped technician consent

The customer API can submit a `workforce-v1` consent following corporate sign-in and a store assignment. The private issuer checks the parent group membership, assignment revision, subject and store in the same DynamoDB transaction that publishes the device envelope. A pinned assignment additionally checks the installation and KDS server. The signed installation challenge, current managed KDS registration and device-ownership conditions also apply. The customer API owns grant assignment and withdrawal.

Release the issuer code directory and its restricted `ConditionCheckItem` permission together through the existing private CloudFormation stack, before enabling the customer API's workforce configuration. Preserve existing parameters and stream settings on update. For rollback, disable technician access in the customer API and restore the previous issuer package and policy. Older issuers ignore workforce consent because that consent omits the legacy membership field. Verify enrollment by the device’s first authenticated sync.

## DM Panel store pairing

The [store runbook](https://github.com/dmngr/label-printer-cloud-customer-api/blob/main/docs/panel-unpaired.md)
covers the operator flow. A verified store SuperAdmin selects one managed
installation in DM Panel. No separate Systems grant is used for this route.
The existing office, technician and product-authorized flows keep their checks.

The private verifier accepts an authenticated managed presence before returning
the boolean used by catalog-sync to request network metadata. A KDS must have a
current claim and active registration. Without a claim, the read-only Support
lookup must confirm one chain. Neither client IP nor hostname decides the store.
The issuer accepts only a short-lived session consent with a live store role,
the matching attestation, a current managed key and no device conflict. The
transaction rechecks the KDS mapping or reserves the unassigned installation.
It writes one sealed pickup. Only the next authenticated catalog sync confirms
the connection.

### Rollout controls

- Keep the existing stream ARN and signing key. Validate the SAM template and inspect the change set for replacements before deploying. The private functions share the production stack. Keep the existing device consumers and enrolled PCs intact.
- Set `InventoryInstallation` to an approved installation UUID to validate one PC. Use `managed-fleet` for all verified stores. Empty disables new Panel selections and session dispatch. This switch never pairs a device by itself.
- The original receipt role is bounded to one pilot key and node. Keep `ManagedReceiptRoleName` empty. For the shared managed installer, opt in with `EnableManagedStoreReceipts=true` only with fleet scope. The role `dm-support-label-managed-store-receipts` trusts the existing DM Support service user in the DM account and permits only transactional public key and node receipts. It cannot grant consent, sign, read Panel records or print.
- Configure the existing Support CLI workload profile to assume that role. Confirm its identity and effective permissions before selecting the profile in `labelPrinterManagedIdentityAwsProfile`. Reconcile the old one-device assignment and any pending pilot receipt before enabling `labelPrinterManagedIdentityReceiptsEnabled`. The two receipt modes cannot run together. Check the enabled update policies first. Do not enable a shared channel update as part of this configuration.
- Deploy catalog-sync, Customer API and Panel. Verify the reviewed Windows package in a controlled environment before normal managed install or upgrade. Confirm the public receipt from that operation and the first signed presence. Use a designated device for any live test. Already paired installations do not need another pairing.
- Roll back by disabling the shared writer first, restoring the previous inventory scope and package revisions, and retaining the signing key, receipt history and all existing bindings. Re-enable the previous pilot settings only after the new writer has stopped.
