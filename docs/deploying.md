# Deploying these rules

## What you need

A Log Analytics workspace with Microsoft Sentinel enabled, and the data connectors listed in each
rule's `requiredDataConnectors`. A rule whose table is not being ingested will validate here and
return nothing in the portal, so check the connector first.

| Table | Connector | Notes |
| --- | --- | --- |
| `SecurityEvent` | Windows Security Events via AMA | Needs a data collection rule that includes 4625, 4624 and 7045. The "Common" event set does not include 7045. |
| `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs` | Microsoft Entra ID | Diagnostic settings on the tenant, not on a subscription. |
| `DeviceProcessEvents`, `DeviceNetworkEvents` | Microsoft Defender XDR | Requires the Defender XDR connector with device events enabled; these are the advanced hunting tables. |
| `OfficeActivity` | Microsoft 365 | Exchange workload must be selected. |

## Installing a rule

The rules are in the schema used by the Azure Sentinel community repository, so any of the usual
paths work.

Manually, for one rule:

1. Sentinel > Analytics > Create > Scheduled query rule.
2. Copy `name`, `description` and `severity` from the YAML.
3. Paste the `query` block.
4. Set the query scheduling to the rule's `queryFrequency` and `queryPeriod`.
5. Add the entity mappings exactly as listed. Skipping these produces alerts with no pivotable
   entities, which makes them much slower to triage.
6. Set the MITRE tactics and techniques from `tactics` and `relevantTechniques`.

With the Azure CLI, using the Sentinel extension:

```bash
az sentinel alert-rule create \
  --resource-group "$RG" \
  --workspace-name "$WORKSPACE" \
  --rule-id "$(yq '.id' rules/identity/entra_password_spray.yml)" \
  --scheduled-alert-rule @rule.json
```

Or commit the `rules/` directory to a repository connected through Sentinel's repositories feature,
which deploys them on push.

## Before you enable anything

Two rules contain values that are specific to a tenant and will behave incorrectly if deployed
unchanged:

- `o365_suspicious_mailbox_forwarding` has `InternalDomains` set to `contoso.com`. Replace it with
  the tenant's accepted domains, or the rule reports every internal forward as external.
- `entra_privileged_role_assignment` reads the role name out of
  `TargetResources[0].modifiedProperties[1].newValue`. That index is stable in current audit
  events but is positional; confirm it against your own data before relying on it.

Every threshold in the rules is a starting point. Run each query in the Logs blade over a week of
real data and look at the result count before turning on alerting.

## Testing a rule without waiting for a detection

Each rule's query can be run against inline data by replacing the table reference with a
`datatable` of the same shape. For example:

```kusto
let SecurityEvent = datatable(TimeGenerated:datetime, Computer:string, EventID:int,
                              AccountType:string, TargetAccount:string, IpAddress:string,
                              LogonTypeName:string, SubStatus:string)
[
    datetime(2026-03-02T09:15:00Z), "WKS-014", 4625, "User", "CORP\\mrossi", "203.0.113.55", "Network", "0xC000006A",
    datetime(2026-03-02T09:16:00Z), "WKS-014", 4625, "User", "CORP\\mrossi", "203.0.113.55", "Network", "0xC000006A"
];
// then paste the body of the rule query here
```

This runs anywhere KQL runs, including the free `help` cluster, and is the fastest way to confirm
a query shape before deploying it.
