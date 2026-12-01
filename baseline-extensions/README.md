# Baseline extensions

This folder is **Log Source Prioritization's own data**. It is not part of the Log Baseline by Truls
(infernux.no), which is vendored unmodified in [`../baseline/log-baseline/`](../baseline/log-baseline/)
under CC BY 4.0. Nothing here changes the baseline's classification; these files add information
the assessment needs and the baseline does not carry. They are MIT-licensed with the rest of Log
Source Prioritization.

| File | What it says | Used by |
|---|---|---|
| `resource-dependence.json` | Connectors and tables that only apply when an Azure resource of a given type exists (Azure Firewall, Application Gateway, Key Vault, Storage, Azure SQL, and resources that log to `AzureDiagnostics`). | The assessment: such a connector is *needs confirmation* until its tables receive data or you decide (in use / not in use). |

Format: `schemas/resource-dependence.schema.json`. `connectorOrTable` must be a connector name or a
table name in the vendored baseline; the tests check that. `resourceTypes` are Azure resource types
in lowercase, as Azure Resource Graph reports them.

The lists are a judgement by Log Source Prioritization, kept short on purpose. If a connector is
missing or a resource type is wrong, open an issue.
