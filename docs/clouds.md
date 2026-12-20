# Clouds

**Clouds** shows your Azure subscriptions in Olympos: what runs in each one, which AKS clusters are not in
Olympos yet, what is exposed to the internet and how the posture looks, from Olympos's own rules, Defender for
Cloud, Azure Policy and Advisor, which risky changes were made, and what each subscription costs. Scheduled
reports cover the subscriptions too ([Cloud cost and posture](reports.md#cloud-cost-and-posture)). The panel is
read-only. Olympos never writes to Azure and never reads a key, a secret or a connection string. It uses an Azure
identity of its own for Clouds, never the server's, and it does not use Microsoft Graph.

- [How it works](#how-it-works)
- [Choose the identity](#choose-the-identity)
- [Create the identity](#create-the-identity)
- [Assign the roles](#assign-the-roles)
- [Connect Azure](#connect-azure)
- [The overview](#the-overview)
- [A subscription](#a-subscription)
- [The write-access self-check](#the-write-access-self-check)
- [Security](#security)
- [Accepting a finding](#accepting-a-finding)
- [Risky changes](#risky-changes)
- [Cost](#cost)
- [Cost alerts](#cost-alerts)
- [Settings › Clouds](#settings--clouds)
- [Who can see what](#who-can-see-what)
- [When something is missing](#when-something-is-missing)

## How it works

- **No agent.** A collector in the Olympos server reads Azure Resource Manager over HTTPS. It reads the
  inventory every 15 minutes through Azure Resource Graph, at most 4 subscriptions at once.
- **One client, one allowlist.** Every call to Azure goes through one client. The client sends only the
  reads that Olympos shows, and refuses any other request before it leaves the server. It never calls
  `listKeys`, `listSecrets` or any other `list*` action, even where the identity's roles would allow it.
  The list of calls is in [the security model](security-model.md#clouds-the-outbound-azure-identity-v010).
- **Its own identity.** Clouds signs in with a managed identity, a service principal with a certificate,
  or workload identity federation. It never uses a client secret, and it never uses the identity the
  server uses for Key Vault, Blob and Graph.
- **What is stored.** For each resource: its ID, type, name, resource group, region, kind, SKU and tags.
  For AKS clusters, also a few settings: versions, node pools, private API server, Azure RBAC, local
  accounts, network policy and upgrade channel. The token itself is never stored.
- **History.** Each run records how many resources it found, added, changed and removed. A deleted
  resource stays visible for 90 days.

Olympos needs outbound HTTPS (443) to `management.azure.com` and `login.microsoftonline.com`. With a managed
identity on a VM, it also needs the instance metadata endpoint (`169.254.169.254`). Azure China and Azure
Government are not supported in v0.10.

## Choose the identity

| The server runs on | Use | You configure |
|---|---|---|
| AKS, with Workload Identity | **Workload identity federation** | A second user-assigned identity that trusts the server's ServiceAccount |
| An Azure VM (systemd) | **Managed identity** | A second user-assigned identity, assigned to the VM |
| Anywhere else | **Service principal with a certificate** | An app registration with a certificate (RSA key) |

The Clouds identity must be **a different identity** from the server's. *Settings › Clouds* refuses a client
ID equal to `keyVault.managedIdentityClientID`, to `AZURE_CLIENT_ID` in the server's environment, or to the
sign-in app's `entra.clientID`. Two identities keep the Key Vault and Graph roles of the server apart from
the read roles of Clouds.

## Create the identity

The commands below run with your own Azure CLI sign-in. Olympos does not run them.

**Workload identity federation (AKS).** Create the identity, then trust the server's ServiceAccount, the one
the server's own identity already trusts ([Azure](azure.md#workload-identity-on-aks)). Olympos reads the
token that the AKS webhook projects into the pod.

```bash
az identity create -g $RG -n olympos-clouds
ISSUER=$(az aks show -g <aks-rg> -n <aks> --query oidcIssuerProfile.issuerUrl -o tsv)
az identity federated-credential create -g $RG --identity-name olympos-clouds --name olympos-server \
  --issuer "$ISSUER" --subject system:serviceaccount:olympos:olympos --audiences api://AzureADTokenExchange
CLOUDS_CLIENT_ID=$(az identity show -g $RG -n olympos-clouds --query clientId -o tsv)
CLOUDS_OBJECT_ID=$(az identity show -g $RG -n olympos-clouds --query principalId -o tsv)
```

**Managed identity (VM).** Create the identity and assign it to the VM that runs the server, next to the
server's own identity.

```bash
az identity create -g $RG -n olympos-clouds
az vm identity assign -g <vm-rg> -n <vm> --identities $(az identity show -g $RG -n olympos-clouds --query id -o tsv)
CLOUDS_CLIENT_ID=$(az identity show -g $RG -n olympos-clouds --query clientId -o tsv)
CLOUDS_OBJECT_ID=$(az identity show -g $RG -n olympos-clouds --query principalId -o tsv)
```

**Service principal with a certificate.** Create an app registration with a certificate and no role. Keep
the PEM file that the command writes: it holds the certificate and its private key, which is what
*Settings › Clouds* asks for. Entra accepts only RSA keys.

```bash
az ad sp create-for-rbac --name olympos-clouds --create-cert --years 1
CLOUDS_CLIENT_ID=$(az ad sp list --display-name olympos-clouds --query "[0].appId" -o tsv)
CLOUDS_OBJECT_ID=$(az ad sp list --display-name olympos-clouds --query "[0].id" -o tsv)
```

## Assign the roles

Clouds needs **Reader** on each subscription it shows: the inventory, the Olympos rules, Azure Policy, Advisor
and the risky changes need nothing more. Assign **Security Reader** (for Defender for Cloud: its
recommendations, secure score and plans) and **Cost Management Reader** (for cost, the forecast and budgets)
too. Reader often reads those as well: in the v0.10.0-rc.1 lab test, a Reader-only identity read Defender's
plans and Resource Graph tables, Policy, Advisor, the Activity Log and Cost Management queries. But some tenants
and offers allow these reads only with the dedicated roles. Olympos switches a part off for a subscription only
when Azure refuses its reads (*403*), and then names the role to assign. Assign the roles on each subscription,
or once on a management group that holds the subscriptions. Assign nothing else: Olympos warns when the
identity can write ([the self-check](#the-write-access-self-check)).

With az CLI, on one subscription:

```bash
for ROLE in "Reader" "Security Reader" "Cost Management Reader"; do
  az role assignment create --assignee-object-id $CLOUDS_OBJECT_ID --assignee-principal-type ServicePrincipal \
    --role "$ROLE" --scope /subscriptions/$SUBSCRIPTION_ID
done
```

On a management group, use `--scope /providers/Microsoft.Management/managementGroups/$MG` instead.

With Bicep, on one subscription:

```bash
az deployment sub create --subscription $SUBSCRIPTION_ID -l $LOC -f deploy/bicep/clouds-reader.bicep \
  -p principalId=$CLOUDS_OBJECT_ID
```

`securityReader=false` and `costManagementReader=false` leave those roles out. Role assignments can take a few
minutes to apply. After that, *Check again* in *Settings › Clouds* shows them.

## Connect Azure

In *Settings › Clouds* (admins with scope `all`), enter:

- the **tenant ID**;
- the **identity type**: managed identity, service principal with a certificate, or workload identity
  federation;
- the identity's **client ID**;
- for a certificate, the **PEM** with the certificate and its unencrypted private key. Olympos encrypts it
  in its database and never shows it again; the page shows its thumbprint and expiry;
- for workload identity federation, the **token file**. The default,
  `/var/run/secrets/azure/tokens/azure-identity-token`, is where the AKS webhook puts it. The file must be under
  `/var/run/secrets/`.

**Save** runs the connection check at once. The check gets a token, reads the tenant's name, lists every
subscription the identity can read, and reads the identity's own role assignments on each subscription.
*Settings › Clouds* names the tenant by its default domain, else by its display name, else by its ID: Azure's
answer to a service principal may carry neither the domain nor the name, and Olympos does not ask Microsoft
Graph for them.
It runs again every 24 hours and whenever you click **Check again**. The inventory starts within a minute.

**Switching to another identity deletes the Clouds data.** Saving another tenant ID, identity type or client ID
deletes everything the old identity read: the subscriptions, their resources and runs, the findings with their
acceptances, the risky changes and the cost. The new identity starts from scratch, and its first runs are a new
baseline. *Settings › Clouds* asks before it saves. Replacing the certificate of the same identity keeps the data.

## The overview

![Clouds: the subscriptions with their findings, exposure and cost](images/clouds-01-overview.png)

**Clouds** appears in the navigation once Azure is connected. Admins with scope `all` see it before, too: until
Azure is connected, the page says so and links to *Settings › Clouds*. The overview lists the subscriptions you may
read, with their environment, the AKS clusters in and not in Olympos, the number of resources, the roles the
identity holds, and when the inventory last ran. Badges point at what needs attention:

| Badge | Means |
|---|---|
| *AKS not in Olympos* | An AKS cluster in this subscription has no enrolled Olympos cluster. |
| *Reader missing* | The identity does not hold Reader on the subscription, so its inventory is empty or partial. |
| *Partly collected* | The last run stopped at the resource limit, or failed part-way. Nothing was marked deleted. |
| *Collection failed* | The last run failed. Three failures in a row send `cloud.collection_failed`. |

The environment comes from the subscription's `env` tag, with the same values as a cluster's `env` label.
The tag name is matched without case, as Azure matches it, and its value is read without case or surrounding
spaces: `Prod`, ` prod ` and `PRODUCTION` are all *Production*. A subscription without the tag counts as
production.

## A subscription

![A subscription: secure score, findings, exposed resources, cost, risky changes, Defender plans and inventory runs](images/clouds-02-subscription.png)

**Overview** lists the subscription's AKS clusters with their version, node pools, API server and access
settings. A version past the end of support in its region is marked. An AKS cluster is **in Olympos**
when an enrolled cluster has a node in the AKS cluster's node resource group (the `MC_…` group), as the
node's provider ID reports it. Otherwise it shows **Not in Olympos** with a link to *Add cluster*. The
Olympos cluster is named only if you may read it. The tab also shows the resources by type and by region,
and the last inventory runs.

**Overview** also shows the posture: Defender's secure score (— without Defender), the open findings by
severity, the resources exposed to the internet, the risky changes of the last 7 days and the Defender plans
that are on or off. A source that could not be read says why, with the role to assign.

**Inventory** lists every resource, filtered, sorted and paged on the server. *Deleted* shows the resources
removed in the last 90 days.

![Inventory of a subscription, filtered to one resource group](images/clouds-03-inventory.png)

**Security** and **Changes** are described below.

## The write-access self-check

Clouds needs only read roles. The connection check reads every role assignment of the identity: on the
subscription, above it (management groups) and below it (resource groups), including the identity's
groups. A role counts as **write-capable** when it allows any action that is not a read, such as `Owner`,
`Contributor`, `User Access Administrator` or a custom role with `*/write`. The three read roles above are
expected and do not count.

When a write-capable role is on a monitored subscription, every Clouds page shows a banner that names the
role and its scope, and `cloud.self_write_access` is sent at most once a day. Clouds keeps working: its
client still sends only reads. The banner means the identity can do more than Clouds needs. Remove the role
in Azure, then **Check again**.

## Security

Every hour (`clouds.postureInterval`), Olympos reads the posture of each monitored subscription from four
sources and keeps one **finding** per resource and rule:

- **Olympos** rules, below, run on what Resource Graph returns. Each query asks for a short list of
  properties per resource type and nothing else.
- **Defender** for Cloud's unhealthy recommendations, with Defender's severity, and its secure score and plans.
  Assign Security Reader for them; Reader alone may be enough. When Azure refuses one of these reads (*403*),
  the Defender parts are switched off and say which role to assign.
- **Policy**: Azure Policy's non-compliant resources. A policy has no severity, so these are *medium*.
- **Advisor**'s security recommendations, with Advisor's impact as the severity.

When several sources report the same thing on the same resource, they make one finding with every source's
label: Defender recommendations and policies built on a built-in Azure Policy definition that an Olympos rule
checks too (for example *Storage accounts should prevent shared key access*) join that rule's finding. Other
items keep their own finding.

The **Security** tab lists the findings with their severity, resource, source labels, when they were first
seen and their state: *New* (first seen in the last 7 days), *Open*, *Accepted until …* or *Resolved*. It
filters by severity, source, resource type and state, with quick filters for exposed resources, new this
week, RBAC and accepted findings. A finding is **resolved** when no source reports it any more. A source
that failed keeps its findings as they were until it is read again; one the identity may not read is
switched off, and its findings are resolved.

A resource is **exposed** when an exposure rule (marked below) finds it reachable from the internet. The
overview counts exposed resources per subscription.

The first run of a subscription is a baseline and sends no events. After that, a new finding sends:
`cloud.aks_unmanaged` for an AKS cluster not in Olympos, else `cloud.exposure_new` when it is exposed, else
`cloud.finding_new` when it is high; at most 20 events per subscription and run. Accepted findings send
nothing. Messages name the resource and the finding, never a tag or a value read from Azure.

![The Security tab: findings with their severity, resource, sources and state, filters and quick filters](images/clouds-04-security.png)

### The Olympos rules

| Rule | Severity | Finding | Remediation |
|---|---|---|---|
| `azure.aks.public_api_server` | high | AKS API server is public with no authorized IP ranges *(exposed)* | Make the cluster private, or set authorized IP ranges on the API server. |
| `azure.storage.public_blob_access` | high | Storage account allows anonymous blob access and is reachable from the internet *(exposed)* | Set allowBlobPublicAccess to false, or restrict the account's network access. |
| `azure.keyvault.public_network` | high | Key Vault is reachable from the internet with no firewall *(exposed)* | Disable public network access, or set the firewall's default action to Deny. |
| `azure.network.nsg_open_admin_port` | high | NSG opens an administration or database port to the internet *(exposed)* | Remove the inbound rule, or restrict its source to known addresses. |
| `azure.network.vm_public_ip` | medium | Virtual machine has a public IP address *(exposed)* | Remove the public IP and reach the VM through Bastion or a private network. |
| `azure.postgresql.public_network` | medium | PostgreSQL flexible server allows public network access *(exposed)* | Use private access (VNet integration or private endpoints). |
| `azure.sql.public_network` | medium | Azure SQL server allows public network access *(exposed)* | Disable public network access and use private endpoints. |
| `azure.aks.past_end_of_support` | high | AKS cluster runs a Kubernetes version past its end of support | Upgrade the cluster to a supported minor version. |
| `azure.aks.local_accounts` | medium | AKS cluster has local accounts enabled | Disable local accounts and sign in with Microsoft Entra ID. |
| `azure.aks.azure_rbac_off` | medium | AKS cluster does not use Azure RBAC for Kubernetes authorization | Enable Azure RBAC for Kubernetes authorization. |
| `azure.aks.no_network_policy` | medium | AKS cluster has no network policy engine | Enable a network policy engine (Azure, Calico or Cilium). |
| `azure.aks.no_auto_upgrade` | low | AKS cluster has no automatic upgrade channel | Set an automatic upgrade channel such as patch or stable. |
| `azure.aks.not_in_olympos` | medium | AKS cluster is not in Olympos | Add the cluster to Olympos. |
| `azure.storage.shared_key_access` | medium | Storage account allows shared key access | Set allowSharedKeyAccess to false and use Microsoft Entra ID. |
| `azure.storage.min_tls` | medium | Storage account accepts TLS older than 1.2 | Set the minimum TLS version to 1.2. |
| `azure.keyvault.purge_protection_off` | medium | Key Vault has purge protection off | Enable purge protection. |
| `azure.keyvault.soft_delete_off` | medium | Key Vault has soft delete off | Enable soft delete. |
| `azure.keyvault.access_policies` | low | Key Vault uses access policies instead of Azure RBAC | Switch the vault to the Azure RBAC permission model. |
| `azure.postgresql.backup_retention` | medium | PostgreSQL flexible server keeps backups for less than 7 days | Set the backup retention to 7 days or more. |
| `azure.postgresql.geo_backup_off` | medium | Production PostgreSQL flexible server has no geo-redundant backup *(production only)* | Enable geo-redundant backup (set when the server is created). |
| `azure.postgresql.ha_off` | low | Production PostgreSQL flexible server has no high availability *(production only)* | Enable zone-redundant or same-zone high availability. |
| `azure.sql.min_tls` | medium | Azure SQL server accepts TLS older than 1.2 | Set the minimal TLS version to 1.2. |
| `azure.rbac.too_many_owners` | medium | More than 2 Owners at subscription scope | Keep at most 2 Owners at subscription scope; use narrower roles for the rest. |
| `azure.rbac.privileged_service_principal` | high | Service principal is Owner or Contributor at subscription scope | Give the service principal a narrower role or a narrower scope. |
| `azure.rbac.custom_role_wildcard` | high | Custom role allows every action (*) | Replace the wildcard with the actions the role needs. |
| `azure.clouds.identity_can_write` | high | The Clouds identity can change this subscription | Assign the Clouds identity Reader, Security Reader and Cost Management Reader only. |
| `azure.hygiene.unattached_disk` | low | Managed disk is not attached | Delete the disk, or snapshot it first if it is needed. |
| `azure.hygiene.unassociated_public_ip` | low | Public IP address is not associated | Delete the public IP address. |
| `azure.hygiene.unattached_nic` | low | Network interface is not attached | Delete the network interface. |
| `azure.hygiene.old_snapshot` | low | Snapshot is older than 180 days | Delete the snapshot if it is no longer needed. |
| `azure.hygiene.stopped_allocated_vm` | low | Virtual machine is stopped but still allocated (and billed) | Deallocate the VM, or delete it. |

Some checks of the design need data that Resource Graph does not return (SQL and PostgreSQL firewall rules,
blob soft delete, diagnostic settings, classic administrators) and come in a later version: Defender and
Policy cover them today when they are on.

## Accepting a finding

A `security-admin` (or `admin`) on the subscription can **accept** a finding: a reason and an end date, at most
365 days ahead. An accepted finding stays in the list as *Accepted until …*, with who accepted it and why; it
counts in no total and sends no event. When the date passes it is open again. **Remove acceptance** ends it
earlier. Both are in the activity log (`cloud.finding.accepted`, `cloud.finding.acceptance_removed`). Guests
can never accept a finding.

An acceptance is for the finding it was given for. When the finding resolves, its acceptance ends, and the
activity log records `cloud.finding.acceptance_removed` by the system. If the problem comes back later, the
finding is open, counted and sent again as a new finding, until someone accepts it again.

## Risky changes

Every 15 minutes (`clouds.changesInterval`), Olympos reads the subscription's Activity Log and Resource
Graph's resource changes and keeps the changes that matter for security, for 90 days:

| Change | From |
|---|---|
| An NSG or one of its rules created, changed or deleted | Activity Log |
| A role assignment created or deleted | Activity Log |
| A resource lock deleted | Activity Log |
| A diagnostic setting deleted | Activity Log |
| Key Vault access policies changed | Activity Log |
| Public access opened: public network access enabled, anonymous blob access allowed, or a firewall's default action set to Allow | Resource changes |

The **Changes** tab lists them with who made them, as Azure records it (an e-mail address or an app ID).
Each new change sends `cloud.risky_change`, which names the resource and the change but never who made it.
The first run reads the last 24 hours as a baseline and sends nothing. Each later run reads from where the
last one ended, minus 30 minutes for events that reach the Activity Log late.

A run reads at most 20,000 Activity Log events at a time, and up to five times that in parts. When a busy
subscription has more, the run is *partial*: the Changes tab says which part of the window it did not read,
and the next run starts where every event was read. Resource changes are read the same way, up to 20,000 a
run. A window reaches back at most 7 days, so only a subscription that stays over the limit that long loses
changes.

![The Changes tab: risky changes from the Activity Log with when, what, the resource and who made it](images/clouds-05-changes.png)

## Cost

Every 6 hours (`clouds.costInterval`), Olympos reads each monitored subscription's cost from Cost Management:
the daily cost by service and resource group, actual and amortized, the month's cost by resource, the forecast
of the rest of the month, and the subscription's Azure budgets. Cost data lags Azure by 8 to 24 hours, so
Olympos reads up to yesterday and the screens say up to which day; today is never shown as actual. The month
before is read again until the 5th, for Azure's late corrections. The daily cost is kept 25 months.

**The first six months.** A new subscription's history is read back six months, the current month first, then
one month at a time, newest first. Cost Management limits how often it may be asked, and answers *429* with
how long to wait; Olympos waits that long (up to 90 seconds a time). When a run cannot finish the six months,
for example because Azure keeps throttling, it keeps the months it read, the Cost tab says how far back the
history goes, and the next run, 15 minutes later, continues from there. Cost alerts start once the six months
are in.

**When a part cannot be read.** Only the current month's daily cost decides whether a cost read fails. When
the cost by resource, the forecast or the budgets cannot be read, the rest is stored, they keep what the last
read found, and the Cost tab says what is missing. A new subscription, or one with only a few days of cost,
has no forecast yet: Azure needs more cost history to forecast it (it answers *424*), and the Cost tab says
*No forecast yet*. This is not an error, and the forecast appears once Azure has enough data.

![The Cost tab: month to date, forecast, budget used, the daily chart, cost by service, idle resources and the Azure budget](images/clouds-06-cost.png)

The **Cost** tab shows:

- this month to date against the same days of the month before, the month's forecast, and how much of the
  budget is used;
- a bar chart of the month: actual cost per day, the forecast after the last day with data, the daily budget
  pace, and a day whose cost spiked;
- the cost by service, by resource group or by AKS cluster (the cluster and its node resource group), against
  the same days of the month before; *Amortized* spreads reservations and savings plans over the days they
  cover;
- **idle and orphaned** resources (the hygiene rules of [Security](#the-olympos-rules)) with their monthly cost.
  Olympos only lists them; it never deletes anything.

**Budget:** the subscription's Azure budget (a monthly cost budget on the subscription; with several, the
smallest), else an **Olympos budget**: an `operator` on the subscription sets a monthly amount in the
subscription's cost currency on the Cost tab (before the first cost read, any three-letter ISO 4217 code but
`XXX`). An Azure budget, when there is one, wins.

When Azure refuses the cost reads (*403*), the Cost tab says to assign Cost Management Reader, and the other
tabs work. Without that role, but with Reader, Azure may still allow them, and then the tab fills as usual.

## Cost alerts

An `operator` on the subscription sets its cost alert rules on the Cost tab. Each is checked after every cost
read once the first six months are in (not before), and sends at most one event a day:

| Rule | Sends | Default |
|---|---|---|
| Budget | `cost.budget_threshold` when the month's cost reaches a threshold of the budget, once a month per threshold | 80 % and 100 % |
| Forecast | `cost.forecast_over_budget` when the month's forecast is above the budget | On |
| Daily spike | `cost.daily_spike` when a service's cost of the last day is above *k* × its median of the 14 days before **and** at least *n* more | 1.5 × and 100 |
| New costly resource | `cost.new_costly_resource` when a resource first seen in the last *N* days costs more than *X* a month | 500 a month, 7 days |
| Idle resource | `cost.idle_resource` when a new idle or orphaned resource costs more than *Y* a month | 50 a month |

Amounts are in the subscription's currency. Route the events to channels in *Settings › Notifications*.

## Settings › Clouds

![Settings › Clouds: the identity, the roles to assign, the subscriptions and the collection](images/clouds-07-settings.png)

- **Subscriptions:** every subscription the identity can read, with a tick for each of Reader, Security
  Reader and Cost Management Reader, and a status. A new subscription is monitored by default. Untick one to
  stop collecting it: its inventory, history, findings, changes and cost are deleted at once. A subscription the identity can no
  longer read is shown as *No longer listed*, and its data is deleted after 90 days.
- **Collection:** how often the inventory runs (5 minutes to 24 hours, default 15 minutes), the posture (15
  minutes to 24 hours, default 1 hour), the risky changes (5 minutes to 24 hours, default 15 minutes) and the cost
  (1 to 24 hours, default 6 hours), and the most resources one run keeps of a subscription (1,000 to 200,000,
  default 50,000). The defaults come from
  `clouds.*` in the [server configuration](configuration.md#clouds).
- **Disconnect** stops every Clouds job and deletes all Clouds data. Type the tenant ID to confirm.

Every change is in the activity log (`cloud.connection.updated`, `cloud.connection.removed`,
`cloud.subscription.updated`, `cloud.settings.updated`). The certificate never appears there.

## Who can see what

A subscription carries two labels that grants are matched against: `olympos.io/subscription=<subscription ID>`
and `env=<its env tag>` (when the tag is set). The `env` label is the tag's value trimmed and in lower case,
with `production` written `prod` and `stg` written `staging`, as the environment badge reads them: a
subscription tagged `Env: Production` has the label `env=prod`. So:

- a grant with scope `all` covers every subscription;
- a grant scoped `env=prod` covers the subscriptions tagged `env: prod` (or `Prod`, `production`, …), as it
  covers prod clusters, and a grant scoped `env!=prod` does not;
- a grant scoped `env!=prod` covers a subscription without the tag, as it covers a cluster without the label;
- `olympos.io/subscription=<id>` covers one subscription and no cluster;
- a grant on other cluster labels, such as `team=payments`, covers no subscription.

Scheduled reports choose their subscriptions the same way.

**The `env` tag is set in Azure, not in Olympos.** Anyone who may tag the subscription in Azure (`Owner`,
`Contributor` or `Tag Contributor` on it) decides which `env` grants cover it, without any Olympos role:
retagging a production subscription `env: dev` takes it out of `env=prod` grants and puts it in `env!=prod`
ones at the next connection check (daily, or **Check again**). A cluster's labels, by contrast, are set by its
admins in Olympos. Where that matters, scope grants and reports with `olympos.io/subscription=<id>`, which no
tag changes.

`viewer` and up read the subscriptions in their scope; a subscription outside it answers *not found*.
Accepting a finding needs `security-admin` (or `admin`) on the subscription; the Olympos budget and the cost
alert rules need `operator`. Connecting Azure, choosing
subscriptions and the collection settings need `admin` with scope `all`.

## When something is missing

- **The overview is empty:** the identity reads no subscription in your scope. An admin can see every
  subscription in *Settings › Clouds*. Your grants may not cover any of them: see
  [Who can see what](#who-can-see-what).
- **A subscription shows *No Reader*:** assign Reader, wait a few minutes, then **Check again**.
- **The check fails with a token error:** check the client ID and tenant ID. For workload identity
  federation, check the federated credential's issuer and subject. For a certificate, check that it has not
  expired and that the app registration holds it.
- **An enrolled AKS cluster shows *Not in Olympos*:** the match uses the node resource group that the
  agent's nodes report. Check on *Settings › Clusters & agents* that the cluster's agent is online and that
  its nodes are Azure nodes.
- **A version shows no end-of-support mark:** the supported versions of that region could not be read. The
  next run tries again.
- **Defender shows —:** Defender for Cloud has no secure score for the subscription (its free tier may be off),
  or Azure refused the read: the Overview says which. Assign Security Reader if it is missing.
- **A source shows *failed*:** the error is on the subscription's Overview. The source's findings stay as they
  were until a run reads it again. Three failed posture runs in a row send `cloud.collection_failed`.
- **The Cost tab says Cost Management Reader is missing:** assign it on the subscription; the next cost read
  (within 6 hours) fills the tab.
- **The cost of today is missing:** Azure's cost data lags 8 to 24 hours; the tab shows up to yesterday.
- **No risky changes:** the Activity Log can take a few minutes to show an operation, and only the changes in
  the table above are kept. Changes made before the subscription was first read are not shown, except the
  last 24 hours.
