# Clouds

**Clouds** shows your Azure subscriptions in Olympos: what runs in each one and which AKS clusters are not in
Olympos yet. Later milestones of v0.10 add exposure, posture, cost and reports. The panel is read-only.
Olympos never writes to Azure and never reads a key, a secret or a connection string. It uses an Azure
identity of its own for Clouds, never the server's, and it does not use Microsoft Graph.

- [How it works](#how-it-works)
- [Choose the identity](#choose-the-identity)
- [Create the identity](#create-the-identity)
- [Assign the roles](#assign-the-roles)
- [Connect Azure](#connect-azure)
- [The overview](#the-overview)
- [A subscription](#a-subscription)
- [The write-access self-check](#the-write-access-self-check)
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

Clouds needs **Reader** on each subscription it shows. **Security Reader** adds Defender data, and **Cost
Management Reader** adds cost; both are used from later milestones of v0.10. Assign them on each subscription,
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

**Save** runs the connection check at once. The check gets a token, reads the tenant's domain, lists every
subscription the identity can read, and reads the identity's own role assignments on each subscription.
It runs again every 24 hours and whenever you click **Check again**. The inventory starts within a minute.

## The overview

**Clouds** appears in the navigation once Azure is connected. The overview lists the subscriptions you may
read, with their environment, the AKS clusters in and not in Olympos, the number of resources, the roles the
identity holds, and when the inventory last ran. Badges point at what needs attention:

| Badge | Means |
|---|---|
| *AKS not in Olympos* | An AKS cluster in this subscription has no enrolled Olympos cluster. |
| *Reader missing* | The identity does not hold Reader on the subscription, so its inventory is empty or partial. |
| *Partly collected* | The last run stopped at the resource limit, or failed part-way. Nothing was marked deleted. |
| *Collection failed* | The last run failed. Three failures in a row send `cloud.collection_failed`. |

The environment comes from the subscription's `env` tag, with the same values as a cluster's `env` label.
The tag name is matched without case, as Azure matches it. A subscription without the tag counts as
production.

## A subscription

**Overview** lists the subscription's AKS clusters with their version, node pools, API server and access
settings. A version past the end of support in its region is marked. An AKS cluster is **in Olympos**
when an enrolled cluster has a node in the AKS cluster's node resource group (the `MC_…` group), as the
node's provider ID reports it. Otherwise it shows **Not in Olympos** with a link to *Add cluster*. The
Olympos cluster is named only if you may read it. The tab also shows the resources by type and by region,
and the last inventory runs.

**Inventory** lists every resource, filtered, sorted and paged on the server. *Deleted* shows the resources
removed in the last 90 days.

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

## Settings › Clouds

- **Subscriptions:** every subscription the identity can read, with a tick for each of Reader, Security
  Reader and Cost Management Reader, and a status. A new subscription is monitored by default. Untick one to
  stop collecting it: its inventory and history are deleted at once. A subscription the identity can no
  longer read is shown as *No longer listed*, and its data is deleted after 90 days.
- **Collection:** how often the inventory runs (5 minutes to 24 hours, default 15 minutes), and the most
  resources one run keeps of a subscription (1,000 to 200,000, default 50,000). The defaults come from
  `clouds.*` in the [server configuration](configuration.md#clouds).
- **Disconnect** stops every Clouds job and deletes all Clouds data. Type the tenant ID to confirm.

Every change is in the activity log (`cloud.connection.updated`, `cloud.connection.removed`,
`cloud.subscription.updated`, `cloud.settings.updated`). The certificate never appears there.

## Who can see what

A subscription carries two labels that grants are matched against: `olympos.io/subscription=<subscription ID>`
and `env=<its env tag>` (when the tag is set). So:

- a grant with scope `all` covers every subscription;
- a grant scoped `env=prod` covers the subscriptions tagged `env: prod`, as it covers prod clusters;
- `olympos.io/subscription=<id>` covers one subscription and no cluster;
- a grant on other cluster labels, such as `team=payments`, covers no subscription.

`viewer` and up read the subscriptions in their scope; a subscription outside it answers *not found*.
Connecting Azure, choosing subscriptions and the collection settings need `admin` with scope `all`.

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
