# Recorded Azure answers

The Clouds tests serve these files through `armtest.Recorder`, which also fails a test on any call outside the
allowlist (`internal/clouds/azure/arm`). They follow the shapes of Microsoft's REST API reference for the
`api-version` each call uses (see `arm/allowlist.go`). No Azure subscription was used to make them: the names,
IDs and values are made up (`contoso` is Microsoft's sample company). The lab test of the release (a real
test subscription with a Reader-only and an all-roles identity) checks them against real answers; replace a
file with a real capture when it differs, after removing anything that names a real tenant.

| File | Call |
|---|---|
| `tenants.json` | `GET /tenants` |
| `subscriptions-1.json`, `subscriptions-2.json` | `GET /subscriptions`, two pages (`nextLink`) |
| `role-assignments-prod.json` | `GET /subscriptions/<prod>/providers/Microsoft.Authorization/roleAssignments?$filter=assignedTo(...)` |
| `role-definition-*.json` | `GET …/providers/Microsoft.Authorization/roleDefinitions/<id>` (Reader, Security Reader, Cost Management Reader, Contributor, a custom role) |
| `arg-inventory-1.json`, `arg-inventory-2.json` | `POST /providers/Microsoft.ResourceGraph/resources`, two pages (`$skipToken`) |
| `kubernetes-versions-northeurope.json` | `GET /subscriptions/<sub>/providers/Microsoft.ContainerService/locations/northeurope/kubernetesVersions` |

The AKS cluster in `arg-inventory-1.json` carries canary properties (`servicePrincipalProfile`,
`identityProfile`, `windowsProfile`, `linuxProfile`, `addonProfiles`) that the positive list must never keep.
