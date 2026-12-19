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
| `arg-posture-1.json`, `arg-posture-2.json` | Resource Graph `resources`, the posture query (C2), two pages |
| `arg-authorization.json` | Resource Graph `authorizationresources`: role assignments and custom roles |
| `arg-defender.json`, `arg-securescore.json` | Resource Graph `securityresources`: unhealthy assessments and the secure score |
| `arg-policy.json` | Resource Graph `policyresources`: non-compliant policy states |
| `arg-advisor.json` | Resource Graph `advisorresources`: security recommendations |
| `arg-resourcechanges.json` | Resource Graph `resourcechanges`: changes that opened public access |
| `pricings.json` | `GET /subscriptions/<sub>/providers/Microsoft.Security/pricings` (Defender plans) |
| `activity-log-1.json`, `activity-log-2.json` | `GET /subscriptions/<sub>/providers/Microsoft.Insights/eventtypes/management/values`, two pages (`nextLink`) |
| `cost-daily-1.json`, `cost-daily-2.json` | `POST /subscriptions/<sub>/providers/Microsoft.CostManagement/query` (C3), daily by service and resource group, two pages (`nextLink`) |
| `cost-resources.json` | The same, the month by resource |
| `cost-forecast.json` | `POST /subscriptions/<sub>/providers/Microsoft.CostManagement/forecast` |
| `budgets.json` | `GET /subscriptions/<sub>/providers/Microsoft.Consumption/budgets`; its notifications carry a canary address that must never be kept |

The AKS cluster in `arg-inventory-1.json` carries canary properties (`servicePrincipalProfile`,
`identityProfile`, `windowsProfile`, `linuxProfile`, `addonProfiles`) that the positive list must never keep.

Each posture query projects its own positive list, so its recorded rows hold only those properties. The
Activity Log events carry canary fields (`claims`, `httpRequest`, `properties.responseBody`) that the reader must
never keep.
