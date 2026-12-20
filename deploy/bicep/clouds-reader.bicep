// Olympos Clouds (docs/clouds.md, SPEC §22): the read roles of the Clouds
// identity on one subscription. Deploy once per subscription
// (az deployment sub create), or assign the same roles once on a
// management group with az CLI (docs/clouds.md › Assign the roles).
//
// The identity is Clouds' own: a user-assigned managed identity or a
// service principal with a certificate, never the server's identity (which
// holds the Key Vault and Graph roles). Olympos warns when the identity
// holds any role that can write (the self-check), so assign nothing else.
targetScope = 'subscription'

@description('Object (principal) ID of the Clouds identity: a user-assigned managed identity or a service principal. Not the Olympos server\'s identity.')
param principalId string

@description('Security Reader: Defender recommendations, secure score and plans. Recommended: Reader often reads them too, but some tenants and offers allow them only with Security Reader. Olympos switches Defender off only when Azure refuses its reads.')
param securityReader bool = true

@description('Cost Management Reader: cost, forecast and budgets. Recommended: Reader often reads them too, but some tenants and offers allow them only with Cost Management Reader. Olympos switches cost off only when Azure refuses its reads.')
param costManagementReader bool = true

var reader = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
var securityReaderRole = '39bc4728-0917-49c7-9d2c-d95423bc2eb4'
var costManagementReaderRole = '72fafb9e-0641-4937-9268-a91bfd8191a3'
var roles = concat([ reader ], securityReader ? [ securityReaderRole ] : [], costManagementReader ? [ costManagementReaderRole ] : [])

resource assignments 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for role in roles: {
  name: guid(subscription().id, principalId, role)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', role)
    principalId: principalId
    principalType: 'ServicePrincipal'
    description: 'Olympos Clouds (read-only)'
  }
}]

output roleDefinitionIds array = roles
