<#
.SYNOPSIS
  Counts enabled AD user accounts for CAL estimation.

.DESCRIPTION
  - By default: counts enabled user objects and excludes common built-in/system accounts.
  - Optionally includes the built-in "Administrator" account (useful if external IT uses it and
    they are not otherwise represented by a normal user account).
  - Optional heuristic filter to exclude likely service accounts.

.USAGE
  # Most environments (count staff only)
  .\Count-ADUsers-ForCAL.ps1

  # Include Administrator as an extra "person" (external IT uses it)
  .\Count-ADUsers-ForCAL.ps1 -IncludeAdministrator

  # Also exclude likely service accounts
  .\Count-ADUsers-ForCAL.ps1 -ExcludeLikelyServiceAccounts

  # Limit to a specific OU
  .\Count-ADUsers-ForCAL.ps1 -SearchBase "OU=Users,DC=domain,DC=local" -IncludeAdministrator
#>

param(
  [string]$SearchBase = "",

  # Include built-in Administrator in the final count
  [switch]$IncludeAdministrator,

  # Exclude likely service accounts (heuristic: SPN or name/description patterns)
  [switch]$ExcludeLikelyServiceAccounts
)

Import-Module ActiveDirectory -ErrorAction Stop
$domain = Get-ADDomain

# Enabled users (person + user) excluding disabled via userAccountControl flag
$ldapEnabledUsers = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"

$params = @{
  LDAPFilter = $ldapEnabledUsers
  Properties = @("SamAccountName","ServicePrincipalName","Description")
}
if ($SearchBase) { $params.SearchBase = $SearchBase }

$users = Get-ADUser @params

# Always exclude system/built-in accounts that should never be counted as "people"
# (Administrator is handled separately via -IncludeAdministrator)
$alwaysExclude = @("Guest","krbtgt","DefaultAccount","WDAGUtilityAccount")
$users = $users | Where-Object { $alwaysExclude -notcontains $_.SamAccountName }

# Handle Administrator depending on your scenario
if (-not $IncludeAdministrator) {
  $users = $users | Where-Object { $_.SamAccountName -ne "Administrator" }
}

# Optional service account exclusion (best-effort heuristic)
if ($ExcludeLikelyServiceAccounts) {
  $svcPattern = '(svc|service|sql|iis|app|daemon|api|backup|sync|scanner|scan|print|deploy|automation|bot)'
  $users = $users | Where-Object {
    -not ( ($_.ServicePrincipalName -and $_.ServicePrincipalName.Count -gt 0) -or
           ($_.SamAccountName -match $svcPattern) -or
           ($_.Description -match $svcPattern) )
  }
}

# Output
$count = $users.Count

Write-Host "Domain: $($domain.DNSRoot)"
if ($SearchBase) { Write-Host "SearchBase: $SearchBase" } else { Write-Host "SearchBase: (entire domain)" }
Write-Host "Include Administrator: $($IncludeAdministrator.IsPresent)"
Write-Host "Exclude likely service accounts: $($ExcludeLikelyServiceAccounts.IsPresent)"
Write-Host ""
Write-Host "Enabled users counted: $count"
