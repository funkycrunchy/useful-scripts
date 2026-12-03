# ============================================================
# CALENDAR PERMISSIONS
#
# Option 1: Everyone can edit everyone else's main calendar.
# Option 2: One specified user can edit everyone's main calendar.
#
# Compatible with Windows PowerShell ISE.
# ============================================================

$ErrorActionPreference = "Stop"
$Connected = $false
$RoleRights = @{
    None             = @()
    AvailabilityOnly = @()
    LimitedDetails   = @()

    Reviewer = @(
        "FolderVisible", "ReadItems"
    )

    Contributor = @(
        "FolderVisible", "CreateItems"
    )

    NonEditingAuthor = @(
        "FolderVisible", "ReadItems", "CreateItems",
        "DeleteOwnedItems"
    )

    Author = @(
        "FolderVisible", "ReadItems", "CreateItems",
        "EditOwnedItems", "DeleteOwnedItems"
    )

    PublishingAuthor = @(
        "FolderVisible", "ReadItems", "CreateItems",
        "EditOwnedItems", "DeleteOwnedItems", "CreateSubfolders"
    )

    Editor = @(
        "FolderVisible", "ReadItems", "CreateItems",
        "EditOwnedItems", "EditAllItems",
        "DeleteOwnedItems", "DeleteAllItems"
    )

    PublishingEditor = @(
        "FolderVisible", "ReadItems", "CreateItems",
        "EditOwnedItems", "EditAllItems",
        "DeleteOwnedItems", "DeleteAllItems", "CreateSubfolders"
    )

    Owner = @(
        "FolderVisible", "ReadItems", "CreateItems",
        "EditOwnedItems", "EditAllItems",
        "DeleteOwnedItems", "DeleteAllItems",
        "CreateSubfolders", "FolderOwner", "FolderContact"
    )
}

try {
    # --------------------------------------------------------
    # STEP 1: Prepare Exchange Online PowerShell
    # --------------------------------------------------------
    Write-Host "`nSTEP 1: Preparing Exchange Online PowerShell" -ForegroundColor Cyan

    [Net.ServicePointManager]::SecurityProtocol = `
        [Net.ServicePointManager]::SecurityProtocol -bor `
        [Net.SecurityProtocolType]::Tls12

    $Module = Get-Module -ListAvailable -Name ExchangeOnlineManagement |
        Sort-Object Version -Descending |
        Select-Object -First 1

    if (-not $Module) {
        Write-Host "Installing Exchange Online PowerShell..." -ForegroundColor Yellow

        Install-Module -Name ExchangeOnlineManagement `
            -Scope CurrentUser -Force -AllowClobber

        $Module = Get-Module -ListAvailable -Name ExchangeOnlineManagement |
            Sort-Object Version -Descending |
            Select-Object -First 1
    }

    if (-not $Module) {
        throw "ExchangeOnlineManagement could not be installed."
    }

    Import-Module $Module.Path -Force

    if (-not (Get-Command Connect-ExchangeOnline).Parameters.ContainsKey("DisableWAM")) {
        Write-Host "Updating Exchange Online PowerShell..." -ForegroundColor Yellow

        Install-Module -Name ExchangeOnlineManagement `
            -Scope CurrentUser -Force -AllowClobber

        Remove-Module -Name ExchangeOnlineManagement -Force

        $Module = Get-Module -ListAvailable -Name ExchangeOnlineManagement |
            Sort-Object Version -Descending |
            Select-Object -First 1

        try {
            Import-Module $Module.Path -Force
        }
        catch {
            throw "The updated module could not be loaded. Close all PowerShell ISE windows, reopen ISE and rerun the script. $($_.Exception.Message)"
        }
    }

    if (-not (Get-Command Connect-ExchangeOnline).Parameters.ContainsKey("DisableWAM")) {
        throw "DisableWAM is unavailable. Close all PowerShell ISE windows, reopen ISE and rerun the script."
    }

    Write-Host "Exchange Online module ready." -ForegroundColor Green

    # --------------------------------------------------------
    # STEP 2: Connect to the customer tenant
    # --------------------------------------------------------
    Write-Host "`nSTEP 2: Sign in to the customer tenant" -ForegroundColor Cyan

    Disconnect-ExchangeOnline -Confirm:$false

    $AdminUPN = (Read-Host "Enter the customer tenant admin email address").Trim()

    if ([string]::IsNullOrWhiteSpace($AdminUPN)) {
        throw "No admin email address entered."
    }

    Connect-ExchangeOnline -UserPrincipalName $AdminUPN `
        -DisableWAM -ShowBanner:$false

    $Connected = $true
    $Organisation = Get-OrganizationConfig

    Write-Host "`nConnected organisation: $($Organisation.DisplayName)" -ForegroundColor Yellow
    Write-Host "Organisation identity: $($Organisation.Identity)" -ForegroundColor Yellow

    $Mailboxes = @(
        Get-Mailbox -RecipientTypeDetails UserMailbox `
            -ResultSize Unlimited
    )

    if ($Mailboxes.Count -eq 0) {
        throw "No user mailboxes found."
    }

    Write-Host "Found $($Mailboxes.Count) user mailboxes." -ForegroundColor Green

    # --------------------------------------------------------
    # STEP 3: Choose who receives access
    # --------------------------------------------------------
    Write-Host "`nSTEP 3: Choose who receives access" -ForegroundColor Cyan
    Write-Host "1 - Everyone can edit everyone else's main calendar"
    Write-Host "2 - One specified user can edit everyone's main calendar"

    do {
        $Choice = (Read-Host "`nEnter 1 or 2").Trim()

        if ($Choice -notin @("1", "2")) {
            Write-Host "Please enter 1 or 2." -ForegroundColor Yellow
        }
    }
    until ($Choice -in @("1", "2"))

    if ($Choice -eq "1") {
        Write-Host "`nWARNING: Everyone will receive editing access to everyone else's main calendar." -ForegroundColor Red
        Write-Host "This allows reading, creating, changing and deleting ordinary appointments." -ForegroundColor Red
        Write-Host "Existing higher permissions and private-item access will be preserved." -ForegroundColor Red
        Write-Host "Organisation: $($Organisation.DisplayName)" -ForegroundColor Red
        Write-Host "User mailboxes: $($Mailboxes.Count)" -ForegroundColor Red

        $Confirmation = Read-Host "`nType CONFIRM to continue"

        if ($Confirmation -cne "CONFIRM") {
            Write-Host "`nCancelled. No calendar permissions changed." -ForegroundColor Yellow
            return
        }

        $AccessUsers = $Mailboxes
    }
    else {
        do {
            $SelectedUser = $null

            $Email = (
                Read-Host "`nEnter the email address of the user who needs access"
            ).Trim()

            try {
                if ([string]::IsNullOrWhiteSpace($Email)) {
                    throw "Enter an email address."
                }

                $SelectedUser = Get-Mailbox -Identity $Email

                if ($SelectedUser.RecipientTypeDetails -ne "UserMailbox") {
                    throw "Please select a user mailbox."
                }
            }
            catch {
                Write-Host "Unable to select account: $($_.Exception.Message)" -ForegroundColor Red
                $SelectedUser = $null
            }
        }
        until ($null -ne $SelectedUser)

        $AccessUsers = @($SelectedUser)

        Write-Host "`nGiving this user editing access to everyone else's main calendar:" -ForegroundColor Yellow
        Write-Host "$($SelectedUser.DisplayName) <$($SelectedUser.PrimarySmtpAddress)>" -ForegroundColor Yellow
    }

    # --------------------------------------------------------
    # STEP 4: Apply permissions
    # --------------------------------------------------------
    Write-Host "`nSTEP 4: Applying permissions" -ForegroundColor Cyan

    $Succeeded = 0
    $Unchanged = 0
    $Failed = 0
    $CalendarFailures = 0
    $OwnerNumber = 0

    foreach ($Owner in $Mailboxes) {
        $OwnerNumber++
        $OwnerEmail = [string]$Owner.PrimarySmtpAddress

        $Targets = @(
            $AccessUsers | Where-Object {
                [string]$_.PrimarySmtpAddress -ne $OwnerEmail
            }
        )

        if ($Targets.Count -eq 0) {
            continue
        }

        Write-Host "`n[$OwnerNumber/$($Mailboxes.Count)] Calendar: $OwnerEmail" -ForegroundColor Cyan

        try {

            $Calendar = Get-MailboxFolderStatistics `
                -Identity $OwnerEmail -FolderScope Calendar |
                Where-Object { $_.FolderType -eq "Calendar" } |
                Select-Object -First 1

            if (-not $Calendar) {
                throw "Main calendar not found."
            }

            $CalendarPath = $Calendar.FolderPath.Replace("/", "\")
            $Identity = "${OwnerEmail}:$CalendarPath"


            $Permissions = @(
                Get-MailboxFolderPermission -Identity $Identity
            )
        }
        catch {
            Write-Host "FAILED to read calendar: $($_.Exception.Message)" -ForegroundColor Red
            $CalendarFailures++
            continue
        }

        foreach ($User in $Targets) {
            $UserEmail = [string]$User.PrimarySmtpAddress

            try {
                $Existing = @(
                    $Permissions | Where-Object {
                        [string]$_.User.ADRecipient.PrimarySmtpAddress -eq $UserEmail
                    }
                )

                if ($Existing.Count -eq 0) {
                    try {
                        $Existing = @(
                            Get-MailboxFolderPermission `
                                -Identity $Identity `
                                -User $UserEmail `
                                -ErrorAction Stop
                        )
                    }
                    catch {
                        $MissingEntry = (
                            $_.FullyQualifiedErrorId -match "UserNotFoundInPermissionEntry" -or
                            $_.Exception.Message -match "There is no existing permission entry found for user"
                        )

                        if ($MissingEntry) {
                            $Existing = @()
                        }
                        else {
                            throw
                        }
                    }
                }

                if ($Existing.Count -gt 1) {
                    throw "Multiple matching permission entries found. No change made."
                }

                if ($Existing.Count -eq 0) {
                    Add-MailboxFolderPermission `
                        -Identity $Identity `
                        -User $UserEmail `
                        -AccessRights Editor `
                        -SharingPermissionFlags None |
                        Out-Null

                    Write-Host "ADDED: $UserEmail -> $OwnerEmail" -ForegroundColor Green
                    $Succeeded++
                    continue
                }

                $CurrentRights = @(
                    foreach ($Right in $Existing[0].AccessRights) {
                        $RightName = [string]$Right

                        if ($RoleRights.ContainsKey($RightName)) {
                            $RoleRights[$RightName]
                        }
                        else {
                            $RightName
                        }
                    }
                )

                $CurrentRights = @(
                    $CurrentRights | Sort-Object -Unique
                )

                $MissingRights = @(
                    $RoleRights["Editor"] | Where-Object {
                        $_ -notin $CurrentRights
                    }
                )

                if ($MissingRights.Count -eq 0) {
                    Write-Host "UNCHANGED: $UserEmail already has editing access to $OwnerEmail" -ForegroundColor Gray
                    $Unchanged++
                    continue
                }

                $CombinedRights = @(
                    @($CurrentRights + $RoleRights["Editor"]) |
                        Sort-Object -Unique
                )

                Set-MailboxFolderPermission `
                    -Identity $Identity `
                    -User $UserEmail `
                    -AccessRights $CombinedRights |
                    Out-Null

                Write-Host "UPDATED: $UserEmail -> $OwnerEmail (existing rights retained)" -ForegroundColor Green
                $Succeeded++
            }
            catch {
                Write-Host "FAILED: $UserEmail -> $OwnerEmail : $($_.Exception.Message)" -ForegroundColor Red
                $Failed++
            }
        }
    }

    # --------------------------------------------------------
    # STEP 5: Results
    # --------------------------------------------------------
    Write-Host "`nSTEP 5: Results" -ForegroundColor Cyan
    Write-Host "Permissions added or updated: $Succeeded" -ForegroundColor Green
    Write-Host "Already had editing access: $Unchanged"
    Write-Host "Failed permission changes: $Failed"
    Write-Host "Calendars that could not be processed: $CalendarFailures"

    if (($Failed + $CalendarFailures) -gt 0) {
        Write-Host "`nReview the FAILED messages above." -ForegroundColor Red
    }

    Write-Host "`nUsers can open the calendars through Outlook." -ForegroundColor Yellow
    Write-Host "Rerun for new starters. Shared mailboxes and rooms are excluded." -ForegroundColor Yellow
}
catch {
    Write-Host "`nScript stopped: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    if ($Connected) {
        Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
    }
}
