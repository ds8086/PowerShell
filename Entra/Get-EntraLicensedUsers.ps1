#Requires -Modules Microsoft.Entra.Authentication, Microsoft.Entra.Users, Microsoft.Entra.DirectoryManagement
Function Get-EntraLicensedUsers {
    <#
.SYNOPSIS
Retrieve licensed Entra users.

.DESCRIPTION
Retrieve licensed Entra users.

.NOTES
Author: 
    DS
Notes:
    Revision 02
Revision:
    V01: 2026.11.20 by DS :: First revision.
    V02: 2026.12.03 by DS :: Add '-NoWelcome' to 'Connect-Entra'.
Call From:
    PowerShell v7+ w/ Microsoft.Entra module

.PARAMETER AccountEnabled
Filter Entra users by AccountEnabled status

.EXAMPLE
Get-EntraLicensedUsers
Retrieves all licensed Entra users.

.EXAMPLE
Get-EntraLicensedUsers -AccountEnabled true
Retrieves all licensed Entra users with an enabled account.

.EXAMPLE
Get-EntraLicensedUsers -AccountEnabled false
Retrieves all licensed Entra users with a disabled account.
#>

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false, Position = 0)]
        [ValidateSet('true', 'false')]
        [string]$AccountEnabled
    )

    # subfunction: download license plan csv from microsoft
    function downloadCsv {
        # web request
        $req = @{
            'Uri' = 'https://learn.microsoft.com/en-us/entra/identity/users/licensing-service-plan-reference'
        }

        # web response
        $rsp = Invoke-WebRequest @req

        # csv link
        $lnk = (
            $rsp.Links | Where-Object {
                $_.href -like "*https://download.microsoft.com/download/*licensing.csv"
            }
        ).href

        # download csv
        Invoke-WebRequest -Uri $lnk -OutFile "$env:TEMP\m365_licensing.csv"
    }

    # connect to entra if not already
    try {
        Get-EntraTenantDetail -ErrorAction Stop | Out-Null
    }
    catch {
        if ($Error[0].Exception.Message -like "*Not connected to Microsoft Graph.*") {
            try {
                Connect-Entra -NoWelcome -ErrorAction Stop
            }
            catch {
                throw
            }
        }
    }

    # tenant sku
    Write-Verbose "$(Get-Date -Format 'yyyMMdd-HHmmss'): retrieve microsoft tenant SKUs"
    $sku = Get-EntraAccountSku

    # download csv if missing or older than 30 days
    if ( !(Test-Path "$env:TEMP\m365_licensing.csv") ) {
        Write-Verbose "$(Get-Date -Format 'yyyMMdd-HHmmss'): download microsoft product csv"
        downloadCsv
    }
    else {
        if ( (Get-Item "$env:TEMP\m365_licensing.csv").LastWriteTime -lt (Get-Date).AddDays(-30) ) {
            Write-Verbose "$(Get-Date -Format 'yyyMMdd-HHmmss'): download microsoft product csv"
            downloadCsv
        }
        else {
            Write-Verbose "$(Get-Date -Format 'yyyMMdd-HHmmss'): microsoft product csv > 30d old, skip download"
        }
    }
    
    $csv = Import-Csv "$env:TEMP\m365_licensing.csv" | Where-Object {
        $sku.SkuId -contains $_.GUID
    }

    # entra users users
    $usr = $null
    if ($AccountEnabled) {
        Write-Verbose "$(Get-Date -Format 'yyyMMdd-HHmmss'): retrieve entra users (AccountEnabled eq $AccountEnabled)"
        $usr = Get-EntraUser -All -Filter "AccountEnabled eq $AccountEnabled"
    }
    else {
        Write-Verbose "$(Get-Date -Format 'yyyMMdd-HHmmss'): retrieve all entra users"
        $usr = Get-EntraUser -All
    }

    # 'main' foreach loop determining license detail for users
    $i = 0
    $res = foreach ($u in $usr) {
        $i++
        Write-Progress "Processing user '$($u.DisplayName)'" -PercentComplete ($i / $usr.Count * 100) -Id 1

        $lic = $null
        $lic = Get-EntraUserLicenseDetail -UserId $u.Id

        if ( !$lic ) {
            Write-Verbose "$(Get-Date -Format 'yyyMMdd-HHmmss'): '$($u.displayName)' is unlicensed"
        }

        # inner loop joining each license with user and microsoft product csv details
        $ii = 0
        foreach ($l in $lic) {
            try {
                $ii++
                Write-Progress "Processing license '$($l.SkuId)'" -PercentComplete ($ii / $lic.Count * 100) -ParentId 1
            }
            catch {}
            
            $sel = @{
                'Property' = @(
                    @{ N = "DisplayName"; E = { $u.DisplayName } },
                    @{ N = "UserPrincipalName"; E = { $u.UserPrincipalName } },
                    @{ N = "AccountEnabled"; E = { $u.AccountEnabled } },
                    @{ N = "SkuId"; E = { $l.SkuId } },
                    @{ N = "SkuPartNumber"; E = { $l.SkuPartNumber } },
                    @{
                        N = "ProductDisplayName";
                        E = {
                            ($csv | Where-Object { $_.GUID -eq $l.SkuId }).Product_Display_Name | Select-Object -Unique
                        } 
                    }
                )
            }
            $l | Select-Object @sel
        }
    }

    # results
    $res
}