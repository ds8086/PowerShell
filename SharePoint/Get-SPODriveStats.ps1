#Requires -Modules Microsoft.Online.SharePoint.PowerShell
function Get-SPODriveStats {
    <#
.SYNOPSIS
Retrieve OneDrive (SharePoint Online) statistics.

.DESCRIPTION
Retrieve OneDrive (SharePoint Online) statistics.

.NOTES
Author: 
    DS
Notes:
    Revision 01
Revision:
    V01: 2026.12.01 by DS :: First revision.
Call From:
    PowerShell v7+ w/ Microsoft.Online.SharePoint.PowerShell module

.EXAMPLE
Get-SPODriveStats | Out-GridView
Displays OneDrive statistics in grid view.

.EXAMPLE
Get-SPODriveStats | Export-Csv ~\onedrive.csv -NoTypeInformation
Exports OneDrive statistics to a CSV file.
#>

    [CmdletBinding()]
    param()

    $spo = @{
        'ErrorAction'         = 'Stop'
        'IncludePersonalSite' = $True
        'Limit'               = 'All'
        'Template'            = 'SPSPERS'
    }
    $sel = @{
        'Property' = @(
            'Title',
            'Url',
            'ArchiveStatus',
            @{N = "Size(GB)"; E = { [math]::Round("$($_.StorageUsageCurrent)MB" / 1GB, 2) } },
            'Owner'
        )
    }

    try {
        $drv = Get-SPOSite @spo
    }
    catch {
        throw
    }
    finally {
        if ($drv) {
            $drv | Select-Object @sel
        }
    }
}