Function Remove-DnsServerResourceRecordAll {
    <#
.SYNOPSIS
Removes "all" DNS server resource records for specified name.

.DESCRIPTION
Removes "all" DNS server resource records (A, AAAA, CNAME, and PTR) for specified name.
Other resource record types are noted in output but not removed.

.NOTES
Author: 
    DS
Notes:
    Revision 01
Revision:
    V01: 2026.12.23 by DS :: First revision.
Call From:
    PowerShell v5.1+

.PARAMETER Name
Name of the DNS record to remove.

.EXAMPLE
Remove-DnsServerResourceRecordAll -Name server01
Removes "all" DNS server resource records for 'server01' in all forward and reverse lookup zones.
#>

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Name,

        [Parameter(Mandatory = $false)]
        [boolean]$Confirm = $true,

        [Parameter(Mandatory = $false)]
        [switch]$Force = $false,

        [Parameter(Mandatory = $false)]
        [switch]$WhatIf = $false
    )

    $fwd = Get-DnsServerZone | Where-Object { $_.IsReverseLookupZone -eq $false }
    foreach ($zone in $fwd) {
        try {
            $records = $null
            $records = Get-DnsServerResourceRecord -ZoneName $zone.ZoneName -ErrorAction Stop | Where-Object {
                $_.HostName -eq $Name
            }

            if ($records) {
                foreach ($r in $records) {
            
                    # message for logging
                    $m = $null

                    # in-scope dns record types
                    if ($r.RecordType -in 'A', 'AAAA', 'CNAME') {
                
                        switch ($r.RecordType) {
                            { $_ -eq 'A' } {
                                $m = "remove $($r.RecordType) record "
                                $m += "@{HostName='$($r.HostName)'; IPv6Address='$($r.RecordData.IPv4Address)'} "
                                $m += "from '$($zone.ZoneName)'"
                            }
                            { $_ -eq 'AAAA' } {
                                $m = "remove $($r.RecordType) record "
                                $m += "@{HostName='$($r.HostName)'; IPv6Address='$($r.RecordData.IPv6Address)'} "
                                $m += "from '$($zone.ZoneName)'"
                            }
                            { $_ -eq 'CNAME' } {
                                $m = "remove $($r.RecordType) record "
                                $m += "@{HostName='$($r.HostName)'; HostNameAlias='$($r.RecordData.HostNameAlias)'} "
                                $m += "from '$($zone.ZoneName)'"
                            }
                        }
                        try {
                            $remove = $null
                            $remove = @{
                                'Name'        = $r.HostName
                                'RRType'      = $r.RecordType
                                'ZoneName'    = $zone.ZoneName
                                'ErrorAction' = 'Stop'
                            }
                            if ($Confirm -eq $false) {
                                $remove.Add('Confirm', $false)
                            }
                            if ($Force.IsPresent -eq $true) {
                                $remove.Add('Force', $True)
                            }
                            if ($WhatIf.IsPresent -eq $true) {
                                $remove.Add('WhatIf', $True)
                            }
                            Remove-DnsServerResourceRecord @remove
                            Write-Host "$(Get-Date -Format 'yyyMMdd-HHmmss'): INFO $m" -ForegroundColor Gray
                        }
                        catch {
                            Write-Host "$(Get-Date -Format 'yyyMMdd-HHmmss'): FAIL $m" -ForegroundColor Red
                        }
                    }

                    # record type not handled via script
                    else {
                        $m = "found $($r.RecordType) record for '$($r.HostName)' in '$($zone.ZoneName)' (manual cleanup)"
                        Write-Host "$(Get-Date -Format 'yyyMMdd-HHmmss'): WARN $m" -ForegroundColor Yellow
                    }
                }
            }
        
            else {
                $m = "no record for '$($Name)' in '$($zone.ZoneName)'"
                Write-Host "$(Get-Date -Format 'yyyMMdd-HHmmss'): INFO $m" -ForegroundColor Gray
            }
        }
        catch {
            throw
        }
    }

    $ptr = Get-DnsServerZone | Where-Object { $_.IsReverseLookupZone -eq $true }
    foreach ($zone in $ptr) {
        try {
            $records = $null
            $records = Get-DnsServerResourceRecord -ZoneName $zone.ZoneName -RRType Ptr -ErrorAction Stop | Where-Object {
                $_.RecordData.PtrDomainName -like "$Name.*"
            }
            if ($records) {
                foreach ($r in $records) {
                    $m = $null
                    $m = "remove $($r.RecordType) record "
                    $m += "@{HostName='$($r.HostName)'; PtrDomainName='$($r.RecordData.PtrDomainName)'} "
                    $m += "from '$($zone.ZoneName)'"

                    try {
                        $remove = $null
                        $remove = @{
                            'Name'        = $r.HostName
                            'RRType'      = $r.RecordType
                            'ZoneName'    = $zone.ZoneName
                            'ErrorAction' = 'Stop'
                        }
                        if ($Confirm -eq $true) {
                            $remove.Add('Confirm', $True)
                        }
                        if ($Force.IsPresent -eq $true) {
                            $remove.Add('Force', $True)
                        }
                        if ($WhatIf.IsPresent -eq $true) {
                            $remove.Add('WhatIf', $True)
                        }
                        Remove-DnsServerResourceRecord @remove
                        Write-Host "$(Get-Date -Format 'yyyMMdd-HHmmss'): INFO $m" -ForegroundColor Gray
                    }
                    catch {
                        Write-Host "$(Get-Date -Format 'yyyMMdd-HHmmss'): FAIL $m" -ForegroundColor Red
                    }
                }
            }
            else {
                $m = "no record for '$($Name)' in '$($zone.ZoneName)'"
                Write-Host "$(Get-Date -Format 'yyyMMdd-HHmmss'): INFO $m" -ForegroundColor Gray
            }
        }
        catch {
            throw
        }
    }
}