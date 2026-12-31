Function Get-MerakiLldpInfo {
    <#
.SYNOPSIS
Retrieves Meraki appliance LLDP / CDP info.

.DESCRIPTION
Retrieves Meraki appliance LLDP / CDP info via Meraki API.

.NOTES
Author: 
    DS
Notes:
    Revision 01
Revision:
    V01: 2026.12.31 by DS :: First revision.
Call From:
    PowerShell v7+

.PARAMETER Appliance
Name of appliance for which to retrieve LLDP / CDP info. Accepts wildcards. Default value '*' (all).

.EXAMPLE
Get-MerakiLldpInfo
Retrieves LLDP / CDP info for all Meraki appliances in organization.

.EXAMPLE
Get-MerakiLldpInfo -Identity meraki01
Retrieves LLDP / CDP info for appliance named 'meraki01'.
#>

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false, Position = 0)]
        [string]$ApiKey = $env:MERAKI_DASHBOARD_API_KEY,

        [Parameter(Mandatory = $false, Position = 1)]
        [Alias('Appliance')]
        [string]$Identity = "*"
    )

    # meraki api key
    if ((!$env:MERAKI_DASHBOARD_API_KEY) -and ($ApiKey -eq '')) {
        do {
            $ApiKey = Read-Host -Prompt 'Meraki API key' -MaskInput
        }
        until (
            $ApiKey
        )
    }

    # base uri and auth header
    $base = 'https://api.meraki.com/api/v1'
    $head = @{
        'Authorization' = "Bearer $ApiKey"
    }

    # organization
    try {
        $web = $null
        $web = @{
            'Headers'     = $head
            'Uri'         = "$base/organizations"
            'ErrorAction' = 'Stop'
        }

        $org = $null
        $org = (Invoke-WebRequest @web).Content | ConvertFrom-Json
    }
    catch {
        throw
    }

    # devices
    try {
        $web = $null
        $web = @{
            'Headers'     = $head
            'Uri'         = "$base/organizations/$($org.id)/devices"
            'ErrorAction' = 'Stop'
        }

        $dev = $null
        $dev = (Invoke-WebRequest @web).Content | ConvertFrom-Json
    }
    catch {
        throw
    }
    
    # lldp
    foreach ($d in ($dev | Where-Object { $_.productType -eq 'Appliance' -and $_.name -like "$Identity" })) {
        $web = $null
        $web = @{
            'Uri'         = "$base/devices/$($d.serial)/lldpCdp"
            'Headers'     = $head
            'ErrorAction' = 'Stop'
        }
        
        try {
            $cdp = $null
            $cdp = (Invoke-WebRequest @web).Content | ConvertFrom-Json
        }
        catch {
            throw
        }
        
        if ($cdp.ports) {
            $ports = $null
            $ports = ($cdp.ports | Get-Member | Where-Object { $_.MemberType -eq 'noteProperty' }).Name

            foreach ($p in $ports) {
                $cdp.ports.$p.lldp | Select-Object @{ Name = "meraki"; Expression = { $d.name } }, *
            }
        }
        else {
            Write-Verbose "No LLDP data for appliance '$($d.name)'"
        }
    }
}