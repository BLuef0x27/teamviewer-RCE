#Requires -Version 5.1
<#
.SYNOPSIS
    Flag a TeamViewer build against the CVE-2026-125690 fixed-version matrix (read-only).

.DESCRIPTION
    CVE-2026-125690 is a CVSS 10.0 unauthenticated RCE chain in the TeamViewer
    Remote / Tensor / ONE clients. TeamViewer withheld the technical details, so
    the only fully grounded detection is exposure triage: compare the installed
    build to the fixed versions in bulletin TV-2026-1017 (mirrored in the CVE
    record's CNA data).

    This script reads the installed version (or one you supply) and returns a
    PSCustomObject verdict. It makes no changes and reads only HKLM TeamViewer
    registry keys when auto-detecting.

    Authoritative source:
    https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/

.PARAMETER Version
    Version to evaluate, e.g. 15.84.6. Omit to auto-detect from the registry.

.PARAMETER Product
    full_client | host | quick_support | portable | assist_ar_pilot |
    assist_ar_smartglasses | android_sdk. Default: full_client.

.PARAMETER Platform
    windows | linux | macos | arm | android | ios. Default: windows.

.EXAMPLE
    .\Check-TeamViewerVersion.ps1

.EXAMPLE
    .\Check-TeamViewerVersion.ps1 -Version 15.84.6
#>
[CmdletBinding()]
param(
    [string] $Version,
    [string] $Product = 'full_client',
    [string] $Platform = 'windows'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Bulletin = 'https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/'

$script:DesktopProducts  = @('full_client', 'host', 'quick_support', 'portable')
$script:DesktopPlatforms = @('windows', 'linux', 'macos', 'arm')

# LTS branches keyed by "major.minor" -> platform -> first fixed build.
$script:LtsFixes = @{
    '15.64' = @{ 'windows' = [version]'15.64.12' }
    '14.7'  = @{ 'windows' = [version]'14.7.48883'; 'macos' = [version]'14.7.48883'; 'linux' = [version]'14.7.48883' }
    '13.2'  = @{ 'windows' = [version]'13.2.36233'; 'linux' = [version]'13.2.154025'; 'macos' = [version]'13.2.154024' }
}

# Current-channel fixes keyed by "product|platform" -> first fixed build.
$script:CurrentFixes = @{
    'quick_support|android'           = [version]'15.84.325'
    'quick_support|ios'               = [version]'15.84.419'
    'host|android'                    = [version]'15.84.326'
    'assist_ar_pilot|android'         = [version]'15.84.322'
    'assist_ar_pilot|ios'             = [version]'15.84.425'
    'assist_ar_smartglasses|android'  = [version]'15.84.317'
    'android_sdk|android'             = [version]'15.84.316'
}

function Get-TeamViewerCurrentFix {
    param([string] $Product, [string] $Platform)
    if (($script:DesktopProducts -contains $Product) -and ($script:DesktopPlatforms -contains $Platform)) {
        return [version]'15.84.7'
    }
    $key = "$Product|$Platform"
    if ($script:CurrentFixes.ContainsKey($key)) {
        return $script:CurrentFixes[$key]
    }
    return $null
}

function Get-TeamViewerInstalledVersion {
    [CmdletBinding()]
    param()
    $keys = @(
        'HKLM:\SOFTWARE\TeamViewer',
        'HKLM:\SOFTWARE\WOW6432Node\TeamViewer'
    )
    foreach ($k in $keys) {
        try {
            if (Test-Path -Path $k) {
                $prop = Get-ItemProperty -Path $k -ErrorAction Stop
                if ($prop.PSObject.Properties.Name -contains 'Version' -and $prop.Version) {
                    return [string] $prop.Version
                }
            }
        }
        catch {
            Write-Verbose "Could not read $k : $($_.Exception.Message)"
        }
    }
    return $null
}

function Get-TeamViewerVulnerabilityStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [version] $Version,
        [string] $Product = 'full_client',
        [string] $Platform = 'windows'
    )

    $product = $Product.ToLowerInvariant()
    $plat    = $Platform.ToLowerInvariant()
    $branch  = "$($Version.Major).$($Version.Minor)"

    $fixed   = $null
    $channel = 'current channel'
    if ($script:LtsFixes.ContainsKey($branch) -and $script:LtsFixes[$branch].ContainsKey($plat)) {
        $fixed   = $script:LtsFixes[$branch][$plat]
        $channel = "LTS $branch ($plat)"
    }
    else {
        $fixed = Get-TeamViewerCurrentFix -Product $product -Platform $plat
    }

    if ($null -eq $fixed) {
        return [pscustomobject]@{
            Status       = 'UNKNOWN'
            Version      = $Version.ToString()
            Product      = $product
            Platform     = $plat
            FixedVersion = $null
            Channel      = $channel
            Note         = 'product/platform not in the published matrix; verify manually against TV-2026-1017'
            Source       = $script:Bulletin
        }
    }

    if ($Version -lt $fixed) {
        $status = 'VULNERABLE'
        $note   = "affected by CVE-2026-125690; update to $($fixed.ToString()) or later"
    }
    else {
        $status = 'NOT_VULNERABLE'
        $note   = "at or above the fixed build ($($fixed.ToString())) for this branch"
    }

    return [pscustomobject]@{
        Status       = $status
        Version      = $Version.ToString()
        Product      = $product
        Platform     = $plat
        FixedVersion = $fixed.ToString()
        Channel      = $channel
        Note         = $note
        Source       = $script:Bulletin
    }
}

# --- Entry point -----------------------------------------------------------
$versionString = $Version
if ([string]::IsNullOrWhiteSpace($versionString)) {
    $versionString = Get-TeamViewerInstalledVersion
}

if ([string]::IsNullOrWhiteSpace($versionString)) {
    Write-Output ([pscustomobject]@{
            Status  = 'UNKNOWN'
            Note    = 'Could not read a local TeamViewer version; pass -Version. Verify against TV-2026-1017.'
            Source  = $script:Bulletin
        })
    return
}

$parsed = $null
if (-not [version]::TryParse($versionString, [ref]$parsed)) {
    Write-Error "Not a TeamViewer version: '$versionString'"
    return
}

Get-TeamViewerVulnerabilityStatus -Version $parsed -Product $Product -Platform $Platform
