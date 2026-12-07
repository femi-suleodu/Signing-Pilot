#Requires -Version 5.1
<#
.SYNOPSIS
Harmless demo script for the signing pilot. Writes one line and does nothing else.

.DESCRIPTION
Exists so the pilot workflow has something to sign. It reads no files, calls nothing, changes nothing.
Keep this file ASCII only.

.EXAMPLE
.\Get-SigningDemo.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

Write-Output 'Signing pilot demo: this script only writes this line. Demo change.'
