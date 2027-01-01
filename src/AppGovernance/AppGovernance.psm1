Set-StrictMode -Version 2.0
# modules don't inherit this from the caller, and a half-finished scan looks like a clean one
$ErrorActionPreference = 'Stop'

. "$PSScriptRoot/Graph.ps1"
. "$PSScriptRoot/Rules.ps1"
. "$PSScriptRoot/Report.ps1"
. "$PSScriptRoot/Fix.ps1"
