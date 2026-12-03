#Requires -Version 7.0

<#
.SYNOPSIS
    Exports the folder hierarchy of a ShareACL scan as a visual tree: a
    self-contained interactive HTML page or a plain-text diagram. Folders with
    broken inheritance, explicit ACEs, scan errors and reparse points are marked.

.DESCRIPTION
    Requires PSSQLite. Exit code 0 on success, 1 on any failure with the error
    on stderr. A successful export that had to leave a file behind (such as
    the previous version of OutFile, when it could not be deleted) still
    exits 0 and names that file in a warning on stderr. PSSQLite is imported
    explicitly rather than through a Requires Modules directive, because with
    that directive pwsh -File (7.6) discards the script's exit code and
    failures would report success.

.PARAMETER Database
    Path to the ShareACL SQLite database: a local, UNC (\\server\share) or
    \\?\ path. The export only reads it. A writable database is read like
    every other ShareACL reader, so SQLite removes its -wal and -shm files
    afterwards; a database that cannot be written (read-only file, folder,
    share or medium) is opened read-only, and SQLite may leave those files.

.PARAMETER OutFile
    The file to write. An existing file is replaced only with -Force.

.PARAMETER ScanId
    The scan to export. Default: the most recent completed scan.

.PARAMETER Format
    Html or Text. Default: Html for .htm and .html files, otherwise Text.

.PARAMETER RootPath
    Export only this folder of the scan and its subfolders.

.PARAMETER MaxDepth
    Levels below the starting folders to include. 0 exports only the starting folders.

.PARAMETER ChangesOnly
    Keep only folders with broken inheritance, explicit ACEs or scan errors,
    plus the parent folders that connect them to the starting folders.

.PARAMETER IncludeAces
    List ACEs: every ACE for starting folders and folders with inheritance
    disabled, explicit ACEs for the others.

.PARAMETER MaxNodes
    Refuse exports with more folders than this. Default: 200000.

.PARAMETER Force
    Replace OutFile if it already exists.

.EXAMPLE
    .\Invoke-ShareAclTreeExport.ps1 -Database .\shareacl.db -OutFile .\tree.html -ChangesOnly -IncludeAces

.EXAMPLE
    .\Invoke-ShareAclTreeExport.ps1 -Database .\shareacl.db -ScanId 42 -RootPath '\\fs01\Finance\Projects' -MaxDepth 3 -OutFile .\projects.txt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Database,
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $OutFile,
    [ValidateRange(1, [int]::MaxValue)] [int] $ScanId,
    [ValidateSet('Html', 'Text')] [string] $Format,
    [string] $RootPath,
    [ValidateRange(0, [int]::MaxValue)] [int] $MaxDepth,
    [switch] $ChangesOnly,
    [switch] $IncludeAces,
    [ValidateRange(1, [int]::MaxValue)] [int] $MaxNodes = 200000,
    [switch] $Force
)

$ErrorActionPreference = 'Stop'
try {
    try {
        Import-Module PSSQLite -ErrorAction Stop
    } catch {
        throw "The PSSQLite module is required. Install it with: Install-Module PSSQLite -Scope CurrentUser. $($_.Exception.Message)"
    }
    . (Join-Path $PSScriptRoot 'ShareAcl.FolderTree.ps1')

    $location = (Get-Location -PSProvider FileSystem).ProviderPath
    $databasePath = [IO.Path]::GetFullPath($Database, $location)
    $outPath = [IO.Path]::GetFullPath($OutFile, $location)
    if (-not [IO.File]::Exists($databasePath)) { throw "Database not found: $databasePath" }
    if (-not $Format) {
        $Format = if ([IO.Path]::GetExtension($outPath) -in '.htm', '.html') { 'Html' } else { 'Text' }
    }
    if ([IO.File]::Exists($outPath) -and -not $Force) {
        throw "The output file already exists: $outPath. Use -Force to replace it."
    }

    $exportArguments = @{
        Database    = $databasePath
        OutFile     = $outPath
        Format      = $Format
        ChangesOnly = $ChangesOnly
        IncludeAces = $IncludeAces
        MaxNodes    = $MaxNodes
        # Also refuses a file that appears while the export runs.
        NoClobber   = -not $Force
    }
    if ($PSBoundParameters.ContainsKey('ScanId')) { $exportArguments.ScanId = $ScanId }
    if ($PSBoundParameters.ContainsKey('MaxDepth')) { $exportArguments.MaxDepth = $MaxDepth }
    if (-not [string]::IsNullOrWhiteSpace($RootPath)) { $exportArguments.RootPath = $RootPath }

    $result = Export-ShareAclFolderTree @exportArguments
    Write-Host ('Exported {0} folder(s) from scan {1} to {2} ({3}).' -f
        ([long]$result.NodeCount).ToString('N0', [cultureinfo]::InvariantCulture), $result.ScanId, $result.Path, $result.Format)
    foreach ($warning in @($result.Warnings)) {
        [Console]::Error.WriteLine("Warning: $warning")
    }
} catch {
    [Console]::Error.WriteLine("Folder tree export failed: $($_.Exception.Message)")
    exit 1
}
exit 0
