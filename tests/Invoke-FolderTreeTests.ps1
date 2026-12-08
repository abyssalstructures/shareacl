#Requires -Version 7.0
#Requires -Modules PSSQLite, NTFSSecurity

# Folder tree export tests: the library, the CLI, the Folder view page and the
# generated HTML. Fixtures are real SQLite databases, real NTFS folders scanned
# by the real collector, and real XAML. When Microsoft Edge is installed the
# generated pages are also run in headless Edge (set SHAREACL_SKIP_BROWSER=1 to
# skip that group).

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
. (Join-Path $repo 'ShareAcl.Database.ps1')
. (Join-Path $repo 'ShareAcl.FolderTree.ps1')
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms

function Assert-Tree([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-Same($Expected, $Actual, [string]$Message) {
    $expectedText = ($Expected | ConvertTo-Json -Depth 6 -Compress)
    $actualText = ($Actual | ConvertTo-Json -Depth 6 -Compress)
    if (-not [string]::Equals($expectedText, $actualText, [StringComparison]::Ordinal)) {
        throw "$Message`n  expected: $expectedText`n  actual:   $actualText"
    }
}

function Assert-Text([string]$Expected, [string]$Actual, [string]$Message) {
    if ([string]::Equals($Expected, $Actual, [StringComparison]::Ordinal)) { return }
    $expectedLines = $Expected -split "`r`n"
    $actualLines = $Actual -split "`r`n"
    for ($i = 0; $i -lt [Math]::Max($expectedLines.Count, $actualLines.Count); $i++) {
        $left = if ($i -lt $expectedLines.Count) { $expectedLines[$i] } else { '<missing>' }
        $right = if ($i -lt $actualLines.Count) { $actualLines[$i] } else { '<missing>' }
        if (-not [string]::Equals($left, $right, [StringComparison]::Ordinal)) {
            throw "$Message`n  first difference at line $($i + 1)`n  expected: [$left]`n  actual:   [$right]"
        }
    }
    throw "$Message (texts differ only in line endings)"
}

function Assert-Throws([scriptblock]$Script, [string]$ExpectedMessage, [string]$Message) {
    $caught = $null
    try { & $Script } catch { $caught = $_.Exception.Message }
    Assert-Tree ($null -ne $caught) "$Message (no error was raised)"
    Assert-Tree ([string]::Equals($ExpectedMessage, $caught, [StringComparison]::Ordinal)) "$Message`n  expected error: $ExpectedMessage`n  actual error:   $caught"
}

function Invoke-TestSql([string]$Database, [string]$Sql, [hashtable]$Parameters = @{}) {
    $values = @{}
    foreach ($key in $Parameters.Keys) {
        $values[$key] = if ($null -eq $Parameters[$key]) { [DBNull]::Value } else { $Parameters[$key] }
    }
    Invoke-SqliteQuery -DataSource $Database -Query $Sql -SqlParameters $values | Out-Null
}

function Add-TestScan([string]$Database, [int]$Id, [string]$Status, [string[]]$Roots, [string]$Started, [string]$Completed) {
    Invoke-TestSql $Database @'
INSERT INTO scans(scan_id, started_utc, completed_utc, root_paths_json, host, operator, status, folder_count, ace_count, error_count)
VALUES (@id, @started, @completed, @roots, 'AUDIT01', 'CONTOSO\auditor', @status, 0, 0, 0)
'@ @{ id = $Id; started = $Started; completed = $Completed; roots = (ConvertTo-Json -InputObject $Roots -Compress); status = $Status }
}

function Add-TestFolders([string]$Database, [int]$ScanId, [object[]]$Rows) {
    # Each row: folder_id, path, parent_id, inheritance_enabled, explicit_ace_count, owner_sid, is_reparse_point, scan_error
    foreach ($row in $Rows) {
        Invoke-TestSql $Database @'
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, owner_sid, inheritance_enabled, is_reparse_point,
                    explicit_ace_count, scan_error, visited_utc)
VALUES (@id, @scan, @path, @parent, @depth, @owner, @inherits, @reparse, @explicit, @error, '2026-11-20T08:16:00Z')
'@ @{
            id = $row[0]; scan = $ScanId; path = $row[1]; parent = $row[2]; inherits = $row[3]; explicit = $row[4]
            owner = $row[5]; reparse = $row[6]; error = $row[7]
            # The recorded depth is not used by the tree (depth is relative to
            # the export), but keep it plausible: every fixture root has two segments.
            depth = [Math]::Max(0, ([string]$row[1]).Split('\', [StringSplitOptions]::RemoveEmptyEntries).Count - 2)
        }
    }
}

function Add-TestAces([string]$Database, [object[]]$Rows) {
    # Each row: folder_id, sid, type, rights, inheritance flags, propagation flags, is_inherited, inherited_from
    foreach ($row in $Rows) {
        Invoke-TestSql $Database @'
INSERT INTO aces(folder_id, trustee_sid, access_control_type, rights_text, rights_mask, inheritance_flags,
                 propagation_flags, is_inherited, inherited_from)
VALUES (@folder, @sid, @type, @rights, 1, @inheritance, @propagation, @inherited, @from)
'@ @{
            folder = $row[0]; sid = $row[1]; type = $row[2]; rights = $row[3]; inheritance = $row[4]
            propagation = $row[5]; inherited = $row[6]; from = $row[7]
        }
    }
}

function Add-TestPrincipal([string]$Database, [string]$Sid, [string]$Name, [string]$Type) {
    Invoke-TestSql $Database @'
INSERT INTO principals(sid, name, principal_type, last_resolved_utc) VALUES (@sid, @name, @type, '2026-11-20T09:00:00Z')
'@ @{ sid = $Sid; name = $Name; type = $Type }
}

function Invoke-BoundedProcess([System.Diagnostics.ProcessStartInfo]$Start, [int]$TimeoutMilliseconds, [string]$Name) {
    # Both streams are read asynchronously before the wait: a synchronous read
    # returns only at end of stream, so a hung child would block it and the
    # timeout could never fire. On timeout the whole process tree is killed.
    $Start.UseShellExecute = $false
    $Start.RedirectStandardOutput = $true
    $Start.RedirectStandardError = $true
    $Start.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $Start.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $process = [System.Diagnostics.Process]::Start($Start)
    try {
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMilliseconds)) {
            try { $process.Kill($true) } catch { }
            throw "Timed out after $TimeoutMilliseconds ms running $Name"
        }
        # Descendants that inherited the pipes can hold them open after the child exits.
        if (-not [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($outputTask, $errorTask), 30000)) {
            throw "The output of $Name did not close within 30 s of it exiting"
        }
        [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $outputTask.GetAwaiter().GetResult(); Error = $errorTask.GetAwaiter().GetResult() }
    } finally {
        $process.Dispose()
    }
}

function Invoke-TestProcess([string]$Script, [string[]]$Arguments, [string]$WorkingDirectory = $PSScriptRoot, [int]$TimeoutMilliseconds = 300000) {
    $start = [System.Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
    foreach ($argument in @('-NoProfile', '-NonInteractive', '-File', $Script) + $Arguments) { $start.ArgumentList.Add($argument) }
    $start.WorkingDirectory = $WorkingDirectory
    Invoke-BoundedProcess $start $TimeoutMilliseconds $Script
}

function Invoke-WithDeadline([string]$Script, [hashtable]$Arguments, [string[]]$Functions, [int]$DeadlineMilliseconds, [scriptblock]$OnDeadline) {
    # Runs a script in its own runspace so a call that blocks forever is
    # reported as a failure instead of stalling the suite. OnDeadline must
    # unblock it (for example by killing the processes it waits for).
    $state = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    foreach ($name in $Functions) {
        $state.Commands.Add([System.Management.Automation.Runspaces.SessionStateFunctionEntry]::new($name, (Get-Item "function:$name").Definition))
    }
    $runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($state)
    $runspace.Open()
    $shell = [System.Management.Automation.PowerShell]::Create()
    $abandoned = $false
    try {
        $shell.Runspace = $runspace
        [void]$shell.AddScript($Script)
        foreach ($key in $Arguments.Keys) { [void]$shell.AddParameter($key, $Arguments[$key]) }
        $handle = $shell.BeginInvoke()
        $finished = $handle.AsyncWaitHandle.WaitOne($DeadlineMilliseconds)
        if (-not $finished) {
            & $OnDeadline
            if (-not $handle.AsyncWaitHandle.WaitOne(30000)) {
                # EndInvoke and Dispose would wait for it too: leave it behind.
                $abandoned = $true
                return [pscustomobject]@{ Finished = $false; Output = @('Still blocked 30 s after the deadline.'); Errors = @() }
            }
        }
        $output = try { @($shell.EndInvoke($handle)) } catch { @("ERROR: $($_.Exception.InnerException.Message)") }
        [pscustomobject]@{ Finished = $finished; Output = $output; Errors = @($shell.Streams.Error | ForEach-Object { [string]$_ }) }
    } finally {
        if (-not $abandoned) {
            $shell.Dispose()
            $runspace.Dispose()
        }
    }
}

function New-TestBrowserStart([string]$Edge, [string]$UserDataDirectory, [string]$PageFile, [string]$WindowSize) {
    $start = [System.Diagnostics.ProcessStartInfo]::new($Edge)
    $arguments = @('--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
        '--disable-sync', "--user-data-dir=$UserDataDirectory", '--virtual-time-budget=10000')
    if ($WindowSize) { $arguments += "--window-size=$WindowSize" }
    foreach ($argument in $arguments + @('--dump-dom', ([Uri]::new($PageFile).AbsoluteUri))) { $start.ArgumentList.Add($argument) }
    $start
}

function Get-TestProcessIds([string]$Marker) {
    # Processes whose command line contains Marker (a fixture path), so a test
    # can check that a killed process tree is really gone.
    @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($Marker) } | ForEach-Object ProcessId)
}

function Get-EmbeddedJson([string]$Html) {
    $match = [regex]::Match($Html, '(?s)<script type="application/json" id="shareacl-tree">(.*?)</script>')
    Assert-Tree $match.Success 'The HTML has no embedded shareacl-tree data element.'
    $match.Groups[1].Value
}

function Get-NodeNames($Tree) { [string[]]@($Tree.Nodes | ForEach-Object Name) }
function Get-NodeColumn($Tree, [string]$Property) { @($Tree.Nodes | ForEach-Object { $_.$Property }) }

$hostile = '</script><img src=x onerror=alert(1)>&"' + [char]0x2028
$base = [IO.Directory]::CreateTempSubdirectory('shareacl-foldertree-').FullName
$junctions = [System.Collections.Generic.List[string]]::new()
$ownerWindow = $null
$originalCulture = [System.Threading.Thread]::CurrentThread.CurrentCulture
$timings = [ordered]@{}
try {
    # -------------------------------------------------------------------------
    foreach ($relative in 'ShareAcl.FolderTree.ps1', 'Invoke-ShareAclTreeExport.ps1', 'ShareAcl.GUI/Pages/FolderView.ps1', 'tests/Invoke-FolderTreeTests.ps1') {
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repo $relative), [ref]$null, [ref]$parseErrors)
        Assert-Tree ($parseErrors.Count -eq 0) "PowerShell parse failed in ${relative}: $parseErrors"
    }
    foreach ($relative in 'ShareAcl.GUI/Pages/FolderView.xaml', 'ShareAcl.GUI/Pages/TreeExportDialog.xaml') {
        $reader = [System.Xml.XmlReader]::Create((Join-Path $repo $relative))
        try { $null = [System.Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Dispose() }
    }
    Write-Host 'PASS: New and changed scripts parse and the XAML loads'

    # -------------------------------------------------------------------------
    $appliesCases = @(
        @('None', 'None', 'This folder only'),
        @('ContainerInherit, ObjectInherit', 'None', 'This folder, subfolders and files'),
        @('ContainerInherit', 'None', 'This folder and subfolders'),
        @('ObjectInherit', 'None', 'This folder and files'),
        @('ContainerInherit, ObjectInherit', 'InheritOnly', 'Subfolders and files only'),
        @('ContainerInherit', 'InheritOnly', 'Subfolders only'),
        @('ObjectInherit', 'InheritOnly', 'Files only'),
        @('ContainerInherit, ObjectInherit', 'NoPropagateInherit', 'This folder, subfolders and files (this level only)'),
        @('ContainerInherit', 'NoPropagateInherit', 'This folder and subfolders (this level only)'),
        @('ObjectInherit', 'NoPropagateInherit', 'This folder and files (this level only)'),
        @('ContainerInherit, ObjectInherit', 'NoPropagateInherit, InheritOnly', 'Subfolders and files only (this level only)'),
        @('ContainerInherit', 'NoPropagateInherit, InheritOnly', 'Subfolders only (this level only)'),
        @('ObjectInherit', 'InheritOnly, NoPropagateInherit', 'Files only (this level only)'),
        @('objectinherit,containerinherit', ' none ', 'This folder, subfolders and files'),
        @('Garbage', 'None', 'Garbage / None'),
        @('None', 'InheritOnly', 'None / InheritOnly'),
        @('None', 'NoPropagateInherit', 'None / NoPropagateInherit'),
        @('None, ContainerInherit', 'None', 'None, ContainerInherit / None'),
        @('ContainerInherit', 'None, InheritOnly', 'ContainerInherit / None, InheritOnly'),
        @('ContainerInherit,,ObjectInherit', 'None', 'ContainerInherit,,ObjectInherit / None'),
        @('3', 'None', '3 / None'),
        @('', '', '(blank) / (blank)'),
        @($null, $null, '(blank) / (blank)')
    )
    foreach ($case in $appliesCases) {
        $actual = Format-ShareAclAppliesTo -InheritanceFlags $case[0] -PropagationFlags $case[1]
        Assert-Tree ([string]::Equals($case[2], $actual, [StringComparison]::Ordinal)) "Applies to for '$($case[0])' / '$($case[1])': expected '$($case[2])', got '$actual'."
    }
    # The collector stores the .NET enum text, so every real combination must map.
    $enumExpected = @{
        'None|None' = 'This folder only'
        'ContainerInherit|None' = 'This folder and subfolders'
        'ObjectInherit|None' = 'This folder and files'
        'ContainerInherit, ObjectInherit|None' = 'This folder, subfolders and files'
        'ContainerInherit|NoPropagateInherit' = 'This folder and subfolders (this level only)'
        'ObjectInherit|NoPropagateInherit' = 'This folder and files (this level only)'
        'ContainerInherit, ObjectInherit|NoPropagateInherit' = 'This folder, subfolders and files (this level only)'
        'ContainerInherit|InheritOnly' = 'Subfolders only'
        'ObjectInherit|InheritOnly' = 'Files only'
        'ContainerInherit, ObjectInherit|InheritOnly' = 'Subfolders and files only'
        'ContainerInherit|NoPropagateInherit, InheritOnly' = 'Subfolders only (this level only)'
        'ObjectInherit|NoPropagateInherit, InheritOnly' = 'Files only (this level only)'
        'ContainerInherit, ObjectInherit|NoPropagateInherit, InheritOnly' = 'Subfolders and files only (this level only)'
        'None|NoPropagateInherit' = 'None / NoPropagateInherit'
        'None|InheritOnly' = 'None / InheritOnly'
        'None|NoPropagateInherit, InheritOnly' = 'None / NoPropagateInherit, InheritOnly'
    }
    foreach ($inheritance in 0..3) {
        foreach ($propagation in 0..3) {
            $inheritanceText = ([System.Security.AccessControl.InheritanceFlags]$inheritance).ToString()
            $propagationText = ([System.Security.AccessControl.PropagationFlags]$propagation).ToString()
            $actual = Format-ShareAclAppliesTo -InheritanceFlags $inheritanceText -PropagationFlags $propagationText
            $expected = $enumExpected["$inheritanceText|$propagationText"]
            Assert-Tree ($actual -ceq $expected) "Applies to for enum text '$inheritanceText' / '$propagationText': expected '$expected', got '$actual'."
        }
    }
    Write-Host 'PASS: Applies-to wording for every inheritance and propagation combination and garbled input'

    # -------------------------------------------------------------------------
    # Main fixture: scan 2 has a UNC-style root and a local root, nested folders,
    # broken inheritance, explicit and inherited ACEs, a scan error, a reparse
    # point, resumed rows without parent_id, a case-variant duplicate, a corrupt
    # parent cycle, literal % and _ in names, and a hostile principal name.
    $mainDb = Join-Path $base 'main.db'
    Initialize-ShareAclDatabaseFile $mainDb
    Add-TestScan $mainDb 1 'completed' @('C:\Old') '2026-11-01T10:00:00.0000000Z' '2026-11-01T10:05:00.0000000Z'
    Add-TestScan $mainDb 2 'completed' @('\\fs01\Finance', 'C:\Data') '2026-11-20T08:15:00.0000000Z' '2026-11-20T08:40:00.0000000Z'
    Add-TestScan $mainDb 3 'failed' @('C:\Failed') '2026-11-21T08:00:00.0000000Z' $null
    Add-TestScan $mainDb 4 'aborted' @('C:\Empty') '2026-11-22T08:00:00.0000000Z' $null
    Add-TestFolders $mainDb 1 @(, @(1, 'C:\Old', $null, 1, 0, $null, 0, $null))
    Add-TestFolders $mainDb 3 @(, @(2, 'C:\Failed', $null, 1, 0, $null, 0, $null))
    Add-TestFolders $mainDb 2 @(
        @(10, '\\fs01\Finance', $null, 1, 2, 'S-1-5-32-544', 0, $null),
        @(11, '\\fs01\Finance\Projects', 10, 0, 2, 'S-1-5-21-1-2-3-1004', 0, $null),
        @(12, '\\fs01\Finance\Projects\Alpha', 11, 1, 0, $null, 0, $null),
        @(13, '\\fs01\Finance\Projects\Alpha\Deep', 12, 1, 1, $null, 0, $null),
        @(14, '\\fs01\Finance\Reports', 10, 1, 0, $null, 0, 'acl: Access is denied.'),
        @(15, '\\fs01\Finance\Team', 10, 1, 0, $null, 0, $null),
        @(16, '\\fs01\Finance\Team\Sub', 15, 1, 0, $null, 0, $null),
        @(17, '\\fs01\Finance\Team_100%Archive', 10, 1, 1, $null, 0, $null),
        @(18, '\\fs01\Finance\Ünïcode_100%', 10, 1, 0, $null, 0, $null),
        @(19, '\\fs01\Finance\Ünïcode_100%\Link', 18, 1, 0, $null, 1, $null),
        @(20, '\\FS01\finance\projects', $null, 1, 0, $null, 0, $null),
        @(21, '\\FS01\finance\projects\Beta', 20, 1, 0, $null, 0, $null),
        @(22, '\\fs01\Finance\Cycle', 23, 1, 0, $null, 0, $null),
        @(23, '\\fs01\Finance\Cycle\Inner', 22, 1, 0, $null, 0, $null),
        @(24, '\\fs01\Finance\Reports\2025\Q4', $null, 1, 0, $null, 0, $null),
        @(30, 'C:\Data', $null, 1, 0, $null, 0, $null),
        @(31, 'C:\Data\HR', 30, 1, 0, $null, 0, $null),
        @(32, 'C:\Data\HR\Payroll', 31, 0, 2, $null, 0, $null),
        @(33, 'C:\Data\Public', 30, 1, 0, $null, 0, $null),
        @(34, 'C:\Data\Public\Docs', 33, 1, 0, $null, 0, $null),
        @(35, 'C:\Data\Public\Docs\Old', 34, 1, 0, $null, 0, $null),
        @(36, 'C:\Data\Loop', 36, 1, 0, $null, 0, $null)
    )
    Invoke-TestSql $mainDb "UPDATE scans SET folder_count = 22, ace_count = 13, error_count = 1 WHERE scan_id = 2"
    Add-TestPrincipal $mainDb 'S-1-5-32-544' 'BUILTIN\Administrators' 'WellKnown'
    Add-TestPrincipal $mainDb 'S-1-1-0' 'Everyone' 'WellKnown'
    Add-TestPrincipal $mainDb 'S-1-5-21-1-2-3-1001' 'CONTOSO\Finance-RW' 'Group'
    Add-TestPrincipal $mainDb 'S-1-5-21-1-2-3-1002' 'CONTOSO\Finance-RO' 'Group'
    Add-TestPrincipal $mainDb 'S-1-5-21-1-2-3-1003' $hostile 'User'
    Add-TestPrincipal $mainDb 'S-1-5-21-1-2-3-1005' 'contoso\auditors' 'Group'
    $all = 'ContainerInherit, ObjectInherit'
    Add-TestAces $mainDb @(
        @(10, 'S-1-5-21-1-2-3-1001', 'Allow', 'Modify, Synchronize', $all, 'None', 0, $null),
        @(10, 'S-1-5-32-544', 'Allow', 'FullControl', $all, 'None', 1, 'unknown parent'),
        @(10, 'S-1-5-21-1-2-3-1005', 'Allow', 'ReadAndExecute, Synchronize', $all, 'None', 0, $null),
        @(11, 'S-1-5-21-1-2-3-1002', 'Allow', 'ReadAndExecute, Synchronize', $all, 'None', 0, $null),
        @(11, 'S-1-5-21-1-2-3-1003', 'Deny', 'Write', 'None', 'None', 0, $null),
        @(12, 'S-1-5-21-1-2-3-1002', 'Allow', 'ReadAndExecute, Synchronize', $all, 'None', 1, '\\fs01\Finance\Projects'),
        @(13, 'S-1-5-21-1-2-3-1004', 'Allow', 'ReadData', 'ObjectInherit', 'InheritOnly', 0, $null),
        @(13, 'S-1-5-21-1-2-3-1002', 'Allow', 'ReadAndExecute, Synchronize', $all, 'None', 1, '\\fs01\Finance\Projects'),
        @(17, 'S-1-5-21-1-2-3-1001', 'Allow', 'FullControl', 'ContainerInherit', 'NoPropagateInherit', 0, $null),
        @(30, 'S-1-5-32-544', 'Allow', 'FullControl', $all, 'None', 1, 'C:\'),
        @(31, 'S-1-5-32-544', 'Allow', 'FullControl', $all, 'None', 1, 'C:\Data'),
        @(32, 'S-1-1-0', 'Allow', 'ReadData', 'None', 'None', 1, $null),
        @(32, 'S-1-5-32-544', 'Allow', 'FullControl', $all, 'None', 0, $null),
        @(32, 'S-1-5-21-1-2-3-1002', 'Deny', 'Read', $all, 'None', 0, $null)
    )

    $tree = Get-ShareAclFolderTree -Database $mainDb -ScanId 2
    $expectedNames = @('C:\Data', 'HR', 'Payroll', 'Loop', 'Public', 'Docs', 'Old', '\\fs01\Finance', 'Cycle', 'Inner',
        'Projects', 'Alpha', 'Deep', 'Beta', 'Reports', '2025\Q4', 'Team', 'Sub', 'Team_100%Archive', 'Ünïcode_100%', 'Link')
    Assert-Same $expectedNames (Get-NodeNames $tree) 'Whole-scan tree order or names are wrong.'
    Assert-Same @(-1, 0, 1, 0, 0, 4, 5, -1, 7, 8, 7, 10, 11, 10, 7, 14, 7, 16, 7, 7, 19) (Get-NodeColumn $tree ParentIndex) 'Parent links are wrong.'
    Assert-Same @(0, 1, 2, 1, 1, 2, 3, 0, 1, 2, 1, 2, 3, 2, 1, 2, 1, 2, 1, 1, 2) (Get-NodeColumn $tree Depth) 'Relative depths are wrong.'
    Assert-Same @(0, 7) $tree.RootIndices 'Root indexes are wrong.'
    Assert-Same @(1, 3, 4) $tree.Nodes[0].Children 'C:\Data children are wrong.'
    Assert-Same @(8, 10, 14, 16, 18, 19) $tree.Nodes[7].Children 'Children are not sorted by name ignoring case.'
    Assert-Same @(11, 13) $tree.Nodes[10].Children 'The case-variant duplicate''s child was not linked to the kept folder.'
    Assert-Tree ($tree.Nodes[13].Path -ceq '\\FS01\finance\projects\Beta' -and $tree.Nodes[13].FolderId -eq 21) 'Beta lost its stored path.'
    Assert-Tree ($tree.Nodes[10].FolderId -eq 11 -and $tree.Nodes[10].Path -ceq '\\fs01\Finance\Projects') 'The duplicate did not keep the lowest folder_id.'
    Assert-Tree ($tree.Nodes[15].Path -ceq '\\fs01\Finance\Reports\2025\Q4' -and $tree.Nodes[15].ParentIndex -eq 14) 'A resumed row without parent_id was not linked to its nearest recorded ancestor.'
    Assert-Tree ($tree.Nodes[8].ParentIndex -eq 7 -and $tree.Nodes[9].ParentIndex -eq 8) 'A parent_id cycle was not broken by path.'
    Assert-Tree ($tree.Nodes[3].Path -ceq 'C:\Data\Loop' -and $tree.Nodes[3].ParentIndex -eq 0) 'A self-referencing parent_id was not resolved by path.'
    Assert-Same @(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) (Get-NodeColumn $tree HiddenChildren) 'An unfiltered export hid folders.'
    Assert-Same @($false, $false, $true, $false, $false, $false, $false, $true, $false, $false, $true, $false, $true, $false, $true, $false, $false, $false, $true, $false, $false) (Get-NodeColumn $tree IsFlagged) 'Permission-change flags are wrong.'
    Assert-Tree ($tree.Nodes[7].Owner -ceq 'BUILTIN\Administrators' -and $tree.Nodes[10].Owner -ceq 'S-1-5-21-1-2-3-1004' -and $null -eq $tree.Nodes[0].Owner) 'Owner names or SID fallback are wrong.'
    Assert-Tree ($tree.Nodes[14].Error -ceq 'acl: Access is denied.' -and $null -eq $tree.Nodes[13].Error) 'Scan errors were not recorded per folder.'
    Assert-Tree ($tree.Nodes[20].IsReparsePoint -and -not $tree.Nodes[19].IsReparsePoint) 'Reparse flags are wrong.'
    Assert-Tree (@($tree.Nodes | Where-Object { $_.Aces.Count -gt 0 }).Count -eq 0) 'ACEs were attached without -IncludeAces.'
    Assert-Same ([ordered]@{ TotalFolders = 21; Shown = 21; Context = 0; InheritanceDisabled = 2; WithExplicitAces = 5; WithErrors = 1; Reparse = 1; Hidden = 0; FlaggedHidden = 0; DuplicatesIgnored = 1; AcesIncluded = 0
            WithMissingAces = 0; MissingExplicitAces = 0 }) $tree.Stats 'Whole-scan statistics are wrong.'
    Assert-Tree ($tree.Scan.ScanId -eq 2 -and $tree.Scan.Status -eq 'completed' -and $tree.Scan.Host -eq 'AUDIT01' -and $tree.Scan.Operator -ceq 'CONTOSO\auditor') 'Scan metadata is wrong.'
    Assert-Same @('\\fs01\Finance', 'C:\Data') $tree.Scan.Roots 'Scan roots are wrong.'
    Assert-Tree ($null -eq $tree.Options.RootPath -and $null -eq $tree.Options.MaxDepth -and -not $tree.Options.ChangesOnly -and $tree.Options.MaxNodes -eq 200000) 'Options were not recorded.'
    $versionFile = ([IO.File]::ReadAllText((Join-Path $repo 'VERSION')) -split '\r?\n')[0].Trim()
    Assert-Tree ($tree.Version -ceq $versionFile) "The model version '$($tree.Version)' does not match the VERSION file."
    Assert-Tree ($tree.GeneratedUtc.Kind -eq [DateTimeKind]::Utc -and ([DateTime]::UtcNow - $tree.GeneratedUtc).TotalMinutes -lt 5) 'GeneratedUtc is not a current UTC time.'

    $latest = Get-ShareAclFolderTree -Database $mainDb
    Assert-Tree ($latest.Scan.ScanId -eq 2 -and $latest.Nodes.Count -eq 21) 'Without -ScanId the latest completed scan was not exported.'
    $failedScan = Get-ShareAclFolderTree -Database $mainDb -ScanId 3
    Assert-Tree ($failedScan.Scan.Status -eq 'failed' -and (Get-NodeNames $failedScan) -ceq 'C:\Failed') 'An explicitly requested failed scan was not exported.'
    $empty = Get-ShareAclFolderTree -Database $mainDb -ScanId 4 -IncludeAces
    Assert-Tree ($empty.Nodes.Count -eq 0 -and $empty.Stats.Shown -eq 0 -and $empty.RootIndices.Count -eq 0) 'A scan without folders did not produce an empty tree.'
    Write-Host 'PASS: Tree structure, ordering, relative depth, duplicates, resumed rows, cycles and scan selection'

    # -------------------------------------------------------------------------
    $changes = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -ChangesOnly
    Assert-Same @('C:\Data', 'HR', 'Payroll', '\\fs01\Finance', 'Projects', 'Alpha', 'Deep', 'Reports', 'Team_100%Archive') (Get-NodeNames $changes) 'Permission-changes-only folders are wrong.'
    Assert-Same @($false, $true, $false, $false, $false, $true, $false, $false, $false) (Get-NodeColumn $changes IsContext) 'Context folders are wrong.'
    Assert-Same @(2, 0, 0, 3, 1, 0, 0, 1, 0) (Get-NodeColumn $changes HiddenChildren) 'Hidden child counts are wrong for permission changes only.'
    Assert-Same @(-1, 0, 1, -1, 3, 4, 5, 3, 3) (Get-NodeColumn $changes ParentIndex) 'Filtered parent indexes are wrong.'
    Assert-Tree ($changes.Stats.Shown -eq 9 -and $changes.Stats.Context -eq 2 -and $changes.Stats.Hidden -eq 12 -and $changes.Stats.FlaggedHidden -eq 0) 'Permission-changes-only statistics are wrong.'

    $depthOne = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -MaxDepth 1
    Assert-Same @('C:\Data', 'HR', 'Loop', 'Public', '\\fs01\Finance', 'Cycle', 'Projects', 'Reports', 'Team', 'Team_100%Archive', 'Ünïcode_100%') (Get-NodeNames $depthOne) 'Depth-limited folders are wrong.'
    Assert-Same @(0, 1, 0, 1, 0, 1, 2, 1, 1, 0, 1) (Get-NodeColumn $depthOne HiddenChildren) 'Hidden child counts are wrong for a depth limit.'
    Assert-Tree ($depthOne.Stats.Hidden -eq 10 -and $depthOne.Stats.FlaggedHidden -eq 2 -and $depthOne.Options.MaxDepth -eq 1) 'Depth-limited statistics are wrong.'

    $depthZero = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -MaxDepth 0
    Assert-Same @('C:\Data', '\\fs01\Finance') (Get-NodeNames $depthZero) 'Depth 0 did not keep only the roots.'
    Assert-Same @(3, 6) (Get-NodeColumn $depthZero HiddenChildren) 'Depth 0 hidden counts are wrong.'

    $both = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -ChangesOnly -MaxDepth 1
    Assert-Same @('C:\Data', '\\fs01\Finance', 'Projects', 'Reports', 'Team_100%Archive') (Get-NodeNames $both) 'Combined filters kept the wrong folders.'
    Assert-Same @(3, 3, 2, 1, 0) (Get-NodeColumn $both HiddenChildren) 'Combined filter hidden counts are wrong.'
    Assert-Tree ($both.Stats.FlaggedHidden -eq 2 -and $both.Stats.Context -eq 0) 'Combined filters did not report hidden permission changes.'

    $subtree = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -RootPath ' \\FS01\finance\PROJECTS\ ' -IncludeAces
    Assert-Same @('\\fs01\Finance\Projects', 'Alpha', 'Deep', 'Beta') (Get-NodeNames $subtree) 'The starting folder was not matched case-insensitively or its subtree is wrong.'
    Assert-Same @(0, 1, 2, 1) (Get-NodeColumn $subtree Depth) 'Depth is not relative to the starting folder.'
    Assert-Tree ($subtree.Options.RootPath -ceq '\\fs01\Finance\Projects' -and $subtree.Stats.DuplicatesIgnored -eq 1) 'The subtree did not use the stored path or count its duplicate.'
    $team = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -RootPath '\\fs01\Finance\Team'
    Assert-Same @('\\fs01\Finance\Team', 'Sub') (Get-NodeNames $team) 'A sibling that shares the name prefix was included.'
    $unicode = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -RootPath '\\FS01\FINANCE\ÜNÏCODE_100%'
    Assert-Same @('\\fs01\Finance\Ünïcode_100%', 'Link') (Get-NodeNames $unicode) 'A non-ASCII case difference or literal %/_ broke the starting folder.'
    $public = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -RootPath 'c:/data/public/' -MaxDepth 1
    Assert-Same @('C:\Data\Public', 'Docs') (Get-NodeNames $public) 'Forward slashes or a trailing separator broke the starting folder.'
    Assert-Same @(0, 1) (Get-NodeColumn $public HiddenChildren) 'A depth limit below the starting folder hid the wrong folders.'
    Write-Host 'PASS: Permission-changes filter, depth limits, hidden counts and starting folders'

    # -------------------------------------------------------------------------
    $acesTree = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -IncludeAces
    $aceSummary = @($acesTree.Nodes | ForEach-Object {
        foreach ($ace in $_.Aces) { '{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f $_.Name, $ace.Type, $ace.Trustee, $ace.Rights, $ace.AppliesTo, $ace.IsInherited, $ace.InheritedFrom }
    })
    Assert-Same @(
        'C:\Data|Allow|BUILTIN\Administrators|FullControl|This folder, subfolders and files|True|C:\',
        'Payroll|Deny|CONTOSO\Finance-RO|Read|This folder, subfolders and files|False|',
        'Payroll|Allow|BUILTIN\Administrators|FullControl|This folder, subfolders and files|False|',
        'Payroll|Allow|Everyone|ReadData|This folder only|True|',
        '\\fs01\Finance|Allow|contoso\auditors|ReadAndExecute, Synchronize|This folder, subfolders and files|False|',
        '\\fs01\Finance|Allow|CONTOSO\Finance-RW|Modify, Synchronize|This folder, subfolders and files|False|',
        '\\fs01\Finance|Allow|BUILTIN\Administrators|FullControl|This folder, subfolders and files|True|Parent out of scope',
        "Projects|Deny|$hostile|Write|This folder only|False|",
        'Projects|Allow|CONTOSO\Finance-RO|ReadAndExecute, Synchronize|This folder, subfolders and files|False|',
        'Deep|Allow|S-1-5-21-1-2-3-1004|ReadData|Files only|False|',
        'Team_100%Archive|Allow|CONTOSO\Finance-RW|FullControl|This folder and subfolders (this level only)|False|'
    ) $aceSummary 'ACE selection, ordering or mapping is wrong.'
    $deny = $acesTree.Nodes[10].Aces[0]
    Assert-Tree ($deny.TrusteeSid -ceq 'S-1-5-21-1-2-3-1003' -and $deny.PrincipalType -ceq 'User' -and $deny.InheritanceFlags -ceq 'None') 'ACE identity fields are wrong.'
    Assert-Tree ($null -eq $acesTree.Nodes[12].Aces[0].PrincipalType) 'An unresolved trustee was given a principal type.'
    Assert-Tree ($acesTree.Stats.AcesIncluded -eq 11) "Expected 11 ACEs, got $($acesTree.Stats.AcesIncluded)."
    Assert-Tree ($acesTree.Stats.MissingExplicitAces -eq 0 -and @($acesTree.Nodes | Where-Object { $_.MissingExplicitAces -ne 0 }).Count -eq 0) 'Explicit ACEs that were recorded were reported as missing.'
    $alphaRoot = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -RootPath '\\fs01\Finance\Projects\Alpha' -IncludeAces
    Assert-Same @('\\fs01\Finance\Projects', 'True') @($alphaRoot.Nodes[0].Aces | ForEach-Object { $_.InheritedFrom; [string]$_.IsInherited }) 'A starting folder did not list its inherited ACEs.'
    Assert-Same @('S-1-5-21-1-2-3-1004') @($alphaRoot.Nodes[1].Aces | ForEach-Object Trustee) 'A folder below the starting folder listed inherited ACEs.'
    Write-Host 'PASS: ACE details follow the Folder view export rules, ordering and Parent out of scope mapping'

    # -------------------------------------------------------------------------
    Assert-Throws { Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -MaxNodes 20 } 'The tree has 21 folders, above the export limit of 20. Narrow the export with a starting folder, a depth limit, or permission changes only.' 'MaxNodes was not enforced.'
    Assert-Tree ((Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -MaxNodes 21).Nodes.Count -eq 21) 'MaxNodes rejected an export at the limit.'
    Assert-Tree ((Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -ChangesOnly -MaxNodes 9).Nodes.Count -eq 9) 'MaxNodes was applied before filtering.'
    Assert-Throws { Get-ShareAclFolderTree -Database $mainDb -ScanId 99 } 'Scan 99 was not found in the database.' 'A missing scan was not reported.'
    Assert-Throws { Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -RootPath '\\fs01\Finance\Nope' } 'Folder not found in scan 2: \\fs01\Finance\Nope' 'A missing starting folder was not reported.'
    Assert-Throws { Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -RootPath 'C:\Data\%' } 'Folder not found in scan 2: C:\Data\%' 'A wildcard matched a starting folder.'
    Assert-Throws { Get-ShareAclFolderTree -Database $mainDb -ScanId 1 -RootPath 'C:\Data' } 'Folder not found in scan 1: C:\Data' 'A starting folder from another scan was accepted.'
    $missingDb = Join-Path $base 'missing.db'
    Assert-Throws { Get-ShareAclFolderTree -Database $missingDb } "Database not found: $missingDb" 'A missing database was not reported.'
    Assert-Tree (-not [IO.File]::Exists($missingDb)) 'Reading a missing database created it.'
    $runningDb = Join-Path $base 'running.db'
    Initialize-ShareAclDatabaseFile $runningDb
    Add-TestScan $runningDb 5 'running' @('C:\Busy') '2026-11-23T08:00:00.0000000Z' $null
    Assert-Throws { Get-ShareAclFolderTree -Database $runningDb } 'The database has no completed scan. Specify -ScanId to export a scan with another status.' 'A database without completed scans was not reported.'
    $mainHash = (Get-FileHash -LiteralPath $mainDb).Hash
    $null = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -IncludeAces
    Assert-Tree ((Get-FileHash -LiteralPath $mainDb).Hash -eq $mainHash) 'Building a tree modified the database.'

    # A writable database is read like every other ShareACL reader: the last
    # connection to close checkpoints and removes the -wal and -shm files,
    # which would otherwise block the GUI's New database overwrite. Start from
    # a checkpointed copy that no other connection holds.
    $sideFiles = { param($Path) @("$Path-wal", "$Path-shm", "$Path-journal" | Where-Object { [IO.File]::Exists($_) }) }
    $splitVerbose = { param($Records) , @($Records | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] } | ForEach-Object Message) }
    Invoke-SqliteQuery -DataSource $mainDb -Query 'PRAGMA wal_checkpoint(TRUNCATE);' | Out-Null
    $quietDb = Join-Path $base 'quiet.db'
    Copy-Item -LiteralPath $mainDb -Destination $quietDb
    Assert-Tree ((& $sideFiles $quietDb).Count -eq 0) 'The quiet fixture already has SQLite side files.'
    $quietHash = (Get-FileHash -LiteralPath $quietDb).Hash
    $records = @(Get-ShareAclFolderTree -Database $quietDb -ScanId 2 -IncludeAces -Verbose 4>&1)
    Assert-Tree ((& $sideFiles $quietDb).Count -eq 0) "Building a tree left SQLite side files: $((& $sideFiles $quietDb) -join ', ')"
    Assert-Tree ((Get-FileHash -LiteralPath $quietDb).Hash -eq $quietHash -and (& $splitVerbose $records).Count -eq 0) 'A writable database was modified or opened read-only.'

    # Evidence that cannot be written is opened ReadOnly and left untouched: a
    # read-only file, and a copy whose newest commit exists only in its
    # read-only -wal and -shm files.
    $readOnlyDb = Join-Path $base 'read-only.db'
    Copy-Item -LiteralPath $quietDb -Destination $readOnlyDb
    [IO.File]::SetAttributes($readOnlyDb, [IO.FileAttributes]::ReadOnly)
    $records = @(Get-ShareAclFolderTree -Database $readOnlyDb -ScanId 2 -IncludeAces -Verbose 4>&1)
    $readOnlyTree = @($records | Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] })[0]
    Assert-Tree ($readOnlyTree.Nodes.Count -eq 21 -and $readOnlyTree.Stats.AcesIncluded -eq 11) 'A read-only database could not be exported.'
    Assert-Same @("The database or its WAL files are not writable; opening it read-only: $readOnlyDb") (& $splitVerbose $records) 'A read-only database was not opened ReadOnly.'
    Assert-Tree ((Get-FileHash -LiteralPath $readOnlyDb).Hash -eq $quietHash -and [IO.File]::GetAttributes($readOnlyDb).HasFlag([IO.FileAttributes]::ReadOnly)) 'A read-only database was changed.'
    $walSource = Join-Path $base 'wal-source.db'
    Copy-Item -LiteralPath $quietDb -Destination $walSource
    $evidenceDirectory = Join-Path $base 'evidence'
    $null = [IO.Directory]::CreateDirectory($evidenceDirectory)
    $evidenceDb = Join-Path $evidenceDirectory 'evidence.db'
    $holder = New-SQLiteConnection -DataSource $walSource
    try {
        $command = $holder.CreateCommand()
        $command.CommandText = "UPDATE scans SET host = 'ONLY-IN-WAL' WHERE scan_id = 2"
        try { [void]$command.ExecuteNonQuery() } finally { $command.Dispose() }
        foreach ($suffix in '', '-wal', '-shm') { Copy-Item -LiteralPath ($walSource + $suffix) -Destination ($evidenceDb + $suffix) }
    } finally {
        $holder.Dispose()
    }
    foreach ($suffix in '-wal', '-shm') { [IO.File]::SetAttributes($evidenceDb + $suffix, [IO.FileAttributes]::ReadOnly) }
    $evidenceHashes = @('', '-wal', '-shm' | ForEach-Object { (Get-FileHash -LiteralPath ($evidenceDb + $_)).Hash })
    $records = @(Get-ShareAclFolderTree -Database $evidenceDb -ScanId 2 -Verbose 4>&1)
    $evidenceTree = @($records | Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] })[0]
    Assert-Tree ($evidenceTree.Scan.Host -ceq 'ONLY-IN-WAL' -and $evidenceTree.Nodes.Count -eq 21) "Evidence with read-only WAL files was not read with its newest commit (host '$($evidenceTree.Scan.Host)')."
    Assert-Same @("The database or its WAL files are not writable; opening it read-only: $evidenceDb") (& $splitVerbose $records) 'Evidence with read-only WAL files was not opened ReadOnly.'
    Assert-Same $evidenceHashes @('', '-wal', '-shm' | ForEach-Object { (Get-FileHash -LiteralPath ($evidenceDb + $_)).Hash }) 'Reading evidence changed its database or WAL files.'

    $progress = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
    $null = Get-ShareAclFolderTree -Database $mainDb -ScanId 2 -IncludeAces -ProgressQueue $progress
    $phases = @($progress.ToArray() | ForEach-Object {
        Assert-Tree ($_ -is [hashtable] -and $_.Phase -is [string] -and $_.Current -is [int] -and $_.Total -is [int]) 'A progress item has the wrong shape.'
        $_.Phase
    } | Select-Object -Unique)
    Assert-Same @('Reading scan', 'Loading folders', 'Linking folders', 'Building tree', 'Loading ACEs', 'Tree ready') $phases 'Progress phases are wrong.'
    Write-Host 'PASS: Export limit, missing scan, folder and database errors, read-only access without side files, read-only evidence and progress'

    # -------------------------------------------------------------------------
    # Golden text: a small scan rendered exactly, under a culture that would
    # change number and date formatting if any of it leaked through.
    $goldenDb = Join-Path $base 'golden.db'
    Initialize-ShareAclDatabaseFile $goldenDb
    Add-TestScan $goldenDb 7 'completed' @('D:\Share', 'D:\Other') '2026-11-20T08:15:00.0000000Z' '2026-11-20T08:20:05.1234567Z'
    Add-TestFolders $goldenDb 7 @(
        @(1, 'D:\Share', $null, 1, 1, $null, 0, $null),
        @(2, 'D:\Share\Alpha', 1, 0, 1, $null, 0, $null),
        @(3, 'D:\Share\Alpha\One', 2, 1, 0, $null, 0, $null),
        @(4, 'D:\Share\Alpha\One\Deep', 3, 1, 1, $null, 0, $null),
        @(5, 'D:\Share\Alpha\Two', 2, 1, 0, $null, 0, 'acl: Access is denied.'),
        @(6, 'D:\Share\Beta', 1, 1, 0, $null, 1, $null),
        @(7, 'D:\Share\Gamma', 1, 1, 0, $null, 0, $null),
        @(8, 'D:\Share\Gamma\Leaf', 7, 1, 0, $null, 0, $null),
        @(9, 'D:\Other', $null, 1, 0, $null, 0, $null)
    )
    Add-TestPrincipal $goldenDb 'S-1-5-32-544' 'BUILTIN\Administrators' 'WellKnown'
    Add-TestPrincipal $goldenDb 'S-1-5-21-7-7-7-1001' 'CONTOSO\Share-RW' 'Group'
    Add-TestPrincipal $goldenDb 'S-1-5-21-7-7-7-1002' 'CONTOSO\Temp' 'Group'
    Add-TestAces $goldenDb @(
        @(1, 'S-1-5-32-544', 'Allow', 'FullControl', $all, 'None', 1, 'unknown parent'),
        @(1, 'S-1-5-21-7-7-7-1001', 'Allow', 'Modify, Synchronize', $all, 'None', 0, $null),
        @(2, 'S-1-5-21-7-7-7-1002', 'Deny', 'Delete', 'None', 'None', 0, $null),
        @(3, 'S-1-5-21-7-7-7-1001', 'Allow', 'Modify, Synchronize', $all, 'None', 1, 'D:\Share'),
        @(4, 'S-1-5-21-9-9-9-500', 'Allow', 'ReadData', 'ObjectInherit', 'InheritOnly', 0, $null)
    )
    $renderGolden = {
        param([hashtable]$Arguments)
        $model = Get-ShareAclFolderTree -Database $goldenDb -ScanId 7 @Arguments
        $model.GeneratedUtc = [datetime]::new(2026, 12, 1, 9, 30, 0, [DateTimeKind]::Utc)
        $model.Version = '9.9-test'
        ConvertTo-ShareAclFolderTreeText -Tree $model
    }
    $goldenHeader = @'
ShareACL folder tree
Scan 7 (completed), started 2026-11-20 08:15:00 UTC, completed 2026-11-20 08:20:05 UTC, 0 error(s) logged
Collected by CONTOSO\auditor on AUDIT01
Generated 2026-12-01 09:30:00 UTC by ShareACL 9.9-test
Roots: D:\Share; D:\Other
'@
    $goldenLegend = 'Legend: [NO INHERIT] inheritance disabled; [EXPLICIT n] n explicit ACEs; [ERROR] scan error; [REPARSE] reparse point, not descended; (context) shown to connect the hierarchy'
    $goldenPlain = @"
$goldenHeader
Options: start at all scan roots; folders: all; depth: unlimited; ACE details: no
Stats: 9 folder(s) shown (0 context), 1 inheritance disabled, 3 with explicit ACEs, 1 with scan errors, 1 reparse point(s), 0 not shown, 0 duplicate path(s) ignored
$goldenLegend

D:\Other

D:\Share [EXPLICIT 1]
├── Alpha [NO INHERIT] [EXPLICIT 1]
│   ├── One
│   │   └── Deep [EXPLICIT 1]
│   └── Two [ERROR]
│         ! acl: Access is denied.
├── Beta [REPARSE]
└── Gamma
    └── Leaf
"@
    $goldenAces = @"
$goldenHeader
Options: start at all scan roots; folders: all; depth: 2; ACE details: yes
Stats: 8 folder(s) shown (0 context), 1 inheritance disabled, 2 with explicit ACEs, 1 with scan errors, 1 reparse point(s), 1 not shown, 0 duplicate path(s) ignored
Warning: 1 folder(s) with permission changes are below the depth limit and not shown.
$goldenLegend

D:\Other

D:\Share [EXPLICIT 1]
│ - Allow  CONTOSO\Share-RW  Modify, Synchronize  (This folder, subfolders and files)
│ - Allow  BUILTIN\Administrators  FullControl  (This folder, subfolders and files)  [inherited from Parent out of scope]
├── Alpha [NO INHERIT] [EXPLICIT 1]
│   │ - Deny   CONTOSO\Temp  Delete  (This folder only)
│   ├── One
│   │   └── … 1 more subfolder(s) not shown
│   └── Two [ERROR]
│         ! acl: Access is denied.
├── Beta [REPARSE]
└── Gamma
    └── Leaf
"@
    $goldenChanges = @"
$goldenHeader
Options: start at all scan roots; folders: permission changes only; depth: unlimited; ACE details: yes
Stats: 6 folder(s) shown (1 context), 1 inheritance disabled, 3 with explicit ACEs, 1 with scan errors, 0 reparse point(s), 3 not shown, 0 duplicate path(s) ignored
$goldenLegend

D:\Other

D:\Share [EXPLICIT 1]
│ - Allow  CONTOSO\Share-RW  Modify, Synchronize  (This folder, subfolders and files)
│ - Allow  BUILTIN\Administrators  FullControl  (This folder, subfolders and files)  [inherited from Parent out of scope]
├── Alpha [NO INHERIT] [EXPLICIT 1]
│   │ - Deny   CONTOSO\Temp  Delete  (This folder only)
│   ├── One (context)
│   │   └── Deep [EXPLICIT 1]
│   │         - Allow  S-1-5-21-9-9-9-500  ReadData  (Files only)
│   └── Two [ERROR]
│         ! acl: Access is denied.
└── … 2 more subfolder(s) not shown
"@
    foreach ($culture in 'en-US', 'de-DE', 'sv-SE') {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = [cultureinfo]::GetCultureInfo($culture)
        Assert-Text ($goldenPlain -replace '\r?\n', "`r`n") (& $renderGolden @{}) "Golden text without ACE details differs under $culture."
        Assert-Text ($goldenAces -replace '\r?\n', "`r`n") (& $renderGolden @{ IncludeAces = $true; MaxDepth = 2 }) "Golden text with ACE details differs under $culture."
        Assert-Text ($goldenChanges -replace '\r?\n', "`r`n") (& $renderGolden @{ IncludeAces = $true; ChangesOnly = $true }) "Golden text for permission changes differs under $culture."
    }
    [System.Threading.Thread]::CurrentThread.CurrentCulture = $originalCulture
    $emptyModel = Get-ShareAclFolderTree -Database $mainDb -ScanId 4
    $emptyText = ConvertTo-ShareAclFolderTreeText -Tree $emptyModel
    Assert-Tree ($emptyText.EndsWith("hierarchy`r`n`r`n(No folders were recorded for this export.)") -and $emptyText.Contains("Scan 4 (aborted), started 2026-11-22 08:00:00 UTC, 0 error(s) logged`r`n")) 'An empty scan did not render a clear text notice.'
    $mainText = ConvertTo-ShareAclFolderTreeText -Tree $acesTree
    Assert-Tree ($mainText.Contains("│   │ - Deny   </script><img src=x onerror=alert(1)>&`"   Write  (This folder only)`r`n")) 'A line separator in recorded text was not neutralised in the text diagram.'
    Assert-Tree ($mainText.Contains("├── 2025\Q4`r`n") -or $mainText.Contains("└── 2025\Q4`r`n")) 'A row linked past a missing folder did not show the skipped level.'
    Assert-Tree (-not $mainText.Contains([string][char]0x2028)) 'The text diagram contains a raw line separator.'
    Assert-Tree ($mainText.Contains("Scan 2 (completed), started 2026-11-20 08:15:00 UTC, completed 2026-11-20 08:40:00 UTC, 1 error(s) logged`r`n")) "The text header does not show the scan's error count."
    Write-Host 'PASS: Golden text diagrams with and without ACE details are culture-invariant'

    # -------------------------------------------------------------------------
    # Legacy scan: collectors before ShareACL 1.0 counted explicit ACEs whose
    # trustee SID could not be translated, but did not record them. The export
    # must say so instead of implying the folder has no explicit ACEs.
    $legacyDb = Join-Path $base 'legacy.db'
    Initialize-ShareAclDatabaseFile $legacyDb
    Add-TestScan $legacyDb 3 'completed' @('L:\Legacy') '2026-10-01T08:00:00.0000000Z' '2026-10-01T08:05:00.0000000Z'
    Invoke-TestSql $legacyDb 'UPDATE scans SET error_count = 6 WHERE scan_id = 3'
    Add-TestFolders $legacyDb 3 @(
        @(1, 'L:\Legacy', $null, 1, 1, $null, 0, $null),
        @(2, 'L:\Legacy\Clean', 1, 1, 0, $null, 0, $null),
        @(3, 'L:\Legacy\Locked', 1, 0, 2, $null, 0, $null),
        @(4, 'L:\Legacy\Locked\Empty', 3, 0, 1, $null, 0, $null),
        @(5, 'L:\Legacy\Partial', 1, 1, 2, $null, 0, $null),
        @(6, 'L:\Legacy\Vendors', 1, 1, 2, $null, 0, $null)
    )
    Add-TestPrincipal $legacyDb 'S-1-5-32-544' 'BUILTIN\Administrators' 'WellKnown'
    Add-TestAces $legacyDb @(
        @(1, 'S-1-5-32-544', 'Allow', 'FullControl', $all, 'None', 1, 'L:\'),
        @(3, 'S-1-5-32-544', 'Allow', 'FullControl', $all, 'None', 0, $null),
        @(5, 'S-1-5-32-544', 'Allow', 'Modify', $all, 'None', 0, $null)
    )
    $legacy = Get-ShareAclFolderTree -Database $legacyDb -IncludeAces
    Assert-Same @('L:\Legacy', 'Clean', 'Locked', 'Empty', 'Partial', 'Vendors') (Get-NodeNames $legacy) 'The legacy tree is wrong.'
    Assert-Same @(1, 0, 1, 1, 1, 2) (Get-NodeColumn $legacy MissingExplicitAces) 'Explicit ACEs counted but not recorded were not detected per folder.'
    Assert-Tree ($legacy.Stats.WithMissingAces -eq 5 -and $legacy.Stats.MissingExplicitAces -eq 6) "Missing ACE statistics are wrong: $($legacy.Stats | ConvertTo-Json -Compress)"
    $legacyPlain = Get-ShareAclFolderTree -Database $legacyDb
    Assert-Tree (@(Get-NodeColumn $legacyPlain MissingExplicitAces | Where-Object { $_ -ne 0 }).Count -eq 0 -and $legacyPlain.Stats.MissingExplicitAces -eq 0 -and
        $legacyPlain.Stats.WithMissingAces -eq 0) 'Missing ACEs were reported without ACE details, where nothing was compared.'
    $legacy.GeneratedUtc = [datetime]::new(2026, 12, 1, 9, 30, 0, [DateTimeKind]::Utc)
    $legacy.Version = '9.9-test'
    $legacyNote = 'counted by the scan but not recorded (collected before ShareACL 1.0; run a new scan)'
    $legacyExpected = @"
ShareACL folder tree
Scan 3 (completed), started 2026-10-01 08:00:00 UTC, completed 2026-10-01 08:05:00 UTC, 6 error(s) logged
Collected by CONTOSO\auditor on AUDIT01
Generated 2026-12-01 09:30:00 UTC by ShareACL 9.9-test
Roots: L:\Legacy
Options: start at all scan roots; folders: all; depth: unlimited; ACE details: yes
Stats: 6 folder(s) shown (0 context), 2 inheritance disabled, 5 with explicit ACEs, 0 with scan errors, 0 reparse point(s), 0 not shown, 0 duplicate path(s) ignored
Warning: 6 explicit ACE(s) on 5 folder(s) were $legacyNote.
$goldenLegend

L:\Legacy [EXPLICIT 1]
│ ! 1 explicit ACE(s) $legacyNote
│ - Allow  BUILTIN\Administrators  FullControl  (This folder, subfolders and files)  [inherited from L:\]
├── Clean
├── Locked [NO INHERIT] [EXPLICIT 2]
│   │ ! 1 explicit ACE(s) $legacyNote
│   │ - Allow  BUILTIN\Administrators  FullControl  (This folder, subfolders and files)
│   └── Empty [NO INHERIT] [EXPLICIT 1]
│         ! 1 explicit ACE(s) $legacyNote
├── Partial [EXPLICIT 2]
│     ! 1 explicit ACE(s) $legacyNote
│     - Allow  BUILTIN\Administrators  Modify  (This folder, subfolders and files)
└── Vendors [EXPLICIT 2]
      ! 2 explicit ACE(s) $legacyNote
"@
    Assert-Text ($legacyExpected -replace '\r?\n', "`r`n") (ConvertTo-ShareAclFolderTreeText -Tree $legacy) 'The legacy text diagram does not report explicit ACEs that were not recorded.'
    $legacyData = Get-EmbeddedJson (ConvertTo-ShareAclFolderTreeHtml -Tree $legacy) | ConvertFrom-Json
    Assert-Same @(1, 0, 1, 1, 1, 2) @($legacyData.nodes.missing) 'HTML missing-ACE counts are wrong.'
    Assert-Tree ($legacyData.stats.withMissingAces -eq 5 -and $legacyData.stats.missingExplicitAces -eq 6 -and $legacyData.scan.errorCount -eq 6) 'HTML missing-ACE statistics or the error count are wrong.'
    Write-Host 'PASS: Explicit ACEs counted by a pre-1.0 scan but not recorded are reported in the model, the text diagram and the HTML data'

    # -------------------------------------------------------------------------
    # A case-sensitive directory holds TEAM, Team and team: three folders.
    # Team and team each have their own explicit ACE and a subfolder named
    # Docs with an explicit ACE of its own. A second root overlaps the first
    # with other casing; its rows still merge into the folders they repeat.
    # Team\Late is a resumed row without parent_id, and S:\Lost\Data and
    # S:\Lost\data are siblings whose parent row is missing, so both are
    # roots. Making a real case-sensitive directory needs administrator rights
    # (fsutil file setCaseSensitiveInfo), so the collector's rows are written
    # directly.
    $caseDb = Join-Path $base 'case-sensitive.db'
    $caseRoot = 'S:\Share\CaseSensitive'
    $overlapRoot = 's:\share\casesensitive'
    Initialize-ShareAclDatabaseFile $caseDb
    Add-TestScan $caseDb 1 'completed' @('S:\Share', $overlapRoot) '2026-11-20T08:15:00.0000000Z' '2026-11-20T08:20:00.0000000Z'
    Add-TestFolders $caseDb 1 @(
        @(1, 'S:\Share', $null, 1, 0, $null, 0, $null),
        @(2, $caseRoot, 1, 1, 0, $null, 0, $null),
        @(3, "$caseRoot\team", 2, 1, 1, $null, 0, $null),
        @(4, "$caseRoot\Team", 2, 1, 1, $null, 0, $null),
        @(5, "$caseRoot\TEAM", 2, 0, 0, $null, 0, $null),
        @(6, "$caseRoot\Team\Docs", 4, 1, 1, $null, 0, $null),
        @(7, "$caseRoot\team\Docs", 3, 1, 1, $null, 0, $null),
        @(8, "$caseRoot\Team\Late", $null, 1, 0, $null, 0, $null),
        @(9, 'S:\Lost\data', 99, 1, 0, $null, 0, $null),
        @(10, 'S:\Lost\Data', 99, 1, 0, $null, 0, $null),
        @(20, $overlapRoot, $null, 1, 0, $null, 0, $null),
        @(21, "$overlapRoot\Team", 20, 1, 1, $null, 0, $null),
        @(22, "$overlapRoot\team", 20, 1, 1, $null, 0, $null),
        @(23, "$overlapRoot\team\Docs", 22, 1, 1, $null, 0, $null)
    )
    Invoke-TestSql $caseDb 'UPDATE scans SET folder_count = 14, ace_count = 7 WHERE scan_id = 1'
    Add-TestPrincipal $caseDb 'S-1-5-21-5-5-5-1001' 'CONTOSO\Team-Upper' 'Group'
    Add-TestPrincipal $caseDb 'S-1-5-21-5-5-5-1002' 'CONTOSO\team-lower' 'Group'
    Add-TestPrincipal $caseDb 'S-1-5-32-545' 'BUILTIN\Users' 'WellKnown'
    Add-TestPrincipal $caseDb 'S-1-1-0' 'Everyone' 'WellKnown'
    Add-TestAces $caseDb @(
        @(3, 'S-1-5-21-5-5-5-1002', 'Allow', 'Modify, Synchronize', $all, 'None', 0, $null),
        @(4, 'S-1-5-21-5-5-5-1001', 'Allow', 'ReadAndExecute, Synchronize', $all, 'None', 0, $null),
        @(6, 'S-1-1-0', 'Deny', 'Delete', 'None', 'None', 0, $null),
        @(7, 'S-1-5-32-545', 'Allow', 'ReadData', 'None', 'None', 0, $null),
        @(21, 'S-1-5-21-5-5-5-1001', 'Allow', 'ReadAndExecute, Synchronize', $all, 'None', 0, $null),
        @(22, 'S-1-5-21-5-5-5-1002', 'Allow', 'Modify, Synchronize', $all, 'None', 0, $null),
        @(23, 'S-1-5-32-545', 'Allow', 'ReadData', 'None', 'None', 0, $null)
    )
    $casePaths = @('S:\Lost\Data', 'S:\Lost\data', 'S:\Share', $caseRoot, "$caseRoot\TEAM", "$caseRoot\Team", "$caseRoot\Team\Docs", "$caseRoot\Team\Late",
        "$caseRoot\team", "$caseRoot\team\Docs")
    $caseAces = @("$caseRoot\Team|Allow|CONTOSO\Team-Upper", "$caseRoot\Team\Docs|Deny|Everyone", "$caseRoot\team|Allow|CONTOSO\team-lower", "$caseRoot\team\Docs|Allow|BUILTIN\Users")
    $aceOwners = { param($Tree) @($Tree.Nodes | ForEach-Object { foreach ($ace in $_.Aces) { '{0}|{1}|{2}' -f $_.Path, $ace.Type, $ace.Trustee } }) }
    $caseTree = Get-ShareAclFolderTree -Database $caseDb -IncludeAces
    Assert-Same @('S:\Lost\Data', 'S:\Lost\data', 'S:\Share', 'CaseSensitive', 'TEAM', 'Team', 'Docs', 'Late', 'team', 'Docs') (Get-NodeNames $caseTree) 'Folders whose names differ only in case were merged or are out of order.'
    Assert-Same $casePaths (Get-NodeColumn $caseTree Path) 'Folders whose names differ only in case lost their own paths.'
    Assert-Same @(10, 9, 1, 2, 5, 4, 6, 8, 3, 7) (Get-NodeColumn $caseTree FolderId) 'A case-variant folder or its subfolder is shown with another row.'
    Assert-Same @(-1, -1, -1, 2, 3, 3, 5, 5, 3, 8) (Get-NodeColumn $caseTree ParentIndex) 'Subfolders were not attached to their own case-variant parent.'
    Assert-Same @(0, 1, 2) $caseTree.RootIndices 'Case-variant roots are missing.'
    Assert-Same @(0, 0, 0, 1, 2, 2, 3, 3, 2, 3) (Get-NodeColumn $caseTree Depth) 'Relative depths of case-variant folders are wrong.'
    Assert-Same @(0, 0, 0, 0, 0, 1, 1, 0, 1, 1) (Get-NodeColumn $caseTree ExplicitAceCount) 'Explicit ACE counts of case-variant folders are wrong.'
    Assert-Same $caseAces (& $aceOwners $caseTree) 'ACEs were not attached to their own case-variant folder.'
    Assert-Same ([ordered]@{ TotalFolders = 10; Shown = 10; Context = 0; InheritanceDisabled = 1; WithExplicitAces = 4; WithErrors = 0; Reparse = 0; Hidden = 0; FlaggedHidden = 0
            DuplicatesIgnored = 4; AcesIncluded = 4; WithMissingAces = 0; MissingExplicitAces = 0 }) $caseTree.Stats 'Statistics for case-variant folders are wrong.'
    $caseChanges = Get-ShareAclFolderTree -Database $caseDb -ChangesOnly
    Assert-Same @('S:\Lost\Data', 'S:\Lost\data', 'S:\Share', 'CaseSensitive', 'TEAM', 'Team', 'Docs', 'team', 'Docs') (Get-NodeNames $caseChanges) 'The permission-changes filter merged case-variant folders.'
    Assert-Same @(0, 0, 0, 0, 0, 1, 0, 0, 0) (Get-NodeColumn $caseChanges HiddenChildren) 'Hidden subfolders were counted on the wrong case-variant folder.'

    $caseText = ConvertTo-ShareAclFolderTreeText -Tree $caseTree
    $caseDiagram = @'
S:\Lost\Data

S:\Lost\data

S:\Share
└── CaseSensitive
    ├── TEAM [NO INHERIT]
    ├── Team [EXPLICIT 1]
    │   │ - Allow  CONTOSO\Team-Upper  ReadAndExecute, Synchronize  (This folder, subfolders and files)
    │   ├── Docs [EXPLICIT 1]
    │   │     - Deny   Everyone  Delete  (This folder only)
    │   └── Late
    └── team [EXPLICIT 1]
        │ - Allow  CONTOSO\team-lower  Modify, Synchronize  (This folder, subfolders and files)
        └── Docs [EXPLICIT 1]
              - Allow  BUILTIN\Users  ReadData  (This folder only)
'@ -replace '\r?\n', "`r`n"
    Assert-Text $caseDiagram $caseText.Substring($caseText.IndexOf("`r`n`r`nS:\Lost\Data`r`n", [StringComparison]::Ordinal) + 4) 'The text diagram does not show each case-variant folder with its own subfolders and ACEs.'
    Assert-Tree ($caseText.Contains('Stats: 10 folder(s) shown (0 context), 1 inheritance disabled, 4 with explicit ACEs, 0 with scan errors, 0 reparse point(s), 0 not shown, 4 duplicate path(s) ignored')) 'The text statistics for case-variant folders are wrong.'
    $caseData = Get-EmbeddedJson (ConvertTo-ShareAclFolderTreeHtml -Tree $caseTree) | ConvertFrom-Json
    Assert-Same $casePaths @($caseData.nodes.path) 'The HTML data does not list each case-variant folder.'
    Assert-Same @(-1, -1, -1, 2, 3, 3, 5, 5, 3, 8) @($caseData.nodes.parent) 'The HTML data attaches subfolders to the wrong case-variant folder.'
    Assert-Same @(0, 0, 0, 0, 0, 1, 1, 0, 1, 1) @($caseData.nodes.explicit) 'The HTML explicit ACE counts of case-variant folders are wrong.'
    $htmlAces = @(for ($a = 0; $a -lt $caseData.aces.node.Count; $a++) {
        '{0}|{1}|{2}' -f $caseData.nodes.path[$caseData.aces.node[$a]], $(if ($caseData.aces.deny[$a]) { 'Deny' } else { 'Allow' }), $caseData.strings[$caseData.aces.trustee[$a]]
    })
    Assert-Same $caseAces $htmlAces 'The HTML data attaches ACEs to the wrong case-variant folder.'
    Assert-Tree ($caseData.stats.duplicatesIgnored -eq 4 -and $caseData.stats.shown -eq 10) 'The HTML statistics for case-variant folders are wrong.'

    # A starting folder is matched by its exact spelling first, and its
    # case-variant siblings stay out of the export.
    foreach ($case in @(
        @{ Start = "$caseRoot\team"; Paths = @("$caseRoot\team", "$caseRoot\team\Docs"); Ids = @(3, 7); Duplicates = 2
            Aces = @("$caseRoot\team|Allow|CONTOSO\team-lower", "$caseRoot\team\Docs|Allow|BUILTIN\Users") }
        @{ Start = "$caseRoot\Team"; Paths = @("$caseRoot\Team", "$caseRoot\Team\Docs", "$caseRoot\Team\Late"); Ids = @(4, 6, 8); Duplicates = 1
            Aces = @("$caseRoot\Team|Allow|CONTOSO\Team-Upper", "$caseRoot\Team\Docs|Deny|Everyone") }
        @{ Start = "$caseRoot\TEAM"; Paths = @("$caseRoot\TEAM"); Ids = @(5); Duplicates = 0; Aces = @() }
        @{ Start = $caseRoot; Paths = $casePaths[3..9]; Ids = @(2, 5, 4, 6, 8, 3, 7); Duplicates = 4; Aces = $caseAces }
    )) {
        $start = Get-ShareAclFolderTree -Database $caseDb -RootPath $case.Start -IncludeAces
        Assert-Tree ($start.Options.RootPath -ceq $case.Start) "Starting at $($case.Start) used $($start.Options.RootPath)."
        Assert-Same $case.Paths (Get-NodeColumn $start Path) "Starting at $($case.Start) exported the wrong folders."
        Assert-Same $case.Ids (Get-NodeColumn $start FolderId) "Starting at $($case.Start) exported the wrong rows."
        Assert-Same @($case.Aces) @(& $aceOwners $start) "Starting at $($case.Start) listed the wrong ACEs."
        Assert-Tree ($start.Stats.TotalFolders -eq $case.Paths.Count -and $start.Stats.DuplicatesIgnored -eq $case.Duplicates) "Starting at $($case.Start) counted the wrong folders: $($start.Stats | ConvertTo-Json -Compress)"
    }
    Write-Host 'PASS: Folders whose names differ only in case stay distinct, with their own subfolders and ACEs, in the model, the text diagram, the HTML data and from a starting folder; overlapping roots still merge'

    # -------------------------------------------------------------------------
    [System.Threading.Thread]::CurrentThread.CurrentCulture = [cultureinfo]::GetCultureInfo('sv-SE')
    $html = ConvertTo-ShareAclFolderTreeHtml -Tree $acesTree
    [System.Threading.Thread]::CurrentThread.CurrentCulture = $originalCulture
    $json = Get-EmbeddedJson $html
    $data = $json | ConvertFrom-Json
    Assert-Same $expectedNames @($data.nodes.name) 'HTML node names did not survive the JSON round trip.'
    Assert-Same @($acesTree.Nodes | ForEach-Object Path) @($data.nodes.path) 'HTML node paths did not survive the JSON round trip.'
    Assert-Same @(-1, 0, 1, 0, 0, 4, 5, -1, 7, 8, 7, 10, 11, 10, 7, 14, 7, 16, 7, 7, 19) @($data.nodes.parent) 'HTML parent indexes are wrong (culture-specific minus sign?).'
    Assert-Same @(0, 0, 3, 0, 0, 0, 0, 2, 0, 0, 3, 0, 2, 0, 4, 0, 0, 0, 2, 0, 8) @($data.nodes.flags) 'HTML flag bits are wrong.'
    Assert-Tree ($data.nodes.name.Count -eq 21 -and $data.aces.node.Count -eq 11 -and $data.stats.shown -eq 21 -and $data.stats.acesIncluded -eq 11) 'HTML counts are wrong.'
    $trustees = @(for ($a = 0; $a -lt $data.aces.node.Count; $a++) { $data.strings[$data.aces.trustee[$a]] })
    Assert-Same @('BUILTIN\Administrators', 'CONTOSO\Finance-RO', 'BUILTIN\Administrators', 'Everyone', 'contoso\auditors', 'CONTOSO\Finance-RW',
        'BUILTIN\Administrators', $hostile, 'CONTOSO\Finance-RO', 'S-1-5-21-1-2-3-1004', 'CONTOSO\Finance-RW') $trustees 'HTML ACE trustees did not survive exactly.'
    Assert-Tree ($data.strings[$data.aces.from[6]] -ceq 'Parent out of scope' -and $data.aces.from[1] -eq -1) 'HTML inherited-from values are wrong.'
    Assert-Tree ($data.strings[$data.nodes.error[14]] -ceq 'acl: Access is denied.' -and $data.nodes.error[0] -eq -1) 'HTML scan errors are wrong.'
    Assert-Tree ($data.scan.id -eq 2 -and $data.options.includeAces -eq $true -and $null -eq $data.options.maxDepth -and $data.version -ceq $acesTree.Version) 'HTML metadata is wrong.'
    Assert-Tree ($json.Contains('\u003c/script\u003e\u003cimg src=x onerror=alert(1)\u003e\u0026\"\u2028')) 'The hostile name was not escaped in the embedded JSON.'
    Assert-Tree ($html.IndexOf('</script><img', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $html.IndexOf('<img', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'The hostile name reached the HTML unescaped.'
    Assert-Tree ($json.IndexOf('<') -lt 0 -and $json.IndexOf('>') -lt 0 -and $json.IndexOf('&') -lt 0 -and $json.IndexOf([char]0x2028) -lt 0 -and $json.IndexOf([char]0x2029) -lt 0) 'The embedded JSON contains a raw character that must be escaped.'
    Assert-Tree ($html.Contains('<meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''; script-src ''unsafe-inline''; img-src data:; base-uri ''none''; form-action ''none''">')) 'The strict CSP meta element is missing.'
    Assert-Tree ($html.StartsWith('<!DOCTYPE html>') -and $html.Contains('<meta charset="utf-8">') -and $html.Contains('<meta name="viewport"')) 'The HTML5 preamble is incomplete.'
    foreach ($pattern in '(?i)\b(?:src|href)\s*=\s*["'']?\s*(?:https?:)?//', '(?i)url\(\s*["'']?\s*(?:https?:)?//', '(?i)@import', '(?i)https?://') {
        Assert-Tree (-not [regex]::IsMatch($html, $pattern)) "The HTML references an external resource ($pattern)."
    }
    foreach ($tag in '<html', '</html>', '<head>', '</head>', '<body>', '</body>', '<noscript>', '</noscript>') {
        $occurrences = [regex]::Matches($html, [regex]::Escape($tag)).Count
        Assert-Tree ($occurrences -eq 1) "Expected exactly one '$tag', found $occurrences."
    }
    Assert-Tree ([regex]::Matches($html, '<script\b').Count -eq 2 -and [regex]::Matches($html, '</script>').Count -eq 2) 'Expected exactly the data and viewer script elements.'
    Assert-Tree ([regex]::Matches($html, 'id="shareacl-tree"').Count -eq 1) 'Expected exactly one shareacl-tree data element.'
    Assert-Tree ($html.Contains('<title>ShareACL folder tree - scan 2</title>')) 'The page title is wrong.'
    $template = (Get-ShareAclTreeHtmlHead) + (Get-ShareAclTreeHtmlTail)
    Assert-Tree ($template.IndexOf('innerHTML') -lt 0 -and $template.IndexOf('outerHTML') -lt 0 -and $template.IndexOf('insertAdjacentHTML') -lt 0 -and $template.IndexOf('document.write') -lt 0) 'The viewer script uses an HTML-parsing sink.'
    $emptyHtml = ConvertTo-ShareAclFolderTreeHtml -Tree $empty
    $emptyData = Get-EmbeddedJson $emptyHtml | ConvertFrom-Json
    Assert-Tree ($emptyData.nodes.name.Count -eq 0 -and $emptyData.aces.node.Count -eq 0 -and $emptyData.scan.status -eq 'aborted') 'An empty scan did not produce valid HTML data.'
    Write-Host 'PASS: Self-contained HTML with escaped, round-trippable data, strict CSP and no external resources'

    # -------------------------------------------------------------------------
    # Group membership model and HTML embedding: multi-level nesting, cycles,
    # owner groups, WellKnown with recorded members, empty groups, legacy
    # unattributed indirect members, and hostile group/member names.
    $groupDb = Join-Path $base 'groups.db'
    Initialize-ShareAclDatabaseFile $groupDb
    Add-TestScan $groupDb 1 'completed' @('\\fs01\Finance') '2026-11-20T08:15:00.0000000Z' '2026-11-20T08:25:00.0000000Z'
    Add-TestFolders $groupDb 1 @(
        , @(1, '\\fs01\Finance', $null, 0, 5, 'S-1-5-21-1-2-3-5000', 0, $null)
    )
    Invoke-TestSql $groupDb @'
INSERT INTO principals(sid, name, domain, sam_account_name, principal_type, is_well_known, last_resolved_utc) VALUES
('S-1-5-21-1-2-3-5000', 'CONTOSO\Share-Owners', 'CONTOSO', 'Share-Owners', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-5001', 'CONTOSO\Finance-RW', 'CONTOSO', 'Finance-RW', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-5002', 'CONTOSO\AP-Team', 'CONTOSO', 'AP-Team', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-5003', 'CONTOSO\AP-Contractors', 'CONTOSO', 'AP-Contractors', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-5004', 'CONTOSO\Empty-Group', 'CONTOSO', 'Empty-Group', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-5005', 'CONTOSO\Cycle-A', 'CONTOSO', 'Cycle-A', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-5006', 'CONTOSO\Cycle-B', 'CONTOSO', 'Cycle-B', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-5007', 'CONTOSO\Legacy-Parent', 'CONTOSO', 'Legacy-Parent', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-5008', 'CONTOSO\Legacy-Sub', 'CONTOSO', 'Legacy-Sub', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-5009', 'CONTOSO\Unrelated-Group', 'CONTOSO', 'Unrelated-Group', 'Group', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-6001', 'Alice Chen', 'CONTOSO', 'achen', 'User', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-6002', 'Bob Rivera', 'CONTOSO', 'brivera', 'User', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-6003', 'FS-BACKUP01$', 'CONTOSO', 'FS-BACKUP01$', 'Computer', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-6004', 'Legacy Deep User', 'CONTOSO', 'ldeep', 'User', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-6005', @hostile, 'CONTOSO', 'hostile1', 'User', 0, '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-6006', NULL, NULL, NULL, 'Orphaned', 0, '2026-11-20T09:00:00Z'),
('S-1-5-32-544', 'BUILTIN\Administrators', 'BUILTIN', NULL, 'WellKnown', 1, '2026-11-20T09:00:00Z'),
('S-1-5-18', 'NT AUTHORITY\SYSTEM', 'NT AUTHORITY', NULL, 'WellKnown', 1, '2026-11-20T09:00:00Z');
INSERT INTO group_members(group_sid, member_sid, depth) VALUES
('S-1-5-21-1-2-3-5000', 'S-1-5-21-1-2-3-6001', 1),
('S-1-5-21-1-2-3-5001', 'S-1-5-21-1-2-3-5002', 1),
('S-1-5-21-1-2-3-5001', 'S-1-5-21-1-2-3-6001', 1),
('S-1-5-21-1-2-3-5001', 'S-1-5-21-1-2-3-6005', 1),
('S-1-5-21-1-2-3-5001', 'S-1-5-21-1-2-3-5003', 2),
('S-1-5-21-1-2-3-5001', 'S-1-5-21-1-2-3-6002', 2),
('S-1-5-21-1-2-3-5001', 'S-1-5-21-1-2-3-6003', 3),
('S-1-5-21-1-2-3-5002', 'S-1-5-21-1-2-3-5003', 1),
('S-1-5-21-1-2-3-5002', 'S-1-5-21-1-2-3-6002', 1),
('S-1-5-21-1-2-3-5002', 'S-1-5-21-1-2-3-6006', 1),
('S-1-5-21-1-2-3-5002', 'S-1-5-21-1-2-3-6003', 2),
('S-1-5-21-1-2-3-5003', 'S-1-5-21-1-2-3-6003', 1),
('S-1-5-21-1-2-3-5005', 'S-1-5-21-1-2-3-5006', 1),
('S-1-5-21-1-2-3-5005', 'S-1-5-21-1-2-3-6001', 1),
('S-1-5-21-1-2-3-5006', 'S-1-5-21-1-2-3-5005', 1),
('S-1-5-21-1-2-3-5006', 'S-1-5-21-1-2-3-6002', 1),
('S-1-5-21-1-2-3-5007', 'S-1-5-21-1-2-3-5008', 1),
('S-1-5-21-1-2-3-5007', 'S-1-5-21-1-2-3-6004', 2),
('S-1-5-21-1-2-3-5009', 'S-1-5-21-1-2-3-6001', 1),
('S-1-5-32-544', 'S-1-5-21-1-2-3-6001', 1);
'@ @{ hostile = $hostile }
    Add-TestAces $groupDb @(
        @(1, 'S-1-5-21-1-2-3-5001', 'Allow', 'Modify, Synchronize', $all, 'None', 0, $null),
        @(1, 'S-1-5-21-1-2-3-5004', 'Allow', 'ReadAndExecute, Synchronize', $all, 'None', 0, $null),
        @(1, 'S-1-5-21-1-2-3-5005', 'Allow', 'ReadAndExecute, Synchronize', $all, 'None', 0, $null),
        @(1, 'S-1-5-21-1-2-3-5007', 'Allow', 'ReadData', $all, 'None', 0, $null),
        @(1, 'S-1-5-32-544', 'Allow', 'FullControl', $all, 'None', 0, $null),
        @(1, 'S-1-5-18', 'Allow', 'FullControl', $all, 'None', 0, $null),
        @(1, 'S-1-5-21-1-2-3-6001', 'Allow', 'ReadData', 'None', 'None', 0, $null)
    )
    $groupTree = Get-ShareAclFolderTree -Database $groupDb -ScanId 1 -IncludeAces
    $groupBySidModel = @{}
    foreach ($g in $groupTree.Groups) { $groupBySidModel[$g.Sid] = $g }
    Assert-Tree (-not $groupBySidModel.ContainsKey('S-1-5-21-1-2-3-5009')) 'An unrelated group from outside the export was loaded.'
    Assert-Tree (-not $groupBySidModel.ContainsKey('S-1-5-18')) 'A WellKnown principal without group_members rows was treated as a group.'
    Assert-Tree ($groupBySidModel.ContainsKey('S-1-5-32-544') -and $groupBySidModel['S-1-5-32-544'].DirectMembers.Count -eq 1) 'A WellKnown principal with recorded group_members was not loaded.'
    Assert-Tree ($groupBySidModel.ContainsKey('S-1-5-21-1-2-3-5000') -and $groupBySidModel['S-1-5-21-1-2-3-5000'].DirectMembers.Count -eq 1) 'A group folder owner was not loaded.'
    Assert-Tree ($groupBySidModel.ContainsKey('S-1-5-21-1-2-3-5004') -and $groupBySidModel['S-1-5-21-1-2-3-5004'].DirectMembers.Count -eq 0) 'An empty group was not included.'
    $finRw = $groupBySidModel['S-1-5-21-1-2-3-5001']
    Assert-Same @('CONTOSO\AP-Team', $hostile, 'Alice Chen') @($finRw.DirectMembers | ForEach-Object Name) 'Direct members were not ordered groups-first then alphabetical.'
    Assert-Tree ($finRw.IndirectMembers.Count -eq 0) 'Reachable nested members were misclassified as unattributed indirect members.'
    $legacyParent = $groupBySidModel['S-1-5-21-1-2-3-5007']
    Assert-Same @('CONTOSO\Legacy-Sub') @($legacyParent.DirectMembers | ForEach-Object Name) 'Legacy parent direct members are wrong.'
    Assert-Tree ($legacyParent.IndirectMembers.Count -eq 1 -and $legacyParent.IndirectMembers[0].Name -ceq 'Legacy Deep User' -and $legacyParent.IndirectMembers[0].Depth -eq 2) 'Legacy unattributed indirect members were not preserved.'
    $groupHtml = ConvertTo-ShareAclFolderTreeHtml -Tree $groupTree
    $groupJson = Get-EmbeddedJson $groupHtml
    Assert-Tree ($groupJson.IndexOf('<') -lt 0 -and $groupJson.IndexOf('>') -lt 0 -and $groupJson.IndexOf('&') -lt 0 -and $groupHtml.IndexOf('<img', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'Hostile group member names were not escaped.'
    $groupData = $groupJson | ConvertFrom-Json
    Assert-Tree ($groupData.groups.sid.Count -eq 10 -and $groupData.groups.directGroup.Count -gt 0 -and $groupData.groups.indirectGroup.Count -eq 1) "HTML group counts are wrong: $($groupData.groups | ConvertTo-Json -Compress)"
    # Text exports never display group memberships and must skip loading them;
    # HTML exports honor -ExcludeGroups when explicitly requested.
    $noGroupTree = Get-ShareAclFolderTree -Database $groupDb -ScanId 1 -IncludeAces -ExcludeGroups
    Assert-Tree ($noGroupTree.Groups.Count -eq 0) 'ExcludeGroups still loaded group memberships.'
    $textSkipCheck = @{ GroupReads = 0 }
    $noGroupHtmlFile = Join-Path $base 'exclude-groups.html'
    & {
        $realReadGroups = ${function:Read-ShareAclTreeGroups}
        function Read-ShareAclTreeGroups { param($Connection, [string[]]$SeedSids) $textSkipCheck.GroupReads++; & $realReadGroups -Connection $Connection -SeedSids $SeedSids }
        $null = Export-ShareAclFolderTree -Database $groupDb -ScanId 1 -OutFile (Join-Path $base 'skip-groups.txt') -Format Text -IncludeAces
        $null = Export-ShareAclFolderTree -Database $groupDb -ScanId 1 -OutFile $noGroupHtmlFile -Format Html -IncludeAces -ExcludeGroups
    }
    Assert-Tree ($textSkipCheck.GroupReads -eq 0) "Text or -ExcludeGroups HTML export queried group memberships ($($textSkipCheck.GroupReads) call(s))."
    $noGroupHtmlData = Get-EmbeddedJson ([IO.File]::ReadAllText($noGroupHtmlFile)) | ConvertFrom-Json
    Assert-Tree ($noGroupHtmlData.groups.sid.Count -eq 0 -and $noGroupHtmlData.groups.memberSid.Count -eq 0 -and
        -not ([IO.File]::ReadAllText($noGroupHtmlFile).Contains('FS-BACKUP01$'))) 'HTML export with -ExcludeGroups still embedded group members.'
    Write-Host 'PASS: Group membership model and HTML JSON cover nesting, cycles, owners, WellKnown groups, empty groups, legacy indirect fallback, text skip and escaping'

    # -------------------------------------------------------------------------
    $exportDirectory = Join-Path $base 'exports %_ [x]'
    $null = [IO.Directory]::CreateDirectory($exportDirectory)
    $textFile = Join-Path $exportDirectory 'tree.txt'
    $htmlFile = Join-Path $exportDirectory 'tree.html'
    $summary = Export-ShareAclFolderTree -Database $mainDb -ScanId 2 -OutFile $textFile -Format Text -IncludeAces
    Assert-Tree ($summary.Path -ceq $textFile -and $summary.Format -eq 'Text' -and $summary.ScanId -eq 2 -and $summary.NodeCount -eq 21 -and $summary.Stats.AcesIncluded -eq 11) 'The text export summary is wrong.'
    $textBytes = [IO.File]::ReadAllBytes($textFile)
    Assert-Tree ($textBytes[0] -eq 0xEF -and $textBytes[1] -eq 0xBB -and $textBytes[2] -eq 0xBF) 'The text export has no UTF-8 BOM.'
    $written = [Text.Encoding]::UTF8.GetString($textBytes, 3, $textBytes.Length - 3)
    Assert-Tree ($written.StartsWith("ShareACL folder tree`r`nScan 2 (completed)") -and $written.EndsWith("    └── Link [REPARSE]`r`n") -and $written.Contains('Ünïcode_100%')) "The text export content is wrong. It ends with: [$($written.Substring([Math]::Max(0, $written.Length - 120)))]"
    $summary = Export-ShareAclFolderTree -Database $mainDb -ScanId 2 -OutFile $htmlFile -Format Html -ChangesOnly -ProgressQueue ([System.Collections.Concurrent.ConcurrentQueue[object]]::new())
    $htmlBytes = [IO.File]::ReadAllBytes($htmlFile)
    Assert-Tree ($htmlBytes[0] -eq [byte][char]'<' -and $summary.NodeCount -eq 9) 'The HTML export has a BOM or the wrong folders.'
    $writtenHtml = [Text.Encoding]::UTF8.GetString($htmlBytes)
    Assert-Tree ((Get-EmbeddedJson $writtenHtml | ConvertFrom-Json).nodes.name -contains 'Team_100%Archive') 'The HTML export lost non-ASCII or literal names.'

    $original = 'ORIGINAL CONTENT'
    $guarded = Join-Path $exportDirectory 'guarded.html'
    [IO.File]::WriteAllText($guarded, $original)
    $leftovers = { @(Get-ChildItem -LiteralPath $exportDirectory -Force -Filter '.shareacl-tree-*') }
    Assert-Throws { Export-ShareAclFolderTree -Database $mainDb -ScanId 2 -OutFile $guarded -Format Html -MaxNodes 3 } 'The tree has 21 folders, above the export limit of 3. Narrow the export with a starting folder, a depth limit, or permission changes only.' 'An over-limit export did not fail.'
    Assert-Tree ([IO.File]::ReadAllText($guarded) -ceq $original -and (& $leftovers).Count -eq 0) 'A failed export changed the existing file or left a temporary file.'
    & {
        function ConvertTo-ShareAclFolderTreeHtml { throw 'Simulated render failure' }
        Assert-Throws { Export-ShareAclFolderTree -Database $mainDb -ScanId 2 -OutFile $guarded -Format Html } 'Simulated render failure' 'A render failure was not reported.'
    }
    Assert-Tree ([IO.File]::ReadAllText($guarded) -ceq $original -and (& $leftovers).Count -eq 0) 'A render failure changed the existing file or left a temporary file.'
    $lock = [IO.File]::Open($guarded, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    try {
        $lockFailure = $null
        try { Export-ShareAclFolderTree -Database $mainDb -ScanId 2 -OutFile $guarded -Format Html } catch { $lockFailure = $_.Exception }
        Assert-Tree ($null -ne $lockFailure -and (& $leftovers).Count -eq 0) 'A failed replace was not reported or left its temporary file.'
    } finally {
        $lock.Dispose()
    }
    Assert-Tree ([IO.File]::ReadAllText($guarded) -ceq $original) 'A failed replace changed the existing file.'
    Assert-Throws { Export-ShareAclFolderTree -Database $mainDb -ScanId 2 -OutFile $guarded -Format Html -NoClobber } "The output file already exists: $guarded" 'NoClobber replaced an existing file.'
    $missingFolder = Join-Path $base 'no-such-folder'
    Assert-Throws { Export-ShareAclFolderTree -Database $mainDb -ScanId 2 -OutFile (Join-Path $missingFolder 'x.html') -Format Html } "The output folder does not exist: $missingFolder" 'A missing output folder was not reported.'
    Assert-Throws { Export-ShareAclFolderTree -Database $mainDb -ScanId 2 -OutFile $exportDirectory -Format Html } "The output path is a folder: $exportDirectory" 'A folder output path was not refused.'
    $replaced = Export-ShareAclFolderTree -Database $mainDb -ScanId 2 -OutFile $guarded -Format Html -MaxDepth 0
    Assert-Tree ($replaced.NodeCount -eq 2 -and [IO.File]::ReadAllText($guarded).StartsWith('<!DOCTYPE html>') -and (& $leftovers).Count -eq 0) 'A successful export did not replace the existing file.'
    Write-Host 'PASS: Atomic export keeps existing files on failure, cleans up, and writes the right encodings'

    # -------------------------------------------------------------------------
    $cli = Join-Path $repo 'Invoke-ShareAclTreeExport.ps1'
    $cliDirectory = Join-Path $base 'cli'
    $null = [IO.Directory]::CreateDirectory($cliDirectory)
    $cliHtml = Join-Path $cliDirectory 'tree.HTML'
    $run = Invoke-TestProcess $cli @('-Database', $mainDb, '-OutFile', $cliHtml, '-ScanId', '2', '-IncludeAces')
    Assert-Tree ($run.ExitCode -eq 0) "The CLI failed: $($run.Error)"
    Assert-Tree ($run.Output.Trim() -ceq "Exported 21 folder(s) from scan 2 to $cliHtml (Html).") "Unexpected CLI summary: $($run.Output)"
    Assert-Tree ([IO.File]::ReadAllText($cliHtml).StartsWith('<!DOCTYPE html>')) 'The CLI did not infer HTML from the extension.'
    $before = (Get-FileHash -LiteralPath $cliHtml).Hash
    $run = Invoke-TestProcess $cli @('-Database', $mainDb, '-OutFile', $cliHtml, '-ChangesOnly')
    Assert-Tree ($run.ExitCode -eq 1 -and $run.Error -like "*The output file already exists: $cliHtml. Use -Force to replace it.*") "The CLI overwrote without -Force or reported the wrong error: $($run.ExitCode) $($run.Error)"
    Assert-Tree ((Get-FileHash -LiteralPath $cliHtml).Hash -eq $before) 'The CLI changed an existing file without -Force.'
    $run = Invoke-TestProcess $cli @('-Database', $mainDb, '-OutFile', $cliHtml, '-ChangesOnly', '-Force')
    $forced = Get-EmbeddedJson ([IO.File]::ReadAllText($cliHtml)) | ConvertFrom-Json
    Assert-Tree ($run.ExitCode -eq 0 -and $forced.options.changesOnly -eq $true -and $forced.nodes.name.Count -eq 9) 'The CLI did not replace the file with -Force.'
    $run = Invoke-TestProcess $cli @('-Database', 'main.db', '-OutFile', 'cli\relative.log', '-RootPath', 'C:\Data', '-MaxDepth', '1') $base
    $relativeFile = Join-Path $cliDirectory 'relative.log'
    $relativeBytes = if ([IO.File]::Exists($relativeFile)) { [IO.File]::ReadAllBytes($relativeFile) } else { [byte[]]@() }
    Assert-Tree ($run.ExitCode -eq 0 -and $relativeBytes.Length -gt 3 -and $relativeBytes[0] -eq 0xEF) "Relative paths or text inference failed: $($run.Error)"
    Assert-Tree ([Text.Encoding]::UTF8.GetString($relativeBytes).Contains("Options: start at C:\Data; folders: all; depth: 1; ACE details: no")) 'The CLI did not pass the starting folder and depth.'
    $run = Invoke-TestProcess $cli @('-Database', $mainDb, '-OutFile', (Join-Path $cliDirectory 'forced.txt'), '-Format', 'Html')
    Assert-Tree ($run.ExitCode -eq 0 -and [IO.File]::ReadAllText((Join-Path $cliDirectory 'forced.txt')).StartsWith('<!DOCTYPE html>')) 'An explicit -Format did not override the extension.'
    $run = Invoke-TestProcess $cli @('-Database', $mainDb, '-OutFile', (Join-Path $cliDirectory 'bad.txt'), '-ScanId', '99')
    Assert-Tree ($run.ExitCode -eq 1 -and $run.Error -like '*Scan 99 was not found in the database.*' -and -not [IO.File]::Exists((Join-Path $cliDirectory 'bad.txt'))) "A bad scan ID did not fail cleanly: $($run.ExitCode) $($run.Error)"
    $run = Invoke-TestProcess $cli @('-Database', (Join-Path $base 'nothing.db'), '-OutFile', (Join-Path $cliDirectory 'none.txt'))
    Assert-Tree ($run.ExitCode -eq 1 -and $run.Error -like '*Database not found*' -and -not [IO.File]::Exists((Join-Path $base 'nothing.db'))) 'A missing database did not fail cleanly.'
    $run = Invoke-TestProcess $cli @('-Database', $mainDb, '-OutFile', (Join-Path $cliDirectory 'limit.txt'), '-MaxNodes', '5')
    Assert-Tree ($run.ExitCode -eq 1 -and $run.Error -like '*above the export limit of 5*' -and -not [IO.File]::Exists((Join-Path $cliDirectory 'limit.txt'))) 'MaxNodes did not fail cleanly in the CLI.'
    $run = Invoke-TestProcess $cli @('-Database', $mainDb, '-OutFile', (Join-Path $cliDirectory 'format.txt'), '-Format', 'Xml')
    Assert-Tree ($run.ExitCode -eq 1 -and -not [IO.File]::Exists((Join-Path $cliDirectory 'format.txt'))) "An invalid -Format returned exit code $($run.ExitCode)."
    # PSSQLite cannot open a path containing ';'; the tree export must.
    $oddDirectory = Join-Path $base 'db;dir=1 %_'
    $null = [IO.Directory]::CreateDirectory($oddDirectory)
    Invoke-SqliteQuery -DataSource $mainDb -Query 'PRAGMA wal_checkpoint(TRUNCATE);' | Out-Null
    Copy-Item -LiteralPath $mainDb -Destination (Join-Path $oddDirectory 'copy.db')
    $run = Invoke-TestProcess $cli @('-Database', (Join-Path $oddDirectory 'copy.db'), '-OutFile', (Join-Path $oddDirectory 'tree.txt'), '-ScanId', '2')
    Assert-Tree ($run.ExitCode -eq 0 -and [IO.File]::Exists((Join-Path $oddDirectory 'tree.txt'))) "A database path with ';' failed: $($run.Error)"
    # The CLI leaves no SQLite side files either, so the GUI can overwrite the
    # database afterwards (Publish-ShareAclDatabaseFile refuses one with a journal).
    $run = Invoke-TestProcess $cli @('-Database', $quietDb, '-OutFile', (Join-Path $cliDirectory 'quiet.txt'), '-ScanId', '2')
    Assert-Tree ($run.ExitCode -eq 0 -and (& $sideFiles $quietDb).Count -eq 0) "The CLI export failed or left SQLite side files: $($run.Error) $((& $sideFiles $quietDb) -join ', ')"
    $staged = Join-Path $base 'staged.db'
    Initialize-ShareAclDatabaseFile $staged
    Publish-ShareAclDatabaseFile -StagedPath $staged -Destination $quietDb -Overwrite $true
    Assert-Tree (-not [IO.File]::Exists($staged)) 'The database exported by the CLI could not be overwritten by a new database.'
    # Long-path (\\?\) database paths work through System.Data.SQLite's
    # framework parser, which PSSQLite also uses.
    $longPathDb = '\\?\' + $mainDb
    Assert-Tree ((Get-ShareAclFolderTree -Database $longPathDb -ScanId 2).Nodes.Count -eq 21) 'A \\?\ database path could not be read.'
    $run = Invoke-TestProcess $cli @('-Database', $longPathDb, '-OutFile', (Join-Path $cliDirectory 'long-path.txt'), '-ScanId', '2')
    Assert-Tree ($run.ExitCode -eq 0 -and [IO.File]::Exists((Join-Path $cliDirectory 'long-path.txt'))) "A \\?\ database path failed in the CLI: $($run.Error)"
    Write-Host 'PASS: CLI exit codes, overwrite protection, -Force, format inference, relative and \\?\ paths, no side files'

    # A database on a share, reached through the local administrative share
    # when this machine allows it.
    $uncDb = if ($mainDb -match '^[A-Za-z]:\\') { '\\localhost\' + $mainDb.Substring(0, 1) + '$' + $mainDb.Substring(2) } else { $null }
    $uncReachable = $false
    if ($null -ne $uncDb) { try { $uncReachable = [IO.File]::Exists($uncDb) } catch { } }
    if ($uncReachable) {
        Assert-Tree ((Get-ShareAclFolderTree -Database $uncDb -ScanId 2 -IncludeAces).Stats.AcesIncluded -eq 11) 'A UNC database path could not be read.'
        $run = Invoke-TestProcess $cli @('-Database', $uncDb, '-OutFile', (Join-Path $cliDirectory 'unc.html'), '-ScanId', '2')
        Assert-Tree ($run.ExitCode -eq 0 -and [IO.File]::ReadAllText((Join-Path $cliDirectory 'unc.html')).StartsWith('<!DOCTYPE html>')) "A UNC database path failed in the CLI: $($run.Error)"
        Write-Host "PASS: A database on a UNC path ($($uncDb.Substring(0, $uncDb.IndexOf('$') + 1))) exports through the library and the CLI"
    } else {
        Write-Host 'SKIP: UNC database path (the \\localhost administrative share is not reachable here)'
    }

    # -------------------------------------------------------------------------
    # A hung child must fail at its timeout instead of stalling the suite, and
    # the harness must kill it together with descendants that inherited its
    # output pipes. The check runs under a deadline so a regression fails.
    $hangScript = Join-Path $base 'hang.ps1'
    [IO.File]::WriteAllText($hangScript, @'
param([string]$Marker)
$null = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList '-NoProfile', '-NonInteractive', '-Command', "Start-Sleep -Seconds 600 # $Marker" -NoNewWindow -PassThru
Start-Sleep -Seconds 600
'@)
    $hangMarker = 'shareacl-hang-' + [guid]::NewGuid().ToString('N')
    $hangWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $hang = Invoke-WithDeadline -Script @'
param($Script, $Marker, $Directory)
try { $null = Invoke-TestProcess $Script @('-Marker', $Marker) $Directory 4000; 'RETURNED' } catch { 'THREW: ' + $_.Exception.Message }
'@ -Arguments @{ Script = $hangScript; Marker = $hangMarker; Directory = $base } -Functions 'Invoke-BoundedProcess', 'Invoke-TestProcess' -DeadlineMilliseconds 60000 -OnDeadline {
        foreach ($id in Get-TestProcessIds $hangMarker) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    }
    $hangWatch.Stop()
    $survivors = @()
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        $survivors = @(Get-TestProcessIds $hangMarker)
        if ($survivors.Count -eq 0) { break }
        Start-Sleep -Milliseconds 250
    }
    Assert-Tree $hang.Finished "A hung child process blocked the test harness past its timeout (output: $($hang.Output -join ' | '))."
    Assert-Same @("THREW: Timed out after 4000 ms running $hangScript") @($hang.Output) 'A hung child process was not reported as a timeout.'
    Assert-Tree ($survivors.Count -eq 0) "A timed-out child left processes running: $($survivors -join ', ')"
    Write-Host ('PASS: A hung child process fails at its timeout and its whole process tree is killed ({0:N1}s)' -f $hangWatch.Elapsed.TotalSeconds)

    # -------------------------------------------------------------------------
    # Scale: 20,000 folders in one transaction, including a folder with 3,038
    # children. Timings catch accidental quadratic work.
    $scaleDb = Join-Path $base 'scale.db'
    Initialize-ShareAclDatabaseFile $scaleDb
    Add-TestScan $scaleDb 1 'completed' @('E:\Scale') '2026-11-20T08:15:00.0000000Z' '2026-11-20T09:15:00.0000000Z'
    $flagged = 0
    $connection = New-SQLiteConnection -DataSource $scaleDb
    try {
        $transaction = $connection.BeginTransaction()
        $folderCommand = $connection.CreateCommand()
        $folderCommand.Transaction = $transaction
        $folderCommand.CommandText = @'
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, scan_error, visited_utc)
VALUES (@id, 1, @path, @parent, @depth, @inherits, @explicit, @error, 'now')
'@
        $aceCommand = $connection.CreateCommand()
        $aceCommand.Transaction = $transaction
        $aceCommand.CommandText = @'
INSERT INTO aces(folder_id, trustee_sid, access_control_type, rights_text, rights_mask, inheritance_flags, propagation_flags, is_inherited)
VALUES (@id, 'S-1-5-21-1-2-3-1001', 'Allow', 'Modify, Synchronize', 1, 'ContainerInherit, ObjectInherit', 'None', 0)
'@
        foreach ($name in '@id', '@path', '@parent', '@depth', '@inherits', '@explicit', '@error') { [void]$folderCommand.Parameters.Add($name, [System.Data.DbType]::Object) }
        [void]$aceCommand.Parameters.Add('@id', [System.Data.DbType]::Int64)
        $nextId = 0
        $addFolder = {
            param([string]$Path, $Parent, [int]$Depth)
            $script:nextId++
            $id = $script:nextId
            $explicit = if ($Depth -gt 0 -and ($id % 7) -eq 3) { 1 } else { 0 }
            $inherits = if (($id % 97) -eq 5) { 0 } else { 1 }
            $scanError = if (($id % 500) -eq 7) { 'acl: Access is denied.' } else { [DBNull]::Value }
            if ($explicit -or -not $inherits -or $scanError -isnot [DBNull]) { $script:flagged++ }
            $folderCommand.Parameters['@id'].Value = $id
            $folderCommand.Parameters['@path'].Value = $Path
            $folderCommand.Parameters['@parent'].Value = if ($null -eq $Parent) { [DBNull]::Value } else { $Parent }
            $folderCommand.Parameters['@depth'].Value = $Depth
            $folderCommand.Parameters['@inherits'].Value = $inherits
            $folderCommand.Parameters['@explicit'].Value = $explicit
            $folderCommand.Parameters['@error'].Value = $scanError
            [void]$folderCommand.ExecuteNonQuery()
            if ($explicit) { $aceCommand.Parameters['@id'].Value = $id; [void]$aceCommand.ExecuteNonQuery() }
            $id
        }
        $rootId = & $addFolder 'E:\Scale' $null 0
        $flatId = & $addFolder 'E:\Scale\Flat' $rootId 1
        for ($f = 1; $f -le 3038; $f++) { $null = & $addFolder ('E:\Scale\Flat\F{0:D4}' -f $f) $flatId 2 }
        for ($d = 0; $d -lt 80; $d++) {
            $deptPath = 'E:\Scale\Dept{0:D3}' -f $d
            $deptId = & $addFolder $deptPath $rootId 1
            for ($c = 0; $c -lt 211; $c++) { $null = & $addFolder ('{0}\Item{1:D3}' -f $deptPath, $c) $deptId 2 }
        }
        $transaction.Commit()
        $folderCommand.Dispose(); $aceCommand.Dispose(); $transaction.Dispose()
    } finally {
        $connection.Dispose()
    }
    Assert-Tree ($nextId -eq 20000) "The scale fixture has $nextId folders instead of 20,000."
    $scaleHtml = Join-Path $base 'scale.html'
    $scaleText = Join-Path $base 'scale.txt'
    $scaleProgress = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
    [System.Threading.Thread]::CurrentThread.CurrentCulture = [cultureinfo]::GetCultureInfo('de-DE')
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $scaleSummary = Export-ShareAclFolderTree -Database $scaleDb -OutFile $scaleHtml -Format Html -IncludeAces -ProgressQueue $scaleProgress
    $timings['HTML export, 20,000 folders'] = $watch.Elapsed.TotalSeconds
    $watch.Restart()
    $null = Export-ShareAclFolderTree -Database $scaleDb -OutFile $scaleText -Format Text -IncludeAces
    $timings['Text export, 20,000 folders'] = $watch.Elapsed.TotalSeconds
    [System.Threading.Thread]::CurrentThread.CurrentCulture = $originalCulture
    Assert-Tree ($scaleSummary.NodeCount -eq 20000 -and $scaleSummary.Stats.Shown -eq 20000) 'The scale export lost folders.'
    Assert-Tree ($timings['HTML export, 20,000 folders'] -lt 60 -and $timings['Text export, 20,000 folders'] -lt 60) "The scale export was too slow: $($timings | ConvertTo-Json -Compress)"
    $scaleLoadProgress = @($scaleProgress.ToArray() | Where-Object { $_.Phase -eq 'Loading folders' })
    Assert-Tree ($scaleLoadProgress.Count -ge 4 -and $scaleLoadProgress.Count -le 10 -and $scaleLoadProgress[-1].Current -eq 20000) "Progress was not reported periodically ($($scaleLoadProgress.Count) loading updates)."
    $scaleTextContent = [IO.File]::ReadAllText($scaleText)
    Assert-Tree ($scaleTextContent.Contains('Stats: 20,000 folder(s) shown') -and $scaleTextContent.Contains('└── Item210')) 'The large text diagram is incomplete or culture-dependent.'
    $scaleData = Get-EmbeddedJson ([IO.File]::ReadAllText($scaleHtml)) | ConvertFrom-Json
    # Pre-order: the root, Dept000..Dept079 with 211 items each, then Flat.
    Assert-Tree ($scaleData.nodes.name.Count -eq 20000 -and $scaleData.nodes.name[1] -ceq 'Dept000' -and $scaleData.nodes.name[2] -ceq 'Item000' -and
        $scaleData.nodes.name[16961] -ceq 'Flat' -and $scaleData.nodes.name[16962] -ceq 'F0001' -and $scaleData.nodes.name[19999] -ceq 'F3038') 'The large HTML data is incomplete or out of order.'
    Write-Host ('PASS: 20,000-folder exports (HTML {0:N1}s, text {1:N1}s)' -f $timings['HTML export, 20,000 folders'], $timings['Text export, 20,000 folders'])

    # -------------------------------------------------------------------------
    # End to end on real NTFS: real ACL changes, scanned by the real collector.
    $e2eRoot = Join-Path $base 'e2e'
    foreach ($folder in 'Open\Child', 'Locked\Inner', 'Explicit', 'Team_100%\Sub', 'Team_100%Archive', 'Target\Hidden') {
        $null = [IO.Directory]::CreateDirectory((Join-Path $e2eRoot $folder))
    }
    $link = Join-Path $e2eRoot 'Link'
    $null = New-Item -ItemType Junction -Path $link -Target (Join-Path $e2eRoot 'Target')
    $junctions.Add($link)
    # A well-known SID, and a domain SID that translates to no account (an
    # orphaned user). Collectors before ShareACL 1.0 counted the orphaned ACE
    # but skipped it; it must reach the export with its SID as the trustee.
    $testSid = 'S-1-5-32-545'
    $orphanSid = 'S-1-5-21-111-222-333-4999'
    $explicitInfo = [IO.DirectoryInfo]::new((Join-Path $e2eRoot 'Explicit'))
    $security = [IO.FileSystemAclExtensions]::GetAccessControl($explicitInfo, [System.Security.AccessControl.AccessControlSections]::Access)
    $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        [System.Security.Principal.SecurityIdentifier]::new($testSid), [System.Security.AccessControl.FileSystemRights]::Modify, 'None', 'None', 'Allow'))
    $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        [System.Security.Principal.SecurityIdentifier]::new($orphanSid), [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, 'None', 'None', 'Allow'))
    [IO.FileSystemAclExtensions]::SetAccessControl($explicitInfo, $security)
    $lockedInfo = [IO.DirectoryInfo]::new((Join-Path $e2eRoot 'Locked'))
    $security = [IO.FileSystemAclExtensions]::GetAccessControl($lockedInfo, [System.Security.AccessControl.AccessControlSections]::Access)
    $security.SetAccessRuleProtection($true, $true)
    [IO.FileSystemAclExtensions]::SetAccessControl($lockedInfo, $security)
    $lockedExplicit = @([IO.FileSystemAclExtensions]::GetAccessControl($lockedInfo, [System.Security.AccessControl.AccessControlSections]::Access).GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])).Count
    Assert-Tree ($lockedExplicit -gt 0) 'The protected fixture folder has no explicit ACEs.'

    $e2eDb = Join-Path $base 'e2e.db'
    $run = Invoke-TestProcess (Join-Path $repo 'Invoke-ShareAclCollector.ps1') @('-Database', $e2eDb, '-RootPath', $e2eRoot)
    Assert-Tree ($run.ExitCode -eq 0) "The collector failed on the NTFS fixture: $($run.Error)"
    $scanned = Get-ShareAclFolderTree -Database $e2eDb -IncludeAces
    $rootPath = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($e2eRoot))
    Assert-Same @($rootPath, 'Explicit', 'Link', 'Locked', 'Inner', 'Open', 'Child', 'Target', 'Hidden', 'Team_100%', 'Sub', 'Team_100%Archive') (Get-NodeNames $scanned) 'The scanned NTFS tree is wrong.'
    $byName = @{}
    foreach ($node in $scanned.Nodes) { $byName[$node.Name] = $node }
    # A protected folder lists every ACE row the collector stored for it.
    $lockedRows = Invoke-SqliteQuery -DataSource $e2eDb -Query 'SELECT COUNT(*) FROM aces WHERE folder_id = @id' -SqlParameters @{ id = $byName['Locked'].FolderId } -As SingleValue
    Assert-Tree ($byName['Locked'].InheritanceDisabled -and $byName['Locked'].ExplicitAceCount -eq $lockedExplicit -and $lockedRows -gt 0 -and
        $byName['Locked'].Aces.Count -eq $lockedRows -and @($byName['Locked'].Aces | Where-Object IsInherited).Count -eq 0) (
        "Broken inheritance on NTFS was not exported with its ACEs: disabled=$($byName['Locked'].InheritanceDisabled) explicit=$($byName['Locked'].ExplicitAceCount) " +
        "aces=$($byName['Locked'].Aces.Count) rows=$lockedRows expected explicit=$lockedExplicit; " +(@($byName['Locked'].Aces | ForEach-Object { "$($_.Trustee) $($_.Rights) $($_.AppliesTo) inherited=$($_.IsInherited)" }) -join ' | '))
    # The Explicit folder now carries two explicit ACEs (the orphaned SID was added to the fixture).
    $explicitAce = @($byName['Explicit'].Aces | Where-Object TrusteeSid -eq $testSid)
    Assert-Tree ($byName['Explicit'].ExplicitAceCount -eq 2 -and $byName['Explicit'].Aces.Count -eq 2 -and $explicitAce.Count -eq 1 -and
        $explicitAce[0].Type -eq 'Allow' -and $explicitAce[0].AppliesTo -ceq 'This folder only' -and -not $explicitAce[0].IsInherited -and $explicitAce[0].Rights -like '*Modify*') 'The explicit NTFS ACE was not exported.'
    $orphanAce = @($byName['Explicit'].Aces | Where-Object TrusteeSid -eq $orphanSid)
    Assert-Tree ($orphanAce.Count -eq 1 -and $orphanAce[0].Trustee -ceq $orphanSid -and $null -eq $orphanAce[0].PrincipalType -and $orphanAce[0].Type -eq 'Allow' -and
        -not $orphanAce[0].IsInherited -and $orphanAce[0].AppliesTo -ceq 'This folder only' -and $orphanAce[0].Rights -like '*ReadAndExecute*') (
        "The orphaned-SID ACE was not exported with its SID as the trustee: $($byName['Explicit'].Aces | ConvertTo-Json -Compress)")
    Assert-Tree ($scanned.Stats.MissingExplicitAces -eq 0 -and $byName['Explicit'].MissingExplicitAces -eq 0) 'A scan by the current collector reported explicit ACEs as not recorded.'
    $scannedText = ConvertTo-ShareAclFolderTreeText -Tree $scanned
    Assert-Tree ($scannedText.Contains("- Allow  $orphanSid  $($orphanAce[0].Rights)  (This folder only)") -and -not $scannedText.Contains('not recorded')) 'The text diagram did not list the orphaned-SID ACE.'
    Assert-Tree ($byName['Open'].ExplicitAceCount -eq 0 -and $byName['Open'].Aces.Count -eq 0 -and -not $byName['Open'].IsFlagged) 'An inheriting NTFS folder listed ACEs or was flagged.'
    $rootAces = @($scanned.Nodes[0].Aces)
    Assert-Tree ($rootAces.Count -gt 0 -and @($rootAces | Where-Object { -not $_.IsInherited }).Count -eq 0) 'The scan root did not list its inherited ACEs.'
    Assert-Tree ($byName['Link'].IsReparsePoint -and $byName['Link'].Children.Count -eq 0 -and $byName['Link'].HiddenChildren -eq 0) 'The junction was not marked or was descended.'
    $e2eChanges = Get-ShareAclFolderTree -Database $e2eDb -ChangesOnly
    Assert-Same @($rootPath, 'Explicit', 'Locked') (Get-NodeNames $e2eChanges) 'Permission changes on NTFS were not isolated.'
    Assert-Same @(5, 0, 1) (Get-NodeColumn $e2eChanges HiddenChildren) 'Hidden NTFS folders were not counted.'
    $e2eTeam = Get-ShareAclFolderTree -Database $e2eDb -RootPath (Join-Path $e2eRoot 'Team_100%')
    Assert-Same @((Join-Path $rootPath 'Team_100%'), 'Sub') (Get-NodeNames $e2eTeam) 'A real folder named with % pulled in its sibling.'
    Write-Host 'PASS: Real NTFS inheritance, explicit ACEs and junctions scanned by the collector export correctly'

    # -------------------------------------------------------------------------
    # Folder view with an in-process stand-in for the GUI shell.
    $pagesRoot = Join-Path $repo 'ShareAcl.GUI/Pages'
    $reader = [System.Xml.XmlReader]::Create((Join-Path $pagesRoot 'FolderView.xaml'))
    try { $page = [System.Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Dispose() }
    $page.Tag = [pscustomobject]@{ Id = 'folder-test'; Name = 'FolderView'; State = $null; IsActive = $true; Operations = @{} }
    $ui = [pscustomobject]@{
        CurrentScanId = $null; DbPath = $mainDb; NavContext = $null; SwapExecuting = $false; Version = 'test'
        Window = $null; BusyText = [System.Windows.Controls.TextBlock]::new(); Status = ''
        StatusHistory = [System.Collections.Generic.List[string]]::new(); Errors = [System.Collections.Generic.List[object]]::new()
        BusyHistory = [System.Collections.Generic.List[string]]::new(); Started = [System.Collections.Generic.List[string]]::new()
        LastWork = $null; LastContext = $null
    }
    $ui | Add-Member ScriptMethod GetControls {
        param($View, $Names)
        $map = @{}
        foreach ($name in $Names) {
            $control = $View.FindName($name)
            if ($null -eq $control) { throw "Missing control $name" }
            $map[$name] = $control
        }
        $map
    }
    $ui | Add-Member ScriptMethod CancelAsync { }
    $ui | Add-Member ScriptMethod CancelPageAsync { }
    $ui | Add-Member ScriptMethod SetStatus { param($Message) $this.Status = $Message; $this.StatusHistory.Add($Message) }
    $ui | Add-Member ScriptMethod ShowError { param($Title, $Message, $Details, $Source) $this.Errors.Add([pscustomobject]@{ Title = $Title; Message = $Message; Source = $Source }) }
    $ui | Add-Member ScriptMethod Query {
        param($Sql, $Parameters)
        Invoke-SqliteQuery -DataSource $this.DbPath -Query $Sql -SqlParameters $Parameters
    }
    # Runs the work synchronously, but with the shell's contract: a copied
    # context with DbPath, a progress queue only when progress is wanted, and
    # errors reported through ShowError under the operation's error title.
    $ui | Add-Member ScriptMethod StartAsync {
        param($Owner, $Name, $Busy, $Context, $Work, $Complete, $Title, $Progress)
        $this.Started.Add($Name)
        $this.BusyText.Text = $Busy
        $workerContext = @{}
        foreach ($key in $Context.Keys) { $workerContext[$key] = $Context[$key] }
        $workerContext.DbPath = $this.DbPath
        if ($null -ne $Progress) { $workerContext.ProgressQueue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new() }
        $this.LastWork = $Work
        $this.LastContext = $workerContext
        try {
            $result = & $Work $workerContext
        } catch {
            $this.ShowError($Title, $_.Exception.Message, $_.Exception.ToString(), $Name)
            return
        }
        if ($null -ne $Progress) {
            $update = $null
            while ($workerContext.ProgressQueue.TryDequeue([ref]$update)) {
                & $Progress $update $Owner
                $this.BusyHistory.Add($this.BusyText.Text)
            }
        }
        & $Complete $result $Owner
    }

    & (Join-Path $pagesRoot 'FolderView.ps1') -Page $page -App $ui
    $view = $page.Tag.State
    $exportTree = $page.FindName('BtnExportTree')
    $exportCsv = $page.FindName('BtnExportCsv')
    Assert-Tree ($exportTree.Content -eq 'Export tree…' -and -not $exportTree.IsEnabled -and $ui.Status -eq 'Folder view: no scan selected.') 'Export tree was available without a scan.'
    $ui.CurrentScanId = 2
    & $view.RefreshForScan $view
    Assert-Tree ($exportTree.IsEnabled -and $exportCsv.IsEnabled -and @($view.Controls.GrdFolders.ItemsSource).Count -eq 22) 'Selecting a scan did not enable the exports or load the folders.'
    $page.FindName('TxtPathFilter').Text = 'no-such-folder'
    & $view.LoadFolders $view
    Assert-Tree ($exportTree.IsEnabled -and -not $exportCsv.IsEnabled -and $ui.Status -eq 'Folder view: 0 rows') 'Export tree followed the grid rows instead of the scan.'
    $page.FindName('TxtPathFilter').Text = ''
    & $view.LoadFolders $view
    $view.Controls.GrdFolders.SelectedItem = @($view.Controls.GrdFolders.ItemsSource | Where-Object { $_.Path -ceq '\\fs01\Finance\Projects' })[0]
    Assert-Tree (@($view.Controls.GrdAces.ItemsSource).Count -eq 2) 'Selecting a folder no longer loads its ACEs.'

    $click = [System.Windows.RoutedEventArgs]::new([System.Windows.Controls.Button]::ClickEvent)
    $realPrompt = $view.PromptTreeExport
    $guiFile = Join-Path $base 'gui export.html'
    $requested = @{ RootPath = $null; ChangesOnly = $true; MaxDepth = $null; IncludeAces = $true; Format = 'Html'; OpenWhenDone = $false; OutFile = $guiFile }
    $view.PromptTreeExport = { param($View) $requested.Clone() }.GetNewClosure()
    $opened = [System.Collections.Generic.List[string]]::new()
    $view.OpenTreeExport = { param($Path) $opened.Add($Path) }.GetNewClosure()
    $ui.BusyHistory.Clear()
    $exportTree.RaiseEvent($click)
    Assert-Tree ($ui.Errors.Count -eq 0) "The GUI export reported an error: $($ui.Errors | ConvertTo-Json -Compress)"
    Assert-Tree ([IO.File]::Exists($guiFile) -and $ui.Status -eq "Exported 9 folder(s) to $guiFile." -and $opened.Count -eq 0) "The GUI export did not complete: $($ui.Status)"
    Assert-Tree ($ui.Started[-1] -eq 'FolderTreeExport' -and $ui.LastContext.ScanId -eq 2 -and
        [IO.Path]::GetFullPath($ui.LastContext.LibraryPath) -eq [IO.Path]::GetFullPath((Join-Path $repo 'ShareAcl.FolderTree.ps1'))) 'The export was not started as FolderTreeExport with the library path.'
    Assert-Tree ($ui.BusyHistory.Count -ge 4 -and $ui.BusyHistory[0] -like 'Exporting folder tree: *' -and $ui.BusyHistory -contains 'Exporting folder tree: Writing file…') "Progress did not reach the busy text: $($ui.BusyHistory -join ' | ')"
    $guiData = Get-EmbeddedJson ([IO.File]::ReadAllText($guiFile)) | ConvertFrom-Json
    Assert-Tree ($guiData.options.changesOnly -and $guiData.options.includeAces -and $guiData.scan.id -eq 2) 'The GUI did not pass its options to the export.'

    $requested = @{ RootPath = '\\fs01\Finance\Team'; ChangesOnly = $false; MaxDepth = 0; IncludeAces = $false; Format = 'Text'; OpenWhenDone = $true; OutFile = (Join-Path $base 'gui.txt') }
    $view.PromptTreeExport = { param($View) $requested.Clone() }.GetNewClosure()
    $exportTree.RaiseEvent($click)
    Assert-Tree ($opened.Count -eq 1 -and $opened[0] -eq $requested.OutFile -and $ui.Status -eq "Exported 1 folder(s) to $($requested.OutFile).") 'Open when done did not open the exported file.'
    Assert-Tree ([IO.File]::ReadAllText($requested.OutFile).Contains("Options: start at \\fs01\Finance\Team; folders: all; depth: 0; ACE details: no")) 'The GUI did not pass the starting folder and depth.'
    $view.OpenTreeExport = { param($Path) throw 'No application is associated with this file.' }
    $exportTree.RaiseEvent($click)
    Assert-Tree ($ui.Errors.Count -eq 1 -and $ui.Errors[0].Title -eq 'Unable to open the folder tree' -and $ui.Errors[0].Message -like '*No application is associated*' -and
        $ui.Status -eq "Exported 1 folder(s) to $($requested.OutFile).") 'A failure to open the file was not reported separately from a successful export.'
    $ui.Errors.Clear()
    $requested = @{ RootPath = 'X:\Missing'; ChangesOnly = $false; MaxDepth = $null; IncludeAces = $false; Format = 'Html'; OpenWhenDone = $false; OutFile = (Join-Path $base 'never.html') }
    $view.PromptTreeExport = { param($View) $requested.Clone() }.GetNewClosure()
    $exportTree.RaiseEvent($click)
    Assert-Tree ($ui.Errors.Count -eq 1 -and $ui.Errors[0].Title -eq 'Folder tree export failed' -and $ui.Errors[0].Message -eq 'Folder not found in scan 2: X:\Missing' -and -not [IO.File]::Exists($requested.OutFile)) 'A failed GUI export was not reported.'
    $ui.Errors.Clear()
    $view.PromptTreeExport = { param($View) $null }
    $startedBefore = $ui.Started.Count
    $exportTree.RaiseEvent($click)
    Assert-Tree ($ui.Started.Count -eq $startedBefore -and $ui.Errors.Count -eq 0) 'Cancelling the prompt still started an export.'
    $view.PromptTreeExport = { param($View) throw 'Prompt failure' }
    $exportTree.RaiseEvent($click)
    Assert-Tree ($ui.Errors.Count -eq 1 -and $ui.Errors[0].Message -eq 'Prompt failure') 'A prompt failure was not reported.'
    $ui.Errors.Clear()
    $view.PromptTreeExport = $realPrompt

    # The worker must run as the shell runs it: as text, in a fresh runspace
    # that only imports PSSQLite, wrapped by the shell's own wrapper script.
    $guiAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'ShareAcl.GUI/Start-ShareAclGui.ps1'), [ref]$null, [ref]$null)
    $wrapperAssignment = $guiAst.Find({
        param($Node)
        $Node -is [System.Management.Automation.Language.AssignmentStatementAst] -and $Node.Left.Extent.Text -eq '$wrapperText'
    }, $true)
    $wrapperText = $wrapperAssignment.Right.Expression.Value
    $isolatedFile = Join-Path $base 'isolated.html'
    $isolatedContext = @{}
    foreach ($key in $ui.LastContext.Keys) { $isolatedContext[$key] = $ui.LastContext[$key] }
    $isolatedContext.OutFile = $isolatedFile
    $isolatedContext.RootPath = $null
    $isolatedContext.Remove('ProgressQueue')
    $isolatedQueue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
    $initialState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    $initialState.ImportPSModule('PSSQLite')
    $runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($initialState)
    $runspace.ApartmentState = 'STA'
    $runspace.Open()
    $shell = [System.Management.Automation.PowerShell]::Create()
    try {
        $shell.Runspace = $runspace
        [void]$shell.AddScript($wrapperText).AddArgument($isolatedContext).AddArgument($ui.LastWork.ToString()).AddArgument($isolatedQueue)
        $wrapped = @($shell.Invoke())[0]
    } finally {
        $shell.Dispose()
        $runspace.Dispose()
    }
    Assert-Tree ($wrapped.Ok) "The worker failed in an isolated runspace: $($wrapped.Error)"
    Assert-Tree ($wrapped.Result.NodeCount -eq 21 -and $wrapped.Result.Path -eq $isolatedFile -and [IO.File]::Exists($isolatedFile) -and $isolatedQueue.Count -gt 0) 'The isolated worker did not export with progress.'

    # Dialog: validation, defaults and the selected-folder option.
    $reader = [System.Xml.XmlReader]::Create((Join-Path $pagesRoot 'TreeExportDialog.xaml'))
    try { $dialog = [System.Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Dispose() }
    $dialogNames = 'RbRootAll', 'RbRootSelected', 'TxtSelectedPath', 'RbAllFolders', 'RbChangesOnly', 'TxtMaxDepth', 'ChkIncludeAces', 'RbHtml', 'RbText', 'ChkOpenWhenDone', 'TxtValidation', 'BtnExport', 'BtnCancel'
    $dialogControls = $ui.GetControls($dialog, $dialogNames)
    Assert-Tree ($dialog.WindowStartupLocation -eq 'CenterOwner' -and $dialogControls.BtnExport.IsDefault -and $dialogControls.BtnCancel.IsCancel) 'The dialog window or buttons are not set up as specified.'
    Assert-Tree ($dialogControls.ChkIncludeAces.IsChecked -and $dialogControls.RbHtml.IsChecked -and $dialogControls.ChkOpenWhenDone.IsChecked -and $dialogControls.RbAllFolders.IsChecked) 'The dialog defaults are wrong.'
    & $view.InitializeTreeExportDialog $dialogControls $null
    Assert-Tree (-not $dialogControls.RbRootSelected.IsEnabled -and $dialogControls.RbRootAll.IsChecked -and -not $dialogControls.RbRootSelected.IsChecked) 'Selected folder was available without a selection.'
    $defaults = & $view.ReadTreeExportOptions $dialogControls $null
    Assert-Same ([ordered]@{ ChangesOnly = $false; Format = 'Html'; IncludeAces = $true; MaxDepth = $null; OpenWhenDone = $true; RootPath = $null }) ([ordered]@{
        ChangesOnly = $defaults.Options.ChangesOnly; Format = $defaults.Options.Format; IncludeAces = $defaults.Options.IncludeAces
        MaxDepth = $defaults.Options.MaxDepth; OpenWhenDone = $defaults.Options.OpenWhenDone; RootPath = $defaults.Options.RootPath }) 'Default options are wrong.'
    Assert-Tree ($null -eq $defaults.Error) 'Valid defaults reported an error.'
    & $view.InitializeTreeExportDialog $dialogControls 'C:\Data\HR'
    Assert-Tree ($dialogControls.RbRootSelected.IsEnabled -and $dialogControls.RbRootSelected.IsChecked -and $dialogControls.TxtSelectedPath.Text -eq 'C:\Data\HR') 'The selected folder was not offered by default.'
    $dialogControls.RbChangesOnly.IsChecked = $true
    $dialogControls.TxtMaxDepth.Text = ' 3 '
    $dialogControls.ChkIncludeAces.IsChecked = $false
    $dialogControls.RbText.IsChecked = $true
    $dialogControls.ChkOpenWhenDone.IsChecked = $false
    $custom = & $view.ReadTreeExportOptions $dialogControls 'C:\Data\HR'
    Assert-Tree ($null -eq $custom.Error -and $custom.Options.RootPath -eq 'C:\Data\HR' -and $custom.Options.ChangesOnly -and $custom.Options.MaxDepth -eq 3 -and
        $custom.Options.MaxDepth -is [int] -and -not $custom.Options.IncludeAces -and $custom.Options.Format -eq 'Text' -and -not $custom.Options.OpenWhenDone) 'Custom options were not read.'
    $dialogControls.TxtMaxDepth.Text = '0'
    Assert-Tree ((& $view.ReadTreeExportOptions $dialogControls 'C:\Data\HR').Options.MaxDepth -eq 0) 'Depth 0 was not accepted.'
    foreach ($bad in '-1', 'abc', '1.5', '+1', '1 2', '2147483648', '٣') {
        $dialogControls.TxtMaxDepth.Text = $bad
        $invalid = & $view.ReadTreeExportOptions $dialogControls 'C:\Data\HR'
        Assert-Tree ($null -eq $invalid.Options -and $invalid.Error -eq 'Depth limit must be blank for unlimited, or a whole number from 0 to 2147483647.') "Depth '$bad' was accepted."
    }
    $dialogControls.TxtMaxDepth.Text = ''
    $dialogControls.RbRootSelected.IsChecked = $true
    $noSelection = & $view.ReadTreeExportOptions $dialogControls ''
    Assert-Tree ($null -eq $noSelection.Options -and $noSelection.Error -like 'Select a folder in Folder view*') 'Selected folder without a selection was accepted.'

    # The real modal dialog: invalid depth keeps it open with a message;
    # a valid entry closes it with the options; closing returns nothing.
    $ownerWindow = [System.Windows.Window]::new()
    $ownerWindow.WindowStyle = 'None'; $ownerWindow.ShowInTaskbar = $false; $ownerWindow.ShowActivated = $false
    $ownerWindow.Width = 40; $ownerWindow.Height = 40; $ownerWindow.Left = -20000; $ownerWindow.Top = -20000
    $ownerWindow.Show()
    $ui.Window = $ownerWindow
    $modal = @{ Failure = $null; Steps = [System.Collections.Generic.List[string]]::new() }
    $driveDialog = {
        try {
            $shown = $ownerWindow.OwnedWindows[0]
            $modal.Steps.Add('opened')
            $shown.FindName('TxtMaxDepth').Text = 'abc'
            $shown.FindName('BtnExport').RaiseEvent([System.Windows.RoutedEventArgs]::new([System.Windows.Controls.Button]::ClickEvent))
            $validation = $shown.FindName('TxtValidation')
            if ($shown.IsVisible -and $validation.Visibility -eq 'Visible' -and $validation.Text -like 'Depth limit must be*') { $modal.Steps.Add('kept open') }
            $shown.FindName('TxtMaxDepth').Text = '2'
            if ($validation.Visibility -eq 'Collapsed') { $modal.Steps.Add('cleared') }
            $shown.FindName('RbChangesOnly').IsChecked = $true
            $shown.FindName('BtnExport').RaiseEvent([System.Windows.RoutedEventArgs]::new([System.Windows.Controls.Button]::ClickEvent))
        } catch {
            $modal.Failure = $_
            foreach ($window in @($ownerWindow.OwnedWindows)) { $window.Close() }
        }
    }.GetNewClosure()
    $safety = [System.Windows.Threading.DispatcherTimer]::new()
    $safety.Interval = [TimeSpan]::FromSeconds(30)
    $safety.Add_Tick({ foreach ($window in @($ownerWindow.OwnedWindows)) { $window.Close() } }.GetNewClosure())
    $safety.Start()
    try {
        [void][System.Windows.Threading.Dispatcher]::CurrentDispatcher.BeginInvoke([System.Windows.Threading.DispatcherPriority]::ApplicationIdle, [Action]$driveDialog)
        $view.Controls.GrdFolders.SelectedItem = @($view.Controls.GrdFolders.ItemsSource | Where-Object { $_.Path -ceq 'C:\Data\HR' })[0]
        $fileRequests = [System.Collections.Generic.List[object]]::new()
        $view.PickTreeExportFile = { param($View, $Options) $fileRequests.Add($Options.Format); Join-Path $base 'picked.html' }.GetNewClosure()
        $prompted = & $view.PromptTreeExport $view
        if ($null -ne $modal.Failure) { throw $modal.Failure }
        Assert-Same @('opened', 'kept open', 'cleared') @($modal.Steps) 'The modal dialog did not validate in place.'
        Assert-Tree ($null -ne $prompted -and $prompted.RootPath -eq 'C:\Data\HR' -and $prompted.MaxDepth -eq 2 -and $prompted.ChangesOnly -and
            $prompted.OutFile -eq (Join-Path $base 'picked.html') -and $fileRequests.Count -eq 1 -and $fileRequests[0] -eq 'Html') 'The prompt did not return the dialog options and file.'
        Assert-Tree ($ownerWindow.OwnedWindows.Count -eq 0) 'The dialog stayed owned after closing.'

        $driveCancel = { foreach ($window in @($ownerWindow.OwnedWindows)) { $window.Close() } }.GetNewClosure()
        [void][System.Windows.Threading.Dispatcher]::CurrentDispatcher.BeginInvoke([System.Windows.Threading.DispatcherPriority]::ApplicationIdle, [Action]$driveCancel)
        $cancelled = & $view.PromptTreeExport $view
        Assert-Tree ($null -eq $cancelled -and $fileRequests.Count -eq 1) 'Closing the dialog did not cancel, or still asked for a file.'
        [void][System.Windows.Threading.Dispatcher]::CurrentDispatcher.BeginInvoke([System.Windows.Threading.DispatcherPriority]::ApplicationIdle, [Action]{
            foreach ($window in @($ownerWindow.OwnedWindows)) {
                $window.FindName('BtnExport').RaiseEvent([System.Windows.RoutedEventArgs]::new([System.Windows.Controls.Button]::ClickEvent))
            }
        }.GetNewClosure())
        $view.PickTreeExportFile = { param($View, $Options) $null }
        Assert-Tree ($null -eq (& $view.PromptTreeExport $view)) 'Cancelling the file picker did not cancel the export.'
    } finally {
        $safety.Stop()
    }
    Write-Host 'PASS: Folder view export button, background export, progress, open-when-done, dialog validation and isolated worker'

    # -------------------------------------------------------------------------
    $edge = @(
        $env:SHAREACL_BROWSER,
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe')
    ) | Where-Object { $_ -and [IO.File]::Exists($_) } | Select-Object -First 1
    if ($env:SHAREACL_SKIP_BROWSER -eq '1' -or -not $edge) {
        Write-Host 'SKIP: Browser checks of the generated HTML (Microsoft Edge not found or SHAREACL_SKIP_BROWSER=1)'
    } else {
        $harness = @'
<script>
(function () {
  var results = { errors: [] };
  // Errors thrown by the page's own event listeners do not reach the catch below.
  window.addEventListener('error', function (event) { results.errors.push('Uncaught: ' + event.message); });
  try {
    var tree = document.getElementById('tree');
    var nameOf = function (li) { var name = li.querySelector('.name'); return name ? name.textContent : null; };
    var visible = function () {
      return Array.prototype.filter.call(tree.querySelectorAll('li[role="treeitem"]'), function (li) {
        return li.offsetParent !== null && li.shareAclNode !== undefined;
      }).map(nameOf);
    };
    var visibleNotes = function () {
      return Array.prototype.filter.call(tree.querySelectorAll('li.more'), function (li) { return li.offsetParent !== null; }).map(nameOf);
    };
    var current = function () { return tree.querySelector('li[tabindex="0"]'); };
    var press = function (key) {
      current().dispatchEvent(new KeyboardEvent('keydown', { key: key, bubbles: true, cancelable: true }));
      return nameOf(current());
    };
    var item = function (path) {
      return Array.prototype.find.call(tree.querySelectorAll('li[role="treeitem"]'), function (li) {
        var name = li.querySelector(':scope > .row > .name'); return name && name.title === path;
      });
    };
    var click = function (element) { element.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true })); };
    var search = function (text) {
      var box = document.getElementById('search');
      box.value = text;
      box.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
      return document.getElementById('tool-status').textContent;
    };
    var aceRows = function () {
      return Array.prototype.map.call(document.querySelectorAll('#d-ace-rows tr'), function (row) {
        return Array.prototype.map.call(row.cells, function (cell) { return cell.firstChild ? cell.firstChild.textContent : ''; });
      });
    };
    var text = function (id) { return document.getElementById(id).textContent; };
    results.ready = document.documentElement.getAttribute('data-shareacl-ready');
    /*SCENARIO*/
  } catch (problem) {
    results.errors.push(String(problem && problem.stack ? problem.stack : problem));
  }
  var output = document.createElement('pre');
  output.id = 'shareacl-test-results';
  output.textContent = JSON.stringify(results);
  document.body.appendChild(output);
}());
</script>
'@
        $invokeBrowser = {
            param([string]$Html, [string]$Scenario, [string]$Name, [string]$WindowSize)
            $pageFile = Join-Path $base "$Name.html"
            [IO.File]::WriteAllText($pageFile, $Html.Replace('</body>', $harness.Replace('/*SCENARIO*/', $Scenario) + '</body>'), [Text.UTF8Encoding]::new($false))
            $browserProfile = [IO.Directory]::CreateTempSubdirectory('shareacl-foldertree-edge-').FullName
            try {
                $dom = (Invoke-BoundedProcess (New-TestBrowserStart $edge $browserProfile $pageFile $WindowSize) 120000 "Edge ($Name)").Output
            } finally {
                # Edge helper processes can hold the profile briefly after exit.
                for ($attempt = 0; $attempt -lt 20 -and [IO.Directory]::Exists($browserProfile); $attempt++) {
                    try { [IO.Directory]::Delete($browserProfile, $true) } catch { Start-Sleep -Milliseconds 300 }
                }
                if ([IO.Directory]::Exists($browserProfile)) { Write-Warning "Could not remove the Edge test profile: $browserProfile" }
            }
            $match = [regex]::Match($dom, '(?s)<pre id="shareacl-test-results">(.*?)</pre>')
            Assert-Tree $match.Success "Edge produced no results for $Name. Output: $($dom.Substring(0, [Math]::Min(400, $dom.Length)))"
            $results = [System.Net.WebUtility]::HtmlDecode($match.Groups[1].Value) | ConvertFrom-Json
            Assert-Tree ($results.errors.Count -eq 0) "The $Name page script failed: $($results.errors -join ' | ')"
            Assert-Tree ($results.ready -eq 'true') "The $Name page did not finish initialising."
            $results
        }

        $mainScenario = @'
results.initial = visible();
results.initialPath = text('d-path');
results.initialAces = aceRows();
results.searchBeta = search('BETA');
results.matches = Array.prototype.map.call(tree.querySelectorAll('.row.match .name'), function (n) { return n.textContent; });
results.selectedAfterSearch = text('d-path');
results.afterSearch = visible();
results.searchFinance = search('finance');
results.searchNone = search('zzz-not-there');
document.getElementById('btn-collapse').click();
results.afterCollapse = visible();
document.getElementById('btn-reveal').click();
results.revealStatus = text('tool-status');
results.afterReveal = visible();
results.selectedAfterReveal = text('d-path');
click(item('\\\\fs01\\Finance\\Projects').querySelector('.row'));
results.projectsName = text('d-name');
results.projectsNote = text('d-ace-note');
results.projectsAces = aceRows();
results.keys = ['ArrowRight', 'ArrowDown', 'ArrowDown', 'ArrowLeft', 'ArrowLeft', 'ArrowDown', 'Home', 'End', 'Enter', 'ArrowDown'].map(press);
click(item('\\\\fs01\\Finance\\Reports').querySelector('.row'));
results.reportsError = text('d-error');
results.reportsHiddenNote = document.getElementById('d-hidden').hidden;
click(item('\\\\fs01\\Finance\\Projects\\Alpha').querySelector('.row'));
results.alphaNote = text('d-ace-note');
results.alphaTable = document.getElementById('d-aces').hidden;
results.expandDisabled = document.getElementById('btn-expand').disabled;
document.getElementById('btn-expand').click();
results.afterExpandAll = visible().length;
results.images = document.getElementsByTagName('img').length;
results.chips = Array.prototype.map.call(document.querySelectorAll('#stats .chip'), function (c) { return c.textContent; });
results.scanLine = text('scan-line');
'@
        $result = & $invokeBrowser (ConvertTo-ShareAclFolderTreeHtml -Tree $acesTree) $mainScenario 'browser-main'
        Assert-Same @('C:\Data', '\\fs01\Finance') @($result.initial) 'The page did not start with the roots.'
        Assert-Same @(@('Allow', 'BUILTIN\Administrators', 'FullControl', 'This folder, subfolders and files', 'Inherited'), @('', 'from C:\')) @($result.initialAces) 'An inherited ACE did not show its source on a line of its own.'
        Assert-Tree ($result.initialPath -ceq 'C:\Data' -and $result.searchBeta -ceq '1 match' -and $result.selectedAfterSearch -ceq '\\FS01\finance\projects\Beta') 'Search did not find and select the match.'
        Assert-Same @('Beta') @($result.matches) 'Search did not highlight the match.'
        Assert-Same @('C:\Data', '\\fs01\Finance', 'Cycle', 'Projects', 'Alpha', 'Beta', 'Reports', 'Team', 'Team_100%Archive', 'Ünïcode_100%') @($result.afterSearch) 'Search did not reveal the match.'
        Assert-Tree ($result.searchFinance -ceq '14 matches' -and $result.searchNone -ceq 'No matches') "Search counts are wrong: $($result.searchFinance) / $($result.searchNone)"
        Assert-Same @('C:\Data', '\\fs01\Finance') @($result.afterCollapse) 'Collapse all left folders open.'
        Assert-Tree ($result.revealStatus -ceq 'Revealed 6 folders with permission changes' -and $result.selectedAfterReveal -ceq 'C:\Data\HR\Payroll') "Reveal changes reported '$($result.revealStatus)'."
        Assert-Same @('C:\Data', 'HR', 'Payroll', 'Loop', 'Public', '\\fs01\Finance', 'Cycle', 'Projects', 'Alpha', 'Deep', 'Beta', 'Reports', 'Team', 'Team_100%Archive', 'Ünïcode_100%') @($result.afterReveal) 'Reveal changes opened the wrong folders.'
        Assert-Tree ($result.projectsName -ceq 'Projects' -and $result.projectsNote -ceq 'All recorded ACEs, including inherited entries.') 'The details pane did not show the selected folder.'
        Assert-Same @(@('Deny', $hostile, 'Write', 'This folder only', 'Explicit'), @('Allow', 'CONTOSO\Finance-RO', 'ReadAndExecute, Synchronize', 'This folder, subfolders and files', 'Explicit')) @($result.projectsAces) 'The ACE table is wrong or the hostile name was not shown as text.'
        Assert-Same @('Alpha', 'Deep', 'Beta', 'Projects', 'Projects', 'Reports', 'C:\Data', 'Ünïcode_100%', 'Ünïcode_100%', 'Link') @($result.keys) 'Keyboard navigation is wrong.'
        Assert-Tree ($result.reportsError -ceq 'Scan error: acl: Access is denied.' -and $result.reportsHiddenNote) 'The scan error was not shown.'
        Assert-Tree ($result.alphaNote -ceq 'No explicit ACEs. Permissions are inherited from the parent folder.' -and $result.alphaTable) 'An inheriting folder was shown with ACEs.'
        Assert-Tree (-not $result.expandDisabled -and $result.afterExpandAll -eq 21 -and $result.images -eq 0) 'Expand all failed or an image element was injected.'
        Assert-Same @('21folders shown', '2inheritance disabled', '5with explicit ACEs', '1with scan errors', '1reparse points', '0not shown', '1duplicate paths ignored', '11ACEs listed') @($result.chips) 'The summary chips are wrong.'
        Assert-Tree ($result.scanLine -ceq 'Scan #2 · completed · started 2026-11-20 08:15:00 UTC · completed 2026-11-20 08:40:00 UTC · 1 error logged · host AUDIT01 · operator CONTOSO\auditor') "The scan line is wrong: $($result.scanLine)"

        $changesScenario = @'
results.initial = visible();
document.getElementById('btn-reveal').click();
results.afterReveal = visible();
results.notes = visibleNotes();
click(item('C:\\Data\\HR').querySelector('.row'));
results.hrContext = document.getElementById('d-context').hidden ? null : text('d-context');
results.hrBadges = text('d-badges');
click(item('C:\\Data').querySelector('.row'));
results.dataHidden = text('d-hidden');
results.aceNote = text('d-ace-note');
results.warningHidden = document.getElementById('warning').hidden;
'@
        $result = & $invokeBrowser (ConvertTo-ShareAclFolderTreeHtml -Tree $changes) $changesScenario 'browser-changes'
        Assert-Same @('C:\Data', 'HR', 'Payroll', '\\fs01\Finance', 'Projects', 'Alpha', 'Deep', 'Reports', 'Team_100%Archive') @($result.afterReveal) 'The filtered page revealed the wrong folders.'
        Assert-Same @('… 2 more subfolders not shown', '… 1 more subfolder not shown', '… 3 more subfolders not shown') @($result.notes) 'Hidden-subfolder notes are wrong.'
        Assert-Tree ($result.hrContext -ceq 'This folder has no permission change. It is shown to connect folders that do.' -and $result.hrBadges -ceq 'context') 'A context folder was not explained.'
        Assert-Tree ($result.dataHidden -ceq '2 subfolders of this folder are not shown because of the depth limit or the permission-changes filter.' -and $result.aceNote -ceq 'ACE details were not included in this export.' -and $result.warningHidden) 'Filtered folder details are wrong.'

        $depthScenario = @'
results.warning = document.getElementById('warning').hidden ? null : text('warning');
'@
        $result = & $invokeBrowser (ConvertTo-ShareAclFolderTreeHtml -Tree $depthOne) $depthScenario 'browser-depth'
        Assert-Tree ($result.warning -ceq '2 folders with permission changes are below the depth limit and not shown.') 'The page did not warn about hidden permission changes.'

        $scaleScenario = @'
results.initialCount = visible().length;
var flat = item('E:\\Scale\\Flat');
click(flat.querySelector('.row'));
press('Enter');
var flatItems = function () { return flat.querySelectorAll(':scope > ul > li[role="treeitem"]'); };
results.firstPage = flatItems().length;
results.pager = flat.querySelector(':scope > ul > li.pager').textContent;
click(flat.querySelector(':scope > ul > li.pager'));
results.secondPage = flatItems().length;
results.focusAfterPage = nameOf(current());
var started = performance.now();
results.search = search('flat\\f3038');
results.searchMs = Math.round(performance.now() - started);
results.searchSelected = text('d-path');
results.allRendered = flatItems().length;
results.expandDisabled = document.getElementById('btn-expand').disabled;
started = performance.now();
document.getElementById('btn-reveal').click();
results.revealMs = Math.round(performance.now() - started);
results.reveal = text('tool-status');
'@
        $result = & $invokeBrowser ([IO.File]::ReadAllText($scaleHtml)) $scaleScenario 'browser-scale'
        Assert-Tree ($result.initialCount -eq 82 -and $result.firstPage -eq 1001 -and $result.pager -ceq 'Show 1,000 more (2,038 not yet listed)') "The large page did not render lazily in pages: $($result | ConvertTo-Json -Compress)"
        Assert-Tree ($result.secondPage -eq 2001 -and $result.focusAfterPage -ceq 'F1001') 'Loading the next page failed.'
        Assert-Tree ($result.search -ceq '1 match' -and $result.searchSelected -ceq 'E:\Scale\Flat\F3038' -and $result.allRendered -eq 3038) 'Search did not reveal a folder beyond the rendered pages.'
        Assert-Tree ($result.expandDisabled -and $result.reveal -ceq ('Revealed the first 2,000 of {0} folders with permission changes' -f $flagged.ToString('N0', [cultureinfo]::InvariantCulture))) "Large-page limits are wrong: $($result.reveal)"
        $timings['Browser search, 20,000 folders (ms)'] = $result.searchMs
        $timings['Browser reveal changes, 20,000 folders (ms)'] = $result.revealMs
        Write-Host ('PASS: Generated pages run in headless Edge: search, reveal, keyboard, details, lazy paging (search {0} ms, reveal {1} ms)' -f $result.searchMs, $result.revealMs)

        # Legacy scan: the details pane never says "No explicit ACEs" for a
        # folder whose explicit ACEs were counted but not recorded.
        $legacyScenario = @'
results.warning = document.getElementById('warning-missing').hidden ? null : text('warning-missing');
results.scanLine = text('scan-line');
document.getElementById('btn-expand').click();
results.folders = ['L:\\Legacy', 'L:\\Legacy\\Clean', 'L:\\Legacy\\Locked', 'L:\\Legacy\\Locked\\Empty', 'L:\\Legacy\\Partial', 'L:\\Legacy\\Vendors'].map(function (path) {
  click(item(path).querySelector('.row'));
  var shown = function (id) { return document.getElementById(id).hidden ? null : text(id); };
  return [text('d-explicit'), shown('d-ace-note'), shown('d-ace-missing'), document.getElementById('d-aces').hidden ? 0 : aceRows().length];
});
'@
        $result = & $invokeBrowser (ConvertTo-ShareAclFolderTreeHtml -Tree $legacy) $legacyScenario 'browser-legacy'
        $missingOne = '1 explicit ACE was counted by the scan but not recorded (collected before ShareACL 1.0; run a new scan).'
        Assert-Same @(
            @('1', 'All recorded ACEs, including inherited entries.', $missingOne, 2),
            @('0', 'No explicit ACEs. Permissions are inherited from the parent folder.', $null, 0),
            @('2', 'All recorded ACEs, including inherited entries.', $missingOne, 1),
            @('1', 'No ACEs were recorded for this folder.', $missingOne, 0),
            @('2', 'Explicit ACEs only. Inherited entries are listed on the folders they come from.', $missingOne, 1),
            @('2', $null, '2 explicit ACEs were counted by the scan but not recorded (collected before ShareACL 1.0; run a new scan).', 0)
        ) @($result.folders) 'The details pane misreports explicit ACEs that were counted but not recorded.'
        Assert-Tree ($result.warning -ceq '6 explicit ACEs on 5 folders were counted by the scan but not recorded (collected before ShareACL 1.0; run a new scan).') "The page did not warn about unrecorded ACEs: $($result.warning)"
        Assert-Tree ($result.scanLine -ceq 'Scan #3 · completed · started 2026-10-01 08:00:00 UTC · completed 2026-10-01 08:05:00 UTC · 6 errors logged · host AUDIT01 · operator CONTOSO\auditor') "The legacy scan line is wrong: $($result.scanLine)"
        Write-Host 'PASS: The page reports explicit ACEs a pre-1.0 scan counted but did not record, and the scan error count'

        # Layout: long UNC inherited-from paths, an unresolved domain SID as a
        # trustee, long rights lists and a chain of 40 folders, measured at
        # several window widths.
        $layoutDb = Join-Path $base 'layout.db'
        $layoutRoot = '\\fileserver01.corp.contoso.example\DepartmentShares$\Finance'
        Initialize-ShareAclDatabaseFile $layoutDb
        Add-TestScan $layoutDb 1 'completed' @($layoutRoot) '2026-11-20T08:00:00.0000000Z' '2026-11-20T09:00:00.0000000Z'
        $layoutRows = [System.Collections.Generic.List[object]]::new()
        $layoutRows.Add(@(1, $layoutRoot, $null, 1, 3, $null, 0, $null))
        $chainPath = $layoutRoot
        for ($level = 1; $level -le 40; $level++) {
            $chainPath += '\Department Level {0:D2} Folder' -f $level
            $layoutRows.Add(@(($level + 1), $chainPath, $level, 1, [int]($level -eq 40), $null, 0, $null))
        }
        Add-TestFolders $layoutDb 1 $layoutRows.ToArray()
        Add-TestPrincipal $layoutDb 'S-1-5-32-544' 'BUILTIN\Administrators' 'WellKnown'
        Add-TestPrincipal $layoutDb 'S-1-5-11' 'NT AUTHORITY\Authenticated Users' 'WellKnown'
        Add-TestPrincipal $layoutDb 'S-1-5-21-1-2-3-1001' 'CONTOSO\Accounts_Payable_Vendors_Approvers_Group' 'Group'
        $longFrom = $layoutRoot + '\Accounts_Payable_Vendors_2025_Q4_Archive_Restricted\Sub_Folder_With_A_Very_Long_Name_For_Testing_Wrapping\Another_Level_Of_Nesting_2025'
        Add-TestAces $layoutDb @(
            @(1, 'S-1-5-11', 'Deny', 'ReadData, ReadExtendedAttributes, ReadAttributes, ReadPermissions', $all, 'NoPropagateInherit, InheritOnly', 0, $null),
            @(1, 'S-1-5-21-3623811015-3361044348-30300820-1013', 'Allow', 'ReadAndExecute, Synchronize', $all, 'NoPropagateInherit', 0, $null),
            @(1, 'S-1-5-21-1-2-3-1001', 'Allow', 'FullControl', 'ContainerInherit', 'None', 0, $null),
            @(1, 'S-1-5-32-544', 'Allow', 'FullControl', $all, 'None', 1, $longFrom),
            @(41, 'S-1-5-21-1-2-3-1001', 'Allow', 'Modify, Synchronize', $all, 'None', 0, $null)
        )
        $layoutHtml = ConvertTo-ShareAclFolderTreeHtml -Tree (Get-ShareAclFolderTree -Database $layoutDb -IncludeAces)
        $layoutScenario = @'
var lineBreaks = function (node) {
  var before = [], lastTop = null;
  for (var i = 0; i < node.textContent.length; i++) {
    var range = document.createRange(); range.setStart(node, i); range.setEnd(node, i + 1);
    var rect = range.getClientRects()[0]; if (!rect) { continue; }
    if (lastTop !== null && rect.top > lastTop + 2) { before.push(node.textContent[i - 1]); }
    lastTop = rect.top;
  }
  return before;
};
var pane = document.querySelector('.details-pane'), table = document.getElementById('d-aces'), paneBox = pane.getBoundingClientRect();
var contentRight = paneBox.left + pane.clientLeft + pane.clientWidth - parseFloat(getComputedStyle(pane).paddingRight);
results.paneOverflow = pane.scrollWidth - pane.clientWidth;
results.cellsPastPane = Array.prototype.filter.call(table.querySelectorAll('th, td'), function (cell) { return cell.getBoundingClientRect().right > contentRight + 1; }).length;
var applies = Array.prototype.slice.call(table.querySelectorAll('td.applies'));
results.appliesWidth = Math.round(table.tHead.rows[0].cells[3].getBoundingClientRect().width);
results.appliesMidWord = applies.filter(function (cell) { return lineBreaks(cell.firstChild).some(function (c) { return c !== ' ' && c !== ','; }); }).length;
results.appliesLines = Math.max.apply(null, applies.map(function (cell) { return lineBreaks(cell.firstChild).length + 1; }));
var administrators = Array.prototype.find.call(table.querySelectorAll('td'), function (cell) { return cell.firstChild && cell.firstChild.textContent === 'BUILTIN\\Administrators'; });
results.administratorsLines = lineBreaks(administrators.firstChild).length + 1;
results.fromText = Array.prototype.map.call(table.querySelectorAll('tr.from td'), function (cell) { return cell.textContent; }).join('|');
results.search = search('level 40 folder');
var treePane = document.querySelector('.tree-pane'), treeBox = treePane.getBoundingClientRect();
var names = Array.prototype.filter.call(tree.querySelectorAll('.name'), function (name) { return name.offsetParent !== null; });
results.names = names.length;
results.truncatedNames = names.filter(function (name) { return name.scrollWidth > name.offsetWidth || name.offsetWidth < 100; }).length;
var match = tree.querySelector('.row.match .name'), matchBox = match.getBoundingClientRect();
var left = treeBox.left + treePane.clientLeft, top = treeBox.top + treePane.clientTop;
results.matchVisible = matchBox.left >= left - 1 && matchBox.right <= left + treePane.clientWidth + 1 && matchBox.top >= top - 1 && matchBox.bottom <= top + treePane.clientHeight + 1;
results.matchWidth = Math.round(matchBox.width);
'@
        foreach ($size in '1100,900', '1400,900', '1920,1000', '800,900') {
            $result = & $invokeBrowser $layoutHtml $layoutScenario "browser-layout-$($size.Split(',')[0])" $size
            $layoutText = $result | ConvertTo-Json -Compress
            Assert-Tree ($result.paneOverflow -eq 0 -and $result.cellsPastPane -eq 0) "The ACE table overflows the details pane at $size`: $layoutText"
            Assert-Tree ($result.appliesWidth -ge 116 -and $result.appliesMidWord -eq 0 -and $result.appliesLines -le 4) "Applies to is not readable at $size`: $layoutText"
            Assert-Tree ([int]$size.Split(',')[0] -lt 1400 -or $result.administratorsLines -eq 1) "A trustee name was broken at $size`: $layoutText"
            Assert-Tree ($result.fromText -ceq "|from $longFrom") "The inherited-from path was not shown in full at $size`: $layoutText"
            Assert-Tree ($result.search -ceq '1 match' -and $result.names -eq 41 -and $result.truncatedNames -eq 0) "Deep folder names were squeezed at $size`: $layoutText"
            Assert-Tree ($result.matchVisible -and $result.matchWidth -ge 150) "The deep search match is not visible at $size`: $layoutText"
        }
        Write-Host 'PASS: The ACE table fits the details pane at 800-1920 px with readable Applies to and full paths; deep folder names and matches stay visible'

        # Expand all removes a "Show more" pager that holds the roving tabindex;
        # the tree must keep exactly one Tab stop, and Collapse all must not fail.
        $wideDb = Join-Path $base 'wide.db'
        Initialize-ShareAclDatabaseFile $wideDb
        Add-TestScan $wideDb 1 'completed' @('W:\Wide') '2026-11-20T08:00:00.0000000Z' '2026-11-20T09:00:00.0000000Z'
        Invoke-TestSql $wideDb @'
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, visited_utc)
VALUES (1, 1, 'W:\Wide', NULL, 0, 1, 0, 'x'), (2, 1, 'W:\Wide\Big', 1, 1, 1, 0, 'x');
WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 1499)
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, visited_utc)
SELECT 3 + i, 1, printf('W:\Wide\Big\C%04d', i), 2, 2, 1, 0, 'x' FROM n;
'@
        $wideScenario = @'
var big = item('W:\\Wide\\Big');
click(big.querySelector('.twisty'));
press('End');
results.focusedBefore = current().className + ': ' + current().textContent;
var expandButton = document.getElementById('btn-expand');
expandButton.focus();
expandButton.click();
var tabStops = function () { return Array.prototype.map.call(tree.querySelectorAll('[tabindex="0"]'), nameOf); };
results.afterExpand = tabStops();
results.pagers = tree.querySelectorAll('li.pager').length;
results.buttonKeptFocus = document.activeElement === expandButton;
document.getElementById('btn-collapse').click();
results.afterCollapse = tabStops();
results.collapseStatus = text('tool-status');
'@
        $result = & $invokeBrowser (ConvertTo-ShareAclFolderTreeHtml -Tree (Get-ShareAclFolderTree -Database $wideDb)) $wideScenario 'browser-wide'
        Assert-Tree ($result.focusedBefore -ceq 'pager: Show 500 more (500 not yet listed)') "The scenario did not focus the pager: $($result.focusedBefore)"
        Assert-Same @('C1000') @($result.afterExpand) 'Expand all left the tree without exactly one Tab stop where the pager was.'
        Assert-Tree ($result.pagers -eq 0 -and $result.buttonKeptFocus) 'Expand all left a pager or moved keyboard focus away from the button.'
        Assert-Tree ($result.collapseStatus -ceq 'Collapsed all folders') "Collapse all failed after Expand all: $($result.collapseStatus)"
        Assert-Same @('W:\Wide') @($result.afterCollapse) 'Collapse all did not hand the Tab stop to the visible root.'
        Write-Host 'PASS: Expand all keeps one Tab stop when it removes a focused pager, and Collapse all then works'

        # Render budget: Search and Reveal changes add at most 20,000 tree items
        # each and say so when that limits them. 22 folders hold 1,000
        # subfolders each (a match in each costs a page), and Huge holds 20,100
        # (its last subfolder alone is over budget).
        $budgetDb = Join-Path $base 'budget.db'
        Initialize-ShareAclDatabaseFile $budgetDb
        Add-TestScan $budgetDb 1 'completed' @('B:\Budget') '2026-11-20T08:00:00.0000000Z' '2026-11-20T09:00:00.0000000Z'
        Invoke-TestSql $budgetDb @'
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, visited_utc)
VALUES (1, 1, 'B:\Budget', NULL, 0, 1, 0, 'x'), (2, 1, 'B:\Budget\Huge', 1, 1, 1, 0, 'x');
WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 20099)
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, visited_utc)
SELECT 10 + i, 1, printf('B:\Budget\Huge\H%05d', i), 2, 2, 1, i = 20099, 'x' FROM n;
WITH RECURSIVE p(k) AS (SELECT 0 UNION ALL SELECT k + 1 FROM p WHERE k < 21)
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, visited_utc)
SELECT 30000 + k, 1, printf('B:\Budget\P%02d', k), 1, 1, 1, 0, 'x' FROM p;
WITH RECURSIVE p(k) AS (SELECT 0 UNION ALL SELECT k + 1 FROM p WHERE k < 21),
               c(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM c WHERE i < 999)
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, visited_utc)
SELECT 40000 + k * 1000 + i, 1, printf('B:\Budget\P%02d\C%03d', k, i), 30000 + k, 2, 1, i = 999, 'x' FROM p, c;
'@
        $budgetHtml = ConvertTo-ShareAclFolderTreeHtml -Tree (Get-ShareAclFolderTree -Database $budgetDb)
        $budgetCommon = @'
var items = function () { return tree.querySelectorAll('li[role="treeitem"]').length; };
var listed = function (paths) { return paths.map(function (path) { return !!item(path); }); };
results.initial = items();
'@
        $budgetSearch = $budgetCommon + @'
results.search = search('\\c999');
results.afterSearch = items();
results.selected = text('d-path');
results.listed = listed(['B:\\Budget\\P00\\C999', 'B:\\Budget\\P19\\C999', 'B:\\Budget\\P20\\C999', 'B:\\Budget\\P21\\C999']);
results.highlighted = tree.querySelectorAll('.row.match').length;
results.searchHuge = search('huge\\h20099');
results.afterHuge = items();
results.hugeSelected = text('d-path');
results.hugeListed = listed(['B:\\Budget\\Huge\\H20099']);
'@
        $result = & $invokeBrowser $budgetHtml $budgetSearch 'browser-budget-search'
        Assert-Tree ($result.initial -eq 24 -and $result.afterSearch -eq 20024) "Search listed more than the render budget allows: $($result | ConvertTo-Json -Compress)"
        Assert-Tree ($result.search -ceq '22 matches (showing 20; listing more would add over 20,000 folders to the tree, so refine the search)') "Search did not report the budget: $($result.search)"
        Assert-Tree ($result.selected -ceq 'B:\Budget\P00\C999' -and $result.highlighted -eq 20) 'Search did not select and highlight the listed matches.'
        Assert-Same @($true, $true, $false, $false) @($result.listed) 'Search listed the wrong matches within the budget.'
        Assert-Tree ($result.searchHuge -ceq '1 match, not listed: listing it would add over 20,000 folders to the tree. The first match is shown in the details pane.') "An over-budget match was not reported: $($result.searchHuge)"
        Assert-Tree ($result.afterHuge -eq 20024 -and $result.hugeSelected -ceq 'B:\Budget\Huge\H20099' -and -not $result.hugeListed[0]) 'An over-budget match was listed or its details were not shown.'
        $budgetReveal = $budgetCommon + @'
document.getElementById('btn-reveal').click();
results.reveal = text('tool-status');
results.afterReveal = items();
results.selected = text('d-path');
results.listed = listed(['B:\\Budget\\P00\\C999', 'B:\\Budget\\P19\\C999', 'B:\\Budget\\P20\\C999', 'B:\\Budget\\Huge\\H20099']);
'@
        $result = & $invokeBrowser $budgetHtml $budgetReveal 'browser-budget-reveal'
        Assert-Tree ($result.initial -eq 24 -and $result.afterReveal -eq 20024) "Reveal changes listed more than the render budget allows: $($result | ConvertTo-Json -Compress)"
        Assert-Tree ($result.reveal -ceq 'Revealed 20 of 23 folders with permission changes: revealing more would add over 20,000 folders to the tree') "Reveal changes did not report the budget: $($result.reveal)"
        Assert-Tree ($result.selected -ceq 'B:\Budget\P00\C999') 'Reveal changes did not select the first revealed folder.'
        Assert-Same @($true, $true, $false, $false) @($result.listed) 'Reveal changes revealed the wrong folders within the budget.'
        Write-Host 'PASS: Search and Reveal changes stay within the 20,000-item render budget and report what they did not list'

        # Group membership modal (click group, nested drill-down, breadcrumbs,
        # back button, filter, cycles, empty state, legacy indirect, owner link)
        # and manual Light/Dark theme switching.
        $groupModalScenario = @'
var modal = document.getElementById('group-modal');
var crumbs = function () {
  return Array.prototype.map.call(document.querySelectorAll('#gm-breadcrumbs li'), function (li) { return li.textContent; });
};
var memberNames = function () {
  return Array.prototype.map.call(document.querySelectorAll('#gm-list .gm-name'), function (el) { return el.textContent; });
};
var indirectNames = function () {
  return Array.prototype.map.call(document.querySelectorAll('#gm-indirect-list .gm-name'), function (el) { return el.textContent; });
};
var findTrusteeBtn = function (label) {
  return Array.prototype.find.call(document.querySelectorAll('#d-ace-rows button.group-link'), function (b) { return b.textContent === label; });
};

// Light / dark manual switcher.
document.getElementById('btn-theme-dark').click();
results.themeDarkAttr = document.documentElement.getAttribute('data-theme');
results.themeDarkBg = getComputedStyle(document.body).backgroundColor;
results.themeDarkPressed = [document.getElementById('btn-theme-light').getAttribute('aria-pressed'), document.getElementById('btn-theme-dark').getAttribute('aria-pressed')];
document.getElementById('btn-theme-light').click();
results.themeLightAttr = document.documentElement.getAttribute('data-theme');
results.themeLightBg = getComputedStyle(document.body).backgroundColor;
results.themeLightPressed = [document.getElementById('btn-theme-light').getAttribute('aria-pressed'), document.getElementById('btn-theme-dark').getAttribute('aria-pressed')];

// Only inspectable groups are clickable; plain users and WellKnown without members are not.
results.clickableTrustees = Array.prototype.map.call(document.querySelectorAll('#d-ace-rows button.group-link'), function (b) { return b.textContent; });
results.ownerClickable = !!document.querySelector('#d-owner button.group-link');
results.ownerText = document.getElementById('d-owner').textContent;

// Open Finance-RW, verify summary, filter, and drill down 3 levels.
var finBtn = findTrusteeBtn('CONTOSO\\Finance-RW');
finBtn.focus();
finBtn.click();
results.modalOpen = !modal.hidden && document.body.classList.contains('modal-open');
results.rootTitle = text('gm-title');
results.rootBackDisabled = document.getElementById('gm-back').disabled;
results.rootCrumbs = crumbs();
results.rootMembers = memberNames();
results.rootChips = Array.prototype.map.call(document.querySelectorAll('#gm-stats .chip'), function (c) { return c.textContent; });

// Filter inside modal.
var filterBox = document.getElementById('gm-filter');
filterBox.value = 'achen';
filterBox.dispatchEvent(new Event('input', { bubbles: true }));
results.filteredMembers = memberNames();
filterBox.value = '';
filterBox.dispatchEvent(new Event('input', { bubbles: true }));

// Drill into AP-Team, then AP-Contractors.
document.querySelector('#gm-list button.gm-row-group').click();
results.lvl2Title = text('gm-title');
results.lvl2BackDisabled = document.getElementById('gm-back').disabled;
results.lvl2Crumbs = crumbs();
results.lvl2Members = memberNames();

document.querySelector('#gm-list button.gm-row-group').click();
results.lvl3Title = text('gm-title');
results.lvl3Crumbs = crumbs();
results.lvl3Members = memberNames();

// Back button steps back one level; breadcrumb click jumps straight to root.
document.getElementById('gm-back').click();
results.afterBackTitle = text('gm-title');
results.afterBackCrumbs = crumbs();

document.querySelector('#gm-list button.gm-row-group').click();
document.querySelector('#gm-breadcrumbs button[data-crumb-idx="0"]').click();
results.afterCrumbTitle = text('gm-title');
results.afterCrumbBackDisabled = document.getElementById('gm-back').disabled;

// Escape closes modal and restores focus to opener.
document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
results.closedAfterEsc = modal.hidden && !document.body.classList.contains('modal-open');
results.focusReturned = document.activeElement === finBtn;

// Circular nesting: Cycle-A -> Cycle-B -> Cycle-A (shows Cycle badge and jumps back instead of looping).
findTrusteeBtn('CONTOSO\\Cycle-A').click();
document.querySelector('#gm-list button.gm-row-group').click();
results.cycleCrumbs = crumbs();
results.cycleBadges = Array.prototype.map.call(document.querySelectorAll('#gm-list .badge'), function (b) { return b.textContent; });
document.querySelector('#gm-list button.gm-row-group').click();
results.cycleAfterJump = crumbs();
document.getElementById('gm-close').click();

// Empty group shows clear empty state.
findTrusteeBtn('CONTOSO\\Empty-Group').click();
results.emptyTitle = text('gm-empty-title');
results.emptyFilterHidden = document.getElementById('gm-filter-wrap').hidden;
document.getElementById('gm-close-footer').click();

// Legacy unattributed indirect members show below direct members.
findTrusteeBtn('CONTOSO\\Legacy-Parent').click();
results.legacyDirect = memberNames();
results.legacyIndirect = indirectNames();
document.getElementById('gm-close').click();

// Folder owner group link opens modal too.
document.querySelector('#d-owner button.group-link').click();
results.ownerModalTitle = text('gm-title');
results.ownerModalMembers = memberNames();
document.getElementById('group-modal').dispatchEvent(new MouseEvent('click', { bubbles: true }));
results.closedAfterBackdrop = modal.hidden;
results.images = document.getElementsByTagName('img').length;
'@
        $result = & $invokeBrowser $groupHtml $groupModalScenario 'browser-group-modal' '1400,900'
        Assert-Tree ($result.themeDarkAttr -ceq 'dark' -and $result.themeDarkBg -ceq 'rgb(22, 24, 31)') "Dark theme toggle did not apply dark background: $($result.themeDarkBg)"
        Assert-Same @('false', 'true') @($result.themeDarkPressed) 'Dark theme toggle aria-pressed state is wrong.'
        Assert-Tree ($result.themeLightAttr -ceq 'light' -and $result.themeLightBg -ceq 'rgb(245, 246, 248)') "Light theme toggle did not apply light background: $($result.themeLightBg)"
        Assert-Same @('true', 'false') @($result.themeLightPressed) 'Light theme toggle aria-pressed state is wrong.'
        Assert-Same @('BUILTIN\Administrators', 'CONTOSO\Cycle-A', 'CONTOSO\Empty-Group', 'CONTOSO\Finance-RW', 'CONTOSO\Legacy-Parent') @($result.clickableTrustees) 'Clickable group trustees are wrong.'
        Assert-Tree ($result.ownerClickable -and $result.ownerText -ceq 'CONTOSO\Share-Owners') 'Group folder owner was not clickable.'
        Assert-Tree ($result.modalOpen -and $result.rootTitle -ceq 'CONTOSO\Finance-RW' -and $result.rootBackDisabled) 'Group modal did not open cleanly at root.'
        Assert-Same @('CONTOSO\Finance-RW') @($result.rootCrumbs) 'Root modal breadcrumbs are wrong.'
        Assert-Same @('CONTOSO\AP-Team', $hostile, 'Alice Chen') @($result.rootMembers) 'Root modal direct members are wrong.'
        Assert-Same @('3direct members', '1nested group', '7total unique') @($result.rootChips) "Modal summary chips are wrong: $($result.rootChips -join ', ')"
        Assert-Same @('Alice Chen') @($result.filteredMembers) 'Modal member filter did not match by SAM account.'
        Assert-Tree ($result.lvl2Title -ceq 'CONTOSO\AP-Team' -and -not $result.lvl2BackDisabled) 'Drilling into AP-Team failed or left Back disabled.'
        Assert-Same @('CONTOSO\Finance-RW', 'CONTOSO\AP-Team') @($result.lvl2Crumbs) 'Level 2 breadcrumbs are wrong.'
        Assert-Same @('CONTOSO\AP-Contractors', 'Bob Rivera', 'S-1-5-21-1-2-3-6006') @($result.lvl2Members) 'Level 2 members are wrong.'
        Assert-Tree ($result.lvl3Title -ceq 'CONTOSO\AP-Contractors') 'Drilling into level 3 nested group failed.'
        Assert-Same @('CONTOSO\Finance-RW', 'CONTOSO\AP-Team', 'CONTOSO\AP-Contractors') @($result.lvl3Crumbs) 'Level 3 breadcrumbs are wrong.'
        Assert-Same @('FS-BACKUP01$') @($result.lvl3Members) 'Level 3 members are wrong.'
        Assert-Tree ($result.afterBackTitle -ceq 'CONTOSO\AP-Team') 'Back button did not return to previous nested group.'
        Assert-Same @('CONTOSO\Finance-RW', 'CONTOSO\AP-Team') @($result.afterBackCrumbs) 'Breadcrumbs after Back are wrong.'
        Assert-Tree ($result.afterCrumbTitle -ceq 'CONTOSO\Finance-RW' -and $result.afterCrumbBackDisabled) 'Breadcrumb click did not jump straight back to root.'
        Assert-Tree ($result.closedAfterEsc -and $result.focusReturned) 'Escape did not close modal or restore focus.'
        Assert-Same @('CONTOSO\Cycle-A', 'CONTOSO\Cycle-B') @($result.cycleCrumbs) 'Cycle drill-down breadcrumbs are wrong.'
        Assert-Tree (@($result.cycleBadges) -contains 'Cycle') "Circular group member was not flagged with Cycle badge: $($result.cycleBadges -join ', ')"
        Assert-Same @('CONTOSO\Cycle-A') @($result.cycleAfterJump) 'Clicking a cyclic ancestor did not jump back cleanly in breadcrumbs.'
        Assert-Tree ($result.emptyTitle -ceq 'No members recorded' -and $result.emptyFilterHidden) 'Empty group state is wrong.'
        Assert-Same @('CONTOSO\Legacy-Sub') @($result.legacyDirect) 'Legacy direct members in modal are wrong.'
        Assert-Same @('Legacy Deep User') @($result.legacyIndirect) 'Legacy indirect members in modal are wrong.'
        Assert-Tree ($result.ownerModalTitle -ceq 'CONTOSO\Share-Owners' -and $result.closedAfterBackdrop -and $result.images -eq 0) 'Owner group modal, backdrop close, or zero-image invariant failed.'
        Assert-Same @('Alice Chen') @($result.ownerModalMembers) 'Owner group modal members are wrong.'

        # Legacy indirect members paging (>200 indirect members must be browsable without filtering).
        $legacyPageDb = Join-Path $base 'legacy-indirect-page.db'
        Initialize-ShareAclDatabaseFile $legacyPageDb
        Add-TestScan $legacyPageDb 1 'completed' @('\\fs01\LegacyBig') '2026-11-20T08:15:00.0000000Z' '2026-11-20T08:25:00.0000000Z'
        Add-TestFolders $legacyPageDb 1 @(, @(1, '\\fs01\LegacyBig', $null, 0, 1, $null, 0, $null))
        Invoke-TestSql $legacyPageDb @'
INSERT INTO principals(sid, name, principal_type, last_resolved_utc) VALUES
('S-1-5-21-1-2-3-7000', 'CONTOSO\Legacy-Big', 'Group', '2026-11-20T09:00:00Z'),
('S-1-5-21-1-2-3-7001', 'CONTOSO\Legacy-SubEmpty', 'Group', '2026-11-20T09:00:00Z');
INSERT INTO group_members(group_sid, member_sid, depth) VALUES ('S-1-5-21-1-2-3-7000', 'S-1-5-21-1-2-3-7001', 1);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 201)
INSERT INTO principals(sid, name, principal_type, last_resolved_utc)
SELECT printf('S-1-5-21-1-2-3-%05d', 8000 + i), printf('Indirect User %03d', i), 'User', '2026-11-20T09:00:00Z' FROM n;
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 201)
INSERT INTO group_members(group_sid, member_sid, depth)
SELECT 'S-1-5-21-1-2-3-7000', printf('S-1-5-21-1-2-3-%05d', 8000 + i), 2 FROM n;
'@
        Add-TestAces $legacyPageDb @(, @(1, 'S-1-5-21-1-2-3-7000', 'Allow', 'ReadData', $all, 'None', 0, $null))
        $legacyPageHtml = ConvertTo-ShareAclFolderTreeHtml -Tree (Get-ShareAclFolderTree -Database $legacyPageDb -ScanId 1 -IncludeAces)
        $legacyPageScenario = @'
document.querySelector('#d-ace-rows button.group-link').click();
results.heading = text('gm-indirect-title');
results.initialCount = document.querySelectorAll('#gm-indirect-list li').length;
results.moreVisible = !document.getElementById('gm-indirect-more-wrap').hidden;
results.moreLabel = text('gm-indirect-more-btn');
results.initialStatus = text('gm-status');
document.getElementById('gm-indirect-more-btn').click();
var allIndirect = Array.prototype.map.call(document.querySelectorAll('#gm-indirect-list .gm-name'), function (el) { return el.textContent; });
results.afterMoreCount = allIndirect.length;
results.lastMember = allIndirect[allIndirect.length - 1];
results.moreHiddenAfter = document.getElementById('gm-indirect-more-wrap').hidden;
results.afterStatus = text('gm-status');
'@
        $pageRes = & $invokeBrowser $legacyPageHtml $legacyPageScenario 'browser-legacy-indirect-page' '1400,900'
        Assert-Tree ($pageRes.heading -ceq 'Indirect members (201)' -and $pageRes.initialCount -eq 200 -and $pageRes.moreVisible -and
            $pageRes.moreLabel -ceq 'Show 1 more indirect (1 remaining)' -and $pageRes.initialStatus -like '*200 of 201 indirect*') (
            "Legacy indirect paging initial state is wrong: $($pageRes | ConvertTo-Json -Compress)")
        Assert-Tree ($pageRes.afterMoreCount -eq 201 -and $pageRes.lastMember -ceq 'Indirect User 201' -and $pageRes.moreHiddenAfter -and
            $pageRes.afterStatus -like '*201 indirect*') "Legacy indirect Show more did not reveal member 201: $($pageRes | ConvertTo-Json -Compress)"
        Write-Host 'PASS: Interactive group modal (drill-down, breadcrumbs, back, filter, cycles, empty, legacy indirect paging, owner) and Light/Dark toggle work in headless browser'

        # A page that never finishes must fail at the timeout, with Edge and
        # its helper processes killed.
        $hangPage = Join-Path $base 'browser-hang.html'
        [IO.File]::WriteAllText($hangPage, '<!DOCTYPE html><title>hang</title><script>for (;;) {}</script>')
        $hangProfile = [IO.Directory]::CreateTempSubdirectory('shareacl-foldertree-edge-').FullName
        try {
            $hang = Invoke-WithDeadline -Script @'
param($Edge, $UserDataDirectory, $Page)
try { $null = Invoke-BoundedProcess (New-TestBrowserStart $Edge $UserDataDirectory $Page '') 4000 'Edge (hang)'; 'RETURNED' } catch { 'THREW: ' + $_.Exception.Message }
'@ -Arguments @{ Edge = $edge; UserDataDirectory = $hangProfile; Page = $hangPage } -Functions 'Invoke-BoundedProcess', 'New-TestBrowserStart' -DeadlineMilliseconds 60000 -OnDeadline {
                foreach ($id in Get-TestProcessIds $hangProfile) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
            }
            $survivors = @()
            for ($attempt = 0; $attempt -lt 20; $attempt++) {
                $survivors = @(Get-TestProcessIds $hangProfile)
                if ($survivors.Count -eq 0) { break }
                Start-Sleep -Milliseconds 250
            }
        } finally {
            for ($attempt = 0; $attempt -lt 20 -and [IO.Directory]::Exists($hangProfile); $attempt++) {
                try { [IO.Directory]::Delete($hangProfile, $true) } catch { Start-Sleep -Milliseconds 300 }
            }
        }
        Assert-Tree $hang.Finished "A hung page blocked the browser harness past its timeout (output: $($hang.Output -join ' | '))."
        Assert-Same @('THREW: Timed out after 4000 ms running Edge (hang)') @($hang.Output) 'A hung page was not reported as a timeout.'
        Assert-Tree ($survivors.Count -eq 0) "Edge processes survived the timeout: $($survivors -join ', ')"
        Write-Host 'PASS: A page that never finishes fails at the harness timeout and its Edge processes are killed'
    }

    $timingText = @($timings.GetEnumerator() | ForEach-Object { '{0} = {1:N2}' -f $_.Key, $_.Value }) -join '; '
    Write-Host "Timings: $timingText"
} finally {
    [System.Threading.Thread]::CurrentThread.CurrentCulture = $originalCulture
    if ($null -ne $ownerWindow) { $ownerWindow.Close() }
    try { [System.Data.SQLite.SQLiteConnection]::ClearAllPools() } catch { }
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    foreach ($junction in $junctions) {
        if ([IO.Directory]::Exists($junction)) { [IO.Directory]::Delete($junction) }
    }
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if ([IO.Path]::GetFullPath($base).StartsWith("${tempRoot}shareacl-foldertree-", [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $base -Recurse -Force
    }
}
