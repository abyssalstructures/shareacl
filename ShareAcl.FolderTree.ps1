# ShareACL folder tree export.
#
# Dot-source this file to turn the folders of one scan into a tree model and to
# render that model as a self-contained HTML page or a plain-text diagram. The
# database is read through System.Data.SQLite (loaded by PSSQLite) on a
# connection that refuses writes. Nothing here depends on WPF, so the CLI, the
# GUI worker runspace and the tests share one implementation.

function Format-ShareAclAppliesTo {
    <#
        Returns the Windows "Applies to" wording for an ACE's inheritance and
        propagation flags as recorded by the collector (enum ToString() text).
        Input that does not describe a normal folder ACE is returned as raw
        text rather than guessed at.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $InheritanceFlags,
        [AllowNull()] [AllowEmptyString()] [string] $PropagationFlags
    )

    $inheritanceText = if ([string]::IsNullOrWhiteSpace($InheritanceFlags)) { '(blank)' } else { $InheritanceFlags.Trim() }
    $propagationText = if ([string]::IsNullOrWhiteSpace($PropagationFlags)) { '(blank)' } else { $PropagationFlags.Trim() }
    $raw = "$inheritanceText / $propagationText"

    $inheritance = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($token in ([string]$InheritanceFlags).Split(',')) {
        $flag = $token.Trim()
        if ($flag -notin 'None', 'ContainerInherit', 'ObjectInherit') { return $raw }
        [void]$inheritance.Add($flag)
    }
    $propagation = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($token in ([string]$PropagationFlags).Split(',')) {
        $flag = $token.Trim()
        if ($flag -notin 'None', 'NoPropagateInherit', 'InheritOnly') { return $raw }
        [void]$propagation.Add($flag)
    }
    # 'None' combined with a real flag is not something .NET produces.
    if (($inheritance.Contains('None') -and $inheritance.Count -gt 1) -or
        ($propagation.Contains('None') -and $propagation.Count -gt 1)) {
        return $raw
    }

    $containers = $inheritance.Contains('ContainerInherit')
    $objects = $inheritance.Contains('ObjectInherit')
    $inheritOnly = $propagation.Contains('InheritOnly')
    $noPropagate = $propagation.Contains('NoPropagateInherit')

    if (-not $containers -and -not $objects) {
        # Propagation flags without inheritance flags have no defined meaning.
        if ($inheritOnly -or $noPropagate) { return $raw }
        return 'This folder only'
    }

    $text = if ($inheritOnly) {
        if ($containers -and $objects) { 'Subfolders and files only' }
        elseif ($containers) { 'Subfolders only' }
        else { 'Files only' }
    } else {
        if ($containers -and $objects) { 'This folder, subfolders and files' }
        elseif ($containers) { 'This folder and subfolders' }
        else { 'This folder and files' }
    }
    if ($noPropagate) { $text += ' (this level only)' }
    $text
}

function New-ShareAclTreeCommand {
    # Internal: a parameterised command on an open connection. The caller disposes it.
    param($Connection, [string] $Sql, [hashtable] $Parameters)

    $command = $Connection.CreateCommand()
    $command.CommandText = $Sql
    if ($null -ne $Parameters) {
        foreach ($name in $Parameters.Keys) {
            $value = $Parameters[$name]
            if ($null -eq $value) { $value = [DBNull]::Value }
            [void]$command.Parameters.AddWithValue("@$name", $value)
        }
    }
    $command
}

function Read-ShareAclTreeRows {
    # Internal: runs a small query and returns each row as an object[] with
    # SQL NULL mapped to $null.
    param($Connection, [string] $Sql, [hashtable] $Parameters)

    $rows = [System.Collections.Generic.List[object]]::new()
    $command = New-ShareAclTreeCommand $Connection $Sql $Parameters
    try {
        $reader = $command.ExecuteReader()
        try {
            while ($reader.Read()) {
                $values = [object[]]::new($reader.FieldCount)
                [void]$reader.GetValues($values)
                for ($i = 0; $i -lt $values.Length; $i++) {
                    if ($values[$i] -is [DBNull]) { $values[$i] = $null }
                }
                $rows.Add($values)
            }
        } finally {
            $reader.Dispose()
        }
    } finally {
        $command.Dispose()
    }
    , $rows.ToArray()
}

function Read-ShareAclTreeGroups {
    # Internal: loads inspectable groups and their direct memberships reachable
    # from SeedSids on the open read-only snapshot connection. A principal is
    # inspectable when its recorded type is Group or when it appears as
    # group_sid in group_members (for example BUILTIN\Administrators if expanded).
    # Any depth > 1 rows from an older resolver run whose members cannot be
    # reached through depth = 1 edges are kept separately as IndirectMembers.
    param($Connection, [string[]] $SeedSids)

    $emptyGroups = [object[]]::new(0)
    if ($null -eq $SeedSids -or $SeedSids.Length -eq 0) { return , $emptyGroups }

    $ignoreCase = [StringComparer]::OrdinalIgnoreCase
    $keyComparer = [System.Collections.IComparer]$ignoreCase
    $nul = [string][char]0
    $chunkSize = 500
    $principalBySid = [hashtable]::new($SeedSids.Length, [System.Collections.IEqualityComparer]$ignoreCase)

    for ($offset = 0; $offset -lt $SeedSids.Length; $offset += $chunkSize) {
        $end = [Math]::Min($SeedSids.Length, $offset + $chunkSize)
        $placeholders = [string[]]::new($end - $offset)
        $params = @{}
        for ($k = $offset; $k -lt $end; $k++) {
            $slot = $k - $offset
            $name = "s$slot"
            $placeholders[$slot] = "@$name"
            $params[$name] = $SeedSids[$k]
        }
        $rows = Read-ShareAclTreeRows $Connection @"
SELECT p.sid,
       CASE WHEN TRIM(p.name, char(32, 9, 10, 13)) <> '' THEN p.name END,
       CASE WHEN TRIM(p.domain, char(32, 9, 10, 13)) <> '' THEN p.domain END,
       CASE WHEN TRIM(p.sam_account_name, char(32, 9, 10, 13)) <> '' THEN p.sam_account_name END,
       p.principal_type
FROM principals p
WHERE p.sid IN ($([string]::Join(',', $placeholders)))
"@ $params
        foreach ($row in $rows) {
            $sid = [string]$row[0]
            $principalBySid[$sid] = @{
                Sid    = $sid
                Name   = if ($null -ne $row[1]) { [string]$row[1] } else { $null }
                Domain = if ($null -ne $row[2]) { [string]$row[2] } else { $null }
                Sam    = if ($null -ne $row[3]) { [string]$row[3] } else { $null }
                Type   = if ($null -ne $row[4]) { [string]$row[4] } else { $null }
            }
        }
    }

    $edgesByGroup = [hashtable]::new([System.Collections.IEqualityComparer]$ignoreCase)
    $hasAnyRows = Read-ShareAclTreeRows $Connection 'SELECT EXISTS(SELECT 1 FROM group_members LIMIT 1)' @{}
    if ($hasAnyRows.Length -gt 0 -and [long]$hasAnyRows[0][0] -ne 0) {
        $queried = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        $pending = [System.Collections.Generic.List[string]]::new()
        foreach ($sid in $SeedSids) {
            if ($queried.Add($sid)) { $pending.Add($sid) }
        }

        while ($pending.Count -gt 0) {
            $nextPending = [System.Collections.Generic.List[string]]::new()
            for ($offset = 0; $offset -lt $pending.Count; $offset += $chunkSize) {
                $end = [Math]::Min($pending.Count, $offset + $chunkSize)
                $placeholders = [string[]]::new($end - $offset)
                $params = @{}
                for ($k = $offset; $k -lt $end; $k++) {
                    $slot = $k - $offset
                    $name = "s$slot"
                    $placeholders[$slot] = "@$name"
                    $params[$name] = $pending[$k]
                }
                $rows = Read-ShareAclTreeRows $Connection @"
SELECT gm.group_sid,
       gm.member_sid,
       gm.depth,
       CASE WHEN TRIM(p.name, char(32, 9, 10, 13)) <> '' THEN p.name END,
       CASE WHEN TRIM(p.domain, char(32, 9, 10, 13)) <> '' THEN p.domain END,
       CASE WHEN TRIM(p.sam_account_name, char(32, 9, 10, 13)) <> '' THEN p.sam_account_name END,
       p.principal_type,
       EXISTS(SELECT 1 FROM group_members gm2 WHERE gm2.group_sid = gm.member_sid)
FROM group_members gm
LEFT JOIN principals p ON p.sid = gm.member_sid
WHERE gm.group_sid IN ($([string]::Join(',', $placeholders)))
"@ $params
                foreach ($row in $rows) {
                    $gSid = [string]$row[0]
                    $mSid = [string]$row[1]
                    $depth = [int]$row[2]
                    $mType = if ($null -ne $row[6]) { [string]$row[6] } else { $null }
                    $mHasChildren = [long]$row[7] -ne 0
                    if (-not $principalBySid.ContainsKey($mSid)) {
                        $principalBySid[$mSid] = @{
                            Sid    = $mSid
                            Name   = if ($null -ne $row[3]) { [string]$row[3] } else { $null }
                            Domain = if ($null -ne $row[4]) { [string]$row[4] } else { $null }
                            Sam    = if ($null -ne $row[5]) { [string]$row[5] } else { $null }
                            Type   = $mType
                        }
                    }
                    $list = $edgesByGroup[$gSid]
                    if ($null -eq $list) {
                        $list = [System.Collections.Generic.List[object]]::new()
                        $edgesByGroup[$gSid] = $list
                    }
                    $list.Add(@{ MemberSid = $mSid; Depth = $depth })
                    if (($mType -eq 'Group' -or $mHasChildren) -and $queried.Add($mSid)) {
                        $nextPending.Add($mSid)
                    }
                }
            }
            $pending = $nextPending
        }
    }

    $groupSidSet = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    $groupSidList = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in $principalBySid.Values) {
        if ($entry.Type -eq 'Group' -and $groupSidSet.Add($entry.Sid)) {
            $groupSidList.Add($entry.Sid)
        }
    }
    foreach ($gSid in $edgesByGroup.Keys) {
        if (-not $principalBySid.ContainsKey($gSid)) {
            $principalBySid[$gSid] = @{ Sid = $gSid; Name = $null; Domain = $null; Sam = $null; Type = $null }
        }
        if ($groupSidSet.Add($gSid)) {
            $groupSidList.Add($gSid)
        }
    }
    if ($groupSidList.Count -eq 0) { return , $emptyGroups }

    # Deterministic order for groups: display name ignoring case, then SID.
    $groupSids = $groupSidList.ToArray()
    if ($groupSids.Length -gt 1) {
        $groupKeys = [string[]]::new($groupSids.Length)
        for ($i = 0; $i -lt $groupSids.Length; $i++) {
            $info = $principalBySid[$groupSids[$i]]
            $display = if ($null -ne $info.Name) { $info.Name } else { $info.Sid }
            $groupKeys[$i] = $display + $nul + $info.Sid
        }
        [Array]::Sort([Array]$groupKeys, [Array]$groupSids, $keyComparer)
    }

    $invariant = [cultureinfo]::InvariantCulture
    $emptyMembers = [object[]]::new(0)
    $result = [object[]]::new($groupSids.Length)
    for ($i = 0; $i -lt $groupSids.Length; $i++) {
        $gSid = $groupSids[$i]
        $gInfo = $principalBySid[$gSid]
        $edges = $edgesByGroup[$gSid]
        $directList = [System.Collections.Generic.List[object]]::new()
        $directKeys = [System.Collections.Generic.List[string]]::new()
        $directSeen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        $deeperBySid = [hashtable]::new([System.Collections.IEqualityComparer]$ignoreCase)

        if ($null -ne $edges) {
            foreach ($edge in $edges) {
                $mSid = $edge.MemberSid
                $depth = $edge.Depth
                if ($depth -eq 1) {
                    if (-not $directSeen.Add($mSid)) { continue }
                    $mInfo = $principalBySid[$mSid]
                    $mName = if ($null -ne $mInfo -and $null -ne $mInfo.Name) { $mInfo.Name } else { $mSid }
                    $mIsGroup = $groupSidSet.Contains($mSid)
                    $directList.Add([pscustomobject]@{
                        Sid            = $mSid
                        Name           = $mName
                        Domain         = if ($null -ne $mInfo) { $mInfo.Domain } else { $null }
                        SamAccountName = if ($null -ne $mInfo) { $mInfo.Sam } else { $null }
                        PrincipalType  = if ($null -ne $mInfo) { $mInfo.Type } else { $null }
                        IsGroup        = $mIsGroup
                    })
                    $rank = if ($mIsGroup) { '0' } else { '1' }
                    $directKeys.Add($rank + $mName + $nul + $mSid)
                } elseif ($depth -gt 1 -and -not $ignoreCase.Equals($mSid, $gSid)) {
                    $existingDepth = $deeperBySid[$mSid]
                    if ($null -eq $existingDepth -or $depth -lt [int]$existingDepth) {
                        $deeperBySid[$mSid] = $depth
                    }
                }
            }
        }

        $directMembers = $emptyMembers
        if ($directList.Count -gt 0) {
            $directMembers = $directList.ToArray()
            if ($directMembers.Length -gt 1) {
                $keys = $directKeys.ToArray()
                [Array]::Sort([Array]$keys, [Array]$directMembers, $keyComparer)
            }
        }

        $indirectMembers = $emptyMembers
        if ($deeperBySid.Count -gt 0) {
            # Walk direct (depth = 1) edges from gSid to find every member
            # already reachable through nested group drill-down.
            $directReachable = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
            $visitedGroups = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
            $walk = [System.Collections.Generic.Queue[string]]::new()
            [void]$visitedGroups.Add($gSid)
            $walk.Enqueue($gSid)
            while ($walk.Count -gt 0) {
                $cur = $walk.Dequeue()
                $curEdges = $edgesByGroup[$cur]
                if ($null -eq $curEdges) { continue }
                foreach ($edge in $curEdges) {
                    if ($edge.Depth -ne 1) { continue }
                    [void]$directReachable.Add($edge.MemberSid)
                    if ($groupSidSet.Contains($edge.MemberSid) -and $visitedGroups.Add($edge.MemberSid)) {
                        $walk.Enqueue($edge.MemberSid)
                    }
                }
            }
            $indirectList = [System.Collections.Generic.List[object]]::new()
            $indirectKeys = [System.Collections.Generic.List[string]]::new()
            foreach ($entry in $deeperBySid.GetEnumerator()) {
                $mSid = [string]$entry.Key
                if ($directReachable.Contains($mSid)) { continue }
                $depth = [int]$entry.Value
                $mInfo = $principalBySid[$mSid]
                $mName = if ($null -ne $mInfo -and $null -ne $mInfo.Name) { $mInfo.Name } else { $mSid }
                $mIsGroup = $groupSidSet.Contains($mSid)
                $indirectList.Add([pscustomobject]@{
                    Sid            = $mSid
                    Name           = $mName
                    Domain         = if ($null -ne $mInfo) { $mInfo.Domain } else { $null }
                    SamAccountName = if ($null -ne $mInfo) { $mInfo.Sam } else { $null }
                    PrincipalType  = if ($null -ne $mInfo) { $mInfo.Type } else { $null }
                    IsGroup        = $mIsGroup
                    Depth          = $depth
                })
                $rank = if ($mIsGroup) { '0' } else { '1' }
                $indirectKeys.Add($depth.ToString('D6', $invariant) + $rank + $mName + $nul + $mSid)
            }
            if ($indirectList.Count -gt 0) {
                $indirectMembers = $indirectList.ToArray()
                if ($indirectMembers.Length -gt 1) {
                    $keys = $indirectKeys.ToArray()
                    [Array]::Sort([Array]$keys, [Array]$indirectMembers, $keyComparer)
                }
            }
        }

        $result[$i] = [pscustomobject]@{
            Sid             = $gSid
            Name            = if ($null -ne $gInfo.Name) { [string]$gInfo.Name } else { $gSid }
            Domain          = $gInfo.Domain
            SamAccountName  = $gInfo.Sam
            PrincipalType   = $gInfo.Type
            DirectMembers   = $directMembers
            IndirectMembers = $indirectMembers
        }
    }
    , $result
}

function Test-ShareAclTreeFileWritable {
    # Internal: whether an existing file can be opened for writing. Opening the
    # handle writes nothing, and the share mode admits SQLite's own handles.
    param([string] $Path)

    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
        $stream.Dispose()
        $true
    } catch [System.UnauthorizedAccessException], [System.IO.IOException] {
        $false
    }
}

function Get-ShareAclTreeVersion {
    # Internal: the release identifier from the repository VERSION file.
    param([string] $Path)

    $fallback = '0.0-dev'
    try {
        if (-not [IO.File]::Exists($Path)) { return $fallback }
        $version = ([IO.File]::ReadAllText($Path) -split '\r?\n', 2)[0].Trim()
    } catch {
        return $fallback
    }
    if ($version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$') {
        return $fallback
    }
    $version
}

function Get-ShareAclFolderTree {
    <#
        Builds the folder tree model for one scan.

        Parent links come from parent_id when it refers to a loaded folder whose
        path is an ancestor of the child's path, otherwise from the nearest
        loaded ancestor path. Every accepted link points at a strictly shorter
        path, so corrupt parent_id data can never form a cycle.

        Rows whose paths are equal ignoring case are one folder recorded twice
        by overlapping roots, unless their parents show them to be distinct
        folders of a case-sensitive directory: siblings such as Team and team,
        and the folders below them.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Database,
        [ValidateRange(1, [int]::MaxValue)] [int] $ScanId,
        [string] $RootPath,
        [ValidateRange(0, [int]::MaxValue)] [int] $MaxDepth,
        [switch] $ChangesOnly,
        [switch] $IncludeAces,
        [switch] $ExcludeGroups,
        [ValidateRange(1, [int]::MaxValue)] [int] $MaxNodes = 200000,
        [System.Collections.Concurrent.ConcurrentQueue[object]] $ProgressQueue
    )

    $useScanId = $PSBoundParameters.ContainsKey('ScanId')
    $useMaxDepth = $PSBoundParameters.ContainsKey('MaxDepth')
    $useRootPath = -not [string]::IsNullOrWhiteSpace($RootPath)
    $invariant = [cultureinfo]::InvariantCulture
    $ignoreCase = [StringComparer]::OrdinalIgnoreCase
    $separator = [char]'\'
    $progressInterval = 5000

    $report = {
        param([string] $Phase, [long] $Current, [long] $Total)
        if ($null -ne $ProgressQueue) {
            $ProgressQueue.Enqueue(@{ Phase = $Phase; Current = [int]$Current; Total = [int]$Total })
        }
    }

    $databasePath = [string]$PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Database)
    if (-not [IO.File]::Exists($databasePath)) { throw "Database not found: $databasePath" }
    if (-not ('System.Data.SQLite.SQLiteConnection' -as [type])) { Import-Module PSSQLite -ErrorAction Stop }

    & $report 'Reading scan' 0 0
    # A read-write connection with query_only reads like every other ShareACL
    # reader: when it is the last one to close, SQLite checkpoints the WAL and
    # removes the -wal and -shm files. Evidence that cannot be written (a
    # read-only file, ACL, share or medium, including copied -wal and -shm
    # files) is opened ReadOnly instead, which never writes to it.
    $readOnly = -not (Test-ShareAclTreeFileWritable $databasePath)
    foreach ($suffix in '-wal', '-shm') {
        if (-not $readOnly -and [IO.File]::Exists($databasePath + $suffix)) {
            $readOnly = -not (Test-ShareAclTreeFileWritable ($databasePath + $suffix))
        }
    }
    if ($readOnly) { Write-Verbose "The database or its WAL files are not writable; opening it read-only: $databasePath" }
    $builder = [System.Data.SQLite.SQLiteConnectionStringBuilder]::new()
    $builder.DataSource = $databasePath
    $builder.FailIfMissing = $true
    if ($readOnly) { $builder.ReadOnly = $true }
    # parseViaFramework, as PSSQLite opens it: System.Data.SQLite's own parser
    # mangles a UNC (\\server\share) data source. The builder still quotes ';'.
    $connection = [System.Data.SQLite.SQLiteConnection]::new($builder.ConnectionString, $true)
    $snapshot = $false
    try {
        $connection.Open()
        $command = New-ShareAclTreeCommand $connection 'PRAGMA query_only = ON' $null
        try { [void]$command.ExecuteNonQuery() } finally { $command.Dispose() }
        # One read transaction: the scan, folder and ACE queries see a single
        # snapshot even while a collector is writing to the database.
        $command = New-ShareAclTreeCommand $connection 'BEGIN' $null
        try { [void]$command.ExecuteNonQuery() } finally { $command.Dispose() }
        $snapshot = $true

        $scanColumns = 'scan_id, status, started_utc, completed_utc, root_paths_json, host, operator, folder_count, ace_count, error_count'
        if ($useScanId) {
            $scanRows = Read-ShareAclTreeRows $connection "SELECT $scanColumns FROM scans WHERE scan_id = @scan" @{ scan = $ScanId }
            if ($scanRows.Length -eq 0) { throw "Scan $ScanId was not found in the database." }
        } else {
            $scanRows = Read-ShareAclTreeRows $connection "SELECT $scanColumns FROM scans WHERE status = 'completed' ORDER BY scan_id DESC LIMIT 1" @{}
            if ($scanRows.Length -eq 0) {
                throw 'The database has no completed scan. Specify -ScanId to export a scan with another status.'
            }
        }
        $scanRow = $scanRows[0]
        $scanNumber = [int]$scanRow[0]
        $scanRoots = [string[]]@()
        if (-not [string]::IsNullOrWhiteSpace($scanRow[4])) {
            try {
                $scanRoots = [string[]]@(ConvertFrom-Json -InputObject ([string]$scanRow[4]) -NoEnumerate | ForEach-Object { $_ })
            } catch {
                $scanRoots = [string[]]@([string]$scanRow[4])
            }
        }
        $scan = [pscustomobject]@{
            ScanId       = $scanNumber
            Status       = [string]$scanRow[1]
            StartedUtc   = [string]$scanRow[2]
            CompletedUtc = if ($null -ne $scanRow[3]) { [string]$scanRow[3] } else { $null }
            Roots        = $scanRoots
            Host         = if ($null -ne $scanRow[5]) { [string]$scanRow[5] } else { $null }
            Operator     = if ($null -ne $scanRow[6]) { [string]$scanRow[6] } else { $null }
            FolderCount  = if ($null -ne $scanRow[7]) { [long]$scanRow[7] } else { 0 }
            AceCount     = if ($null -ne $scanRow[8]) { [long]$scanRow[8] } else { 0 }
            ErrorCount   = if ($null -ne $scanRow[9]) { [long]$scanRow[9] } else { 0 }
        }

        # Locate the starting folder among the scan's stored paths. SQLite's
        # NOCASE only folds ASCII, so a miss is retried with .NET's
        # case-insensitive comparison before reporting the folder as absent.
        # A case-sensitive directory can hold folders whose names differ only
        # in case (Team and team), so the exact spelling is preferred.
        $rootFolderId = $null
        $rootStoredPath = $null
        $rootParentId = $null
        if ($useRootPath) {
            $requested = [IO.Path]::TrimEndingDirectorySeparator($RootPath.Trim().Replace('/', '\'))
            $alternate = if ($requested.EndsWith('\')) { $requested } else { $requested + '\' }
            $rootCandidates = Read-ShareAclTreeRows $connection @'
SELECT folder_id, path, parent_id FROM folders
WHERE scan_id = @scan AND (path = @requested COLLATE NOCASE OR path = @alternate COLLATE NOCASE)
ORDER BY folder_id
'@ @{ scan = $scanNumber; requested = $requested; alternate = $alternate }
            foreach ($comparer in [StringComparer]::Ordinal, $ignoreCase) {
                foreach ($candidateRow in $rootCandidates) {
                    if ($comparer.Equals([string]$candidateRow[1], $requested) -or $comparer.Equals([string]$candidateRow[1], $alternate)) {
                        $rootFolderId = [long]$candidateRow[0]
                        $rootStoredPath = [string]$candidateRow[1]
                        $rootParentId = $candidateRow[2]
                        break
                    }
                }
                if ($null -ne $rootFolderId) { break }
            }
            if ($null -eq $rootFolderId) {
                $command = New-ShareAclTreeCommand $connection 'SELECT folder_id, path, parent_id FROM folders WHERE scan_id = @scan ORDER BY folder_id' @{ scan = $scanNumber }
                try {
                    $reader = $command.ExecuteReader()
                    try {
                        while ($reader.Read()) {
                            $candidate = $reader.GetString(1)
                            if ($ignoreCase.Equals($candidate, $requested) -or $ignoreCase.Equals($candidate, $alternate)) {
                                $rootFolderId = $reader.GetInt64(0)
                                $rootStoredPath = $candidate
                                if (-not $reader.IsDBNull(2)) { $rootParentId = $reader.GetInt64(2) }
                                break
                            }
                        }
                    } finally { $reader.Dispose() }
                } finally { $command.Dispose() }
            }
            if ($null -eq $rootFolderId) { throw "Folder not found in scan ${scanNumber}: $requested" }
        }

        # Descendants share the stored path of the starting folder as a prefix.
        # substr/length is used instead of LIKE because folder names can contain
        # % and _. NOCASE keeps rows that overlapping roots recorded with other
        # ASCII casing; they are merged as duplicates below, exactly as in a
        # whole-scan export.
        $subtreeFilter = ''
        $subtreeParameters = @{ scan = $scanNumber }
        if ($useRootPath) {
            $subtreeFilter = 'AND (f.path = @root COLLATE NOCASE OR substr(f.path, 1, length(@prefix)) = @prefix COLLATE NOCASE)'
            $subtreeParameters.root = $rootStoredPath
            $subtreeParameters.prefix = if ($rootStoredPath.EndsWith('\')) { $rootStoredPath } else { $rootStoredPath + '\' }
            # NOCASE also matches a sibling whose name differs only in case,
            # which is another folder. When the starting folder has one, its
            # own name must match exactly: that leaves the sibling and its
            # subfolders out, and still keeps the overlapping roots' rows.
            if ($null -ne $rootParentId) {
                $siblings = Read-ShareAclTreeRows $connection @'
SELECT COUNT(*) FROM folders
WHERE scan_id = @scan AND parent_id = @parent AND path = @root COLLATE NOCASE AND path <> @root
'@ @{ scan = $scanNumber; parent = $rootParentId; root = $rootStoredPath }
                if ([long]$siblings[0][0] -gt 0) {
                    $subtreeFilter += ' AND substr(f.path, length(@root) - length(@name) + 1, length(@name)) = @name'
                    $subtreeParameters.name = $rootStoredPath.Substring($rootStoredPath.LastIndexOf('\') + 1)
                }
            }
        }

        $expected = if ($useRootPath) { 0 } else { $scan.FolderCount }
        & $report 'Loading folders' 0 $expected

        # The loops below run once per folder or ACE and avoid generic
        # collection methods (List.Add, Dictionary.TryGetValue, Stack.Push):
        # called from PowerShell each costs several times an array or hashtable
        # index, which dominates at 200,000 folders. Arrays are sized from a
        # COUNT taken in the same read transaction, so the sizes are exact.
        $capacity = [int](Read-ShareAclTreeRows $connection "SELECT COUNT(*) FROM folders f WHERE f.scan_id = @scan $subtreeFilter" $subtreeParameters)[0][0]
        $folderIds = [long[]]::new($capacity)
        $parentIds = [long[]]::new($capacity)
        $paths = [string[]]::new($capacity)
        $noInherit = [bool[]]::new($capacity)
        $explicitCounts = [int[]]::new($capacity)
        $owners = [object[]]::new($capacity)
        $ownerSids = [object[]]::new($capacity)
        $reparse = [bool[]]::new($capacity)
        $scanErrors = [object[]]::new($capacity)
        $indexByPath = [hashtable]::new([Math]::Max(1, $capacity), [System.Collections.IEqualityComparer]$ignoreCase)
        $indexById = [hashtable]::new([Math]::Max(1, $capacity))
        $duplicateIds = [hashtable]::new()
        # Folders whose paths differ only in case: each links to the next
        # (index + 1, 0 at the end of the chain) and is also found by its exact path.
        $nextVariant = [int[]]::new($capacity)
        $caseVariant = [bool[]]::new($capacity)
        $variantByPath = [hashtable]::new([System.Collections.IEqualityComparer][StringComparer]::Ordinal)
        $ordinal = [StringComparison]::Ordinal
        $duplicates = 0
        $rowsRead = 0
        $count = 0

        # NULL handling and the owner fallback are done in SQL; blank text
        # becomes NULL, anything else is returned as recorded.
        $command = New-ShareAclTreeCommand $connection @"
SELECT f.folder_id,
       COALESCE(f.parent_id, -1),
       f.path,
       COALESCE(f.inheritance_enabled, 1) = 0,
       COALESCE(f.explicit_ace_count, 0),
       CASE WHEN TRIM(p.name, char(32, 9, 10, 13)) <> '' THEN p.name
            WHEN TRIM(f.owner_sid, char(32, 9, 10, 13)) <> '' THEN f.owner_sid END,
       CASE WHEN TRIM(f.owner_sid, char(32, 9, 10, 13)) <> '' THEN f.owner_sid END,
       COALESCE(f.is_reparse_point, 0) <> 0,
       CASE WHEN TRIM(f.scan_error, char(32, 9, 10, 13)) <> '' THEN f.scan_error END
FROM folders f
LEFT JOIN principals p ON p.sid = f.owner_sid
WHERE f.scan_id = @scan $subtreeFilter
ORDER BY f.folder_id
"@ $subtreeParameters
        try {
            $reader = $command.ExecuteReader()
            try {
                $values = [object[]]::new($reader.FieldCount)
                while ($reader.Read()) {
                    [void]$reader.GetValues($values)
                    $rowsRead++
                    if ($rowsRead -gt $capacity) { throw 'Internal error: the folder count changed while the scan was read.' }
                    if (($rowsRead % $progressInterval) -eq 0) { & $report 'Loading folders' $rowsRead $expected }

                    $id = [long]$values[0]
                    $parentId = [long]$values[1]
                    $path = [string]$values[2]
                    $existing = $indexByPath[$path]
                    if ($null -eq $existing) {
                        $indexByPath[$path] = $count
                    } else {
                        # Overlapping roots can record one folder twice. The
                        # first (lowest folder_id) row wins; links to the
                        # others resolve to it. But a case-sensitive directory
                        # can hold folders whose names differ only in case
                        # (Team and team): those are distinct, and so is
                        # everything below them.
                        $same = -1
                        $undecided = -1
                        $parent = $null
                        for ($k = [int]$existing; $k -ge 0; $k = $nextVariant[$k] - 1) {
                            $other = $paths[$k]
                            # One exact path is one folder.
                            if ([string]::Equals($path, $other, $ordinal)) { $same = $k; break }
                            # Siblings (one parent_id) spelled differently are
                            # two folders: a directory lists each name once.
                            if ($parentId -ge 0 -and $parentId -eq $parentIds[$k]) { continue }
                            # Otherwise compare the loaded parent folders that
                            # contain the two paths.
                            if ($null -eq $parent) {
                                $directory = [IO.Path]::GetDirectoryName($path)
                                $name = $path.Substring($path.LastIndexOf($separator) + 1)
                                $parent = -1
                                $candidate = $null
                                if ($parentId -ge 0) { $candidate = $indexById[$parentId]; if ($null -eq $candidate) { $candidate = $duplicateIds[$parentId] } }
                                if ($null -ne $candidate -and $ignoreCase.Equals($paths[$candidate], $directory)) { $parent = $candidate }
                            }
                            $otherParent = -1
                            $candidate = $null
                            if ($parentIds[$k] -ge 0) { $candidate = $indexById[$parentIds[$k]]; if ($null -eq $candidate) { $candidate = $duplicateIds[$parentIds[$k]] } }
                            if ($null -ne $candidate -and $ignoreCase.Equals($paths[$candidate], $directory)) { $otherParent = $candidate }
                            if ($parent -ge 0 -and $otherParent -ge 0) {
                                # One folder reached through overlapping roots
                                # only if it is in the same folder by the same name.
                                if ($parent -eq $otherParent -and [string]::Equals($name, $other.Substring($other.LastIndexOf($separator) + 1), $ordinal)) { $same = $k; break }
                            } elseif ($undecided -lt 0) {
                                # A root or a row without a loaded parent
                                # cannot be told apart: merged as before.
                                $undecided = $k
                            }
                        }
                        if ($same -lt 0) { $same = $undecided }
                        if ($same -ge 0) {
                            $duplicates++
                            $duplicateIds[$id] = $same
                            continue
                        }
                        for ($k = [int]$existing; ; $k = $nextVariant[$k] - 1) {
                            $caseVariant[$k] = $true
                            $variantByPath[$paths[$k]] = $k
                            if ($nextVariant[$k] -eq 0) { break }
                        }
                        $nextVariant[$k] = $count + 1
                        $caseVariant[$count] = $true
                        $variantByPath[$path] = $count
                    }
                    $indexById[$id] = $count
                    $folderIds[$count] = $id
                    $parentIds[$count] = $parentId
                    $paths[$count] = $path
                    $noInherit[$count] = [long]$values[3] -ne 0
                    $explicitCounts[$count] = [int]$values[4]
                    $value = $values[5]
                    if ($value -isnot [DBNull]) { $owners[$count] = [string]$value }
                    $value = $values[6]
                    if ($value -isnot [DBNull]) { $ownerSids[$count] = [string]$value }
                    $reparse[$count] = [long]$values[7] -ne 0
                    $value = $values[8]
                    if ($value -isnot [DBNull]) { $scanErrors[$count] = [string]$value }
                    $count++
                }
            } finally { $reader.Dispose() }
        } finally { $command.Dispose() }

        & $report 'Linking folders' 0 $count
        $ordinalIgnoreCase = [StringComparison]::OrdinalIgnoreCase
        $parentOf = [int[]]::new($count)
        for ($i = 0; $i -lt $count; $i++) {
            if (($i % $progressInterval) -eq 0 -and $i -gt 0) { & $report 'Linking folders' $i $count }
            $parent = -1
            $childPath = $paths[$i]
            $parentId = $parentIds[$i]
            if ($parentId -ge 0) {
                $candidate = $indexById[$parentId]
                if ($null -eq $candidate) { $candidate = $duplicateIds[$parentId] }
                if ($null -ne $candidate) {
                    $parentPath = $paths[$candidate]
                    if ($parentPath.Length -gt 0 -and $childPath.Length -gt $parentPath.Length -and
                        $childPath.StartsWith($parentPath, $ordinalIgnoreCase) -and
                        ($parentPath[$parentPath.Length - 1] -eq $separator -or $childPath[$parentPath.Length] -eq $separator)) {
                        $parent = $candidate
                    }
                }
            }
            if ($parent -lt 0) {
                # Resumed scans can leave non-root rows without parent_id, and a
                # starting folder's own parent is outside the export.
                try {
                    $directory = [IO.Path]::GetDirectoryName($childPath)
                    while (-not [string]::IsNullOrEmpty($directory) -and $directory.Length -lt $childPath.Length) {
                        $candidate = $variantByPath[$directory]
                        if ($null -eq $candidate) { $candidate = $indexByPath[$directory] }
                        if ($null -ne $candidate) {
                            $parent = $candidate
                            break
                        }
                        $next = [IO.Path]::GetDirectoryName($directory)
                        if ([string]::IsNullOrEmpty($next) -or $next.Length -ge $directory.Length) { break }
                        $directory = $next
                    }
                } catch {
                    $parent = -1
                }
            }
            $parentOf[$i] = $parent
        }

        # A child is named by its path relative to its parent. That is the leaf
        # name, except where a resumed row was linked past a folder missing from
        # the scan; then the skipped levels stay visible (for example 2025\Q4).
        $names = [string[]]::new($count)
        for ($i = 0; $i -lt $count; $i++) {
            $names[$i] = $paths[$i]
            if ($parentOf[$i] -ge 0) {
                $name = $paths[$i].Substring($paths[$parentOf[$i]].Length).TrimStart($separator)
                if ($name.Length -gt 0) { $names[$i] = $name }
            }
        }

        # Children are laid out contiguously per parent (a counting sort), so
        # childItems[childStart[p] .. childStart[p] + childCount[p] - 1] are p's children.
        $childCount = [int[]]::new($count)
        $rootCount = 0
        for ($i = 0; $i -lt $count; $i++) {
            if ($parentOf[$i] -lt 0) { $rootCount++ } else { $childCount[$parentOf[$i]]++ }
        }
        $childStart = [int[]]::new($count + 1)
        for ($i = 0; $i -lt $count; $i++) { $childStart[$i + 1] = $childStart[$i] + $childCount[$i] }
        $childItems = [int[]]::new($count - $rootCount)
        $filled = [int[]]::new($count)
        $roots = [int[]]::new($rootCount)
        $rootsFilled = 0
        for ($i = 0; $i -lt $count; $i++) {
            $parent = $parentOf[$i]
            if ($parent -lt 0) {
                $roots[$rootsFilled] = $i
                $rootsFilled++
            } else {
                $childItems[$childStart[$parent] + $filled[$parent]] = $i
                $filled[$parent]++
            }
        }

        # Sort keys append the full path after a NUL so that names which are
        # equal ignoring case still have a deterministic order. Paths that
        # differ only in case also get their UTF-16 code units in hex, which
        # orders them ordinally under the case-insensitive comparer. The
        # explicit non-generic Array.Sort overload sorts the item array in
        # place; PowerShell can bind the generic one to a converted copy instead.
        $nul = [string][char]0
        $keyComparer = [System.Collections.IComparer]$ignoreCase
        $exactKey = { param([string] $Path) $nul + [Convert]::ToHexString([Text.Encoding]::BigEndianUnicode.GetBytes($Path)) }
        for ($i = 0; $i -lt $count; $i++) {
            $size = $childCount[$i]
            if ($size -lt 2) { continue }
            $start = $childStart[$i]
            $keys = [string[]]::new($size)
            $items = [int[]]::new($size)
            for ($k = 0; $k -lt $size; $k++) {
                $child = $childItems[$start + $k]
                $items[$k] = $child
                $keys[$k] = $names[$child] + $nul + $paths[$child]
                if ($caseVariant[$child]) { $keys[$k] += & $exactKey $paths[$child] }
            }
            [Array]::Sort([Array]$keys, [Array]$items, $keyComparer)
            for ($k = 0; $k -lt $size; $k++) { $childItems[$start + $k] = $items[$k] }
        }
        if ($roots.Length -gt 1) {
            $keys = [string[]]::new($roots.Length)
            for ($k = 0; $k -lt $roots.Length; $k++) {
                $keys[$k] = $paths[$roots[$k]]
                if ($caseVariant[$roots[$k]]) { $keys[$k] += & $exactKey $paths[$roots[$k]] }
            }
            [Array]::Sort([Array]$keys, [Array]$roots, $keyComparer)
        }

        # Pre-order walk with an explicit stack; deep trees must not depend on
        # PowerShell's recursion limit. Every folder is pushed exactly once.
        $order = [int[]]::new($count)
        $depthOf = [int[]]::new($count)
        $stack = [int[]]::new([Math]::Max(1, $count))
        $top = 0
        for ($k = $roots.Length - 1; $k -ge 0; $k--) {
            $stack[$top] = $roots[$k]
            $top++
        }
        $visited = 0
        while ($top -gt 0) {
            $top--
            $i = $stack[$top]
            $order[$visited] = $i
            $visited++
            $start = $childStart[$i]
            for ($k = $start + $childCount[$i] - 1; $k -ge $start; $k--) {
                $child = $childItems[$k]
                $depthOf[$child] = $depthOf[$i] + 1
                $stack[$top] = $child
                $top++
            }
        }
        if ($visited -ne $count) { throw "Internal error: the folder tree reached $visited of $count folders." }

        $changesFilter = [bool]$ChangesOnly
        $flagged = [bool[]]::new($count)
        $keep = [bool[]]::new($count)
        $keptBelow = [bool[]]::new($count)
        for ($position = $count - 1; $position -ge 0; $position--) {
            $i = $order[$position]
            $flagged[$i] = $noInherit[$i] -or $explicitCounts[$i] -gt 0 -or $null -ne $scanErrors[$i]
            if ($parentOf[$i] -lt 0) {
                $keep[$i] = $true
            } elseif (-not $useMaxDepth -or $depthOf[$i] -le $MaxDepth) {
                $keep[$i] = (-not $changesFilter) -or $flagged[$i] -or $keptBelow[$i]
            }
            if ($keep[$i] -and $parentOf[$i] -ge 0) { $keptBelow[$parentOf[$i]] = $true }
        }

        $newIndex = [int[]]::new($count)
        $kept = 0
        $flaggedHidden = 0
        for ($position = 0; $position -lt $count; $position++) {
            $i = $order[$position]
            if ($keep[$i]) {
                $newIndex[$i] = $kept
                $kept++
            } else {
                $newIndex[$i] = -1
                if ($flagged[$i]) { $flaggedHidden++ }
            }
        }
        if ($kept -gt $MaxNodes) {
            throw ('The tree has {0} folders, above the export limit of {1}. Narrow the export with a starting folder, a depth limit, or permission changes only.' -f
                $kept.ToString('N0', $invariant), $MaxNodes.ToString('N0', $invariant))
        }

        & $report 'Building tree' 0 $kept
        $emptyChildren = [int[]]::new(0)
        $emptyAces = [object[]]::new(0)
        $nodes = [object[]]::new($kept)
        # Roots are always kept and come first in pre-order among their peers.
        $rootIndices = [int[]]::new($rootCount)
        $rootsFilled = 0
        $context = 0; $inheritanceDisabled = 0; $withExplicit = 0; $withErrors = 0; $reparseCount = 0
        for ($position = 0; $position -lt $count; $position++) {
            $i = $order[$position]
            if (-not $keep[$i]) { continue }
            $nodeIndex = $newIndex[$i]
            if (($nodeIndex % $progressInterval) -eq 0 -and $nodeIndex -gt 0) { & $report 'Building tree' $nodeIndex $kept }

            $childIndices = $emptyChildren
            $start = $childStart[$i]
            $end = $start + $childCount[$i]
            $shownCount = 0
            for ($k = $start; $k -lt $end; $k++) { if ($keep[$childItems[$k]]) { $shownCount++ } }
            $hiddenChildren = $childCount[$i] - $shownCount
            if ($shownCount -gt 0) {
                $childIndices = [int[]]::new($shownCount)
                $shown = 0
                for ($k = $start; $k -lt $end; $k++) {
                    $child = $childItems[$k]
                    if ($keep[$child]) {
                        $childIndices[$shown] = $newIndex[$child]
                        $shown++
                    }
                }
            }
            $isRoot = $parentOf[$i] -lt 0
            $isContext = $changesFilter -and -not $isRoot -and -not $flagged[$i]
            $parentIndex = -1
            if ($isRoot) {
                $rootIndices[$rootsFilled] = $nodeIndex
                $rootsFilled++
            } else {
                $parentIndex = $newIndex[$parentOf[$i]]
            }
            if ($isContext) { $context++ }
            if ($noInherit[$i]) { $inheritanceDisabled++ }
            if ($explicitCounts[$i] -gt 0) { $withExplicit++ }
            if ($null -ne $scanErrors[$i]) { $withErrors++ }
            if ($reparse[$i]) { $reparseCount++ }

            $nodes[$nodeIndex] = [pscustomobject]@{
                Index               = $nodeIndex
                ParentIndex         = $parentIndex
                Name                = $names[$i]
                Path                = $paths[$i]
                Depth               = $depthOf[$i]
                FolderId            = $folderIds[$i]
                InheritanceDisabled = $noInherit[$i]
                ExplicitAceCount    = $explicitCounts[$i]
                MissingExplicitAces = 0
                IsReparsePoint      = $reparse[$i]
                Error               = $scanErrors[$i]
                Owner               = $owners[$i]
                OwnerSid            = $ownerSids[$i]
                IsFlagged           = $flagged[$i]
                IsContext           = $isContext
                HiddenChildren      = $hiddenChildren
                Children            = $childIndices
                Aces                = $emptyAces
            }
        }

        $acesIncluded = 0
        $withMissing = 0
        $missingTotal = 0
        if ($IncludeAces -and $kept -gt 0) {
            & $report 'Loading ACEs' 0 0
            $explicitLoaded = [int[]]::new($kept)
            $nodeByFolderId = [hashtable]::new($kept)
            foreach ($node in $nodes) { $nodeByFolderId[$node.FolderId] = $node.Index }
            $rootIdText = ','
            foreach ($rootIndex in $rootIndices) { $rootIdText += $nodes[$rootIndex].FolderId.ToString($invariant) + ',' }
            $aceParameters = $subtreeParameters.Clone()
            $aceParameters.roots = $rootIdText

            # Export roots and inheritance-disabled folders list every ACE; other
            # folders list explicit ACEs only, as in the Folder view CSV export.
            $aceFilter = @"
WHERE f.scan_id = @scan $subtreeFilter
  AND (a.is_inherited = 0 OR f.inheritance_enabled = 0 OR instr(@roots, ',' || f.folder_id || ',') > 0)
"@
            $aceCapacity = [int](Read-ShareAclTreeRows $connection "SELECT COUNT(*) FROM aces a JOIN folders f ON f.folder_id = a.folder_id $aceFilter" $aceParameters)[0][0]
            $aceObjects = [object[]]::new($aceCapacity)
            $aceKeys = [string[]]::new($aceCapacity)
            $aceTargets = [int[]]::new($aceCapacity)
            $appliesCache = @{}
            $aceRows = 0
            $command = New-ShareAclTreeCommand $connection @"
SELECT a.folder_id, COALESCE(p.name, a.trustee_sid), a.trustee_sid, p.principal_type, a.access_control_type,
       COALESCE(a.rights_text, ''), COALESCE(a.inheritance_flags, ''), COALESCE(a.propagation_flags, ''),
       COALESCE(a.is_inherited, 0) <> 0,
       CASE WHEN LOWER(COALESCE(a.inherited_from, '')) LIKE '%unknown paren%' THEN 'Parent out of scope'
            ELSE COALESCE(a.inherited_from, '') END
FROM aces a
JOIN folders f ON f.folder_id = a.folder_id
LEFT JOIN principals p ON p.sid = a.trustee_sid
$aceFilter
ORDER BY a.folder_id, a.ace_id
"@ $aceParameters
            try {
                $reader = $command.ExecuteReader()
                try {
                    $values = [object[]]::new($reader.FieldCount)
                    while ($reader.Read()) {
                        [void]$reader.GetValues($values)
                        $aceRows++
                        if ($aceRows -gt $aceCapacity) { throw 'Internal error: the ACE count changed while the scan was read.' }
                        if (($aceRows % $progressInterval) -eq 0) { & $report 'Loading ACEs' $aceRows $aceCapacity }
                        $target = $nodeByFolderId[[long]$values[0]]
                        if ($null -eq $target) { continue }

                        $inheritanceFlags = [string]$values[6]
                        $propagationFlags = [string]$values[7]
                        $cacheKey = $inheritanceFlags + '|' + $propagationFlags
                        $appliesTo = $appliesCache[$cacheKey]
                        if ($null -eq $appliesTo) {
                            $appliesTo = Format-ShareAclAppliesTo -InheritanceFlags $inheritanceFlags -PropagationFlags $propagationFlags
                            $appliesCache[$cacheKey] = $appliesTo
                        }
                        $isInherited = [long]$values[8] -ne 0
                        if (-not $isInherited) { $explicitLoaded[$target]++ }
                        $type = [string]$values[4]
                        $trustee = [string]$values[1]
                        $principalType = $null
                        if ($values[3] -isnot [DBNull]) { $principalType = [string]$values[3] }

                        $aceObjects[$acesIncluded] = [pscustomobject]@{
                            Type             = $type
                            Trustee          = $trustee
                            TrusteeSid       = [string]$values[2]
                            PrincipalType    = $principalType
                            Rights           = [string]$values[5]
                            InheritanceFlags = $inheritanceFlags
                            PropagationFlags = $propagationFlags
                            AppliesTo        = $appliesTo
                            IsInherited      = $isInherited
                            InheritedFrom    = [string]$values[9]
                        }
                        # Explicit before inherited, Deny before Allow, then trustee;
                        # the read position keeps equal entries in database order.
                        $order1 = '0'
                        if ($isInherited) { $order1 = '1' }
                        $order2 = '1'
                        if ($type -eq 'Deny') { $order2 = '0' }
                        $aceKeys[$acesIncluded] = $order1 + $order2 + $trustee + $nul + $acesIncluded.ToString('D10', $invariant)
                        $aceTargets[$acesIncluded] = $target
                        $acesIncluded++
                    }
                } finally { $reader.Dispose() }
            } finally { $command.Dispose() }

            # Rows arrive ordered by folder_id and each kept folder is one node,
            # so a node's ACEs form one contiguous run.
            $first = 0
            while ($first -lt $acesIncluded) {
                $target = $aceTargets[$first]
                $last = $first + 1
                while ($last -lt $acesIncluded -and $aceTargets[$last] -eq $target) { $last++ }
                $size = $last - $first
                $items = [object[]]::new($size)
                [Array]::Copy($aceObjects, $first, $items, 0, $size)
                if ($size -gt 1) {
                    $keys = [string[]]::new($size)
                    [Array]::Copy($aceKeys, $first, $keys, 0, $size)
                    [Array]::Sort([Array]$keys, [Array]$items, $keyComparer)
                }
                $nodes[$target].Aces = $items
                $first = $last
            }

            # Every explicit row of a kept folder is loaded, so a shortfall
            # against the scan's count means ACEs were counted but never
            # recorded: collectors before 1.0 skipped untranslatable SIDs.
            for ($n = 0; $n -lt $kept; $n++) {
                $missing = $nodes[$n].ExplicitAceCount - $explicitLoaded[$n]
                if ($missing -gt 0) {
                    $nodes[$n].MissingExplicitAces = $missing
                    $withMissing++
                    $missingTotal += $missing
                }
            }
        }

        $groups = [object[]]::new(0)
        if ($kept -gt 0 -and -not $ExcludeGroups) {
            $seedSet = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
            $seedList = [System.Collections.Generic.List[string]]::new()
            for ($n = 0; $n -lt $kept; $n++) {
                $ownerSid = $nodes[$n].OwnerSid
                if (-not [string]::IsNullOrEmpty($ownerSid) -and $seedSet.Add($ownerSid)) { $seedList.Add($ownerSid) }
                $nodeAces = $nodes[$n].Aces
                if ($null -eq $nodeAces) { continue }
                for ($k = 0; $k -lt $nodeAces.Length; $k++) {
                    $trusteeSid = $nodeAces[$k].TrusteeSid
                    if (-not [string]::IsNullOrEmpty($trusteeSid) -and $seedSet.Add($trusteeSid)) { $seedList.Add($trusteeSid) }
                }
            }
            if ($seedList.Count -gt 0) {
                $groups = Read-ShareAclTreeGroups -Connection $connection -SeedSids $seedList.ToArray()
            }
        }
    } finally {
        if ($snapshot) {
            try {
                $command = New-ShareAclTreeCommand $connection 'ROLLBACK' $null
                try { [void]$command.ExecuteNonQuery() } finally { $command.Dispose() }
            } catch { }
        }
        $connection.Dispose()
    }

    $options = [pscustomobject]@{
        RootPath    = $rootStoredPath
        MaxDepth    = if ($useMaxDepth) { $MaxDepth } else { $null }
        ChangesOnly = [bool]$ChangesOnly
        IncludeAces = [bool]$IncludeAces
        MaxNodes    = $MaxNodes
    }
    $stats = [pscustomobject]@{
        TotalFolders        = $count
        Shown               = $kept
        Context             = $context
        InheritanceDisabled = $inheritanceDisabled
        WithExplicitAces    = $withExplicit
        WithErrors          = $withErrors
        Reparse             = $reparseCount
        Hidden              = $count - $kept
        FlaggedHidden       = $flaggedHidden
        DuplicatesIgnored   = $duplicates
        AcesIncluded        = $acesIncluded
        WithMissingAces     = $withMissing
        MissingExplicitAces = $missingTotal
    }
    $now = [DateTime]::UtcNow
    & $report 'Tree ready' $kept $kept
    [pscustomobject]@{
        Version      = Get-ShareAclTreeVersion (Join-Path $PSScriptRoot 'VERSION')
        GeneratedUtc = [DateTime]::new($now.Ticks - ($now.Ticks % [TimeSpan]::TicksPerSecond), [DateTimeKind]::Utc)
        Database     = $databasePath
        Scan         = $scan
        Options      = $options
        Nodes        = $nodes
        RootIndices  = $rootIndices
        Stats        = $stats
        Groups       = $groups
    }
}

function Format-ShareAclTreeTimestamp {
    # Internal: UTC timestamps as yyyy-MM-dd HH:mm:ss UTC; unparseable text is kept as recorded.
    param($Value)

    if ($null -eq $Value -or ($Value -is [string] -and [string]::IsNullOrWhiteSpace($Value))) { return $null }
    $invariant = [cultureinfo]::InvariantCulture
    if ($Value -is [datetime]) {
        $utc = if ($Value.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) } else { $Value.ToUniversalTime() }
        return $utc.ToString('yyyy-MM-dd HH:mm:ss', $invariant) + ' UTC'
    }
    $text = [string]$Value
    $parsed = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    if ([datetime]::TryParse($text, $invariant, $styles, [ref]$parsed)) {
        return $parsed.ToString('yyyy-MM-dd HH:mm:ss', $invariant) + ' UTC'
    }
    $text
}

function Protect-ShareAclTreeJsonText {
    <#
        Internal: escapes text for a JSON string inside an HTML script element.
        Besides what JSON requires, <, > and & are escaped so the data can never
        close the element, and U+2028/U+2029 and unpaired surrogates are escaped
        so every parser reads back the stored value. KeepSeparator leaves U+0001
        untouched for the column writer.
    #>
    param([string] $Text, [bool] $KeepSeparator)

    $pattern = if ($KeepSeparator) {
        '[\uD800-\uDBFF][\uDC00-\uDFFF]|[\x00\x02-\x1F<>&\u2028\u2029\uD800-\uDFFF]'
    } else {
        '[\uD800-\uDBFF][\uDC00-\uDFFF]|[\x00-\x1F<>&\u2028\u2029\uD800-\uDFFF]'
    }
    $evaluator = [System.Text.RegularExpressions.MatchEvaluator] {
        param($Match)
        # A valid surrogate pair is matched as one unit and kept as is.
        if ($Match.Length -eq 2) { return $Match.Value }
        $code = [int]$Match.Value[0]
        switch ($code) {
            8 { '\b' }
            9 { '\t' }
            10 { '\n' }
            12 { '\f' }
            13 { '\r' }
            default { '\u' + $code.ToString('x4', [cultureinfo]::InvariantCulture) }
        }
    }
    [regex]::Replace($Text.Replace('\', '\\').Replace('"', '\"'), $pattern, $evaluator)
}

function ConvertTo-ShareAclTreeJsonStringArray {
    # Internal: a JSON array of strings. Null values are written as empty strings.
    param([string[]] $Values)

    if ($null -eq $Values -or $Values.Length -eq 0) { return '[]' }
    # One escaping pass over the joined column is far faster than escaping each
    # value from PowerShell. U+0001 separates the values; a column that already
    # contains it falls back to escaping values one at a time.
    $separator = [string][char]1
    if ([string]::Concat($Values).IndexOf($separator, [StringComparison]::Ordinal) -lt 0) {
        $escaped = Protect-ShareAclTreeJsonText ([string]::Join($separator, $Values)) $true
        return '["' + $escaped.Replace($separator, '","') + '"]'
    }
    $parts = [string[]]::new($Values.Length)
    for ($i = 0; $i -lt $Values.Length; $i++) {
        $parts[$i] = '"' + (Protect-ShareAclTreeJsonText ([string]$Values[$i]) $false) + '"'
    }
    '[' + [string]::Join(',', $parts) + ']'
}

function ConvertTo-ShareAclTreeJsonValue {
    # Internal: a JSON literal for a scalar.
    param([AllowNull()] $Value)

    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { if ($Value) { return 'true' } return 'false' }
    if ($Value -is [int] -or $Value -is [long]) { return ([long]$Value).ToString([cultureinfo]::InvariantCulture) }
    '"' + (Protect-ShareAclTreeJsonText ([string]$Value) $false) + '"'
}

function ConvertTo-ShareAclTreeJsonIntArray {
    # Internal: System.Text.Json writes numbers culture-invariantly; some
    # cultures format negative numbers with U+2212, which is not valid JSON.
    param([int[]] $Values)

    [System.Text.Json.JsonSerializer]::Serialize($Values, [int[]])
}

function ConvertTo-ShareAclFolderTreeText {
    <#
        Renders the tree model as a plain-text diagram (lines joined by CRLF).
        All numbers and dates use the invariant culture so the output is
        identical on every machine.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Tree)

    $invariant = [cultureinfo]::InvariantCulture
    # Recorded text is data, not layout: a control or line-separator character
    # inside a folder name or error message must not break a diagram line, so
    # every line is cleaned once as it is added.
    $controlCharacters = [regex]::new('[\x00-\x1F\x7F\u0085\u2028\u2029]')

    $nodes = if ($null -eq $Tree.Nodes) { [object[]]::new(0) } else { [object[]]$Tree.Nodes }
    $stats = $Tree.Stats
    $options = $Tree.Options
    $scan = $Tree.Scan
    $header = [System.Collections.Generic.List[string]]::new()

    $header.Add('ShareACL folder tree')
    $scanLine = 'Scan ' + ([long]$scan.ScanId).ToString($invariant) + ' (' + $scan.Status + '), started ' + (Format-ShareAclTreeTimestamp $scan.StartedUtc)
    $completed = Format-ShareAclTreeTimestamp $scan.CompletedUtc
    if ($null -ne $completed) { $scanLine += ', completed ' + $completed }
    $scanLine += ', ' + ([long]$scan.ErrorCount).ToString('N0', $invariant) + ' error(s) logged'
    $header.Add($scanLine)
    if (-not [string]::IsNullOrWhiteSpace($scan.Operator) -or -not [string]::IsNullOrWhiteSpace($scan.Host)) {
        $collectedBy = if ([string]::IsNullOrWhiteSpace($scan.Operator)) { 'unknown operator' } else { $scan.Operator }
        $collectedOn = if ([string]::IsNullOrWhiteSpace($scan.Host)) { 'unknown host' } else { $scan.Host }
        $header.Add('Collected by ' + $collectedBy + ' on ' + $collectedOn)
    }
    $header.Add('Generated ' + (Format-ShareAclTreeTimestamp $Tree.GeneratedUtc) + ' by ShareACL ' + $Tree.Version)
    $rootText = [string[]]@($scan.Roots | Where-Object { $null -ne $_ })
    $header.Add('Roots: ' + $(if ($rootText.Length -gt 0) { [string]::Join('; ', $rootText) } else { '(none recorded)' }))
    $header.Add('Options: start at ' + $(if ($null -ne $options.RootPath) { $options.RootPath } else { 'all scan roots' }) +
        '; folders: ' + $(if ($options.ChangesOnly) { 'permission changes only' } else { 'all' }) +
        '; depth: ' + $(if ($null -ne $options.MaxDepth) { ([long]$options.MaxDepth).ToString($invariant) } else { 'unlimited' }) +
        '; ACE details: ' + $(if ($options.IncludeAces) { 'yes' } else { 'no' }))
    $header.Add('Stats: ' + ([long]$stats.Shown).ToString('N0', $invariant) + ' folder(s) shown (' +
        ([long]$stats.Context).ToString('N0', $invariant) + ' context), ' +
        ([long]$stats.InheritanceDisabled).ToString('N0', $invariant) + ' inheritance disabled, ' +
        ([long]$stats.WithExplicitAces).ToString('N0', $invariant) + ' with explicit ACEs, ' +
        ([long]$stats.WithErrors).ToString('N0', $invariant) + ' with scan errors, ' +
        ([long]$stats.Reparse).ToString('N0', $invariant) + ' reparse point(s), ' +
        ([long]$stats.Hidden).ToString('N0', $invariant) + ' not shown, ' +
        ([long]$stats.DuplicatesIgnored).ToString('N0', $invariant) + ' duplicate path(s) ignored')
    if ($stats.FlaggedHidden -gt 0) {
        $header.Add('Warning: ' + ([long]$stats.FlaggedHidden).ToString('N0', $invariant) +
            ' folder(s) with permission changes are below the depth limit and not shown.')
    }
    if ($stats.MissingExplicitAces -gt 0) {
        $header.Add('Warning: ' + ([long]$stats.MissingExplicitAces).ToString('N0', $invariant) + ' explicit ACE(s) on ' +
            ([long]$stats.WithMissingAces).ToString('N0', $invariant) + ' folder(s) were counted by the scan but not recorded ' +
            '(collected before ShareACL 1.0; run a new scan).')
    }
    $header.Add('Legend: [NO INHERIT] inheritance disabled; [EXPLICIT n] n explicit ACEs; [ERROR] scan error; ' +
        '[REPARSE] reparse point, not descended; (context) shown to connect the hierarchy')
    $header.Add('')
    $headerLines = [string[]]::new($header.Count)
    for ($h = 0; $h -lt $header.Count; $h++) { $headerLines[$h] = $controlCharacters.Replace([string]$header[$h], ' ') }

    if ($nodes.Length -eq 0) {
        return [string]::Join("`r`n", $headerLines) + "`r`n(No folders were recorded for this export.)"
    }

    # Nodes are stored in pre-order, so one pass renders the diagram. A
    # folder's "more subfolders" line is its last child line and is written
    # once the walk leaves that folder's subtree. The line count is known
    # up front, so lines go straight into an array.
    $childPrefix = [string[]]::new($nodes.Length)
    $isLastLine = [bool[]]::new($nodes.Length)
    $lineCount = $headerLines.Length
    for ($i = 0; $i -lt $nodes.Length; $i++) {
        $node = $nodes[$i]
        $children = $node.Children
        if ($null -ne $children -and $children.Length -gt 0 -and $node.HiddenChildren -eq 0) {
            $isLastLine[$children[$children.Length - 1]] = $true
        }
        $lineCount++
        if ($node.ParentIndex -lt 0 -and $i -gt 0) { $lineCount++ }
        if ($null -ne $node.Error) { $lineCount++ }
        if ($node.MissingExplicitAces -gt 0) { $lineCount++ }
        if ($null -ne $node.Aces) { $lineCount += $node.Aces.Count }
        if ($node.HiddenChildren -gt 0) { $lineCount++ }
    }
    $lines = [string[]]::new($lineCount)
    [Array]::Copy($headerLines, $lines, $headerLines.Length)
    $at = $headerLines.Length
    $pending = [int[]]::new($nodes.Length)
    $pendingCount = 0

    for ($i = 0; $i -lt $nodes.Length; $i++) {
        $node = $nodes[$i]
        while ($pendingCount -gt 0 -and $nodes[$pending[$pendingCount - 1]].Depth -ge $node.Depth) {
            $pendingCount--
            $owner = $pending[$pendingCount]
            $lines[$at] = $childPrefix[$owner] + '└── … ' + ([long]$nodes[$owner].HiddenChildren).ToString('N0', $invariant) + ' more subfolder(s) not shown'
            $at++
        }

        $label = [string]$node.Name
        if ($node.InheritanceDisabled) { $label += ' [NO INHERIT]' }
        if ($node.ExplicitAceCount -gt 0) { $label += ' [EXPLICIT ' + ([long]$node.ExplicitAceCount).ToString('N0', $invariant) + ']' }
        if ($null -ne $node.Error) { $label += ' [ERROR]' }
        if ($node.IsReparsePoint) { $label += ' [REPARSE]' }
        if ($node.IsContext) { $label += ' (context)' }
        $label = $controlCharacters.Replace($label, ' ')

        if ($node.ParentIndex -lt 0) {
            if ($i -gt 0) {
                $lines[$at] = ''
                $at++
            }
            $childPrefix[$i] = ''
            $lines[$at] = $label
        } elseif ($isLastLine[$i]) {
            $parentPrefix = $childPrefix[$node.ParentIndex]
            $lines[$at] = $parentPrefix + '└── ' + $label
            $childPrefix[$i] = $parentPrefix + '    '
        } else {
            $parentPrefix = $childPrefix[$node.ParentIndex]
            $lines[$at] = $parentPrefix + '├── ' + $label
            $childPrefix[$i] = $parentPrefix + '│   '
        }
        $at++

        $detailPrefix = $childPrefix[$i] + '  '
        if (($null -ne $node.Children -and $node.Children.Length -gt 0) -or $node.HiddenChildren -gt 0) {
            $detailPrefix = $childPrefix[$i] + '│ '
        }
        if ($null -ne $node.Error) {
            $lines[$at] = $detailPrefix + $controlCharacters.Replace('! ' + $node.Error, ' ')
            $at++
        }
        if ($node.MissingExplicitAces -gt 0) {
            $lines[$at] = $detailPrefix + '! ' + ([long]$node.MissingExplicitAces).ToString('N0', $invariant) +
                ' explicit ACE(s) counted by the scan but not recorded (collected before ShareACL 1.0; run a new scan)'
            $at++
        }
        foreach ($ace in $node.Aces) {
            $line = '- ' + ([string]$ace.Type).PadRight(5) + '  ' + $ace.Trustee + '  ' + $ace.Rights + '  (' + $ace.AppliesTo + ')'
            if ($ace.IsInherited) {
                if ([string]::IsNullOrWhiteSpace($ace.InheritedFrom)) { $line += '  [inherited]' }
                else { $line += '  [inherited from ' + $ace.InheritedFrom + ']' }
            }
            $lines[$at] = $detailPrefix + $controlCharacters.Replace($line, ' ')
            $at++
        }
        if ($node.HiddenChildren -gt 0) {
            $pending[$pendingCount] = $i
            $pendingCount++
        }
    }
    while ($pendingCount -gt 0) {
        $pendingCount--
        $owner = $pending[$pendingCount]
        $lines[$at] = $childPrefix[$owner] + '└── … ' + ([long]$nodes[$owner].HiddenChildren).ToString('N0', $invariant) + ' more subfolder(s) not shown'
        $at++
    }
    if ($at -ne $lineCount) { throw "Internal error: the text diagram has $at of $lineCount lines." }

    [string]::Join("`r`n", $lines)
}

function ConvertTo-ShareAclFolderTreeHtml {
    <#
        Renders the tree model as one self-contained HTML document. The data is
        embedded as columnar JSON in a non-executable script element and drawn
        lazily by inline JavaScript using textContent only. The page loads no
        external resources and its CSP forbids them.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Tree)

    $nodes = if ($null -eq $Tree.Nodes) { [object[]]::new(0) } else { [object[]]$Tree.Nodes }
    $count = $nodes.Length
    $strings = [System.Collections.Generic.List[string]]::new()
    $stringIndex = [hashtable]::new([System.Collections.IEqualityComparer][StringComparer]::Ordinal)
    $found = 0

    $names = [string[]]::new($count)
    $paths = [string[]]::new($count)
    $parents = [int[]]::new($count)
    $depths = [int[]]::new($count)
    $flags = [int[]]::new($count)
    $explicit = [int[]]::new($count)
    $missing = [int[]]::new($count)
    $hidden = [int[]]::new($count)
    $owners = [int[]]::new($count)
    $ownerSids = [int[]]::new($count)
    $errors = [int[]]::new($count)
    $aceTotal = 0
    foreach ($node in $nodes) { if ($null -ne $node.Aces) { $aceTotal += $node.Aces.Count } }
    $aceNode = [int[]]::new($aceTotal)
    $aceDeny = [int[]]::new($aceTotal)
    $aceTrustee = [int[]]::new($aceTotal)
    $aceSid = [int[]]::new($aceTotal)
    $aceType = [int[]]::new($aceTotal)
    $aceRights = [int[]]::new($aceTotal)
    $aceApplies = [int[]]::new($aceTotal)
    $aceInherited = [int[]]::new($aceTotal)
    $aceFrom = [int[]]::new($aceTotal)

    # Repeated strings (owners, trustees, rights, errors) go into one table and
    # the columns hold indexes into it; -1 means no value.
    $a = 0
    for ($i = 0; $i -lt $count; $i++) {
        $node = $nodes[$i]
        $names[$i] = [string]$node.Name
        $paths[$i] = [string]$node.Path
        $parents[$i] = [int]$node.ParentIndex
        $depths[$i] = [int]$node.Depth
        $explicit[$i] = [int]$node.ExplicitAceCount
        $missing[$i] = [int]$node.MissingExplicitAces
        $hidden[$i] = [int]$node.HiddenChildren
        $bits = 0
        if ($node.InheritanceDisabled) { $bits = $bits -bor 1 }
        if ($node.ExplicitAceCount -gt 0) { $bits = $bits -bor 2 }
        if ($null -ne $node.Error) { $bits = $bits -bor 4 }
        if ($node.IsReparsePoint) { $bits = $bits -bor 8 }
        if ($node.IsContext) { $bits = $bits -bor 16 }
        $flags[$i] = $bits

        $value = $node.Owner
        if ($null -eq $value) { $owners[$i] = -1 }
        elseif ($null -ne ($found = $stringIndex[$value])) { $owners[$i] = $found }
        else { $owners[$i] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

        $value = if ($null -ne $node.PSObject.Properties['OwnerSid']) { $node.OwnerSid } else { $null }
        if ($null -eq $value) { $ownerSids[$i] = -1 }
        elseif ($null -ne ($found = $stringIndex[$value])) { $ownerSids[$i] = $found }
        else { $ownerSids[$i] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

        $value = $node.Error
        if ($null -eq $value) { $errors[$i] = -1 }
        elseif ($null -ne ($found = $stringIndex[$value])) { $errors[$i] = $found }
        else { $errors[$i] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

        if ($null -eq $node.Aces) { continue }
        foreach ($ace in $node.Aces) {
            $aceNode[$a] = $i
            $aceDeny[$a] = if ($ace.Type -eq 'Deny') { 1 } else { 0 }
            $aceInherited[$a] = if ($ace.IsInherited) { 1 } else { 0 }

            $value = [string]$ace.Trustee
            if ($null -ne ($found = $stringIndex[$value])) { $aceTrustee[$a] = $found }
            else { $aceTrustee[$a] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

            $value = [string]$ace.TrusteeSid
            if ($null -ne ($found = $stringIndex[$value])) { $aceSid[$a] = $found }
            else { $aceSid[$a] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

            $value = $ace.PrincipalType
            if ($null -eq $value) { $aceType[$a] = -1 }
            elseif ($null -ne ($found = $stringIndex[$value])) { $aceType[$a] = $found }
            else { $aceType[$a] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

            $value = [string]$ace.Rights
            if ($null -ne ($found = $stringIndex[$value])) { $aceRights[$a] = $found }
            else { $aceRights[$a] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

            $value = [string]$ace.AppliesTo
            if ($null -ne ($found = $stringIndex[$value])) { $aceApplies[$a] = $found }
            else { $aceApplies[$a] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

            $value = $ace.InheritedFrom
            if ([string]::IsNullOrEmpty($value)) { $aceFrom[$a] = -1 }
            elseif ($null -ne ($found = $stringIndex[$value])) { $aceFrom[$a] = $found }
            else { $aceFrom[$a] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }
            $a++
        }
    }

    $groups = if ($null -ne $Tree.PSObject.Properties['Groups'] -and $null -ne $Tree.Groups) { [object[]]$Tree.Groups } else { [object[]]::new(0) }
    $groupCount = $groups.Length
    $groupSid = [int[]]::new($groupCount)
    $groupName = [int[]]::new($groupCount)
    $groupDomain = [int[]]::new($groupCount)
    $groupSam = [int[]]::new($groupCount)
    $groupType = [int[]]::new($groupCount)
    $groupIndexBySid = [hashtable]::new([Math]::Max(1, $groupCount), [System.Collections.IEqualityComparer][StringComparer]::OrdinalIgnoreCase)

    $directTotal = 0
    $indirectTotal = 0
    for ($g = 0; $g -lt $groupCount; $g++) {
        $group = $groups[$g]
        $sidText = [string]$group.Sid
        $groupIndexBySid[$sidText] = $g

        if ($null -ne ($found = $stringIndex[$sidText])) { $groupSid[$g] = $found }
        else { $groupSid[$g] = $strings.Count; $stringIndex[$sidText] = $strings.Count; $strings.Add($sidText) }

        $value = [string]$group.Name
        if ($null -ne ($found = $stringIndex[$value])) { $groupName[$g] = $found }
        else { $groupName[$g] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

        $value = $group.Domain
        if ([string]::IsNullOrEmpty($value)) { $groupDomain[$g] = -1 }
        elseif ($null -ne ($found = $stringIndex[$value])) { $groupDomain[$g] = $found }
        else { $groupDomain[$g] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

        $value = $group.SamAccountName
        if ([string]::IsNullOrEmpty($value)) { $groupSam[$g] = -1 }
        elseif ($null -ne ($found = $stringIndex[$value])) { $groupSam[$g] = $found }
        else { $groupSam[$g] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

        $value = $group.PrincipalType
        if ([string]::IsNullOrEmpty($value)) { $groupType[$g] = -1 }
        elseif ($null -ne ($found = $stringIndex[$value])) { $groupType[$g] = $found }
        else { $groupType[$g] = $strings.Count; $stringIndex[$value] = $strings.Count; $strings.Add($value) }

        if ($null -ne $group.DirectMembers) { $directTotal += $group.DirectMembers.Count }
        if ($null -ne $group.IndirectMembers) { $indirectTotal += $group.IndirectMembers.Count }
    }

    $memberIndexBySid = [hashtable]::new([System.Collections.IEqualityComparer][StringComparer]::OrdinalIgnoreCase)
    $memberSidList = [System.Collections.Generic.List[int]]::new()
    $memberNameList = [System.Collections.Generic.List[int]]::new()
    $memberDomainList = [System.Collections.Generic.List[int]]::new()
    $memberSamList = [System.Collections.Generic.List[int]]::new()
    $memberTypeList = [System.Collections.Generic.List[int]]::new()
    $memberGroupList = [System.Collections.Generic.List[int]]::new()
    $directGroup = [int[]]::new($directTotal)
    $directMember = [int[]]::new($directTotal)
    $indirectGroup = [int[]]::new($indirectTotal)
    $indirectMember = [int[]]::new($indirectTotal)
    $indirectDepth = [int[]]::new($indirectTotal)

    $internMember = {
        param($Member)
        $mSid = [string]$Member.Sid
        $existing = $memberIndexBySid[$mSid]
        if ($null -ne $existing) { return [int]$existing }
        $idx = $memberSidList.Count
        $memberIndexBySid[$mSid] = $idx

        if ($null -ne ($f = $stringIndex[$mSid])) { $memberSidList.Add($f) }
        else { $memberSidList.Add($strings.Count); $stringIndex[$mSid] = $strings.Count; $strings.Add($mSid) }

        $v = [string]$Member.Name
        if ($null -ne ($f = $stringIndex[$v])) { $memberNameList.Add($f) }
        else { $memberNameList.Add($strings.Count); $stringIndex[$v] = $strings.Count; $strings.Add($v) }

        $v = $Member.Domain
        if ([string]::IsNullOrEmpty($v)) { $memberDomainList.Add(-1) }
        elseif ($null -ne ($f = $stringIndex[$v])) { $memberDomainList.Add($f) }
        else { $memberDomainList.Add($strings.Count); $stringIndex[$v] = $strings.Count; $strings.Add($v) }

        $v = $Member.SamAccountName
        if ([string]::IsNullOrEmpty($v)) { $memberSamList.Add(-1) }
        elseif ($null -ne ($f = $stringIndex[$v])) { $memberSamList.Add($f) }
        else { $memberSamList.Add($strings.Count); $stringIndex[$v] = $strings.Count; $strings.Add($v) }

        $v = $Member.PrincipalType
        if ([string]::IsNullOrEmpty($v)) { $memberTypeList.Add(-1) }
        elseif ($null -ne ($f = $stringIndex[$v])) { $memberTypeList.Add($f) }
        else { $memberTypeList.Add($strings.Count); $stringIndex[$v] = $strings.Count; $strings.Add($v) }

        $gIdx = $groupIndexBySid[$mSid]
        $memberGroupList.Add($(if ($null -ne $gIdx) { [int]$gIdx } else { -1 }))
        $idx
    }

    $dPos = 0
    $iPos = 0
    for ($g = 0; $g -lt $groupCount; $g++) {
        $group = $groups[$g]
        if ($null -ne $group.DirectMembers) {
            foreach ($member in $group.DirectMembers) {
                $directGroup[$dPos] = $g
                $directMember[$dPos] = & $internMember $member
                $dPos++
            }
        }
        if ($null -ne $group.IndirectMembers) {
            foreach ($member in $group.IndirectMembers) {
                $indirectGroup[$iPos] = $g
                $indirectMember[$iPos] = & $internMember $member
                $indirectDepth[$iPos] = [int]$member.Depth
                $iPos++
            }
        }
    }

    $scan = $Tree.Scan
    $options = $Tree.Options
    $stats = $Tree.Stats
    $json = [System.Text.StringBuilder]::new()
    [void]$json.Append('{"schema":1,"version":').Append((ConvertTo-ShareAclTreeJsonValue ([string]$Tree.Version)))
    [void]$json.Append(',"generatedUtc":').Append((ConvertTo-ShareAclTreeJsonValue (
        ([datetime]$Tree.GeneratedUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture))))
    [void]$json.Append(',"scan":{"id":').Append((ConvertTo-ShareAclTreeJsonValue ([long]$scan.ScanId)))
    [void]$json.Append(',"status":').Append((ConvertTo-ShareAclTreeJsonValue $scan.Status))
    [void]$json.Append(',"startedUtc":').Append((ConvertTo-ShareAclTreeJsonValue $scan.StartedUtc))
    [void]$json.Append(',"completedUtc":').Append((ConvertTo-ShareAclTreeJsonValue $scan.CompletedUtc))
    [void]$json.Append(',"roots":').Append((ConvertTo-ShareAclTreeJsonStringArray ([string[]]@($scan.Roots | Where-Object { $null -ne $_ }))))
    [void]$json.Append(',"host":').Append((ConvertTo-ShareAclTreeJsonValue $scan.Host))
    [void]$json.Append(',"operator":').Append((ConvertTo-ShareAclTreeJsonValue $scan.Operator))
    [void]$json.Append(',"folderCount":').Append((ConvertTo-ShareAclTreeJsonValue ([long]$scan.FolderCount)))
    [void]$json.Append(',"aceCount":').Append((ConvertTo-ShareAclTreeJsonValue ([long]$scan.AceCount)))
    [void]$json.Append(',"errorCount":').Append((ConvertTo-ShareAclTreeJsonValue ([long]$scan.ErrorCount)))
    [void]$json.Append('},"options":{"rootPath":').Append((ConvertTo-ShareAclTreeJsonValue $options.RootPath))
    [void]$json.Append(',"maxDepth":').Append((ConvertTo-ShareAclTreeJsonValue $(if ($null -ne $options.MaxDepth) { [long]$options.MaxDepth } else { $null })))
    [void]$json.Append(',"changesOnly":').Append((ConvertTo-ShareAclTreeJsonValue ([bool]$options.ChangesOnly)))
    [void]$json.Append(',"includeAces":').Append((ConvertTo-ShareAclTreeJsonValue ([bool]$options.IncludeAces)))
    [void]$json.Append(',"maxNodes":').Append((ConvertTo-ShareAclTreeJsonValue ([long]$options.MaxNodes)))
    [void]$json.Append('},"stats":{')
    $statNames = 'TotalFolders', 'Shown', 'Context', 'InheritanceDisabled', 'WithExplicitAces', 'WithErrors',
        'Reparse', 'Hidden', 'FlaggedHidden', 'DuplicatesIgnored', 'AcesIncluded', 'WithMissingAces', 'MissingExplicitAces'
    for ($s = 0; $s -lt $statNames.Length; $s++) {
        $key = $statNames[$s].Substring(0, 1).ToLowerInvariant() + $statNames[$s].Substring(1)
        if ($s -gt 0) { [void]$json.Append(',') }
        [void]$json.Append('"').Append($key).Append('":').Append((ConvertTo-ShareAclTreeJsonValue ([long]$stats.($statNames[$s]))))
    }
    [void]$json.Append('},"strings":').Append((ConvertTo-ShareAclTreeJsonStringArray $strings.ToArray()))
    [void]$json.Append(',"nodes":{"name":').Append((ConvertTo-ShareAclTreeJsonStringArray $names))
    [void]$json.Append(',"path":').Append((ConvertTo-ShareAclTreeJsonStringArray $paths))
    [void]$json.Append(',"parent":').Append((ConvertTo-ShareAclTreeJsonIntArray $parents))
    [void]$json.Append(',"depth":').Append((ConvertTo-ShareAclTreeJsonIntArray $depths))
    [void]$json.Append(',"flags":').Append((ConvertTo-ShareAclTreeJsonIntArray $flags))
    [void]$json.Append(',"explicit":').Append((ConvertTo-ShareAclTreeJsonIntArray $explicit))
    [void]$json.Append(',"missing":').Append((ConvertTo-ShareAclTreeJsonIntArray $missing))
    [void]$json.Append(',"hidden":').Append((ConvertTo-ShareAclTreeJsonIntArray $hidden))
    [void]$json.Append(',"owner":').Append((ConvertTo-ShareAclTreeJsonIntArray $owners))
    [void]$json.Append(',"ownerSid":').Append((ConvertTo-ShareAclTreeJsonIntArray $ownerSids))
    [void]$json.Append(',"error":').Append((ConvertTo-ShareAclTreeJsonIntArray $errors))
    [void]$json.Append('},"aces":{"node":').Append((ConvertTo-ShareAclTreeJsonIntArray $aceNode))
    [void]$json.Append(',"deny":').Append((ConvertTo-ShareAclTreeJsonIntArray $aceDeny))
    [void]$json.Append(',"trustee":').Append((ConvertTo-ShareAclTreeJsonIntArray $aceTrustee))
    [void]$json.Append(',"sid":').Append((ConvertTo-ShareAclTreeJsonIntArray $aceSid))
    [void]$json.Append(',"principalType":').Append((ConvertTo-ShareAclTreeJsonIntArray $aceType))
    [void]$json.Append(',"rights":').Append((ConvertTo-ShareAclTreeJsonIntArray $aceRights))
    [void]$json.Append(',"appliesTo":').Append((ConvertTo-ShareAclTreeJsonIntArray $aceApplies))
    [void]$json.Append(',"inherited":').Append((ConvertTo-ShareAclTreeJsonIntArray $aceInherited))
    [void]$json.Append(',"from":').Append((ConvertTo-ShareAclTreeJsonIntArray $aceFrom))
    [void]$json.Append('},"groups":{"sid":').Append((ConvertTo-ShareAclTreeJsonIntArray $groupSid))
    [void]$json.Append(',"name":').Append((ConvertTo-ShareAclTreeJsonIntArray $groupName))
    [void]$json.Append(',"domain":').Append((ConvertTo-ShareAclTreeJsonIntArray $groupDomain))
    [void]$json.Append(',"sam":').Append((ConvertTo-ShareAclTreeJsonIntArray $groupSam))
    [void]$json.Append(',"type":').Append((ConvertTo-ShareAclTreeJsonIntArray $groupType))
    [void]$json.Append(',"memberSid":').Append((ConvertTo-ShareAclTreeJsonIntArray $memberSidList.ToArray()))
    [void]$json.Append(',"memberName":').Append((ConvertTo-ShareAclTreeJsonIntArray $memberNameList.ToArray()))
    [void]$json.Append(',"memberDomain":').Append((ConvertTo-ShareAclTreeJsonIntArray $memberDomainList.ToArray()))
    [void]$json.Append(',"memberSam":').Append((ConvertTo-ShareAclTreeJsonIntArray $memberSamList.ToArray()))
    [void]$json.Append(',"memberType":').Append((ConvertTo-ShareAclTreeJsonIntArray $memberTypeList.ToArray()))
    [void]$json.Append(',"memberGroup":').Append((ConvertTo-ShareAclTreeJsonIntArray $memberGroupList.ToArray()))
    [void]$json.Append(',"directGroup":').Append((ConvertTo-ShareAclTreeJsonIntArray $directGroup))
    [void]$json.Append(',"directMember":').Append((ConvertTo-ShareAclTreeJsonIntArray $directMember))
    [void]$json.Append(',"indirectGroup":').Append((ConvertTo-ShareAclTreeJsonIntArray $indirectGroup))
    [void]$json.Append(',"indirectMember":').Append((ConvertTo-ShareAclTreeJsonIntArray $indirectMember))
    [void]$json.Append(',"indirectDepth":').Append((ConvertTo-ShareAclTreeJsonIntArray $indirectDepth))
    [void]$json.Append('}}')

    $title = 'ShareACL folder tree - scan ' + ([long]$scan.ScanId).ToString([cultureinfo]::InvariantCulture)
    $document = [System.Text.StringBuilder]::new($json.Length + 40000)
    [void]$document.Append((Get-ShareAclTreeHtmlHead).Replace('__SHAREACL_TITLE__', [System.Net.WebUtility]::HtmlEncode($title)))
    [void]$document.Append($json.ToString())
    [void]$document.Append((Get-ShareAclTreeHtmlTail))
    $document.ToString()
}

function Test-ShareAclTreeSqliteData {
    <#
        Whether a file starts with the signature of a SQLite database, write-ahead
        log or rollback journal: the SQLite files that hold data. Throws when the
        file cannot be read, so an unreadable file is never taken as safe to
        replace.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Path)

    # The content is checked rather than the file's identity: a signature
    # protects every SQLite file that holds data however its path is spelled
    # (junctions, symbolic and hard links, UNC aliases) without native interop.
    # An -shm file, or a -wal or -journal file that is still empty, holds
    # nothing that SQLite cannot rebuild.
    $header = [byte[]]::new(16)
    $read = 0
    # Share everything so that a file SQLite holds open can still be checked.
    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
        while ($read -lt $header.Length) {
            $count = $stream.Read($header, $read, $header.Length - $read)
            if ($count -eq 0) { break }
            $read += $count
        }
    } finally {
        $stream.Dispose()
    }
    # A database starts with 'SQLite format 3' and a NUL; a write-ahead log
    # with 0x377F0682 or 0x377F0683, big-endian; a rollback journal with
    # D9 D5 05 F9 20 A1 63 D7.
    $hex = [BitConverter]::ToString($header, 0, $read).Replace('-', '')
    $hex -cmatch '^(?:53514C69746520666F726D6174203300|377F068[23]|D9D505F920A163D7)'
}

function Get-ShareAclTreeFileHash {
    # Internal: the SHA-256 of a file's content. It tells the export's own
    # content apart from a file that has taken its place. Shares like
    # Test-ShareAclTreeSqliteData, and throws when the file cannot be read.
    param([string] $Path)

    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
        [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($stream))
    } finally {
        $stream.Dispose()
    }
}

function Remove-ShareAclTreeBackupFile {
    # Internal: deletes a backup that holds nothing worth keeping. Another
    # process, such as a virus scanner or the search indexer, can hold it
    # open for a moment, so sharing failures are retried for about a second.
    # Returns $null once the file is gone, otherwise why it was kept.
    param([string] $Path)

    $deadline = [DateTime]::UtcNow.AddSeconds(1)
    while ($true) {
        try {
            [IO.File]::Delete($Path)
            return $null
        } catch [System.IO.IOException] {
            if ([DateTime]::UtcNow -ge $deadline) { return $_.Exception.GetBaseException().Message }
        } catch {
            return $_.Exception.GetBaseException().Message
        }
        Start-Sleep -Milliseconds 50
    }
}

function Resolve-ShareAclTreeBackup {
    # Internal: settles the file that Publish-ShareAclTreeFile moved aside to
    # Backup. It is deleted only once it is known to hold no SQLite data and
    # the export's content is in place; otherwise it goes back to Target, but
    # only over the export's own content (PublishedHash): a file that has
    # taken the export's place is never replaced or deleted. Returns a
    # warning when a backup that holds nothing worth keeping is left behind.
    param(
        [string] $Backup,
        [string] $Target,
        [bool] $Published,
        [string] $PublishedHash,
        [System.Collections.IDictionary] $Status
    )

    if (-not $Published) {
        # ReplaceFile moved Target aside without renaming the replacement, and
        # publishing the replacement then failed. Put the displaced file back,
        # unless a file created since has taken its place.
        try {
            [IO.File]::Move($Backup, $Target, $false)
        } catch {
            throw "The output file could not be replaced, and the file it displaced could not be put back. It is kept as ${Backup}: $($_.Exception.Message)"
        }
        return
    }

    $isSqlite = $false
    $checkFailure = $null
    try {
        $isSqlite = Test-ShareAclTreeSqliteData $Backup
    } catch {
        $checkFailure = $_.Exception.Message
    }
    if (-not $isSqlite -and $null -eq $checkFailure) {
        $kept = Remove-ShareAclTreeBackupFile $Backup
        if ($null -ne $kept) { "The previous version of the output file could not be deleted and is kept as ${Backup}: $kept" }
        return
    }
    $subject = if ($isSqlite) {
        'The output file became a SQLite database file while the export was running'
    } else {
        'The output file could not be checked for SQLite data after it was replaced'
    }
    $detail = if ($null -ne $checkFailure) { " $checkFailure" } else { '' }

    # Anything at Target other than the export's own content arrived after the
    # export and was not chosen to be replaced, so the displaced file stays in
    # the backup rather than going back over it.
    $exportInPlace = $false
    try { $exportInPlace = (Get-ShareAclTreeFileHash $Target) -ceq $PublishedHash } catch { }
    if (-not $exportInPlace) {
        throw "$subject, and another file took the export's place before it could be put back. It is kept as $Backup, and $Target was left as it is.$detail"
    }

    # A file can still arrive between that check and the swap below, so the
    # swap keeps whatever it displaces from Target instead of deleting it.
    $displaced = Join-Path ([IO.Path]::GetDirectoryName($Target)) ('.shareacl-tree-{0}.bak' -f [guid]::NewGuid().ToString('N'))
    $restoreFailure = $null
    try {
        try {
            # The backup is the displaced file itself, with its own DACL,
            # attributes and streams. ReplaceFile swaps it back without Target
            # ever being missing, and copies back only what it copied from it.
            [IO.File]::Replace($Backup, $Target, $displaced)
        } catch {
            if ([IO.File]::Exists($Target) -or -not [IO.File]::Exists($Backup)) { throw }
            [IO.File]::Move($Backup, $Target, $false)
        }
    } catch {
        $restoreFailure = $_.Exception.Message
    }
    # Recorded before any further command runs, as in Publish-ShareAclTreeFile.
    if ($null -eq $restoreFailure -and $null -ne $Status) { $Status['Committed'] = $false }
    $note = ''
    if ([IO.File]::Exists($displaced)) {
        $exportDisplaced = $false
        try { $exportDisplaced = (Get-ShareAclTreeFileHash $displaced) -ceq $PublishedHash } catch { }
        if (-not $exportDisplaced) {
            $note = " Another file that arrived at $Target while it was being put back is kept as $displaced."
        } else {
            $kept = Remove-ShareAclTreeBackupFile $displaced
            if ($null -ne $kept) { $note = " The export's own file could not be deleted and is kept as ${displaced}: $kept" }
        }
    }
    if ($null -ne $restoreFailure) {
        throw "$subject, and it could not be put back. It is kept as ${Backup}: $restoreFailure$note$detail"
    }
    if ($isSqlite) {
        throw "$subject. It was put back and not replaced: $Target$(if ($note) { ".$note" })"
    }
    throw "$subject, so it was put back: $Target.$note$detail"
}

function Publish-ShareAclTreeFile {
    # Internal: the commit step of Export-ShareAclFolderTree, kept separate so
    # tests can act between writing the temporary file and committing it.
    # Returns warnings about files it had to leave behind.
    param(
        [string] $Temporary,
        [string] $Target,
        [bool] $Replace,
        [System.Threading.CancellationToken] $CancellationToken,
        [System.Collections.IDictionary] $Status
    )

    $warnings = @()
    if ($Replace) {
        $backup = Join-Path ([IO.Path]::GetDirectoryName($Target)) ('.shareacl-tree-{0}.bak' -f [guid]::NewGuid().ToString('N'))
        # Recognises the export's content at Target later, so that a displaced
        # file is only ever put back over the export itself.
        $publishedHash = Get-ShareAclTreeFileHash $Temporary
        # A SQLite file can be moved over Target while the export renders.
        if ([IO.File]::Exists($Target) -and (Test-ShareAclTreeSqliteData $Target)) {
            throw "The output file became a SQLite database file while the export was running and was not replaced: $Target"
        }
    }
    # The last point at which a cancelled export can still leave Target alone.
    if ($CancellationToken.IsCancellationRequested) {
        throw [System.OperationCanceledException]::new('The folder tree export was cancelled.', $CancellationToken)
    }
    if (-not $Replace) {
        try {
            # Never overwrite here: a file created while the export ran was
            # not chosen to be replaced.
            [IO.File]::Move($Temporary, $Target, $false)
        } catch {
            if ([IO.File]::Exists($Target)) { throw "The output file was created while the export was running: $Target" }
            throw
        }
        # Recorded before any command runs: a stopped pipeline ends at the
        # next command, and the caller must still learn that Target has changed.
        if ($null -ne $Status) { $Status['Committed'] = $true }
        return
    }

    $published = $false
    try {
        try {
            # ReplaceFile keeps the existing file's DACL, owner, attributes,
            # streams and encryption. A rename would give the report the
            # folder's inherited permissions instead. The displaced file is
            # kept as a backup until it is known to hold no SQLite data, since
            # one can still arrive between the check above and this call.
            [IO.File]::Replace($Temporary, $Target, $backup)
        } catch {
            # Target was deleted while the export ran, or ReplaceFile moved it
            # aside without renaming the replacement: publish as a new file.
            if ([IO.File]::Exists($Target) -or -not [IO.File]::Exists($Temporary)) { throw }
            [IO.File]::Move($Temporary, $Target, $false)
        }
        $published = $true
        # Recorded before any command runs, as above.
        if ($null -ne $Status) { $Status['Committed'] = $true }
    } finally {
        # finally rather than after the try: a stopped pipeline skips the rest
        # of this function but still runs this, commands included.
        if ([IO.File]::Exists($backup)) {
            $warnings = @(Resolve-ShareAclTreeBackup -Backup $backup -Target $Target -Published $published `
                -PublishedHash $publishedHash -Status $Status)
        }
    }
    $warnings
}

function Test-ShareAclTreeFileEncrypted {
    # Internal: whether a file is encrypted with EFS.
    param([string] $Path)

    [IO.File]::GetAttributes($Path).HasFlag([IO.FileAttributes]::Encrypted)
}

function Protect-ShareAclTreeStagingFile {
    # Internal: encrypts the still empty temporary file with EFS. Kept
    # separate so tests can make encryption fail.
    param([string] $Path)

    [IO.File]::Encrypt($Path)
}

function Write-ShareAclTreeStagingFile {
    # Internal: writes the rendered export to a new temporary file. With
    # Security (the DACL of the file it will replace) the file carries that
    # DACL from the moment it exists, so the report is never readable by
    # anyone that file does not admit, even before it is published. Without
    # it, the file inherits the folder's permissions, as a new output does.
    # EncryptedTarget names the file it will replace when that file is
    # encrypted with EFS: the temporary file is then encrypted while it is
    # still empty, so no part of the report is ever written in plaintext,
    # and nothing is written if it cannot be.
    param(
        [string] $Path,
        [string] $Content,
        [System.Text.Encoding] $Encoding,
        [System.Security.AccessControl.FileSecurity] $Security,
        [string] $EncryptedTarget
    )

    $stream = if ($null -eq $Security) {
        [IO.FileStream]::new($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    } else {
        [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($Path), [IO.FileMode]::CreateNew,
            [System.Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $Security)
    }
    try {
        if (-not [string]::IsNullOrEmpty($EncryptedTarget)) {
            # EFS encrypts a closed file in place.
            $stream.Dispose()
            $stream = $null
            $reason = $null
            try {
                Protect-ShareAclTreeStagingFile $Path
            } catch {
                $reason = $_.Exception.GetBaseException().Message
            }
            if ($null -eq $reason) {
                # Checked with the file open again without sharing, so the
                # file confirmed as encrypted is the file that is written.
                $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None)
                if (-not (Test-ShareAclTreeFileEncrypted $Path)) { $reason = 'EFS did not mark the temporary file as encrypted' }
            }
            if ($null -ne $reason) {
                throw ('The output file is encrypted, and the new report could not be encrypted before writing: {0}. It was not replaced: {1}.' -f
                    $reason.TrimEnd().TrimEnd('.'), $EncryptedTarget)
            }
        }
        # StreamWriter starts with the encoding's preamble, as File.WriteAllText does.
        $writer = [IO.StreamWriter]::new($stream, $Encoding)
        try {
            $writer.Write($Content)
        } finally {
            $writer.Dispose()
        }
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Read-ShareAclTreeTargetSecurity {
    # Internal: the DACL of the output file an export will replace.
    param([string] $Path)

    try {
        [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($Path), [System.Security.AccessControl.AccessControlSections]::Access)
    } catch {
        throw "The permissions of the output file could not be read, so it was not replaced: $Path. $($_.Exception.GetBaseException().Message)"
    }
}

function Export-ShareAclFolderTree {
    <#
        Builds the tree, renders it and writes it atomically: the content goes
        to a temporary file in the destination folder that then replaces
        OutFile, so a failed or cancelled export never leaves a partial or
        damaged file. An existing OutFile is replaced in place, keeping its
        permissions, owner and attributes, and the temporary file carries
        OutFile's DACL from the start; a file that did not exist when the
        export started is never overwritten. When OutFile is encrypted with EFS,
        the temporary file is encrypted before any of the report is written,
        and the export is refused if it cannot be. A SQLite database, write-ahead
        log or rollback journal is never replaced or deleted, including one that
        is moved to OutFile while the export runs.
        Text is written as UTF-8 with a BOM for Notepad and Excel; HTML without.
        The summary's Warnings name files a successful export had to leave
        behind, such as a replaced file that could not be deleted.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Database,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $OutFile,
        [Parameter(Mandatory)] [ValidateSet('Html', 'Text')] [string] $Format,
        [ValidateRange(1, [int]::MaxValue)] [int] $ScanId,
        [string] $RootPath,
        [ValidateRange(0, [int]::MaxValue)] [int] $MaxDepth,
        [switch] $ChangesOnly,
        [switch] $IncludeAces,
        [switch] $ExcludeGroups,
        [ValidateRange(1, [int]::MaxValue)] [int] $MaxNodes = 200000,
        [System.Collections.Concurrent.ConcurrentQueue[object]] $ProgressQueue,
        # Fail instead of replacing an existing OutFile, including one created
        # while the export was running.
        [switch] $NoClobber,
        # Checked between phases and just before OutFile changes. A cancelled
        # export throws OperationCanceledException and leaves OutFile alone.
        [System.Threading.CancellationToken] $CancellationToken = [System.Threading.CancellationToken]::None,
        # Optional. Its Committed entry is set to $true as soon as OutFile has
        # been written, so a caller whose pipeline is stopped afterwards can
        # still tell whether the file changed. It returns to $false if the
        # file the export displaced is a SQLite file and is put back, and
        # stays $true when another file has taken the export's place first.
        [System.Collections.IDictionary] $Status
    )

    $Format = if ($Format -eq 'Html') { 'Html' } else { 'Text' }
    $target = [string]$PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
    $directory = [IO.Path]::GetDirectoryName($target)
    if ([string]::IsNullOrEmpty($directory) -or -not [IO.Directory]::Exists($directory)) {
        throw "The output folder does not exist: $directory"
    }
    if ([IO.Directory]::Exists($target)) { throw "The output path is a folder: $target" }
    # Replacing the audit database or its WAL with an export would destroy data.
    # Check the path and its SQLite side files, then the content, which also
    # catches those files reached through another path and every other SQLite
    # database, write-ahead log and rollback journal. Publish-ShareAclTreeFile
    # checks again when it replaces the file.
    $databasePath = [IO.Path]::GetFullPath([string]$PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Database))
    $fullTarget = [IO.Path]::GetFullPath($target)
    foreach ($databaseFile in $databasePath, "$databasePath-wal", "$databasePath-shm", "$databasePath-journal") {
        if ($fullTarget.Equals($databaseFile, [StringComparison]::OrdinalIgnoreCase)) {
            throw "The output file cannot be the database or one of its SQLite files: $target"
        }
    }
    if ([IO.File]::Exists($target) -and (Test-ShareAclTreeSqliteData $target)) {
        throw "The output file is a SQLite database file and will not be replaced: $target"
    }
    if ($NoClobber -and [IO.File]::Exists($target)) { throw "The output file already exists: $target" }
    # Decided now, so only a file that the caller knew about is replaced.
    $replaceExisting = (-not $NoClobber) -and [IO.File]::Exists($target)
    # The temporary file is created with this DACL, so an export whose file
    # could not be protected fails here, before any work. It is also
    # encrypted before it holds any data when the file it replaces is.
    $targetSecurity = if ($replaceExisting) { Read-ShareAclTreeTargetSecurity $target } else { $null }
    $targetEncrypted = $replaceExisting -and (Test-ShareAclTreeFileEncrypted $target)
    $stopIfCancelled = {
        if ($CancellationToken.IsCancellationRequested) {
            throw [System.OperationCanceledException]::new('The folder tree export was cancelled.', $CancellationToken)
        }
    }
    & $stopIfCancelled

    $treeArguments = @{}
    foreach ($name in 'Database', 'ScanId', 'RootPath', 'MaxDepth', 'ChangesOnly', 'IncludeAces', 'MaxNodes', 'ProgressQueue') {
        if ($PSBoundParameters.ContainsKey($name)) { $treeArguments[$name] = $PSBoundParameters[$name] }
    }
    $treeArguments.MaxNodes = $MaxNodes
    if ($Format -eq 'Text' -or $ExcludeGroups) { $treeArguments.ExcludeGroups = $true }
    $tree = Get-ShareAclFolderTree @treeArguments
    & $stopIfCancelled

    if ($null -ne $ProgressQueue) { $ProgressQueue.Enqueue(@{ Phase = "Rendering $($Format.ToUpperInvariant())"; Current = 0; Total = 0 }) }
    $content = if ($Format -eq 'Html') { ConvertTo-ShareAclFolderTreeHtml -Tree $tree } else { (ConvertTo-ShareAclFolderTreeText -Tree $tree) + "`r`n" }
    $encoding = [System.Text.UTF8Encoding]::new($Format -eq 'Text')
    & $stopIfCancelled

    if ($null -ne $ProgressQueue) { $ProgressQueue.Enqueue(@{ Phase = 'Writing file'; Current = 0; Total = 0 }) }
    # Read again in case the permissions or encryption changed while the
    # export ran. A file deleted since then is published as new with the DACL
    # and encryption it last had.
    if ($replaceExisting -and [IO.File]::Exists($target)) {
        $targetSecurity = Read-ShareAclTreeTargetSecurity $target
        $targetEncrypted = Test-ShareAclTreeFileEncrypted $target
    }
    $encryptedTarget = if ($targetEncrypted) { $target } else { $null }
    $temporary = Join-Path $directory ('.shareacl-tree-{0}.tmp' -f [guid]::NewGuid().ToString('N'))
    $replaced = $false
    $warnings = @()
    try {
        Write-ShareAclTreeStagingFile -Path $temporary -Content $content -Encoding $encoding -Security $targetSecurity -EncryptedTarget $encryptedTarget
        $warnings = @(Publish-ShareAclTreeFile -Temporary $temporary -Target $target -Replace $replaceExisting `
            -CancellationToken $CancellationToken -Status $Status)
        $replaced = $true
    } finally {
        # finally rather than catch: a stopped pipeline (the GUI cancelling the
        # export) skips catch blocks but still runs this cleanup.
        if (-not $replaced -and [IO.File]::Exists($temporary)) {
            try { [IO.File]::Delete($temporary) } catch { }
        }
    }

    [pscustomobject]@{
        Path      = $target
        Format    = $Format
        ScanId    = $tree.Scan.ScanId
        NodeCount = $tree.Nodes.Length
        Stats     = $tree.Stats
        Warnings  = [string[]]$warnings
    }
}

function Get-ShareAclTreeHtmlHead {
    # Internal: the static page up to the opening tag of the data element.
    # The templates contain no data; everything recorded is inserted by the
    # script below with textContent.
    @'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<meta name="generator" content="ShareACL">
<title>__SHAREACL_TITLE__</title>
<link rel="icon" href="data:,">
<style>
:root {
  color-scheme: light;
  --bg: #f5f6f8; --panel: #ffffff; --text: #1b1d24; --muted: #5d6272; --border: #d8dbe3; --line: #e3e5ec;
  --accent: #5a49c6; --accent-soft: #f1eeff; --hover: #f0f1f6; --selected: #e7e3fb; --mark: #fff0a3; --mark-text: #1b1d24;
  --amber-bg: #fff1d4; --amber-fg: #7a4b00; --amber-bd: #eec36a;
  --violet-bg: #ece8ff; --violet-fg: #4433a3; --violet-bd: #b8acf3;
  --red-bg: #fde3e4; --red-fg: #a3192a; --red-bd: #f0a5ac;
  --grey-bg: #eceef2; --grey-fg: #4a4f5c; --grey-bd: #c8cbd5;
  --teal-bg: #e3f4ec; --teal-fg: #185c3f; --teal-bd: #9fd8be;
  --allow: #1f6b4a; --deny: #a3192a;
  --backdrop: rgba(18, 21, 30, 0.45);
  --modal-bar: #f7f8fb;
  --modal-shadow: 0 24px 64px rgba(17, 20, 32, 0.22), 0 4px 16px rgba(17, 20, 32, 0.10);
  --mono: ui-monospace, "Cascadia Mono", Consolas, "Courier New", monospace;
  --sans: "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    color-scheme: dark;
    --bg: #16181f; --panel: #1f222c; --text: #ebebf2; --muted: #a9adbf; --border: #3d4150; --line: #30333f;
    --accent: #c5b8ff; --accent-soft: #2a2544; --hover: #2a2d39; --selected: #373449; --mark: #6b5a12; --mark-text: #fff6d0;
    --amber-bg: #3b2e12; --amber-fg: #f1c579; --amber-bd: #6e5520;
    --violet-bg: #2b2547; --violet-fg: #c5b8ff; --violet-bd: #4d4380;
    --red-bg: #45202a; --red-fg: #ffa3a7; --red-bd: #7a3640;
    --grey-bg: #2c2f3a; --grey-fg: #b2b5c5; --grey-bd: #4a4e5c;
    --teal-bg: #1a352b; --teal-fg: #9bd3bb; --teal-bd: #306350;
    --allow: #9bd3bb; --deny: #ffa3a7;
    --backdrop: rgba(7, 8, 12, 0.72);
    --modal-bar: #1a1d26;
    --modal-shadow: 0 28px 72px rgba(0, 0, 0, 0.58), 0 4px 20px rgba(0, 0, 0, 0.35);
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --bg: #16181f; --panel: #1f222c; --text: #ebebf2; --muted: #a9adbf; --border: #3d4150; --line: #30333f;
  --accent: #c5b8ff; --accent-soft: #2a2544; --hover: #2a2d39; --selected: #373449; --mark: #6b5a12; --mark-text: #fff6d0;
  --amber-bg: #3b2e12; --amber-fg: #f1c579; --amber-bd: #6e5520;
  --violet-bg: #2b2547; --violet-fg: #c5b8ff; --violet-bd: #4d4380;
  --red-bg: #45202a; --red-fg: #ffa3a7; --red-bd: #7a3640;
  --grey-bg: #2c2f3a; --grey-fg: #b2b5c5; --grey-bd: #4a4e5c;
  --teal-bg: #1a352b; --teal-fg: #9bd3bb; --teal-bd: #306350;
  --allow: #9bd3bb; --deny: #ffa3a7;
  --backdrop: rgba(7, 8, 12, 0.72);
  --modal-bar: #1a1d26;
  --modal-shadow: 0 28px 72px rgba(0, 0, 0, 0.58), 0 4px 20px rgba(0, 0, 0, 0.35);
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.45 var(--sans); }
body.modal-open { overflow: hidden; }
.wrap { max-width: 1680px; margin: 0 auto; padding: 0 24px; }
header.page { padding-top: 22px; padding-bottom: 6px; }
.page-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
.brand { color: var(--accent); font-weight: 700; letter-spacing: .08em; text-transform: uppercase; font-size: 12px; }
h1 { margin: 2px 0 8px; font-size: 26px; font-weight: 600; }
.theme-switch { display: inline-flex; align-items: center; gap: 2px; padding: 3px; border: 1px solid var(--border); border-radius: 999px; background: var(--panel); flex: none; margin-top: 2px; }
.theme-opt { display: inline-flex; align-items: center; gap: 5px; padding: 5px 11px; border: 1px solid transparent; border-radius: 999px; background: transparent; color: var(--muted); font-size: 12px; font-weight: 600; line-height: 1.2; cursor: pointer; }
.theme-opt:hover:not(:disabled) { color: var(--text); border-color: transparent; background: var(--hover); }
.theme-opt[aria-pressed="true"] { background: var(--selected); color: var(--accent); border-color: var(--violet-bd); }
.theme-opt[aria-pressed="true"]:hover:not(:disabled) { background: var(--selected); color: var(--accent); border-color: var(--violet-bd); }
.ic { display: inline-block; flex: none; vertical-align: middle; }
.meta { margin: 2px 0; color: var(--muted); overflow-wrap: anywhere; }
.meta strong { color: var(--text); font-weight: 600; }
.mono { font-family: var(--mono); font-size: 13px; }
.notice { margin: 12px 0; padding: 12px 14px; border: 1px solid var(--amber-bd); background: var(--amber-bg); color: var(--amber-fg); border-radius: 8px; }
.summary { padding-top: 6px; padding-bottom: 6px; }
.chips, .legend { display: flex; flex-wrap: wrap; gap: 8px; margin: 8px 0; padding: 0; list-style: none; }
.chip { display: flex; align-items: baseline; gap: 6px; padding: 5px 11px; border: 1px solid var(--border); border-radius: 999px; background: var(--panel); }
.chip b { font-size: 15px; font-variant-numeric: tabular-nums; }
.chip span { color: var(--muted); font-size: 12px; }
.chip.amber { border-color: var(--amber-bd); } .chip.violet { border-color: var(--violet-bd); } .chip.red { border-color: var(--red-bd); }
.legend li { display: flex; align-items: center; gap: 6px; color: var(--muted); font-size: 12px; }
.warning { margin: 6px 0; padding: 8px 12px; border-left: 3px solid var(--amber-bd); background: var(--amber-bg); color: var(--amber-fg); border-radius: 4px; }
.badge { display: inline-block; padding: 0 7px; border: 1px solid; border-radius: 9px; font-size: 11px; font-weight: 600; line-height: 17px; white-space: nowrap; }
.b-noinherit { background: var(--amber-bg); color: var(--amber-fg); border-color: var(--amber-bd); }
.b-explicit { background: var(--violet-bg); color: var(--violet-fg); border-color: var(--violet-bd); }
.b-error { background: var(--red-bg); color: var(--red-fg); border-color: var(--red-bd); }
.b-reparse { background: var(--grey-bg); color: var(--grey-fg); border-color: var(--grey-bd); }
.b-user { background: var(--teal-bg); color: var(--teal-fg); border-color: var(--teal-bd); }
.b-context { background: transparent; color: var(--muted); border-color: var(--grey-bd); border-style: dashed; font-weight: 500; }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding-top: 10px; padding-bottom: 12px; }
.toolbar input[type="search"] { flex: 1 1 320px; min-width: 0; padding: 7px 10px; border: 1px solid var(--border); border-radius: 6px; background: var(--panel); color: var(--text); font: inherit; }
button { padding: 6px 12px; border: 1px solid var(--border); border-radius: 6px; background: var(--panel); color: var(--text); font: inherit; font-weight: 600; cursor: pointer; }
button:hover:not(:disabled) { border-color: var(--accent); }
button:disabled { opacity: .5; cursor: not-allowed; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
#tool-status { color: var(--muted); font-size: 13px; }
.layout { display: grid; grid-template-columns: minmax(0, 5fr) minmax(360px, 4fr); gap: 16px; align-items: start; padding-bottom: 20px; }
.pane { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; }
.tree-pane { height: calc(100vh - 140px); min-height: 380px; overflow: auto; padding: 6px 0; }
.details-pane { position: sticky; top: 12px; max-height: calc(100vh - 24px); overflow: auto; padding: 16px 18px; }
.visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
#tree, #tree ul { list-style: none; margin: 0; padding: 0; }
/* Rows grow with their content and the pane scrolls sideways, so a deep
   folder keeps its whole name instead of being squeezed by the indentation. */
#tree { width: max-content; min-width: 100%; }
#tree ul { margin-left: 15px; padding-left: 6px; border-left: 1px solid var(--line); }
#tree li { outline: none; }
#tree .row { display: flex; align-items: center; gap: 6px; min-height: 26px; padding: 1px 10px 1px 4px; white-space: nowrap; border-radius: 4px; cursor: default; }
#tree .row:hover { background: var(--hover); }
#tree li[aria-selected="true"] > .row { background: var(--selected); }
#tree li:focus > .row { box-shadow: inset 0 0 0 2px var(--accent); }
#tree .twisty { flex: none; width: 18px; color: var(--muted); text-align: center; cursor: pointer; user-select: none; }
#tree li[aria-expanded="false"] > .row > .twisty::before { content: "\25B8"; }
#tree li[aria-expanded="true"] > .row > .twisty::before { content: "\25BE"; }
#tree .name { flex: none; }
#tree li[aria-level="1"] > .row .name { font-family: var(--mono); font-size: 13px; font-weight: 600; }
#tree .row.context .name { color: var(--muted); font-style: italic; }
#tree .row.match .name { background: var(--mark); color: var(--mark-text); border-radius: 3px; padding: 0 2px; }
#tree li.more > .row, #tree li.pager > .row { color: var(--muted); font-style: italic; padding-left: 28px; }
#tree li.pager > .row { color: var(--accent); font-style: normal; font-weight: 600; cursor: pointer; }
.empty { padding: 16px; color: var(--muted); }
.details-pane h2 { margin: 0 0 4px; font-size: 18px; overflow-wrap: anywhere; }
.details-pane h3 { margin: 18px 0 6px; font-size: 14px; }
.details-pane .path { margin: 0 0 10px; color: var(--muted); overflow-wrap: anywhere; }
.details-pane .badges { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
.facts { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 4px 14px; margin: 0; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.error-box { margin: 12px 0 0; padding: 8px 10px; border: 1px solid var(--red-bd); background: var(--red-bg); color: var(--red-fg); border-radius: 6px; overflow-wrap: anywhere; }
.note { margin: 10px 0 0; color: var(--muted); }
.note.missing { padding: 8px 12px; border-left: 3px solid var(--amber-bd); background: var(--amber-bg); color: var(--amber-fg); border-radius: 4px; }
.muted { color: var(--muted); }
/* Paths and SIDs have no break opportunities, so cells may break anywhere;
   otherwise one long token sets a column's minimum width and the table
   overflows the pane (and is cut off in print). With that, column widths
   would follow the longest text, so Trustee and Rights get fixed shares. An
   inherited-from path gets its own full-width line under the ACE. */
table.aces { width: 100%; border-collapse: collapse; font-size: 13px; }
table.aces th { position: sticky; top: -16px; background: var(--panel); text-align: left; color: var(--muted); font-weight: 600; border-bottom: 1px solid var(--border); padding: 6px 8px 6px 0; z-index: 1; }
table.aces th:nth-child(2) { width: 32%; }
table.aces th:nth-child(3) { width: 23%; }
table.aces td { vertical-align: top; border-bottom: 1px solid var(--line); padding: 6px 8px 6px 0; overflow-wrap: anywhere; }
table.aces td:first-child, table.aces td.source { white-space: nowrap; }
table.aces td.applies { min-width: 9em; }
table.aces tr.has-from > td { border-bottom: none; padding-bottom: 0; }
table.aces tr.from > td { padding-top: 2px; color: var(--muted); font-size: 12px; word-break: break-all; }
table.aces .allow { color: var(--allow); font-weight: 600; }
table.aces .deny { color: var(--deny); font-weight: 700; }
table.aces .sid { display: block; color: var(--muted); font-family: var(--mono); font-size: 11px; margin-top: 2px; }
.group-link { display: inline; max-width: 100%; padding: 0; border: 0; border-radius: 3px; background: none; color: var(--accent); font: inherit; font-weight: 600; text-align: left; cursor: pointer; overflow-wrap: anywhere; text-decoration: underline; text-decoration-style: dotted; text-decoration-color: var(--violet-bd); text-underline-offset: 3px; }
.group-link:hover:not(:disabled) { border-color: transparent; text-decoration-style: solid; text-decoration-color: var(--accent); }
.group-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; margin-top: 3px; font-size: 11px; color: var(--muted); cursor: pointer; }
.group-meta:hover .group-count { color: var(--text); }
.b-mini { padding: 0 5px; font-size: 10px; line-height: 15px; border-radius: 7px; }
/* Group membership modal */
.modal-backdrop[hidden] { display: none; }
.modal-backdrop { position: fixed; inset: 0; z-index: 1000; display: flex; align-items: center; justify-content: center; padding: 20px; background: var(--backdrop); backdrop-filter: blur(2px); }
.modal-dialog { width: min(740px, 100%); max-height: calc(100vh - 40px); display: flex; flex-direction: column; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; box-shadow: var(--modal-shadow); overflow: hidden; outline: none; }
.gm-topbar { display: flex; align-items: center; gap: 10px; padding: 10px 14px; background: var(--modal-bar); border-bottom: 1px solid var(--line); }
.gm-back { display: inline-flex; align-items: center; gap: 4px; flex: none; padding: 5px 10px 5px 7px; font-size: 13px; border-radius: 6px; }
.gm-nav { flex: 1 1 auto; min-width: 0; }
.gm-crumbs { display: flex; flex-wrap: wrap; align-items: center; gap: 2px 0; list-style: none; margin: 0; padding: 0; font-size: 13px; }
.gm-crumbs li { display: inline-flex; align-items: center; max-width: 100%; min-width: 0; }
.gm-crumbs li + li::before { content: "\203A"; margin: 0 7px; color: var(--muted); font-size: 14px; line-height: 1; }
.gm-crumb { padding: 2px 6px; border: 1px solid transparent; border-radius: 5px; background: transparent; color: var(--accent); font: inherit; font-weight: 500; max-width: 100%; overflow-wrap: anywhere; text-align: left; }
.gm-crumb:hover:not(:disabled) { background: var(--hover); border-color: transparent; text-decoration: underline; text-underline-offset: 2px; }
.gm-crumb-current { padding: 2px 4px; color: var(--text); font-weight: 600; overflow-wrap: anywhere; }
.gm-close { display: inline-flex; align-items: center; justify-content: center; flex: none; width: 30px; height: 30px; padding: 0; border-radius: 6px; color: var(--muted); }
.gm-close:hover:not(:disabled) { color: var(--text); background: var(--hover); }
.gm-header { padding: 16px 20px 14px; border-bottom: 1px solid var(--line); }
.gm-title-row { display: flex; align-items: flex-start; gap: 12px; }
.gm-title-icon { display: flex; align-items: center; justify-content: center; flex: none; width: 38px; height: 38px; border-radius: 9px; border: 1px solid var(--violet-bd); background: var(--violet-bg); color: var(--violet-fg); margin-top: 1px; }
.gm-title-text { flex: 1 1 auto; min-width: 0; }
.gm-title-line { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.gm-header h2 { margin: 0; font-size: 18px; font-weight: 600; line-height: 1.3; overflow-wrap: anywhere; }
.gm-sub { margin: 3px 0 0; color: var(--muted); font-size: 12px; overflow-wrap: anywhere; }
.gm-stats { display: flex; flex-wrap: wrap; gap: 6px; list-style: none; margin: 12px 0 0; padding: 0; }
.gm-stats .chip { padding: 3px 10px; }
.gm-stats .chip b { font-size: 13px; }
.gm-stats .chip span { font-size: 12px; }
.gm-filter-wrap { margin-top: 12px; }
.gm-filter-wrap input[type="search"] { width: 100%; padding: 7px 10px; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: var(--text); font: inherit; font-size: 13px; }
.gm-body { flex: 1 1 auto; overflow-y: auto; padding: 8px 0; min-height: 140px; }
.gm-list { list-style: none; margin: 0; padding: 0; }
.gm-list > li { border-bottom: 1px solid var(--line); }
.gm-list > li:last-child { border-bottom: none; }
.gm-row { display: flex; align-items: center; gap: 12px; width: 100%; padding: 10px 20px; border: 0; border-radius: 0; background: transparent; color: var(--text); font: inherit; font-weight: 400; text-align: left; }
button.gm-row-group { cursor: pointer; transition: background .1s; }
button.gm-row-group:hover:not(:disabled) { background: var(--hover); border-color: transparent; }
button.gm-row-group:hover:not(:disabled) .gm-chevron { transform: translateX(2px); color: var(--accent); }
button.gm-row-group:focus-visible { outline: none; box-shadow: inset 0 0 0 2px var(--accent); }
.gm-avatar { display: flex; align-items: center; justify-content: center; flex: none; width: 30px; height: 30px; border-radius: 7px; border: 1px solid var(--grey-bd); background: var(--grey-bg); color: var(--grey-fg); }
.gm-avatar.t-group { border-color: var(--violet-bd); background: var(--violet-bg); color: var(--violet-fg); }
.gm-avatar.t-user { border-color: var(--teal-bd); background: var(--teal-bg); color: var(--teal-fg); }
.gm-avatar.t-orphan { border-color: var(--red-bd); background: var(--red-bg); color: var(--red-fg); }
.gm-avatar.t-warn { border-color: var(--amber-bd); background: var(--amber-bg); color: var(--amber-fg); }
.gm-info { flex: 1 1 auto; min-width: 0; }
.gm-name { display: block; font-weight: 500; overflow-wrap: anywhere; }
button.gm-row-group .gm-name { color: var(--accent); font-weight: 600; }
.gm-meta { display: block; margin-top: 1px; color: var(--muted); font-family: var(--mono); font-size: 11px; overflow-wrap: anywhere; }
.gm-end { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 6px 8px; flex: none; }
.gm-count { color: var(--muted); font-size: 12px; white-space: nowrap; font-variant-numeric: tabular-nums; }
.gm-chevron { color: var(--muted); transition: transform .12s, color .12s; }
.gm-empty { padding: 28px 24px; text-align: center; }
.gm-empty-title { margin: 0 0 6px; font-weight: 600; font-size: 15px; color: var(--text); }
.gm-empty-desc { margin: 0 auto; max-width: 440px; color: var(--muted); font-size: 13px; }
.gm-more-wrap { padding: 12px 20px; text-align: center; border-top: 1px solid var(--line); }
.gm-more-btn { font-size: 13px; color: var(--accent); }
.gm-indirect { margin-top: 6px; padding-top: 10px; border-top: 1px solid var(--border); }
.gm-section-title { margin: 0; padding: 0 20px; font-size: 12px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; color: var(--muted); }
.gm-section-note { margin: 4px 0 8px; padding: 0 20px; font-size: 12px; color: var(--muted); }
.gm-footer { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 16px 10px 20px; background: var(--modal-bar); border-top: 1px solid var(--line); }
.gm-status { color: var(--muted); font-size: 12px; min-width: 0; }
footer { padding-bottom: 24px; color: var(--muted); font-size: 12px; }
@media (max-width: 900px) {
  .wrap { padding: 0 12px; }
  .layout { grid-template-columns: minmax(0, 1fr); }
  .tree-pane { height: 62vh; min-height: 260px; }
  .details-pane { position: static; max-height: none; }
}
@media (max-width: 640px) {
  .modal-backdrop { padding: 10px; }
  .modal-dialog { max-height: calc(100vh - 20px); }
  .gm-header { padding: 12px 14px; }
  .gm-row { padding: 9px 14px; flex-wrap: wrap; gap: 8px 10px; }
  .gm-end { width: 100%; justify-content: flex-start; padding-left: 40px; }
}
@media print {
  :root, :root[data-theme="dark"], :root[data-theme="light"] {
    color-scheme: light;
    --bg: #ffffff; --panel: #ffffff; --text: #000000; --muted: #333333; --border: #999999; --line: #cccccc;
    --accent: #000000; --accent-soft: #ffffff; --hover: transparent; --selected: transparent; --mark: #ffef99; --mark-text: #000000;
    --amber-bg: #ffffff; --amber-fg: #000000; --amber-bd: #000000; --violet-bg: #ffffff; --violet-fg: #000000; --violet-bd: #000000;
    --red-bg: #ffffff; --red-fg: #000000; --red-bd: #000000; --grey-bg: #ffffff; --grey-fg: #000000; --grey-bd: #777777;
    --teal-bg: #ffffff; --teal-fg: #000000; --teal-bd: #777777;
    --allow: #000000; --deny: #000000;
  }
  body { font-size: 10pt; }
  .toolbar, .theme-switch, .modal-backdrop, noscript { display: none !important; }
  .layout { display: block; }
  .tree-pane, .details-pane { height: auto; min-height: 0; max-height: none; overflow: visible; position: static; border: none; }
  .details-pane { break-before: page; }
  /* Paper cannot scroll sideways: indent less and wrap names instead. */
  #tree { width: auto; min-width: 0; }
  #tree ul { margin-left: 7px; padding-left: 5px; }
  #tree .row { white-space: normal; }
  #tree .name { flex: 0 1 auto; min-width: 6em; overflow-wrap: anywhere; }
  #tree li:focus > .row { box-shadow: none; }
  .group-link { text-decoration: none; }
  table.aces th { position: static; }
  table.aces tr { break-inside: avoid; }
}
</style>
</head>
<body>
<header class="page wrap">
  <div class="page-head">
    <div>
      <div class="brand">ShareACL</div>
      <h1>Folder tree</h1>
    </div>
    <div class="theme-switch" role="group" aria-label="Color theme">
      <button type="button" class="theme-opt" id="btn-theme-light" data-theme-choice="light" aria-pressed="false">
        <svg class="ic" viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><circle cx="8" cy="8" r="3" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 1.5v1.8M8 12.7v1.8M1.5 8h1.8M12.7 8h1.8M3.4 3.4l1.3 1.3M11.3 11.3l1.3 1.3M12.6 3.4l-1.3 1.3M4.7 11.3l-1.3 1.3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>
        <span>Light</span>
      </button>
      <button type="button" class="theme-opt" id="btn-theme-dark" data-theme-choice="dark" aria-pressed="false">
        <svg class="ic" viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path d="M13.3 9.7A5.6 5.6 0 0 1 6.3 2.7a5.6 5.6 0 1 0 7 7Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/></svg>
        <span>Dark</span>
      </button>
    </div>
  </div>
  <p class="meta" id="scan-line"></p>
  <p class="meta mono" id="roots-line"></p>
  <p class="meta" id="generated-line"></p>
  <p class="meta" id="options-line"></p>
</header>
<noscript><div class="wrap"><div class="notice">JavaScript is required for the interactive view of this folder tree. Allow scripts for this file, or export the tree from ShareACL as a text diagram instead.</div></div></noscript>
<section class="summary wrap" aria-label="Summary">
  <ul class="chips" id="stats"></ul>
  <p class="warning" id="warning" hidden></p>
  <p class="warning" id="warning-missing" hidden></p>
  <ul class="legend" aria-label="Legend">
    <li><span class="badge b-noinherit">NO INHERIT</span>Inheritance disabled</li>
    <li><span class="badge b-explicit">EXPLICIT n</span>Explicit ACEs on the folder</li>
    <li><span class="badge b-error">ERROR</span>Scan error</li>
    <li><span class="badge b-reparse">REPARSE</span>Reparse point, not descended</li>
    <li><span class="badge b-context">context</span>No permission change; shown to connect the hierarchy</li>
  </ul>
</section>
<div class="toolbar wrap" role="toolbar" aria-label="Tree tools">
  <label class="visually-hidden" for="search">Search full folder paths</label>
  <input id="search" type="search" placeholder="Search full paths, then press Enter" autocomplete="off" spellcheck="false">
  <button type="button" id="btn-search">Search</button>
  <button type="button" id="btn-reveal">Reveal changes</button>
  <button type="button" id="btn-expand">Expand all</button>
  <button type="button" id="btn-collapse">Collapse all</button>
  <span id="tool-status" role="status" aria-live="polite"></span>
</div>
<main class="layout wrap">
  <section class="pane tree-pane" aria-label="Folders">
    <ul id="tree" role="tree" aria-label="Folder tree"></ul>
    <p class="empty" id="tree-empty" hidden></p>
  </section>
  <aside class="pane details-pane" aria-label="Folder details">
    <p class="muted" id="details-empty">Select a folder to see its permissions.</p>
    <div id="details" hidden>
      <h2 id="d-name"></h2>
      <p class="path mono" id="d-path"></p>
      <div class="badges" id="d-badges"></div>
      <dl class="facts">
        <dt>Inheritance</dt><dd id="d-inheritance"></dd>
        <dt>Explicit ACEs</dt><dd id="d-explicit"></dd>
        <dt>Owner</dt><dd id="d-owner"></dd>
        <dt>Depth</dt><dd id="d-depth"></dd>
      </dl>
      <p class="error-box" id="d-error" hidden></p>
      <p class="note" id="d-hidden" hidden></p>
      <p class="note" id="d-context" hidden></p>
      <h3>Access control entries</h3>
      <p class="note" id="d-ace-note"></p>
      <p class="note missing" id="d-ace-missing" hidden></p>
      <table class="aces" id="d-aces" hidden>
        <thead><tr><th scope="col">Type</th><th scope="col">Trustee</th><th scope="col">Rights</th><th scope="col">Applies to</th><th scope="col" id="d-ace-source">Source</th></tr></thead>
        <tbody id="d-ace-rows"></tbody>
      </table>
    </div>
  </aside>
</main>
<footer class="wrap">Generated by ShareACL. This file is self-contained and makes no network requests.</footer>
<div class="modal-backdrop" id="group-modal" hidden>
  <div class="modal-dialog" id="gm-dialog" role="dialog" aria-modal="true" aria-labelledby="gm-title" tabindex="-1">
    <div class="gm-topbar">
      <button type="button" class="gm-back" id="gm-back" disabled>
        <svg class="ic" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M9.8 3.2L5 8l4.8 4.8" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>
        <span>Back</span>
      </button>
      <nav class="gm-nav" aria-label="Group hierarchy">
        <ol class="gm-crumbs" id="gm-breadcrumbs"></ol>
      </nav>
      <button type="button" class="gm-close" id="gm-close" aria-label="Close group members dialog" title="Close (Esc)">
        <svg class="ic" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true"><path d="M4 4l8 8M12 4l-8 8" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>
      </button>
    </div>
    <div class="gm-header">
      <div class="gm-title-row">
        <div class="gm-title-icon" aria-hidden="true">
          <svg class="ic" viewBox="0 0 16 16" width="18" height="18"><circle cx="6" cy="5.5" r="2.3" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M2 13.2c0-2.1 1.8-3.4 4-3.4s4 1.3 4 3.4" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/><circle cx="11.2" cy="6.2" r="1.8" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M10.4 10c1.7.2 3.1 1.2 3.6 3.1" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>
        </div>
        <div class="gm-title-text">
          <div class="gm-title-line">
            <h2 id="gm-title"></h2>
            <span class="badge b-explicit" id="gm-type-badge"></span>
          </div>
          <p class="gm-sub mono" id="gm-sub"></p>
        </div>
      </div>
      <ul class="gm-stats" id="gm-stats"></ul>
      <div class="gm-filter-wrap" id="gm-filter-wrap" hidden>
        <label class="visually-hidden" for="gm-filter">Filter group members</label>
        <input id="gm-filter" type="search" placeholder="Filter members by name, account, SID, or type…" autocomplete="off" spellcheck="false">
      </div>
    </div>
    <div class="gm-body" id="gm-body">
      <div class="gm-empty" id="gm-empty" hidden>
        <p class="gm-empty-title" id="gm-empty-title"></p>
        <p class="gm-empty-desc" id="gm-empty-desc"></p>
      </div>
      <ul class="gm-list" id="gm-list" aria-label="Group members"></ul>
      <div class="gm-more-wrap" id="gm-more-wrap" hidden>
        <button type="button" class="gm-more-btn" id="gm-more-btn"></button>
      </div>
      <section class="gm-indirect" id="gm-indirect" hidden>
        <h3 class="gm-section-title" id="gm-indirect-title"></h3>
        <p class="gm-section-note">Recorded transitively by an earlier resolver run. Re-run the resolver to inspect nested groups individually.</p>
        <ul class="gm-list" id="gm-indirect-list"></ul>
        <div class="gm-more-wrap" id="gm-indirect-more-wrap" hidden>
          <button type="button" class="gm-more-btn" id="gm-indirect-more-btn"></button>
        </div>
      </section>
    </div>
    <div class="gm-footer">
      <span class="gm-status" id="gm-status" role="status" aria-live="polite"></span>
      <button type="button" id="gm-close-footer">Close</button>
    </div>
  </div>
</div>
<div id="icon-bank" hidden aria-hidden="true">
  <svg class="ic ic-group" viewBox="0 0 16 16" width="15" height="15"><circle cx="6" cy="5.5" r="2.2" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M2.2 13c0-2 1.7-3.2 3.8-3.2S9.8 11 9.8 13" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/><circle cx="11.2" cy="6.2" r="1.7" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M10.4 10c1.6.2 3 1.1 3.4 2.9" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>
  <svg class="ic ic-user" viewBox="0 0 16 16" width="15" height="15"><circle cx="8" cy="5.4" r="2.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M3 13.2c0-2.3 2.2-3.7 5-3.7s5 1.4 5 3.7" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>
  <svg class="ic ic-computer" viewBox="0 0 16 16" width="15" height="15"><rect x="2.2" y="3" width="11.6" height="8" rx="1.3" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M5.5 13.2h5M8 11v2.2" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>
  <svg class="ic ic-shield" viewBox="0 0 16 16" width="15" height="15"><path d="M8 2.2L3.2 4.1v3.7c0 3 2 5.2 4.8 6 2.8-.8 4.8-3 4.8-6V4.1L8 2.2Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/></svg>
  <svg class="ic ic-warn" viewBox="0 0 16 16" width="15" height="15"><path d="M8 2.5L2.2 13h11.6L8 2.5Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M8 6.4v3.1M8 11.4h.01" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>
  <svg class="ic ic-chevron" viewBox="0 0 16 16" width="14" height="14"><path d="M6.2 3.5L10.7 8l-4.5 4.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
</div>
<script type="application/json" id="shareacl-tree">
'@
}

function Get-ShareAclTreeHtmlTail {
    # Internal: the static page after the data element, including the viewer script.
    @'
</script>
<script>
(function () {
  'use strict';
  var PAGE = 1000, SEARCH_LIMIT = 200, REVEAL_LIMIT = 2000, EXPAND_ALL_LIMIT = 5000, MODAL_PAGE = 200;
  // Search and Reveal changes may add at most this many tree items each, so
  // matches spread over many large folders cannot build the whole tree.
  var RENDER_BUDGET = 20000;
  var NO_INHERIT = 1, EXPLICIT = 2, ERROR = 4, REPARSE = 8, CONTEXT = 16, CHANGES = 7;

  function byId(id) { return document.getElementById(id); }
  function make(tag, className, text) {
    var element = document.createElement(tag);
    if (className) { element.className = className; }
    if (text !== undefined && text !== null) { element.textContent = String(text); }
    return element;
  }
  function fmt(value) { return Number(value).toLocaleString('en-US'); }
  function plural(value, one, many) { return fmt(value) + ' ' + (value === 1 ? one : many); }
  function pad(value) { return (value < 10 ? '0' : '') + value; }
  function utc(value) {
    if (!value) { return ''; }
    var date = new Date(value);
    if (isNaN(date.getTime())) { return String(value); }
    return date.getUTCFullYear() + '-' + pad(date.getUTCMonth() + 1) + '-' + pad(date.getUTCDate()) + ' ' +
      pad(date.getUTCHours()) + ':' + pad(date.getUTCMinutes()) + ':' + pad(date.getUTCSeconds()) + ' UTC';
  }
  function setText(id, text) { byId(id).textContent = text; }
  function fail(message) {
    var empty = byId('tree-empty');
    empty.textContent = message;
    empty.hidden = false;
    ['search', 'btn-search', 'btn-reveal', 'btn-expand', 'btn-collapse'].forEach(function (id) { byId(id).disabled = true; });
  }

  // Light / dark mode switcher (works even on empty or malformed exports).
  var THEME_KEY = 'shareacl-tree-theme';
  var darkMedia = typeof window.matchMedia === 'function' ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  var lightBtn = byId('btn-theme-light'), darkBtn = byId('btn-theme-dark');
  function currentTheme() {
    var explicit = document.documentElement.getAttribute('data-theme');
    if (explicit === 'light' || explicit === 'dark') { return explicit; }
    return darkMedia && darkMedia.matches ? 'dark' : 'light';
  }
  function syncThemeButtons() {
    var active = currentTheme();
    if (lightBtn) { lightBtn.setAttribute('aria-pressed', active === 'light' ? 'true' : 'false'); }
    if (darkBtn) { darkBtn.setAttribute('aria-pressed', active === 'dark' ? 'true' : 'false'); }
  }
  function applyTheme(choice, persist) {
    if (choice !== 'light' && choice !== 'dark') { return; }
    document.documentElement.setAttribute('data-theme', choice);
    if (persist) {
      try { window.localStorage.setItem(THEME_KEY, choice); } catch (_) { }
    }
    syncThemeButtons();
  }
  try {
    var savedTheme = window.localStorage.getItem(THEME_KEY);
    if (savedTheme === 'light' || savedTheme === 'dark') {
      document.documentElement.setAttribute('data-theme', savedTheme);
    }
  } catch (_) { }
  syncThemeButtons();
  if (lightBtn) { lightBtn.addEventListener('click', function () { applyTheme('light', true); }); }
  if (darkBtn) { darkBtn.addEventListener('click', function () { applyTheme('dark', true); }); }
  if (darkMedia && typeof darkMedia.addEventListener === 'function') {
    darkMedia.addEventListener('change', function () {
      if (!document.documentElement.hasAttribute('data-theme')) { syncThemeButtons(); }
    });
  }

  var data;
  try {
    data = JSON.parse(byId('shareacl-tree').textContent);
  } catch (problem) {
    fail('The embedded folder data could not be read (' + problem.message + ').');
    return;
  }

  var strings = data.strings, nodes = data.nodes, aces = data.aces, options = data.options, stats = data.stats, scan = data.scan;
  var groups = data.groups || {
    sid: [], name: [], domain: [], sam: [], type: [],
    memberSid: [], memberName: [], memberDomain: [], memberSam: [], memberType: [], memberGroup: [],
    directGroup: [], directMember: [], indirectGroup: [], indirectMember: [], indirectDepth: []
  };
  var count = nodes.name.length;
  function text(index) { return index >= 0 ? strings[index] : null; }

  var kids = new Array(count), roots = [], position = new Int32Array(count), i, k;
  for (i = 0; i < count; i++) {
    var parent = nodes.parent[i];
    if (parent < 0) { position[i] = roots.length; roots.push(i); }
    else { if (!kids[parent]) { kids[parent] = []; } position[i] = kids[parent].length; kids[parent].push(i); }
  }
  var aceFirst = new Int32Array(count + 1);
  for (i = 0; i < aces.node.length; i++) { aceFirst[aces.node[i] + 1]++; }
  for (i = 0; i < count; i++) { aceFirst[i + 1] += aceFirst[i]; }

  // Group membership index.
  var groupCount = groups.sid.length;
  var groupBySid = Object.create(null);
  var directOf = new Array(groupCount);
  var indirectOf = new Array(groupCount);
  var groupCountsCache = new Array(groupCount);
  for (i = 0; i < groupCount; i++) {
    var gSidKey = text(groups.sid[i]);
    if (gSidKey) { groupBySid[gSidKey.toLowerCase()] = i; }
    directOf[i] = [];
    indirectOf[i] = [];
  }
  for (i = 0; i < groups.directGroup.length; i++) {
    directOf[groups.directGroup[i]].push(groups.directMember[i]);
  }
  for (i = 0; i < groups.indirectGroup.length; i++) {
    indirectOf[groups.indirectGroup[i]].push({ m: groups.indirectMember[i], depth: groups.indirectDepth[i] });
  }
  function findGroupIndex(sid) {
    if (!sid) { return -1; }
    var idx = groupBySid[String(sid).toLowerCase()];
    return idx === undefined ? -1 : idx;
  }
  function getGroupCounts(g) {
    if (groupCountsCache[g]) { return groupCountsCache[g]; }
    var direct = directOf[g] || [];
    var directGroups = 0;
    for (var d = 0; d < direct.length; d++) {
      if (groups.memberGroup[direct[d]] >= 0) { directGroups++; }
    }
    var seenSids = Object.create(null);
    var rootSid = text(groups.sid[g]);
    if (rootSid) { seenSids[rootSid.toLowerCase()] = true; }
    var visited = Object.create(null);
    visited[g] = true;
    var queue = [g], head = 0, uniqueAll = 0;
    while (head < queue.length) {
      var cur = queue[head++];
      var list = directOf[cur] || [];
      for (var j = 0; j < list.length; j++) {
        var m = list[j];
        var mSid = text(groups.memberSid[m]);
        var mKey = mSid ? mSid.toLowerCase() : null;
        if (mKey && !seenSids[mKey]) {
          seenSids[mKey] = true;
          uniqueAll++;
        }
        var mg = groups.memberGroup[m];
        if (mg >= 0 && !visited[mg]) {
          visited[mg] = true;
          queue.push(mg);
        }
      }
      var ind = indirectOf[cur] || [];
      for (var t = 0; t < ind.length; t++) {
        var imSid = text(groups.memberSid[ind[t].m]);
        var imKey = imSid ? imSid.toLowerCase() : null;
        if (imKey && !seenSids[imKey]) {
          seenSids[imKey] = true;
          uniqueAll++;
        }
      }
    }
    var summary = {
      direct: direct.length,
      directGroups: directGroups,
      indirect: (indirectOf[g] || []).length,
      totalUnique: uniqueAll
    };
    groupCountsCache[g] = summary;
    return summary;
  }
  function formatGroupCount(counts) {
    if (counts.direct > 0) {
      if (counts.totalUnique > counts.direct) {
        return fmt(counts.direct) + ' direct (' + fmt(counts.totalUnique) + ' total)';
      }
      return plural(counts.direct, 'member', 'members');
    }
    if (counts.indirect > 0) {
      return fmt(counts.indirect) + ' indirect';
    }
    return '0 recorded';
  }
  function formatAccountSubtitle(name, domain, sam, sid) {
    var parts = [];
    var account = domain && sam ? (domain + '\\' + sam) : (sam || null);
    if (account) {
      var lowerName = name ? name.toLowerCase() : '';
      var lowerAccount = account.toLowerCase();
      var lowerSam = sam ? sam.toLowerCase() : '';
      if (lowerAccount !== lowerName && lowerSam !== lowerName) {
        parts.push(account);
      }
    }
    if (sid && (!name || sid.toLowerCase() !== name.toLowerCase())) {
      parts.push(sid);
    }
    return parts.join(' · ');
  }
  function principalTypeLabel(type) {
    if (!type) { return 'Unresolved'; }
    if (type === 'ForeignSecurityPrincipal') { return 'Foreign principal'; }
    if (type === 'WellKnown') { return 'Well-known'; }
    return type;
  }
  function principalTypeBadgeClass(type, isGroup) {
    if (isGroup || type === 'Group') { return 'badge b-explicit'; }
    if (type === 'User') { return 'badge b-user'; }
    if (type === 'Orphaned') { return 'badge b-error'; }
    if (type === 'Unknown' || type === 'ForeignSecurityPrincipal') { return 'badge b-noinherit'; }
    if (!type) { return 'badge b-context'; }
    return 'badge b-reparse';
  }

  var iconBank = byId('icon-bank');
  function cloneIcon(className) {
    var template = iconBank ? iconBank.querySelector('.' + className) : null;
    return template ? template.cloneNode(true) : null;
  }
  function avatarFor(type, isGroup) {
    var cls = 'gm-avatar', icon = 'ic-shield';
    if (isGroup || type === 'Group') { cls += ' t-group'; icon = 'ic-group'; }
    else if (type === 'User') { cls += ' t-user'; icon = 'ic-user'; }
    else if (type === 'Computer') { icon = 'ic-computer'; }
    else if (type === 'Orphaned') { cls += ' t-orphan'; icon = 'ic-warn'; }
    else if (type === 'Unknown' || type === 'ForeignSecurityPrincipal' || !type) { cls += ' t-warn'; icon = 'ic-warn'; }
    var box = make('span', cls);
    box.setAttribute('aria-hidden', 'true');
    var svg = cloneIcon(icon);
    if (svg) { box.appendChild(svg); }
    return box;
  }

  // Group membership modal.
  var modalBackdrop = byId('group-modal');
  var modalDialog = byId('gm-dialog');
  var modalBack = byId('gm-back');
  var modalCrumbs = byId('gm-breadcrumbs');
  var modalClose = byId('gm-close');
  var modalCloseFooter = byId('gm-close-footer');
  var modalTitle = byId('gm-title');
  var modalTypeBadge = byId('gm-type-badge');
  var modalSub = byId('gm-sub');
  var modalStats = byId('gm-stats');
  var modalFilterWrap = byId('gm-filter-wrap');
  var modalFilter = byId('gm-filter');
  var modalBody = byId('gm-body');
  var modalEmpty = byId('gm-empty');
  var modalEmptyTitle = byId('gm-empty-title');
  var modalEmptyDesc = byId('gm-empty-desc');
  var modalList = byId('gm-list');
  var modalMoreWrap = byId('gm-more-wrap');
  var modalMoreBtn = byId('gm-more-btn');
  var modalIndirect = byId('gm-indirect');
  var modalIndirectTitle = byId('gm-indirect-title');
  var modalIndirectList = byId('gm-indirect-list');
  var modalIndirectMoreWrap = byId('gm-indirect-more-wrap');
  var modalIndirectMoreBtn = byId('gm-indirect-more-btn');
  var modalStatus = byId('gm-status');

  var modalStack = [];
  var modalOpener = null;
  var modalLimit = MODAL_PAGE;
  var modalIndirectLimit = MODAL_PAGE;

  function modalChip(value, label, tone) {
    var item = make('li', 'chip' + (tone ? ' ' + tone : ''));
    item.appendChild(make('b', null, fmt(value)));
    item.appendChild(make('span', null, label));
    return item;
  }

  function memberMatchesQuery(m, query) {
    if (!query) { return true; }
    var mName = text(groups.memberName[m]) || '';
    var mSid = text(groups.memberSid[m]) || '';
    var mDomain = text(groups.memberDomain[m]) || '';
    var mSam = text(groups.memberSam[m]) || '';
    var mType = principalTypeLabel(text(groups.memberType[m]));
    var hay = (mName + ' ' + (mDomain && mSam ? mDomain + '\\' + mSam : mSam) + ' ' + mSid + ' ' + mType).toLowerCase();
    return hay.indexOf(query) !== -1;
  }

  function makeMemberListItem(m, extraDepth) {
    var mName = text(groups.memberName[m]) || text(groups.memberSid[m]) || '(unknown)';
    var mSid = text(groups.memberSid[m]);
    var mDomain = text(groups.memberDomain[m]);
    var mSam = text(groups.memberSam[m]);
    var mType = text(groups.memberType[m]);
    var mGroup = groups.memberGroup[m];
    var isGroup = mGroup >= 0;
    var inPathIndex = isGroup ? modalStack.indexOf(mGroup) : -1;

    var li = make('li');
    var row = make(isGroup ? 'button' : 'div', isGroup ? 'gm-row gm-row-group' : 'gm-row');
    if (isGroup) {
      row.type = 'button';
      row.setAttribute('data-group-idx', String(mGroup));
      row.title = inPathIndex >= 0 ?
        'Circular nesting: return to ' + mName + ' in the breadcrumb trail' :
        'Inspect members of ' + mName;
    }
    row.appendChild(avatarFor(mType, isGroup));

    var info = make('span', 'gm-info');
    info.appendChild(make('span', 'gm-name', mName));
    var sub = formatAccountSubtitle(mName, mDomain, mSam, mSid);
    if (sub) { info.appendChild(make('span', 'gm-meta', sub)); }
    row.appendChild(info);

    var end = make('span', 'gm-end');
    if (inPathIndex >= 0) {
      var cycle = make('span', 'badge b-noinherit', 'Cycle');
      cycle.title = 'Circular nesting: this group is already in the current breadcrumb path';
      end.appendChild(cycle);
    }
    if (extraDepth !== undefined && extraDepth !== null) {
      end.appendChild(make('span', 'badge b-context', 'Depth ' + fmt(extraDepth)));
    }
    end.appendChild(make('span', principalTypeBadgeClass(mType, isGroup), principalTypeLabel(mType || (isGroup ? 'Group' : null))));
    if (isGroup) {
      var subCounts = getGroupCounts(mGroup);
      end.appendChild(make('span', 'gm-count', formatGroupCount(subCounts)));
      var chev = cloneIcon('ic-chevron');
      if (chev) { chev.classList.add('gm-chevron'); end.appendChild(chev); }
    }
    row.appendChild(end);
    li.appendChild(row);
    return li;
  }

  function renderModalMembers() {
    if (modalStack.length === 0) { return; }
    var g = modalStack[modalStack.length - 1];
    var direct = directOf[g] || [];
    var indirect = indirectOf[g] || [];
    var query = modalFilter.value.trim().toLowerCase();

    var filteredDirect = [];
    for (var d = 0; d < direct.length; d++) {
      if (memberMatchesQuery(direct[d], query)) { filteredDirect.push(direct[d]); }
    }
    var filteredIndirect = [];
    for (var t = 0; t < indirect.length; t++) {
      if (memberMatchesQuery(indirect[t].m, query)) { filteredIndirect.push(indirect[t]); }
    }

    modalList.textContent = '';
    modalIndirectList.textContent = '';

    var totalAll = direct.length + indirect.length;
    var totalMatched = filteredDirect.length + filteredIndirect.length;

    if (totalAll === 0) {
      modalEmpty.hidden = false;
      modalEmptyTitle.textContent = 'No members recorded';
      modalEmptyDesc.textContent = 'No direct members were recorded for this group in the database. The group may be empty, or the resolver may not have expanded its membership.';
      modalMoreWrap.hidden = true;
      modalIndirect.hidden = true;
      modalIndirectMoreWrap.hidden = true;
      modalStatus.textContent = '0 recorded members';
      return;
    }

    if (totalMatched === 0) {
      modalEmpty.hidden = false;
      modalEmptyTitle.textContent = 'No matching members';
      modalEmptyDesc.textContent = 'No members in this group match "' + modalFilter.value.trim() + '".';
      modalMoreWrap.hidden = true;
      modalIndirect.hidden = true;
      modalIndirectMoreWrap.hidden = true;
      modalStatus.textContent = '0 of ' + plural(direct.length, 'direct member', 'direct members') + ' match';
      return;
    }

    modalEmpty.hidden = true;
    var shownDirect = Math.min(filteredDirect.length, modalLimit);
    var fragment = document.createDocumentFragment();
    var hasNestedVisible = false;
    for (var s = 0; s < shownDirect; s++) {
      if (groups.memberGroup[filteredDirect[s]] >= 0) { hasNestedVisible = true; }
      fragment.appendChild(makeMemberListItem(filteredDirect[s], null));
    }
    modalList.appendChild(fragment);

    var remaining = filteredDirect.length - shownDirect;
    if (remaining > 0) {
      modalMoreWrap.hidden = false;
      modalMoreBtn.textContent = 'Show ' + fmt(Math.min(MODAL_PAGE, remaining)) + ' more (' + fmt(remaining) + ' remaining)';
    } else {
      modalMoreWrap.hidden = true;
    }

    var indShown = 0;
    if (filteredIndirect.length > 0) {
      modalIndirect.hidden = false;
      modalIndirectTitle.textContent = 'Indirect members (' + fmt(filteredIndirect.length) + ')';
      var indFrag = document.createDocumentFragment();
      indShown = Math.min(filteredIndirect.length, modalIndirectLimit);
      for (var k2 = 0; k2 < indShown; k2++) {
        indFrag.appendChild(makeMemberListItem(filteredIndirect[k2].m, filteredIndirect[k2].depth));
      }
      modalIndirectList.appendChild(indFrag);
      var indRemaining = filteredIndirect.length - indShown;
      if (indRemaining > 0) {
        modalIndirectMoreWrap.hidden = false;
        modalIndirectMoreBtn.textContent = 'Show ' + fmt(Math.min(MODAL_PAGE, indRemaining)) + ' more indirect (' + fmt(indRemaining) + ' remaining)';
      } else {
        modalIndirectMoreWrap.hidden = true;
      }
    } else {
      modalIndirect.hidden = true;
      modalIndirectMoreWrap.hidden = true;
    }

    if (query) {
      var directPart = (shownDirect < filteredDirect.length ? fmt(shownDirect) + ' of ' : '') + fmt(filteredDirect.length) + ' matching direct';
      var indPart = filteredIndirect.length > 0 ?
        ' + ' + (indShown < filteredIndirect.length ? fmt(indShown) + ' of ' : '') + fmt(filteredIndirect.length) + ' indirect' : '';
      modalStatus.textContent = 'Showing ' + directPart + indPart + ' (out of ' + plural(direct.length, 'direct member', 'direct members') + ')';
    } else if (direct.length > 0) {
      var indSummary = indirect.length > 0 ?
        ' + ' + (indShown < indirect.length ? fmt(indShown) + ' of ' : '') + fmt(indirect.length) + ' indirect' : '';
      modalStatus.textContent = 'Showing ' + (shownDirect < direct.length ? fmt(shownDirect) + ' of ' : '') +
        plural(direct.length, 'direct member', 'direct members') + indSummary +
        (hasNestedVisible ? ' · Click a nested group to drill down' : '');
    } else {
      modalStatus.textContent = 'Showing ' + (indShown < indirect.length ? fmt(indShown) + ' of ' : '') +
        plural(indirect.length, 'indirect member', 'indirect members');
    }
  }

  function renderGroupModal(focusTarget) {
    if (modalStack.length === 0) { return; }
    var g = modalStack[modalStack.length - 1];
    var gName = text(groups.name[g]) || text(groups.sid[g]) || '(unknown group)';
    var gSid = text(groups.sid[g]);
    var gDomain = text(groups.domain[g]);
    var gSam = text(groups.sam[g]);
    var gType = text(groups.type[g]) || 'Group';
    var counts = getGroupCounts(g);

    // Top bar: Back button + Breadcrumbs.
    modalBack.disabled = modalStack.length <= 1;
    modalBack.title = modalStack.length > 1 ?
      'Back to ' + (text(groups.name[modalStack[modalStack.length - 2]]) || text(groups.sid[modalStack[modalStack.length - 2]])) + ' (Alt+Left)' :
      'At the starting group';

    modalCrumbs.textContent = '';
    for (var c = 0; c < modalStack.length; c++) {
      var cg = modalStack[c];
      var cName = text(groups.name[cg]) || text(groups.sid[cg]);
      var crumbLi = make('li');
      if (c < modalStack.length - 1) {
        var crumbBtn = make('button', 'gm-crumb', cName);
        crumbBtn.type = 'button';
        crumbBtn.setAttribute('data-crumb-idx', String(c));
        crumbLi.appendChild(crumbBtn);
      } else {
        var currentSpan = make('span', 'gm-crumb-current', cName);
        currentSpan.setAttribute('aria-current', 'page');
        crumbLi.appendChild(currentSpan);
      }
      modalCrumbs.appendChild(crumbLi);
    }

    // Group identity header and summary chips.
    modalTitle.textContent = gName;
    modalTypeBadge.textContent = principalTypeLabel(gType);
    modalTypeBadge.className = principalTypeBadgeClass(gType, gType === 'Group');
    var subText = formatAccountSubtitle(gName, gDomain, gSam, gSid);
    modalSub.textContent = subText || gSid || '';
    modalSub.hidden = !modalSub.textContent;

    modalStats.textContent = '';
    modalStats.appendChild(modalChip(counts.direct, counts.direct === 1 ? 'direct member' : 'direct members'));
    if (counts.directGroups > 0) {
      modalStats.appendChild(modalChip(counts.directGroups, counts.directGroups === 1 ? 'nested group' : 'nested groups', 'violet'));
    }
    if (counts.totalUnique > counts.direct) {
      modalStats.appendChild(modalChip(counts.totalUnique, 'total unique'));
    }

    modalFilter.value = '';
    modalFilterWrap.hidden = (counts.direct + counts.indirect) === 0;
    modalLimit = MODAL_PAGE;
    modalIndirectLimit = MODAL_PAGE;
    modalBody.scrollTop = 0;

    renderModalMembers();
    if (focusTarget) { focusTarget.focus(); }
  }

  function openGroupModal(sid, opener) {
    var g = findGroupIndex(sid);
    if (g < 0) { return; }
    modalOpener = opener || document.activeElement;
    modalStack = [g];
    modalBackdrop.hidden = false;
    document.body.classList.add('modal-open');
    renderGroupModal(modalDialog);
  }

  function closeGroupModal() {
    if (modalBackdrop.hidden) { return; }
    modalBackdrop.hidden = true;
    document.body.classList.remove('modal-open');
    modalStack = [];
    if (modalOpener && modalOpener.isConnected && typeof modalOpener.focus === 'function') {
      modalOpener.focus();
    }
    modalOpener = null;
  }

  function navigateGroupModal(targetGroupIndex) {
    if (targetGroupIndex < 0 || targetGroupIndex >= groupCount) { return; }
    var existing = modalStack.indexOf(targetGroupIndex);
    if (existing >= 0) {
      modalStack.length = existing + 1;
    } else {
      modalStack.push(targetGroupIndex);
    }
    renderGroupModal(modalDialog);
  }

  function modalBackStep() {
    if (modalStack.length <= 1) { return; }
    modalStack.pop();
    renderGroupModal(modalStack.length > 1 ? modalBack : modalDialog);
  }

  modalBack.addEventListener('click', modalBackStep);
  modalClose.addEventListener('click', closeGroupModal);
  modalCloseFooter.addEventListener('click', closeGroupModal);
  modalBackdrop.addEventListener('click', function (event) {
    if (event.target === modalBackdrop) { closeGroupModal(); }
  });
  modalCrumbs.addEventListener('click', function (event) {
    var btn = event.target.closest('button[data-crumb-idx]');
    if (!btn) { return; }
    var idx = parseInt(btn.getAttribute('data-crumb-idx'), 10);
    if (!isNaN(idx) && idx >= 0 && idx < modalStack.length - 1) {
      modalStack.length = idx + 1;
      renderGroupModal(modalDialog);
    }
  });
  modalBody.addEventListener('click', function (event) {
    var row = event.target.closest('button[data-group-idx]');
    if (!row) { return; }
    var gIdx = parseInt(row.getAttribute('data-group-idx'), 10);
    if (!isNaN(gIdx)) { navigateGroupModal(gIdx); }
  });
  modalFilter.addEventListener('input', function () {
    modalLimit = MODAL_PAGE;
    modalIndirectLimit = MODAL_PAGE;
    renderModalMembers();
  });
  modalMoreBtn.addEventListener('click', function () {
    modalLimit += MODAL_PAGE;
    renderModalMembers();
  });
  modalIndirectMoreBtn.addEventListener('click', function () {
    modalIndirectLimit += MODAL_PAGE;
    renderModalMembers();
  });
  document.addEventListener('keydown', function (event) {
    if (modalBackdrop.hidden) { return; }
    if (event.key === 'Escape') {
      event.preventDefault();
      closeGroupModal();
      return;
    }
    if (event.altKey && event.key === 'ArrowLeft' && modalStack.length > 1) {
      event.preventDefault();
      modalBackStep();
      return;
    }
    if (event.key === 'Tab') {
      var focusable = Array.prototype.filter.call(
        modalDialog.querySelectorAll('button:not(:disabled), input:not(:disabled), [tabindex="0"]'),
        function (el) { return el.offsetParent !== null; }
      );
      if (focusable.length === 0) { event.preventDefault(); return; }
      var firstEl = focusable[0], lastEl = focusable[focusable.length - 1];
      if (event.shiftKey) {
        if (document.activeElement === firstEl || document.activeElement === modalDialog) {
          event.preventDefault();
          lastEl.focus();
        }
      } else if (document.activeElement === lastEl) {
        event.preventDefault();
        firstEl.focus();
      }
    }
  });

  // Header and summary.
  var scanParts = ['Scan #' + scan.id, scan.status, 'started ' + utc(scan.startedUtc)];
  if (scan.completedUtc) { scanParts.push('completed ' + utc(scan.completedUtc)); }
  scanParts.push(plural(scan.errorCount, 'error', 'errors') + ' logged');
  if (scan.host) { scanParts.push('host ' + scan.host); }
  if (scan.operator) { scanParts.push('operator ' + scan.operator); }
  setText('scan-line', scanParts.join(' · '));
  setText('roots-line', 'Roots: ' + (scan.roots.length ? scan.roots.join('; ') : '(none recorded)'));
  setText('generated-line', 'Generated ' + utc(data.generatedUtc) + ' by ShareACL ' + data.version);
  setText('options-line', 'Start at ' + (options.rootPath === null ? 'all scan roots' : options.rootPath) +
    ' · Folders: ' + (options.changesOnly ? 'permission changes only' : 'all') +
    ' · Depth: ' + (options.maxDepth === null ? 'unlimited' : options.maxDepth) +
    ' · ACE details: ' + (options.includeAces ? 'yes' : 'no'));

  var chipList = byId('stats');
  function chip(value, label, tone) {
    var item = make('li', 'chip' + (tone ? ' ' + tone : ''));
    item.appendChild(make('b', null, fmt(value)));
    item.appendChild(make('span', null, label));
    chipList.appendChild(item);
  }
  chip(stats.shown, 'folders shown');
  if (options.changesOnly) { chip(stats.context, 'context'); }
  chip(stats.inheritanceDisabled, 'inheritance disabled', 'amber');
  chip(stats.withExplicitAces, 'with explicit ACEs', 'violet');
  chip(stats.withErrors, 'with scan errors', 'red');
  chip(stats.reparse, 'reparse points');
  chip(stats.hidden, 'not shown');
  if (stats.duplicatesIgnored > 0) { chip(stats.duplicatesIgnored, 'duplicate paths ignored'); }
  if (options.includeAces) { chip(stats.acesIncluded, 'ACEs listed'); }
  if (stats.flaggedHidden > 0) {
    var warning = byId('warning');
    warning.textContent = plural(stats.flaggedHidden, 'folder', 'folders') +
      ' with permission changes are below the depth limit and not shown.';
    warning.hidden = false;
  }
  if (stats.missingExplicitAces > 0) {
    var missingWarning = byId('warning-missing');
    missingWarning.textContent = plural(stats.missingExplicitAces, 'explicit ACE', 'explicit ACEs') + ' on ' +
      plural(stats.withMissingAces, 'folder', 'folders') + (stats.missingExplicitAces === 1 ? ' was' : ' were') +
      ' counted by the scan but not recorded (collected before ShareACL 1.0; run a new scan).';
    missingWarning.hidden = false;
  }

  function addBadges(container, index) {
    var flags = nodes.flags[index];
    function badge(className, label, title) {
      var element = make('span', 'badge ' + className, label);
      element.title = title;
      container.appendChild(element);
    }
    if (flags & NO_INHERIT) { badge('b-noinherit', 'NO INHERIT', 'Inheritance disabled'); }
    if (flags & EXPLICIT) { badge('b-explicit', 'EXPLICIT ' + fmt(nodes.explicit[index]), plural(nodes.explicit[index], 'explicit ACE', 'explicit ACEs')); }
    if (flags & ERROR) { badge('b-error', 'ERROR', 'Scan error'); }
    if (flags & REPARSE) { badge('b-reparse', 'REPARSE', 'Reparse point, not descended'); }
    if (flags & CONTEXT) { badge('b-context', 'context', 'No permission change; shown to connect the hierarchy'); }
  }

  // The tree is rendered lazily: a folder's children are created when it is
  // first expanded, PAGE at a time, so very large exports stay responsive.
  var tree = byId('tree');
  var itemOf = new Array(count), groupOf = new Array(count), noteOf = new Array(count), pagerOf = new Array(count);
  var shownOf = new Int32Array(count), rootsShown = 0, rootPager = null;
  var marked = new Uint8Array(count), markedList = [];
  var focused = null, selected = -1;

  function childList(parentIndex) { return parentIndex < 0 ? roots : (kids[parentIndex] || []); }
  function hasContent(index) { return (kids[index] && kids[index].length > 0) || nodes.hidden[index] > 0; }
  function makeRow(className, label) {
    var row = make('div', 'row' + (className ? ' ' + className : ''));
    row.appendChild(make('span', 'name', label));
    return row;
  }

  function makeItem(index) {
    var item = make('li');
    item.setAttribute('role', 'treeitem');
    item.setAttribute('aria-level', String(nodes.depth[index] + 1));
    item.setAttribute('aria-setsize', String(childList(nodes.parent[index]).length));
    item.setAttribute('aria-posinset', String(position[index] + 1));
    item.setAttribute('aria-selected', index === selected ? 'true' : 'false');
    if (hasContent(index)) { item.setAttribute('aria-expanded', 'false'); }
    item.tabIndex = -1;
    item.shareAclNode = index;
    var row = make('div', 'row');
    if (nodes.flags[index] & CONTEXT) { row.className += ' context'; }
    if (marked[index]) { row.className += ' match'; }
    var twisty = make('span', 'twisty');
    twisty.setAttribute('aria-hidden', 'true');
    row.appendChild(twisty);
    var name = make('span', 'name', nodes.name[index]);
    name.title = nodes.path[index];
    row.appendChild(name);
    addBadges(row, index);
    item.appendChild(row);
    itemOf[index] = item;
    return item;
  }

  function updatePager(parentIndex, remaining) {
    var pager = parentIndex < 0 ? rootPager : pagerOf[parentIndex];
    if (remaining <= 0) {
      if (pager) { pager.parentNode.removeChild(pager); }
      if (parentIndex < 0) { rootPager = null; } else { pagerOf[parentIndex] = null; }
      return;
    }
    if (!pager) {
      pager = make('li', 'pager');
      pager.setAttribute('role', 'treeitem');
      pager.tabIndex = -1;
      pager.shareAclPager = parentIndex;
      pager.appendChild(makeRow('', ''));
      var group = parentIndex < 0 ? tree : groupOf[parentIndex];
      group.insertBefore(pager, parentIndex < 0 ? null : (noteOf[parentIndex] || null));
      if (parentIndex < 0) { rootPager = pager; } else { pagerOf[parentIndex] = pager; }
    }
    pager.setAttribute('aria-level', String(parentIndex < 0 ? 1 : nodes.depth[parentIndex] + 2));
    pager.firstChild.firstChild.textContent = 'Show ' + fmt(Math.min(PAGE, remaining)) + ' more (' + fmt(remaining) + ' not yet listed)';
  }

  // How many of a folder's children are listed once renderUntil reaches target.
  function renderEnd(parentIndex, done, target) {
    var length = childList(parentIndex).length;
    if (done > target || done >= length) { return done; }
    return Math.min(length, Math.max(done + PAGE, target + 1));
  }

  function renderUntil(parentIndex, target) {
    var list = childList(parentIndex);
    var done = parentIndex < 0 ? rootsShown : shownOf[parentIndex];
    var end = renderEnd(parentIndex, done, target);
    if (end === done) { return; }
    var group = parentIndex < 0 ? tree : groupOf[parentIndex];
    var pager = parentIndex < 0 ? rootPager : pagerOf[parentIndex];
    var anchor = parentIndex < 0 ? rootPager : (pagerOf[parentIndex] || noteOf[parentIndex] || null);
    var pagerHeldFocus = !!pager && pager === focused, pagerHadDomFocus = pagerHeldFocus && document.activeElement === pager;
    var fragment = document.createDocumentFragment();
    for (var p = done; p < end; p++) { fragment.appendChild(makeItem(list[p])); }
    group.insertBefore(fragment, anchor || null);
    if (parentIndex < 0) { rootsShown = end; } else { shownOf[parentIndex] = end; }
    updatePager(parentIndex, list.length - end);
    // A pager that held the roving tabindex is removed once every child is
    // listed (Expand all, Search); without an heir the tree has no Tab stop.
    if (pagerHeldFocus && !pager.isConnected) { setFocus(itemOf[list[done]], pagerHadDomFocus); }
  }

  function expand(index) {
    var item = itemOf[index];
    if (!item || item.getAttribute('aria-expanded') !== 'false') { return; }
    if (!groupOf[index]) {
      var group = make('ul');
      group.setAttribute('role', 'group');
      groupOf[index] = group;
      item.appendChild(group);
      if (nodes.hidden[index] > 0) {
        var note = make('li', 'more');
        note.setAttribute('role', 'treeitem');
        note.setAttribute('aria-disabled', 'true');
        note.setAttribute('aria-level', String(nodes.depth[index] + 2));
        note.tabIndex = -1;
        note.appendChild(makeRow('', '… ' + plural(nodes.hidden[index], 'more subfolder', 'more subfolders') + ' not shown'));
        noteOf[index] = note;
        group.appendChild(note);
      }
      renderUntil(index, 0);
    }
    groupOf[index].hidden = false;
    item.setAttribute('aria-expanded', 'true');
  }

  function collapse(index) {
    var item = itemOf[index];
    if (!item || item.getAttribute('aria-expanded') !== 'true') { return; }
    groupOf[index].hidden = true;
    item.setAttribute('aria-expanded', 'false');
    if (focused && focused !== item && item.contains(focused)) {
      var hadFocus = item.contains(document.activeElement);
      setFocus(item, false);
      if (hadFocus) { item.focus({ preventScroll: true }); }
    }
  }

  function setFocus(item, moveFocus) {
    if (focused && focused !== item) { focused.tabIndex = -1; }
    focused = item;
    item.tabIndex = 0;
    if (moveFocus) {
      item.focus({ preventScroll: true });
      // The name rather than the row: rows are as wide as the widest one, so
      // a deep folder's name can lie beyond the right edge of the pane.
      var row = item.firstChild;
      (row.querySelector('.name') || row).scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  }

  function focusItem(item) {
    if (!item) { return; }
    setFocus(item, true);
    if (item.shareAclNode !== undefined) { select(item.shareAclNode); }
  }

  function visibleGroup(item) {
    var last = item.lastElementChild;
    return last && last.tagName === 'UL' && !last.hidden ? last : null;
  }
  function nextItem(item) {
    var group = visibleGroup(item);
    if (group && group.firstElementChild) { return group.firstElementChild; }
    for (var current = item; ;) {
      if (current.nextElementSibling) { return current.nextElementSibling; }
      var list = current.parentElement;
      if (!list || list === tree) { return null; }
      current = list.parentElement;
    }
  }
  function lastVisibleWithin(item) {
    for (var group = visibleGroup(item); group && group.lastElementChild; group = visibleGroup(item)) { item = group.lastElementChild; }
    return item;
  }
  function previousItem(item) {
    var previous = item.previousElementSibling;
    if (previous) { return lastVisibleWithin(previous); }
    var list = item.parentElement;
    return list === tree ? null : list.parentElement;
  }
  function parentItem(item) {
    var list = item.parentElement;
    return !list || list === tree ? null : list.parentElement;
  }

  function ancestorsOf(index) {
    var chain = [];
    for (var ancestor = nodes.parent[index]; ancestor >= 0; ancestor = nodes.parent[ancestor]) { chain.push(ancestor); }
    return chain;
  }

  function reveal(index) {
    var chain = ancestorsOf(index);
    renderUntil(-1, position[chain.length ? chain[chain.length - 1] : index]);
    for (var c = chain.length - 1; c >= 0; c--) {
      expand(chain[c]);
      renderUntil(chain[c], position[c > 0 ? chain[c - 1] : index]);
    }
    return itemOf[index];
  }

  // The number of tree items reveal(index) would create; it follows the same
  // steps without touching the page. A first expansion lists a page.
  function revealCost(index) {
    var chain = ancestorsOf(index);
    var cost = renderEnd(-1, rootsShown, position[chain.length ? chain[chain.length - 1] : index]) - rootsShown;
    for (var c = chain.length - 1; c >= 0; c--) {
      var parentIndex = chain[c], shown = shownOf[parentIndex];
      if (!groupOf[parentIndex]) { shown = renderEnd(parentIndex, 0, 0); cost += shown; }
      cost += renderEnd(parentIndex, shown, position[c > 0 ? chain[c - 1] : index]) - shown;
    }
    return cost;
  }

  function loadMore(pager) {
    var parentIndex = pager.shareAclPager;
    var start = parentIndex < 0 ? rootsShown : shownOf[parentIndex];
    renderUntil(parentIndex, start);
    var first = itemOf[childList(parentIndex)[start]];
    if (first) { focusItem(first); }
  }

  function toggle(index) {
    var item = itemOf[index];
    if (!item) { return; }
    if (item.getAttribute('aria-expanded') === 'true') { collapse(index); } else { expand(index); }
  }

  // Details pane.
  function select(index) {
    if (selected >= 0 && itemOf[selected]) { itemOf[selected].setAttribute('aria-selected', 'false'); }
    selected = index;
    if (itemOf[index]) { itemOf[index].setAttribute('aria-selected', 'true'); }
    showDetails(index);
  }

  function makeGroupTrigger(label, sid, groupIdx) {
    var counts = getGroupCounts(groupIdx);
    var btn = make('button', 'group-link', label);
    btn.type = 'button';
    btn.setAttribute('aria-haspopup', 'dialog');
    btn.setAttribute('data-group-sid', sid);
    btn.title = 'Inspect members of ' + label + ' (' + formatGroupCount(counts) + ')';
    return btn;
  }

  function showDetails(index) {
    byId('details-empty').hidden = true;
    byId('details').hidden = false;
    var flags = nodes.flags[index];
    setText('d-name', nodes.name[index]);
    setText('d-path', nodes.path[index]);
    var badges = byId('d-badges');
    badges.textContent = '';
    addBadges(badges, index);
    if (!badges.firstChild) { badges.appendChild(make('span', 'muted', 'No permission change recorded on this folder.')); }
    setText('d-inheritance', flags & NO_INHERIT ? 'Disabled (protected ACL)' : 'Enabled');
    setText('d-explicit', fmt(nodes.explicit[index]));

    var ownerEl = byId('d-owner');
    ownerEl.textContent = '';
    var ownerName = text(nodes.owner[index]);
    var ownerSid = nodes.ownerSid ? text(nodes.ownerSid[index]) : null;
    var ownerGroupIdx = findGroupIndex(ownerSid);
    if (ownerName && ownerGroupIdx >= 0) {
      ownerEl.appendChild(makeGroupTrigger(ownerName, ownerSid, ownerGroupIdx));
    } else {
      ownerEl.textContent = ownerName || 'Not recorded';
    }

    setText('d-depth', nodes.depth[index] === 0 ? '0 (starting folder)' : String(nodes.depth[index]));
    var error = byId('d-error');
    error.hidden = !(flags & ERROR);
    error.textContent = flags & ERROR ? 'Scan error: ' + text(nodes.error[index]) : '';
    var hiddenNote = byId('d-hidden');
    hiddenNote.hidden = nodes.hidden[index] === 0;
    hiddenNote.textContent = nodes.hidden[index] > 0 ? plural(nodes.hidden[index], 'subfolder', 'subfolders') +
      ' of this folder ' + (nodes.hidden[index] === 1 ? 'is' : 'are') + ' not shown because of the depth limit or the permission-changes filter.' : '';
    var contextNote = byId('d-context');
    contextNote.hidden = !(flags & CONTEXT);
    contextNote.textContent = flags & CONTEXT ? 'This folder has no permission change. It is shown to connect folders that do.' : '';

    var table = byId('d-aces'), rows = byId('d-ace-rows'), note = byId('d-ace-note'), missingNote = byId('d-ace-missing');
    rows.textContent = '';
    var first = aceFirst[index], last = aceFirst[index + 1];
    var everything = nodes.parent[index] < 0 || (flags & NO_INHERIT);
    // Scans made before ShareACL 1.0 counted explicit ACEs whose trustee SID
    // could not be translated but did not record them.
    var missing = options.includeAces ? nodes.missing[index] : 0;
    if (!options.includeAces) {
      note.textContent = 'ACE details were not included in this export.';
    } else if (first === last) {
      note.textContent = everything ? 'No ACEs were recorded for this folder.' :
        missing > 0 ? '' : 'No explicit ACEs. Permissions are inherited from the parent folder.';
    } else {
      note.textContent = everything ? 'All recorded ACEs, including inherited entries.' : 'Explicit ACEs only. Inherited entries are listed on the folders they come from.';
    }
    note.hidden = !note.textContent;
    missingNote.hidden = missing === 0;
    missingNote.textContent = missing > 0 ? plural(missing, 'explicit ACE', 'explicit ACEs') + (missing === 1 ? ' was' : ' were') +
      ' counted by the scan but not recorded (collected before ShareACL 1.0; run a new scan).' : '';
    table.hidden = !options.includeAces || first === last;
    for (var a = first; a < last; a++) {
      var row = make('tr');
      row.appendChild(make('td', aces.deny[a] ? 'deny' : 'allow', aces.deny[a] ? 'Deny' : 'Allow'));
      var trusteeName = text(aces.trustee[a]);
      var sid = text(aces.sid[a]);
      var groupIdx = findGroupIndex(sid);
      var trustee;
      if (groupIdx >= 0) {
        trustee = make('td');
        trustee.appendChild(makeGroupTrigger(trusteeName, sid, groupIdx));
        var gMeta = make('span', 'group-meta');
        gMeta.setAttribute('data-group-sid', sid);
        var gCounts = getGroupCounts(groupIdx);
        var gTag = make('span', 'badge b-explicit b-mini', 'Group');
        gMeta.appendChild(gTag);
        gMeta.appendChild(make('span', 'group-count', formatGroupCount(gCounts)));
        trustee.appendChild(gMeta);
      } else {
        trustee = make('td', null, trusteeName);
        if (aces.principalType[a] >= 0) { trustee.title = text(aces.principalType[a]); }
      }
      if (sid && sid !== trusteeName) { trustee.appendChild(make('span', 'sid', sid)); }
      row.appendChild(trustee);
      row.appendChild(make('td', null, text(aces.rights[a])));
      row.appendChild(make('td', 'applies', text(aces.appliesTo[a])));
      row.appendChild(make('td', 'source', aces.inherited[a] ? 'Inherited' : 'Explicit'));
      rows.appendChild(row);
      var from = aces.inherited[a] ? text(aces.from[a]) : null;
      if (from) {
        row.className = 'has-from';
        var fromRow = make('tr', 'from');
        fromRow.appendChild(make('td'));
        var fromCell = make('td', null, 'from ' + from);
        fromCell.colSpan = 4;
        fromCell.setAttribute('headers', 'd-ace-source');
        fromRow.appendChild(fromCell);
        rows.appendChild(fromRow);
      }
    }
  }

  byId('details').addEventListener('click', function (event) {
    var trigger = event.target.closest('[data-group-sid]');
    if (!trigger) { return; }
    var sid = trigger.getAttribute('data-group-sid');
    var opener = trigger.tagName === 'BUTTON' ? trigger : (trigger.parentElement ? trigger.parentElement.querySelector('button.group-link') : null);
    openGroupModal(sid, opener || trigger);
  });

  // Toolbar.
  var status = byId('tool-status');
  var lowerPaths = null;
  function clearMarks() {
    for (var m = 0; m < markedList.length; m++) {
      marked[markedList[m]] = 0;
      var item = itemOf[markedList[m]];
      if (item) { item.firstChild.classList.remove('match'); }
    }
    markedList = [];
  }
  function runSearch() {
    clearMarks();
    var query = byId('search').value.trim().toLowerCase();
    if (!query) { status.textContent = ''; return; }
    if (!lowerPaths) { lowerPaths = nodes.path.map(function (path) { return path.toLowerCase(); }); }
    var total = 0;
    for (var n = 0; n < count; n++) {
      if (lowerPaths[n].indexOf(query) !== -1) {
        total++;
        if (markedList.length < SEARCH_LIMIT) { marked[n] = 1; markedList.push(n); }
      }
    }
    if (total === 0) { status.textContent = 'No matches'; return; }
    // Matches left unlisted stay marked, so they are highlighted if their
    // folder is opened later.
    var budget = RENDER_BUDGET, listed = 0, firstListed = -1;
    for (var m = 0; m < markedList.length; m++) {
      var cost = revealCost(markedList[m]);
      if (cost > budget) { continue; }
      budget -= cost;
      reveal(markedList[m]).firstChild.classList.add('match');
      listed++;
      if (firstListed < 0) { firstListed = markedList[m]; }
    }
    if (listed === markedList.length) {
      status.textContent = total > SEARCH_LIMIT ? fmt(total) + ' matches (showing first ' + SEARCH_LIMIT + ')' : plural(total, 'match', 'matches');
    } else if (listed > 0) {
      status.textContent = plural(total, 'match', 'matches') + ' (showing ' + fmt(listed) + '; listing more would add over ' +
        fmt(RENDER_BUDGET) + ' folders to the tree, so refine the search)';
    } else {
      status.textContent = plural(total, 'match', 'matches') + ', not listed: listing ' + (total === 1 ? 'it' : 'one') + ' would add over ' +
        fmt(RENDER_BUDGET) + ' folders to the tree. The first match is shown in the details pane.';
    }
    if (firstListed >= 0) { focusItem(itemOf[firstListed]); } else { select(markedList[0]); }
  }
  function revealChanges() {
    var total = 0, revealed = 0, unlisted = 0, firstRevealed = -1, budget = RENDER_BUDGET;
    for (var n = 0; n < count; n++) {
      if (!(nodes.flags[n] & CHANGES)) { continue; }
      total++;
      if (revealed >= REVEAL_LIMIT) { continue; }
      var cost = revealCost(n);
      if (cost > budget) { unlisted++; continue; }
      budget -= cost;
      reveal(n);
      revealed++;
      if (firstRevealed < 0) { firstRevealed = n; }
    }
    if (total === 0) { status.textContent = 'No folders with permission changes in this export'; return; }
    if (unlisted > 0) {
      status.textContent = 'Revealed ' + fmt(revealed) + ' of ' + fmt(total) + ' folders with permission changes: ' +
        'revealing more would add over ' + fmt(RENDER_BUDGET) + ' folders to the tree';
    } else {
      status.textContent = total > REVEAL_LIMIT ?
        'Revealed the first ' + fmt(REVEAL_LIMIT) + ' of ' + fmt(total) + ' folders with permission changes' :
        'Revealed ' + plural(total, 'folder', 'folders') + ' with permission changes';
    }
    if (firstRevealed >= 0) { focusItem(itemOf[firstRevealed]); }
  }
  function expandAll() {
    renderUntil(-1, roots.length - 1);
    for (var n = 0; n < count; n++) {
      if (hasContent(n)) { expand(n); renderUntil(n, childList(n).length - 1); }
    }
    status.textContent = 'Expanded ' + plural(count, 'folder', 'folders');
  }
  function collapseAll() {
    for (var n = 0; n < count; n++) { if (groupOf[n]) { collapse(n); } }
    if (focused && !tree.contains(focused)) { setFocus(tree.firstElementChild, false); }
    if (focused && focused.offsetParent === null) {
      var top = focused;
      while (parentItem(top)) { top = parentItem(top); }
      setFocus(top, false);
    }
    status.textContent = 'Collapsed all folders';
  }

  byId('search').addEventListener('keydown', function (event) {
    if (event.key === 'Enter') { event.preventDefault(); runSearch(); }
  });
  byId('btn-search').addEventListener('click', runSearch);
  byId('btn-reveal').addEventListener('click', revealChanges);
  byId('btn-expand').addEventListener('click', expandAll);
  byId('btn-collapse').addEventListener('click', collapseAll);
  if (count > EXPAND_ALL_LIMIT) {
    byId('btn-expand').disabled = true;
    byId('btn-expand').title = 'Available when the export has ' + fmt(EXPAND_ALL_LIMIT) + ' folders or fewer.';
  }

  tree.addEventListener('click', function (event) {
    var item = event.target.closest('li');
    if (!item || !tree.contains(item)) { return; }
    if (item.shareAclPager !== undefined) { loadMore(item); return; }
    if (item.shareAclNode === undefined) { setFocus(item, true); return; }
    if (event.target.classList.contains('twisty')) { toggle(item.shareAclNode); }
    focusItem(item);
  });
  tree.addEventListener('dblclick', function (event) {
    var item = event.target.closest('li');
    if (item && item.shareAclNode !== undefined && !event.target.classList.contains('twisty')) { toggle(item.shareAclNode); }
  });
  tree.addEventListener('keydown', function (event) {
    var item = event.target.closest('li');
    if (!item || !tree.contains(item)) { return; }
    var index = item.shareAclNode, expanded = item.getAttribute('aria-expanded');
    switch (event.key) {
      case 'ArrowDown': focusItem(nextItem(item)); break;
      case 'ArrowUp': focusItem(previousItem(item)); break;
      case 'ArrowRight':
        if (expanded === 'false') { expand(index); }
        else if (expanded === 'true') { focusItem(visibleGroup(item) ? visibleGroup(item).firstElementChild : null); }
        break;
      case 'ArrowLeft':
        if (expanded === 'true') { collapse(index); } else { focusItem(parentItem(item)); }
        break;
      case 'Home': focusItem(tree.firstElementChild); break;
      case 'End': focusItem(lastVisibleWithin(tree.lastElementChild)); break;
      case 'Enter':
        if (item.shareAclPager !== undefined) { loadMore(item); }
        else if (index !== undefined) { toggle(index); select(index); }
        break;
      case ' ':
        if (item.shareAclPager !== undefined) { loadMore(item); }
        else if (index !== undefined) { select(index); }
        break;
      default: return;
    }
    event.preventDefault();
  });

  if (count === 0) {
    fail('This export contains no folders.');
    byId('details-empty').textContent = 'This export contains no folders.';
  } else {
    renderUntil(-1, 0);
    if (roots.length === 1) { expand(roots[0]); }
    setFocus(itemOf[roots[0]], false);
    select(roots[0]);
  }
  document.documentElement.setAttribute('data-shareacl-ready', 'true');
}());
</script>
</body>
</html>
'@
}
