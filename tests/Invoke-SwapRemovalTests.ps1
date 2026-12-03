#Requires -Version 7.0
#Requires -Modules PSSQLite

# Covers removing a principal's explicit rules without a replacement (issue #5):
# the NTFS engine, the swap_runs migration, and the WPF page driven through an
# in-process stand-in for the GUI shell.

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
. (Join-Path $repo 'ShareAcl.Database.ps1')
. (Join-Path $repo 'ShareAcl.GUI/Pages/SwapAcl.ps1')
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

$source = 'S-1-5-21-100-200-300-2101'
$other = 'S-1-5-21-100-200-300-2102'
$targetLike = 'S-1-5-21-100-200-300-2103'
$orphan = 'S-1-5-21-100-200-300-2199'
$directUser = 'S-1-5-21-100-200-300-2150'
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$staleDetail = 'Source rules changed since preview. Preview again.'
$lockoutDetail = 'Removing these rules would leave no Allow rules on this path. No change made.'
$descendantsDetail = 'Removing these rules would leave subfolders or files without Allow rules. No change made.'
$previewObjectDetail = 'The preview blocked this path (no Allow rules would remain). No change made.'
$previewDescendantsDetail = 'The preview blocked this path (subfolders or files would be left without Allow rules). No change made.'
$restoredDetail = 'Removal left no Allow rules; the original rules were restored.'
$reparseDetail = 'Reparse point in the path. No change made.'
$noSourceDetail = 'No explicit source rules found. No change made.'
$blockedNote = 'Blocked: no Allow rules would remain'
$descendantsNote = 'Blocked: subfolders or files would be left without Allow rules'
$clickEvent = [System.Windows.Controls.Primitives.ButtonBase]::ClickEvent
$notExplicitSource = { -not ($_.Sid -eq $source -and -not $_.Inherited) }

function Assert-Test([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function New-TestRule([string]$Sid, [string]$Rights, [string]$Type = 'Allow', [string]$Inheritance = 'None', [string]$Propagation = 'None') {
    [System.Security.AccessControl.FileSystemAccessRule]::new(
        [System.Security.Principal.SecurityIdentifier]::new($Sid), $Rights, $Inheritance, $Propagation, $Type)
}

function Write-TestSecurity([string]$Path, $Security) {
    if ($Security -is [System.Security.AccessControl.DirectorySecurity]) {
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($Path), $Security)
    } else {
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($Path), $Security)
    }
}

function Add-TestRules([string]$Path, [object[]]$Rules) {
    $acl = Get-Acl -LiteralPath $Path
    foreach ($rule in $Rules) { $acl.AddAccessRule($rule) }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Set-TestProtectedDacl([string]$Path, [object[]]$Rules) {
    $security = if ([IO.Directory]::Exists($Path)) {
        [System.Security.AccessControl.DirectorySecurity]::new()
    } else {
        [System.Security.AccessControl.FileSecurity]::new()
    }
    $security.SetAccessRuleProtection($true, $false)
    foreach ($rule in $Rules) { $security.AddAccessRule($rule) }
    Write-TestSecurity $Path $security
}

function Reset-TestDacl([string]$Path) {
    # Lockout fixtures deny the current user List Folder, so cleanup could not recurse into them.
    $isDirectory = [IO.Directory]::Exists($Path)
    $security = if ($isDirectory) {
        [System.Security.AccessControl.DirectorySecurity]::new()
    } else {
        [System.Security.AccessControl.FileSecurity]::new()
    }
    $security.SetAccessRuleProtection($false, $false)
    $inheritance = if ($isDirectory) { 'ContainerInherit, ObjectInherit' } else { 'None' }
    $security.AddAccessRule((New-TestRule $currentUser 'FullControl' 'Allow' $inheritance))
    Write-TestSecurity $Path $security
}

function Set-TestSddl([string]$Path, [string]$Sddl) {
    $security = if ([IO.Directory]::Exists($Path)) {
        [System.Security.AccessControl.DirectorySecurity]::new()
    } else {
        [System.Security.AccessControl.FileSecurity]::new()
    }
    $security.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    Write-TestSecurity $Path $security
}

function Remove-TestDeniedDirectory([string]$Path) {
    # An OWNER RIGHTS ACE takes away the owner's implicit WRITE_DAC, so a folder that
    # denies the current user WRITE_DAC can never be reset without a privilege.
    # Restore the parent's rights instead: Delete Child there removes the empty folder.
    Reset-TestDacl ([IO.Path]::GetDirectoryName($Path))
    [IO.Directory]::Delete($Path)
}

function Get-TestSignature([string]$Path, [string]$Sid) {
    $descriptor = Get-ShareAclDescriptor (Get-Acl -LiteralPath $Path)
    Get-ShareAclRuleSignature @(Get-ShareAclExplicitRules $descriptor.DiscretionaryAcl $Sid)
}

function Get-TestDescriptorText([string]$Path) {
    [Convert]::ToBase64String((Get-Acl -LiteralPath $Path).GetSecurityDescriptorBinaryForm())
}

function ConvertTo-TestAce($Ace) {
    $bytes = [byte[]]::new($Ace.BinaryLength)
    $Ace.GetBinaryForm($bytes, 0)
    [pscustomobject]@{
        Sid = $Ace.SecurityIdentifier.Value
        Qualifier = [string]$Ace.AceQualifier
        Inherited = [bool]($Ace.AceFlags -band [System.Security.AccessControl.AceFlags]::Inherited)
        Binary = [Convert]::ToBase64String($bytes)
    }
}

function Get-TestAces([string]$Path) {
    $descriptor = Get-ShareAclDescriptor (Get-Acl -LiteralPath $Path)
    foreach ($ace in $descriptor.DiscretionaryAcl) { ConvertTo-TestAce $ace }
}

function Get-TestSequence([object[]]$Aces, [scriptblock]$Filter) {
    @($Aces | Where-Object $Filter | ForEach-Object Binary) -join '|'
}

function Get-TestInheritedMask([string]$Path, [string]$Sid) {
    # NTFS may merge the ACEs one SID inherits, so compare the combined access.
    $mask = 0
    foreach ($ace in (Get-ShareAclDescriptor (Get-Acl -LiteralPath $Path)).DiscretionaryAcl) {
        if ($ace.SecurityIdentifier.Value -eq $Sid -and ($ace.AceFlags -band [System.Security.AccessControl.AceFlags]::Inherited)) {
            $mask = $mask -bor $ace.AccessMask
        }
    }
    $mask
}

function Invoke-TestConcurrentEdit([hashtable]$Hook, [string]$Name) {
    # Stands in for another administrator editing the DACL while the engine prepares
    # its write. Edited records the DACL that edit left.
    if ($Name -ne $Hook.Name) { return }
    $Hook.Calls++
    if ($Hook.Calls -eq $Hook.EditOnCall -and $null -ne $Hook.Edit) {
        & $Hook.Edit $Hook.Path
        $Hook.Edited = Get-TestDescriptorText $Hook.Path
    }
}

function New-TestAce([string]$Sid, [string]$Qualifier = 'AccessAllowed', [int]$Mask = 1, [string]$Flags = 'None', [switch]$Callback) {
    [System.Security.AccessControl.CommonAce]::new(
        [System.Security.AccessControl.AceFlags]$Flags, [System.Security.AccessControl.AceQualifier]$Qualifier, $Mask,
        [System.Security.Principal.SecurityIdentifier]::new($Sid), [bool]$Callback, $null)
}

function Test-LeavesAccess([object[]]$Aces) {
    $dacl = [System.Security.AccessControl.RawAcl]::new([System.Security.AccessControl.GenericAcl]::AclRevision, 8)
    foreach ($ace in $Aces) { $dacl.InsertAce($dacl.Count, $ace) }
    Test-ShareAclRemovalLeavesAccess $dacl $source
}

function Test-EngineRemoval([string]$Path, [int]$InheritedSourceCount) {
    $isDirectory = [IO.Directory]::Exists($Path)
    $aces = @(Get-TestAces $Path)
    $explicitSource = @($aces | Where-Object { $_.Sid -eq $source -and -not $_.Inherited })
    Assert-Test ($explicitSource.Count -eq 2 -and @($explicitSource | Where-Object Qualifier -eq 'AccessDenied').Count -eq 1) `
        "The fixture at $Path lacks the explicit source Allow and Deny rules."
    Assert-Test (@($aces | Where-Object Inherited).Count -gt 0) "The fixture at $Path has no inherited ACEs."
    Assert-Test (@($aces | Where-Object { $_.Sid -eq $source -and $_.Inherited }).Count -eq $InheritedSourceCount) `
        "The fixture at $Path has an unexpected number of inherited source ACEs."
    foreach ($sid in $other, $targetLike) {
        Assert-Test (@($aces | Where-Object { $_.Sid -eq $sid -and -not $_.Inherited }).Count -eq 1) "The fixture at $Path lacks the rule for $sid."
    }
    $nonSource = Get-TestSequence $aces $notExplicitSource
    $inheritedSequence = Get-TestSequence $aces { $_.Inherited }
    $acl = Get-Acl -LiteralPath $Path
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $owner = $acl.GetOwner($sidType).Value
    $group = $acl.GetGroup($sidType).Value
    $approved = Get-TestSignature $Path $source
    $descriptorBefore = Get-TestDescriptorText $Path

    $first = @(Get-ShareAclExplicitRules (Get-ShareAclDescriptor $acl).DiscretionaryAcl $source)[0]
    $partial = Get-ShareAclRuleSignature @($first)
    Assert-Test ($approved.ToLowerInvariant() -cne $approved -and $partial -cne $approved) 'The stale signature fixtures are not distinct.'
    foreach ($stale in 'outdated preview', '', $approved.ToLowerInvariant(), $partial, "$approved,$approved") {
        $result = Invoke-ShareAclRemoval $Path $source $stale
        Assert-Test ($result.Code -eq 'noop' -and $result.Detail -ceq $staleDetail) "A stale approval '$stale' was not refused at $Path."
        Assert-Test ((Get-TestDescriptorText $Path) -ceq $descriptorBefore) "A stale approval changed the ACL at $Path."
    }

    & {
        $attempts = [System.Collections.Generic.List[object]]::new()
        function Set-ShareAclDacl {
            param([string]$Path, $Security)
            $attempts.Add($Security)
            $flags = [Reflection.BindingFlags]'Instance, NonPublic'
            $type = $Security.GetType()
            $null = $type.GetMethod('ReadLock', $flags).Invoke($Security, $null)
            try {
                foreach ($section in 'AccessRulesModified', 'AuditRulesModified', 'OwnerModified', 'GroupModified') {
                    $modified = $type.GetProperty($section, $flags).GetValue($Security)
                    Assert-Test ($modified -eq ($section -eq 'AccessRulesModified')) "Unexpected write flag for $section."
                }
            } finally {
                $null = $type.GetMethod('ReadUnlock', $flags).Invoke($Security, $null)
            }
            throw 'Simulated ACL write failure'
        }
        $failure = $null
        try { $null = Invoke-ShareAclRemoval $Path $source $approved }
        catch { $failure = $_ }
        Assert-Test ($attempts.Count -eq 1 -and "$($failure.Exception.Message)" -like '*Simulated ACL write failure*') `
            "Expected one complete DACL write attempt, got $($attempts.Count). $($failure.Exception.Message)"
        $expectedType = if ($isDirectory) { [System.Security.AccessControl.DirectorySecurity] } else { [System.Security.AccessControl.FileSecurity] }
        Assert-Test ($attempts[0].GetType() -eq $expectedType) "The staged security has type $($attempts[0].GetType().Name)."
        $staged = Get-ShareAclDescriptor $attempts[0]
        Assert-Test ($null -eq $staged.Owner -and $null -eq $staged.Group -and $null -eq $staged.SystemAcl) 'The staged write carries more than the DACL.'
        $stagedSequence = @(foreach ($ace in $staged.DiscretionaryAcl) { (ConvertTo-TestAce $ace).Binary }) -join '|'
        Assert-Test ($stagedSequence -ceq $nonSource) 'The staged DACL changed or reordered rules other than the explicit source rules.'
    }
    Assert-Test ((Get-TestDescriptorText $Path) -ceq $descriptorBefore) "A failed removal left a partial ACL at $Path."

    $result = Invoke-ShareAclRemoval $Path $source $approved
    Assert-Test ($result.Code -eq 'ok' -and $result.Detail -ceq 'Removed 2 explicit rule(s).' -and
        $result.ContainsKey('Expected') -and $result.Expected -ceq '') "Unexpected removal result at ${Path}: $($result.Code) $($result.Detail)"
    $after = @(Get-TestAces $Path)
    Assert-Test (@($after | Where-Object { $_.Sid -eq $source -and -not $_.Inherited }).Count -eq 0) "Explicit source rules remain at $Path."
    Assert-Test ((Get-TestSequence $after $notExplicitSource) -ceq $nonSource) "Removal changed or reordered other ACEs at $Path."
    Assert-Test ((Get-TestSequence $after { $_.Inherited }) -ceq $inheritedSequence) "Removal changed inherited ACEs at $Path."
    $aclAfter = Get-Acl -LiteralPath $Path
    Assert-Test ($aclAfter.GetOwner($sidType).Value -eq $owner -and $aclAfter.GetGroup($sidType).Value -eq $group) "Removal changed the owner or group at $Path."
    Assert-Test ($aclAfter.AreAccessRulesProtected -eq $acl.AreAccessRulesProtected) "Removal changed DACL protection at $Path."

    $descriptorAfter = Get-TestDescriptorText $Path
    $replay = Invoke-ShareAclRemoval $Path $source $approved
    Assert-Test ($replay.Code -eq 'noop' -and $replay.Detail -ceq $staleDetail) "Replaying an applied approval was not refused at $Path."
    $empty = Invoke-ShareAclRemoval $Path $source ''
    Assert-Test ($empty.Code -eq 'noop' -and $empty.Detail -ceq $noSourceDetail) "An empty approval without source rules was not a no-op at $Path."
    Assert-Test ((Get-TestDescriptorText $Path) -ceq $descriptorAfter) "A refused replay changed the ACL at $Path."
}

function Import-TestXaml([string]$Path) {
    $reader = [System.Xml.XmlReader]::Create($Path)
    try { [System.Windows.Markup.XamlReader]::Load($reader) }
    finally { $reader.Dispose() }
}

function New-TestApp([string]$DbPath) {
    $app = [pscustomobject]@{
        CurrentScanId = $null; DbPath = $DbPath; NavContext = $null; SwapExecuting = $false
        Window = [System.Windows.Window]::new(); BusyText = [pscustomobject]@{ Text = '' }
        Status = ''; Progress = 0; AsyncRuns = 0; NextPick = $null; Navigated = $null; QueryHook = $null
        PickTitles = [System.Collections.Generic.List[string]]::new()
        Errors = [System.Collections.Generic.List[string]]::new()
        StatusLog = [System.Collections.Generic.List[string]]::new()
        WalkStates = [System.Collections.Generic.List[string]]::new()
    }
    $app | Add-Member ScriptMethod GetControls {
        param($View, $Names)
        $map = @{}
        foreach ($name in $Names) {
            $control = $View.FindName($name)
            if ($null -eq $control) { throw "Missing required XAML control: $name" }
            $map[$name] = $control
        }
        $map
    }
    $app | Add-Member ScriptMethod CancelAsync { }
    $app | Add-Member ScriptMethod CancelPageAsync { }
    $app | Add-Member ScriptMethod SetStatus {
        param($Message)
        $this.Status = $Message
        $this.StatusLog.Add($Message)
        # The descendant walk reports here while it pumps the dispatcher; record whether
        # the window was held so a pumped Verify or Execute cannot be re-entered.
        if ($Message.StartsWith('Checking inherited rules', [StringComparison]::Ordinal)) {
            $this.WalkStates.Add("enabled=$($this.Window.IsEnabled) executing=$($this.SwapExecuting)")
        }
    }
    $app | Add-Member ScriptMethod ShowError { param($Title, $Message) $this.Errors.Add("$Title - $Message") }
    $app | Add-Member ScriptMethod Navigate { param($Name) $this.Navigated = $Name }
    $app | Add-Member ScriptMethod PickPrincipal {
        param($Title, $DefaultSource)
        $this.PickTitles.Add($Title)
        $this.NextPick
    }
    $app | Add-Member ScriptMethod Query {
        param($Sql, $Parameters)
        # A test can look at, or fail, each statement just before it runs.
        if ($null -ne $this.QueryHook) { & $this.QueryHook $Sql $Parameters }
        Invoke-SqliteQuery -DataSource $this.DbPath -Query $Sql -SqlParameters $Parameters
    }
    $app | Add-Member ScriptMethod StartAsync {
        param($Owner, $Name, $Busy, $Context, $Work, $Complete, $Title, $Progress)

        # Like the shell, compile the worker's text in a fresh runspace that only
        # imports PSSQLite, so a worker that relies on page variables fails here too.
        $this.AsyncRuns++
        $workerContext = @{}
        foreach ($key in $Context.Keys) { $workerContext[$key] = $Context[$key] }
        $workerContext.DbPath = $this.DbPath
        if ($null -ne $Progress) { $workerContext.ProgressQueue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new() }
        $initial = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
        $initial.ImportPSModule('PSSQLite')
        $runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($initial)
        $shell = [System.Management.Automation.PowerShell]::Create()
        try {
            $runspace.Open()
            $shell.Runspace = $runspace
            [void]$shell.AddScript(@'
param($Ctx, $WorkerText)
$ErrorActionPreference = 'Stop'
try {
    $results = @(& ([scriptblock]::Create($WorkerText)) $Ctx)
    [pscustomobject]@{ Ok = $true; Result = if ($results.Count -eq 1) { $results[0] } else { $results } }
} catch {
    [pscustomobject]@{ Ok = $false; Error = $_.Exception.Message }
}
'@).AddArgument($workerContext).AddArgument($Work.ToString())
            $wrapped = $shell.Invoke()[0]
        } finally {
            $shell.Dispose()
            $runspace.Dispose()
        }
        $update = $null
        while ($null -ne $workerContext.ProgressQueue -and $workerContext.ProgressQueue.TryDequeue([ref]$update)) {
            $this.Progress++
            & $Progress $update $Owner
        }
        if ($wrapped.Ok) { & $Complete $wrapped.Result $Owner } else { $this.ShowError($Title, $wrapped.Error) }
    }
    $app
}

function New-TestSwapPage($App, [string]$Files = $pageFiles) {
    $page = Import-TestXaml (Join-Path $Files 'SwapView.xaml')
    $page.Resources.MergedDictionaries.Add((Import-TestXaml (Join-Path $repo 'ShareAcl.GUI/WorkbenchTheme.xaml')))
    $page.Tag = [pscustomobject]@{ State = $null }
    & (Join-Path $Files 'SwapView.ps1') -Page $page -App $App
    $page
}

function Invoke-TestClick($Page, [string]$Name) {
    $Page.FindName($Name).RaiseEvent([System.Windows.RoutedEventArgs]::new($clickEvent))
}

function Test-ExecuteEnabled($Page, [string]$Confirm) {
    $Page.FindName('TxtConfirm').Text = $Confirm
    $Page.FindName('BtnExecute').IsEnabled
}

function Assert-NoUiError($App, [string]$Step) {
    Assert-Test ($App.Errors.Count -eq 0) "Unexpected UI error during ${Step}: $($App.Errors -join ' | ')"
}

function Assert-UiError($App, [string]$Expected, [string]$Step) {
    Assert-Test ($App.Errors.Count -eq 1 -and $App.Errors[0] -ceq $Expected) "Expected '$Expected' during $Step, got: $($App.Errors -join ' | ')"
    $App.Errors.Clear()
}

function Get-TestAuditEvents {
    if (-not [IO.File]::Exists($auditPath)) { return }
    foreach ($line in [IO.File]::ReadAllLines($auditPath)) { $line | ConvertFrom-Json }
}

function Get-TestPreviewRow($Page, [string]$Path) {
    @($Page.FindName('GrdPreview').ItemsSource | Where-Object Path -eq $Path)
}

function Add-TestScanFolder([string]$Database, [string]$Path, [bool]$SourceRule) {
    # Records Path in scan 1, with an explicit source Allow when the collector saw one.
    Invoke-SqliteQuery -DataSource $Database -Query @'
INSERT INTO folders(scan_id, path, depth, inheritance_enabled, visited_utc) VALUES (1, @path, 0, 1, 'now');
INSERT INTO aces(folder_id, trustee_sid, access_control_type, rights_text, rights_mask, inheritance_flags, propagation_flags, is_inherited)
SELECT last_insert_rowid(), @sid, 'Allow', 'Modify', 1245631, 'ContainerInherit, ObjectInherit', 'None', 0 WHERE @rule = 1;
'@ -SqlParameters @{ path = $Path; sid = $source; rule = [int]$SourceRule } | Out-Null
}

function Assert-TestAmbiguousPreview($App, $Page, [string]$Refusal, [string]$Step) {
    # Both discovery modes refuse the scope and leave nothing to execute.
    foreach ($mode in 'RbModeScan', 'RbModeLive') {
        $Page.FindName($mode).IsChecked = $true
        Invoke-TestClick $Page $mode
        Invoke-TestClick $Page 'BtnPreview'
        Assert-UiError $App "ACL Swap preview failed - $Refusal" "$Step ($mode)"
        Assert-Test ($null -eq $Page.Tag.State.Preview -and $null -eq $Page.FindName('GrdPreview').ItemsSource -and
            -not (Test-ExecuteEnabled $Page 'REMOVE')) "$Step ($mode) left a preview to execute."
    }
}

function Assert-TestSourceRulesAudited([string]$Database, [string]$RunId, [object[]]$PreviewRows) {
    # Each executed path keeps the exact rules that were approved, so a run can be reversed.
    $stored = @(Invoke-SqliteQuery -DataSource $Database -Query 'SELECT path, source_rules FROM swap_results WHERE run_id = @id' -SqlParameters @{ id = $RunId })
    $events = @(Get-TestAuditEvents | Where-Object { $_.runId -eq $RunId -and $_.event -eq 'execute_op' })
    Assert-Test ($PreviewRows.Count -gt 0 -and $stored.Count -eq $PreviewRows.Count -and $events.Count -eq $PreviewRows.Count) `
        "Run $RunId did not record every previewed path."
    foreach ($row in $PreviewRows) {
        $result = @($stored | Where-Object path -eq $row.Path)
        $event = @($events | Where-Object path -eq $row.Path)
        Assert-Test ($row.Signature -and $result.Count -eq 1 -and $result[0].source_rules -ceq $row.Signature -and
            @(ConvertFrom-ShareAclRuleSignature $result[0].source_rules).Count -eq $row.AceCount) "swap_results.source_rules does not hold the approved rules for $($row.Path)."
        Assert-Test ($event.Count -eq 1 -and $event[0].sourceRules -ceq $row.Signature -and $event[0].sourceRights -ceq $row.SourceRights) `
            "The execute_op event does not hold the approved rules for $($row.Path)."
    }
}

$junctions = [System.Collections.Generic.List[string]]::new()
$lockedPaths = [System.Collections.Generic.List[string]]::new()
$deniedDirectories = [System.Collections.Generic.List[string]]::new()
$base = [IO.Directory]::CreateTempSubdirectory('shareacl-swapremoval-').FullName
try {
    foreach ($file in @(Join-Path $repo 'ShareAcl.GUI/Pages/SwapAcl.ps1'), (Join-Path $repo 'ShareAcl.GUI/Pages/SwapView.ps1'),
        (Join-Path $repo 'ShareAcl.GUI/Pages/FindingsView.ps1'), (Join-Path $repo 'ShareAcl.Database.ps1'), $PSCommandPath) {
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$parseErrors)
        Assert-Test ($parseErrors.Count -eq 0) "PowerShell parse failed in ${file}: $parseErrors"
    }

    $explicitSourceAce = New-TestAce $source
    $cases = @(
        @{ Name = 'an empty DACL'; Aces = @(); Expected = $false }
        @{ Name = 'only source Allow and Deny rules'; Aces = @($explicitSourceAce, (New-TestAce $source 'AccessDenied' 2)); Expected = $false }
        @{ Name = 'the source''s own inherited Allow'; Aces = @($explicitSourceAce, (New-TestAce $source -Flags 'Inherited')); Expected = $false }
        @{ Name = 'another principal''s Deny'; Aces = @((New-TestAce $other 'AccessDenied'), $explicitSourceAce); Expected = $false }
        @{ Name = 'an inherit-only Allow'; Aces = @($explicitSourceAce, (New-TestAce $other -Flags 'ContainerInherit, ObjectInherit, InheritOnly')); Expected = $false }
        @{ Name = 'an inherited inherit-only Allow'; Aces = @($explicitSourceAce, (New-TestAce $other -Flags 'ContainerInherit, InheritOnly, Inherited')); Expected = $false }
        @{ Name = 'a callback Allow'; Aces = @($explicitSourceAce, (New-TestAce $other -Callback)); Expected = $false }
        @{ Name = 'an empty-mask Allow'; Aces = @($explicitSourceAce, (New-TestAce $other -Mask 0)); Expected = $false }
        @{ Name = 'another principal''s explicit Allow'; Aces = @($explicitSourceAce, (New-TestAce $other)); Expected = $true }
        @{ Name = 'an inheritable Allow that also applies here'; Aces = @($explicitSourceAce, (New-TestAce $other -Flags 'ContainerInherit, ObjectInherit')); Expected = $true }
        @{ Name = 'another principal''s inherited Allow'; Aces = @($explicitSourceAce, (New-TestAce $other -Flags 'ObjectInherit, Inherited')); Expected = $true }
        @{ Name = 'an Allow listed before the source rules'; Aces = @((New-TestAce $other), $explicitSourceAce); Expected = $true }
        @{ Name = 'an effective CREATOR OWNER Allow'; Aces = @($explicitSourceAce, (New-TestAce 'S-1-3-0')); Expected = $false }
        @{ Name = 'an effective CREATOR GROUP Allow'; Aces = @($explicitSourceAce, (New-TestAce 'S-1-3-1')); Expected = $false }
    )
    foreach ($case in $cases) {
        $actual = Test-LeavesAccess $case.Aces
        Assert-Test ($actual -is [bool] -and $actual -eq $case.Expected) "Test-ShareAclRemovalLeavesAccess returned $actual for $($case.Name)."
    }
    Assert-Test (-not (Test-ShareAclRemovalLeavesAccess $null $source)) 'A missing DACL was treated as leaving access.'
    $mixed = [System.Security.AccessControl.RawAcl]::new([System.Security.AccessControl.GenericAcl]::AclRevision, 4)
    foreach ($ace in @((New-TestAce $source 'AccessDenied'), (New-TestAce $other), $explicitSourceAce, (New-TestAce $source -Flags 'Inherited'))) {
        $mixed.InsertAce($mixed.Count, $ace)
    }
    $explicitIndexes = @(Get-ShareAclExplicitRuleIndexes $mixed $source)
    $explicitRules = @(Get-ShareAclExplicitRules $mixed $source)
    Assert-Test (($explicitIndexes -join ',') -eq '0,2' -and $explicitRules.Count -eq 2 -and
        (ConvertTo-TestAce $explicitRules[0]).Binary -ceq (ConvertTo-TestAce $mixed[0]).Binary -and
        (ConvertTo-TestAce $explicitRules[1]).Binary -ceq (ConvertTo-TestAce $mixed[2]).Binary) `
        'Get-ShareAclExplicitRuleIndexes and Get-ShareAclExplicitRules disagree.'
    Assert-Test (@(Get-ShareAclExplicitRuleIndexes $null $source).Count -eq 0) 'A missing DACL produced explicit rule indexes.'
    Write-Host 'PASS: Lockout guard counts only applicable Allow ACEs of other principals'

    # A protected DACL keeps what is left after the removal, so these need no parent.
    # The unprotected case's parent does not exist, so it passes on nothing.
    $notOnDisk = Join-Path $base 'NotOnDisk\Folder'
    $guardCases = @(
        @{ Name = 'another principal passing on both kinds'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;OICI;0x1200a9;;;$other)"; Expected = '' }
        @{ Name = 'a cover for subfolders only'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;CI;FA;;;$other)"; Expected = 'descendants' }
        @{ Name = 'a cover for files only'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;OI;FA;;;$other)"; Expected = 'descendants' }
        @{ Name = 'a cover for immediate children only'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;OICINP;FA;;;$other)"; Expected = 'descendants' }
        @{ Name = 'a source and a cover for immediate children'; Dacl = "D:P(A;OICINP;0x1301bf;;;$source)(A;OICINP;FA;;;$other)"; Expected = '' }
        @{ Name = 'a subfolder-only source and cover'; Dacl = "D:P(A;CI;0x1301bf;;;$source)(A;CI;0x1200a9;;;$other)"; Expected = '' }
        @{ Name = 'an inherit-only cover beside a this-folder Allow'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;OICIIO;FA;;;$other)(A;;FA;;;$targetLike)"; Expected = '' }
        @{ Name = 'a CREATOR OWNER cover'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;OICIIO;FA;;;CO)(A;;FA;;;$other)"; Expected = 'descendants' }
        @{ Name = 'a Deny cover'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(D;OICI;FA;;;$targetLike)(A;;FA;;;$other)"; Expected = 'descendants' }
        @{ Name = 'the source''s own inherited cover'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;OICIID;FA;;;$source)(A;;FA;;;$other)"; Expected = 'descendants' }
        @{ Name = 'an inheritable source Deny'; Dacl = "D:P(D;OICI;0x1301bf;;;$source)(A;;FA;;;$other)"; Expected = '' }
        @{ Name = 'a this-folder-only source'; Dacl = "D:P(A;;0x1301bf;;;$source)(A;;FA;;;$other)"; Expected = '' }
        @{ Name = 'a file'; Container = $false; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;;FA;;;$other)"; Expected = '' }
        @{ Name = 'only inherit-only rules left'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;OICIIO;FA;;;$other)"; Expected = 'object' }
        @{ Name = 'a protected DACL keeping an inherited-flag Allow'; Dacl = "D:P(A;OICI;0x1301bf;;;$source)(A;OICIID;FA;;;$other)"; Expected = '' }
        @{ Name = 'an unprotected DACL whose inherited Allow the write discards'; Dacl = "D:AI(A;OICI;0x1301bf;;;$source)(A;OICIID;FA;;;$other)"; Expected = 'object' }
    )
    foreach ($case in $guardCases) {
        $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new("O:$currentUser$($case.Dacl)")
        $container = if ($case.ContainsKey('Container')) { $case.Container } else { $true }
        $actual = Get-ShareAclRemovalBlock $notOnDisk $descriptor $source $container
        Assert-Test ($actual -is [string] -and $actual -ceq $case.Expected) "Get-ShareAclRemovalBlock returned '$actual' for $($case.Name)."
    }
    Assert-Test ($null -eq (Get-ShareAclParentDacl 'C:\') -and $null -eq (Get-ShareAclParentDacl '\\server\share') -and
        $null -eq (Get-ShareAclParentDacl $notOnDisk)) 'A root or unreadable parent passed on ACEs.'

    # CREATOR OWNER on the live parent becomes the object's owner, which counts unless it is the source.
    $ownerParent = Join-Path $base 'CreatorOwner'
    $ownerFile = Join-Path $ownerParent 'file.txt'
    $null = [IO.Directory]::CreateDirectory($ownerParent)
    Set-TestSddl $ownerParent "D:PAI(A;OIIO;FA;;;CO)(A;;FA;;;$currentUser)"
    $ownedByUser = [System.Security.AccessControl.RawSecurityDescriptor]::new("O:${currentUser}D:AI(A;;FA;;;$source)")
    $ownedBySource = [System.Security.AccessControl.RawSecurityDescriptor]::new("O:${source}D:AI(A;;FA;;;$source)")
    Assert-Test ((Get-ShareAclRemovalBlock $ownerFile $ownedByUser $source $false) -ceq '') 'An inherited CREATOR OWNER Allow for another owner did not count.'
    Assert-Test ((Get-ShareAclRemovalBlock $ownerFile $ownedBySource $source $false) -ceq 'object') 'An inherited CREATOR OWNER Allow for the source counted.'
    Write-Host 'PASS: Removal guard judges the DACL the write leaves, including the inheritance it passes on'

    $engineRoot = Join-Path $base 'Engine'
    $engineFolder = Join-Path $engineRoot 'Folder'
    $engineChild = Join-Path $engineFolder 'child.txt'
    $null = [IO.Directory]::CreateDirectory($engineFolder)
    [IO.File]::WriteAllText($engineChild, 'fixture')
    Add-TestRules $engineFolder @(
        (New-TestRule $other 'ReadAndExecute' 'Allow' 'ContainerInherit, ObjectInherit')
        (New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit')
        (New-TestRule $targetLike 'ReadData')
        (New-TestRule $source 'Delete' 'Deny')
    )
    Assert-Test (@(Get-TestAces $engineChild | Where-Object { $_.Sid -eq $source -and $_.Inherited }).Count -eq 1) 'The child did not inherit the source rule.'
    Test-EngineRemoval $engineFolder 0
    $childAces = @(Get-TestAces $engineChild)
    Assert-Test (@($childAces | Where-Object Sid -eq $source).Count -eq 0 -and
        @($childAces | Where-Object { $_.Sid -eq $other -and $_.Inherited }).Count -eq 1) 'Folder removal did not propagate to the inheriting child.'
    Write-Host 'PASS: Real NTFS folder removal refuses drift, writes once, and keeps every other ACE in order'

    $fileParent = Join-Path $engineRoot 'Files'
    $engineFile = Join-Path $fileParent 'data.txt'
    $null = [IO.Directory]::CreateDirectory($fileParent)
    Add-TestRules $fileParent @((New-TestRule $source 'ReadData' 'Allow' 'ContainerInherit, ObjectInherit'))
    [IO.File]::WriteAllText($engineFile, 'fixture')
    Add-TestRules $engineFile @(
        (New-TestRule $source 'ReadData')
        (New-TestRule $source 'WriteData' 'Deny')
        (New-TestRule $other 'ReadAttributes')
        (New-TestRule $targetLike 'ReadData')
    )
    Test-EngineRemoval $engineFile 1
    Write-Host 'PASS: Real NTFS file removal keeps the inherited source ACE and every other ACE in order'

    # The guard's prediction must match what NTFS actually gives each kind of child.
    # The current user's own rule applies to the parent only, so CREATOR OWNER maps visibly.
    $inheritParent = Join-Path $base 'Inherit\Parent'
    $inheritSub = Join-Path $inheritParent 'Sub'
    $inheritDeep = Join-Path $inheritSub 'Deep'
    $inheritFile = Join-Path $inheritParent 'file.txt'
    $inheritDeepFile = Join-Path $inheritSub 'deep.txt'
    $null = [IO.Directory]::CreateDirectory($inheritDeep)
    [IO.File]::WriteAllText($inheritFile, 'fixture')
    [IO.File]::WriteAllText($inheritDeepFile, 'fixture')
    $lockedPaths.Add($inheritParent)
    $flagSids = @(3101..3112 | ForEach-Object { "S-1-5-21-100-200-300-$_" })
    Set-TestSddl $inheritParent ("D:PAI(A;;FA;;;$currentUser)(A;OICI;0x1200a9;;;$($flagSids[0]))(A;OI;0x1200a9;;;$($flagSids[1]))" +
        "(A;CI;0x1200a9;;;$($flagSids[2]))(A;OICINP;0x1200a9;;;$($flagSids[3]))(A;OINP;0x1200a9;;;$($flagSids[4]))" +
        "(A;CINP;0x1200a9;;;$($flagSids[5]))(A;OIIO;0x1200a9;;;$($flagSids[6]))(A;CIIONP;0x1200a9;;;$($flagSids[7]))" +
        "(D;OICI;0x2;;;$($flagSids[8]))(A;OICIIO;GA;;;$($flagSids[9]))(A;CIIO;GR;;;$($flagSids[10]))(A;OINP;GWGX;;;$($flagSids[11]))" +
        "(A;OICIIO;0x1301bf;;;CO)")
    foreach ($child in @(
        @{ Path = $inheritSub; Container = $true }, @{ Path = $inheritFile; Container = $false }
        @{ Path = $inheritDeep; Container = $true }, @{ Path = $inheritDeepFile; Container = $false })) {
        $parentDacl = Get-ShareAclParentDacl $child.Path
        $childDescriptor = Get-ShareAclDescriptor (Get-Acl -LiteralPath $child.Path)
        $predicted = @(Get-ShareAclInheritedAces $parentDacl $child.Container $childDescriptor.Owner | ForEach-Object { (ConvertTo-TestAce $_).Binary }) -join '|'
        $actual = @($childDescriptor.DiscretionaryAcl | ForEach-Object { (ConvertTo-TestAce $_).Binary }) -join '|'
        Assert-Test ($actual -and $predicted -ceq $actual) "The predicted inheritance differs from NTFS at $($child.Path): $((Get-Acl -LiteralPath $child.Path).Sddl)"
    }
    $groupOnly = [System.Security.AccessControl.RawAcl]::new([System.Security.AccessControl.GenericAcl]::AclRevision, 1)
    $groupOnly.InsertAce(0, (New-TestAce 'S-1-3-1' -Flags 'ContainerInherit, ObjectInherit'))
    Assert-Test (@(Get-ShareAclInheritedAces $groupOnly $true $null).Count -eq 0) 'CREATOR GROUP was predicted as inherited access.'
    Write-Host 'PASS: Predicted inheritance matches NTFS for every inheritance, propagation, generic and CREATOR OWNER case'

    $lockRoot = Join-Path $base 'Lockout'
    # A this-folder-only Allow keeps the folder itself reachable, but whatever inherits
    # only the source's rule below it would be left with nothing, so it is skipped too.
    $lockCases = @(
        @{ Name = 'OnlySource'; Leaves = $false; Block = 'object'; Detail = $lockoutDetail; Rules = @(
            (New-TestRule $source 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $other 'Write' 'Deny')) }
        @{ Name = 'InheritOnly'; Leaves = $false; Block = 'object'; Detail = $lockoutDetail; Rules = @(
            (New-TestRule $source 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'),
            (New-TestRule $other 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit' 'InheritOnly')) }
        @{ Name = 'ThisFolderOnly'; Leaves = $true; Block = 'descendants'; Detail = $descendantsDetail; Rules = @(
            (New-TestRule $source 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $other 'ReadData')) }
        @{ Name = 'Applicable'; Leaves = $true; Block = ''; Rules = @(
            (New-TestRule $source 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'),
            (New-TestRule $other 'ReadData' 'Allow' 'ContainerInherit, ObjectInherit')) }
    )
    foreach ($case in $lockCases) {
        $path = Join-Path $lockRoot $case.Name
        $null = [IO.Directory]::CreateDirectory($path)
        $lockedPaths.Add($path)
        Set-TestProtectedDacl $path $case.Rules
        $acl = Get-Acl -LiteralPath $path
        Assert-Test ($acl.AreAccessRulesProtected -and @(Get-TestAces $path | Where-Object Inherited).Count -eq 0) "The $($case.Name) fixture is not protected."
        $descriptor = Get-ShareAclDescriptor $acl
        $leaves = Test-ShareAclRemovalLeavesAccess $descriptor.DiscretionaryAcl $source
        Assert-Test ($leaves -eq $case.Leaves) "The guard returned $leaves for the $($case.Name) folder."
        $block = Get-ShareAclRemovalBlock $path $descriptor $source $true
        Assert-Test ($block -ceq $case.Block) "The removal block for the $($case.Name) folder was '$block'."
        $before = Get-TestDescriptorText $path
        $result = Invoke-ShareAclRemoval $path $source (Get-TestSignature $path $source)
        if (-not $case.Block) {
            # Only the other principal is left, so the current user cannot list the folder to check below it.
            Assert-Test ($result.Code -eq 'ok' -and $result.Detail -ceq
                "Removed 1 explicit rule(s). Its descendants could not be checked: Access to the path '$path' is denied.") `
                "The $($case.Name) folder was not changed: $($result.Detail)"
            $after = @(Get-TestAces $path)
            Assert-Test ($after.Count -eq 1 -and $after[0].Sid -eq $other -and $after[0].Qualifier -eq 'AccessAllowed') 'The remaining Allow rule was not kept alone.'
            Assert-Test ((Get-Acl -LiteralPath $path).AreAccessRulesProtected) 'Removal re-enabled inheritance on a protected folder.'
        } else {
            Assert-Test ($result.Code -eq 'skip' -and $result.Detail -ceq $case.Detail) "The $($case.Name) folder was not skipped: $($result.Code) $($result.Detail)"
            Assert-Test ((Get-TestDescriptorText $path) -ceq $before) "The skipped $($case.Name) folder changed."
        }
        Reset-TestDacl $path
    }
    Write-Host 'PASS: Lockout guard skips protected folders left, or leaving their descendants, without an applicable Allow ACE'

    $backstop = Join-Path $lockRoot 'Backstop'
    $null = [IO.Directory]::CreateDirectory($backstop)
    $lockedPaths.Add($backstop)
    Set-TestProtectedDacl $backstop @((New-TestRule $source 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $other 'Write' 'Deny'))
    $backstopBefore = Get-TestDescriptorText $backstop
    $backstopDacl = (Get-Acl -LiteralPath $backstop).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    $backstopApproval = Get-TestSignature $backstop $source
    & {
        # Stand in for a prediction that misses what the write really leaves.
        function Get-ShareAclRemovalBlock { '' }
        $result = Invoke-ShareAclRemoval $backstop $source $backstopApproval
        Assert-Test ($result.Code -eq 'fail' -and $result.Detail -ceq $restoredDetail -and -not $result.Written) `
            "The backstop did not report the restored removal: $($result.Code) $($result.Detail)"
        Assert-Test ((Get-TestDescriptorText $backstop) -ceq $backstopBefore) 'The backstop did not restore the original DACL.'

        $writes = [System.Collections.Generic.List[object]]::new()
        function Set-ShareAclDacl {
            param([string]$Path, $Security)
            $writes.Add($Security)
            if ($writes.Count -gt 1) { throw 'Simulated restore failure' }
            [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($Path), $Security)
        }
        $result = Invoke-ShareAclRemoval $backstop $source $backstopApproval
        Assert-Test ($result.Code -eq 'fail' -and $result.Written -and $result.Detail -ceq
            "Removal left no Allow rules, and restoring the original rules FAILED: Simulated restore failure Restore this path's permissions now.") `
            "A failed restore was not reported as a written failure for Verify to re-check: $($result.Code) $($result.Detail)"
        Assert-Test ($writes.Count -eq 2 -and $writes[1].GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access) -ceq $backstopDacl) `
            'The restore was not staged from the DACL before the removal.'
        $leftAces = @(Get-TestAces $backstop)
        Assert-Test ($leftAces.Count -eq 1 -and $leftAces[0].Qualifier -eq 'AccessDenied') `
            'The unguarded removal did not leave the DACL without Allow rules, so the backstop was not exercised.'
    }
    Reset-TestDacl $backstop
    Write-Host 'PASS: A removal that leaves no Allow rules is undone in one write and reported as failed'

    # A DACL that cannot be read back after an approved removal is kept, not undone,
    # and reported as an unchecked written failure.
    $readBack = Join-Path $lockRoot 'ReadBack'
    $null = [IO.Directory]::CreateDirectory($readBack)
    $lockedPaths.Add($readBack)
    Set-TestProtectedDacl $readBack @(
        (New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit'))
    $readBackApproval = Get-TestSignature $readBack $source
    & {
        # The engine also reads the DACL just before writing it, so only reads after the write fail.
        $writes = [System.Collections.Generic.List[string]]::new()
        $realWrite = ${function:Set-ShareAclDacl}
        $realRead = ${function:Get-ShareAclAccessDescriptor}
        function Set-ShareAclDacl {
            param([string]$Path, $Security)
            & $realWrite $Path $Security
            $writes.Add($Path)
        }
        function Get-ShareAclAccessDescriptor {
            param([string]$Path, [bool]$IsContainer)
            if ($writes.Count -gt 0) { throw 'Simulated read-back failure' }
            & $realRead $Path $IsContainer
        }
        $result = Invoke-ShareAclRemoval $readBack $source $readBackApproval
        Assert-Test ($result.Code -eq 'fail' -and $result.Written -and $result.Detail -ceq
            'Removed 1 explicit rule(s), but the DACL could not be read back with your rights, so it and its descendants were not checked: Simulated read-back failure Verify with an account that can read this path.') `
            "An unreadable result was not reported as an unchecked written failure: $($result.Code) $($result.Detail)"
        Assert-Test ($writes.Count -eq 1) "Expected one DACL write, got $($writes.Count)."
    }
    Assert-Test (@(Get-TestAces $readBack | Where-Object Sid -eq $source).Count -eq 0) 'An approved removal was undone because its DACL could not be read back.'
    Reset-TestDacl $readBack
    Write-Host 'PASS: A removal whose DACL cannot be read back is kept and reported as unchecked'

    # The write replaces the whole DACL with one derived from the approved read. An
    # edit made after that read, while the write is prepared, must not be erased.
    $concurrentSid = 'S-1-5-21-100-200-300-2104'
    $concurrentDetail = 'Permissions changed while the change was being prepared. No change made. Preview again.'
    $concurrentRoot = Join-Path $base 'Concurrent'
    $null = [IO.Directory]::CreateDirectory($concurrentRoot)
    $lockedPaths.Add($concurrentRoot)
    Set-TestProtectedDacl $concurrentRoot @((New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'))
    $addConcurrentAce = { param($Path) Add-TestRules $Path @((New-TestRule $concurrentSid 'ReadData')) }
    $changeSourceAce = {
        param($Path)
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRule((New-TestRule $source 'ReadAndExecute' 'Allow' 'ContainerInherit, ObjectInherit'))
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
    $concurrentCases = @(
        # The live parent lookup runs after the approval check and before the write.
        @{ Name = 'RemoveDuringParentLookup'; Operation = 'remove'; Hook = 'Get-ShareAclParentDacl'; EditOnCall = 1; Edit = $addConcurrentAce }
        # The removal stages a restore, then the write itself; the second is the last step before writing.
        @{ Name = 'RemoveDuringStaging'; Operation = 'remove'; Hook = 'ConvertTo-ShareAclWriteSecurity'; EditOnCall = 2; Edit = $changeSourceAce }
        @{ Name = 'ReplaceDuringStaging'; Operation = 'replace'; Hook = 'ConvertTo-ShareAclWriteSecurity'; EditOnCall = 1; Edit = $addConcurrentAce }
        # Controls: the same hooks without an edit still write.
        @{ Name = 'RemoveUnchanged'; Operation = 'remove'; Hook = 'Get-ShareAclParentDacl'; EditOnCall = 1; Edit = $null }
        @{ Name = 'ReplaceUnchanged'; Operation = 'replace'; Hook = 'ConvertTo-ShareAclWriteSecurity'; EditOnCall = 1; Edit = $null }
    )
    foreach ($case in $concurrentCases) {
        $path = Join-Path $concurrentRoot $case.Name
        $null = [IO.Directory]::CreateDirectory($path)
        Add-TestRules $path @((New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $source 'Delete' 'Deny'))
        $approval = Get-TestSignature $path $source
        $hook = @{ Name = $case.Hook; Path = $path; Calls = 0; EditOnCall = $case.EditOnCall; Edit = $case.Edit; Edited = $null }
        $result = & {
            $realParentDacl = ${function:Get-ShareAclParentDacl}
            $realStage = ${function:ConvertTo-ShareAclWriteSecurity}
            function Get-ShareAclParentDacl {
                param([string]$Path)
                Invoke-TestConcurrentEdit $hook 'Get-ShareAclParentDacl'
                & $realParentDacl $Path
            }
            function ConvertTo-ShareAclWriteSecurity {
                param($Acl, $Descriptor)
                Invoke-TestConcurrentEdit $hook 'ConvertTo-ShareAclWriteSecurity'
                & $realStage $Acl $Descriptor
            }
            if ($case.Operation -eq 'remove') {
                Invoke-ShareAclRemoval $path $source $approval
            } else {
                Invoke-ShareAclReplacement $path $source $targetLike $approval
            }
        }
        Assert-Test ($hook.Calls -ge $case.EditOnCall) "The $($case.Name) hook was not on the write's path: $($hook.Calls) call(s)."
        if ($null -ne $case.Edit) {
            Assert-Test ($null -ne $hook.Edited) "The $($case.Name) edit did not run."
            Assert-Test ($result.Code -eq 'noop' -and $result.Detail -ceq $concurrentDetail -and -not $result.Written) `
                "A DACL edited while the $($case.Name) write was prepared was not refused: $($result.Code) $($result.Detail)"
            Assert-Test ((Get-TestDescriptorText $path) -ceq $hook.Edited) "The $($case.Name) write erased the concurrent edit."
            Assert-Test (-not (Get-TestSignature $path $targetLike)) "The refused $($case.Name) write still added target rules."
            if ([object]::ReferenceEquals($case.Edit, $addConcurrentAce)) {
                Assert-Test ([bool](Get-TestSignature $path $concurrentSid)) "The concurrent ACE is missing after $($case.Name)."
                Assert-Test ((Get-TestSignature $path $source) -ceq $approval) "The refused $($case.Name) write changed the source rules."
            } else {
                Assert-Test ((Get-TestSignature $path $source) -cne $approval) "The $($case.Name) edit did not change the source rules, so the case proves nothing."
            }
        } else {
            $verb = if ($case.Operation -eq 'remove') { 'Removed' } else { 'Replaced' }
            Assert-Test ($result.Code -eq 'ok' -and $result.Detail -ceq "$verb 2 explicit rule(s).") `
                "The unchanged $($case.Name) DACL was not written: $($result.Code) $($result.Detail)"
            Assert-Test (-not (Get-TestSignature $path $source)) "Source rules remain after $($case.Name)."
            if ($case.Operation -eq 'replace') {
                Assert-Test ((Get-TestSignature $path $targetLike) -ceq $result.Expected) "The $($case.Name) target rules differ from the staged ones."
            }
        }
    }
    Write-Host 'PASS: A DACL edited while the write is prepared is left as edited and reported as changed; an unchanged one is written'

    # Source access the written folder still inherits (from above, or through CREATOR
    # OWNER when the source owns it) must not switch off the skipped-propagation check.
    $earlyRoot = Join-Path $base 'Residue'
    $coParent = Join-Path $earlyRoot 'CreatorOwner'
    $null = [IO.Directory]::CreateDirectory($coParent)
    $lockedPaths.Add($coParent)
    Set-TestSddl $coParent 'D:PAI(A;OICIIO;FA;;;CO)(A;OICI;FA;;;AU)(A;OICI;FA;;;SY)'
    $aboveRoot = Join-Path $earlyRoot 'Above'
    $null = [IO.Directory]::CreateDirectory($aboveRoot)
    $lockedPaths.Add($aboveRoot)
    Set-TestProtectedDacl $aboveRoot @(
        (New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $source 'Read' 'Allow' 'ContainerInherit, ObjectInherit'))
    $coveredRoot = Join-Path $earlyRoot 'Covered'
    $null = [IO.Directory]::CreateDirectory($coveredRoot)
    $lockedPaths.Add($coveredRoot)
    Set-TestProtectedDacl $coveredRoot @(
        (New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $source 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'))

    $residueCases = @(
        # The current user owns what it creates, so it stands in for a source that owns its folder.
        @{ Name = 'CreatorOwnerRemove'; Parent = $coParent; Sid = $currentUser; Operation = 'remove'; Locked = $true }
        @{ Name = 'CreatorOwnerReplace'; Parent = $coParent; Sid = $currentUser; Operation = 'replace'; Locked = $true }
        @{ Name = 'AboveRemove'; Parent = $aboveRoot; Sid = $source; Operation = 'remove'; Locked = $true }
        @{ Name = 'AboveReplace'; Parent = $aboveRoot; Sid = $source; Operation = 'replace'; Locked = $true }
        # Control: everything below inherits exactly what the written folder passes down.
        @{ Name = 'CoveredRemove'; Parent = $coveredRoot; Sid = $source; Operation = 'remove'; Locked = $false }
    )
    foreach ($case in $residueCases) {
        $folder = Join-Path $case.Parent $case.Name
        $child = Join-Path $folder 'Child'
        $null = [IO.Directory]::CreateDirectory($child)
        Add-TestRules $folder @(New-TestRule $case.Sid 'Modify' 'Allow' 'ContainerInherit, ObjectInherit')
        if ($case.Locked) {
            $deniedDirectories.Add($child)
            Set-TestSddl $child "D:AI(D;;WD;;;$currentUser)(D;;WD;;;AU)(A;;FR;;;OW)"
        }
        $inheritedSource = @(Get-TestAces $folder | Where-Object { $_.Sid -eq $case.Sid -and $_.Inherited })
        Assert-Test ($inheritedSource.Count -ge 1) "The $($case.Name) folder does not inherit source access, so the case proves nothing."
        $approval = Get-TestSignature $folder $case.Sid
        $result = if ($case.Operation -eq 'remove') {
            Invoke-ShareAclRemoval $folder $case.Sid $approval
        } else {
            Invoke-ShareAclReplacement $folder $case.Sid $other $approval
        }
        $verb = if ($case.Operation -eq 'remove') { 'Removed' } else { 'Replaced' }
        if ($case.Locked) {
            Assert-Test ($result.Code -eq 'fail' -and $result.Written -and $result.Detail -ceq
                "DACL written, but 1 descendant(s) still inherit the source rules, e.g. $child. Reset their permissions, then verify again.") `
                "The $($case.Name) write hid a skipped descendant: $($result.Code) $($result.Detail)"
        } else {
            Assert-Test ($result.Code -eq 'ok' -and $result.Detail -ceq "$verb 1 explicit rule(s).") `
                "The $($case.Name) write reported a false leftover: $($result.Code) $($result.Detail)"
        }
        # Verify re-checks with the same walk on the DACL it reads back.
        $residue = Get-ShareAclPropagationResidue $folder $case.Sid @(ConvertFrom-ShareAclRuleSignature $approval) `
            (Get-ShareAclDescriptor (Get-Acl -LiteralPath $folder))
        $expectedFound = if ($case.Locked) { 1 } else { 0 }
        Assert-Test ($residue.Found -eq $expectedFound -and $residue.Unreadable -eq 0 -and -not $residue.Error) `
            "Verify's walk found $($residue.Found) leftover(s) for $($case.Name)."
    }
    Write-Host 'PASS: Source access a folder still inherits, from above or through CREATOR OWNER, does not hide skipped propagation'

    # The walk only reports descendants that inherit from the written path.
    $walkRoot = Join-Path $base 'Walk'
    $walkSource = Join-Path $walkRoot 'Source'
    $walkScope = Join-Path $walkRoot 'Scope'
    $walkOwn = Join-Path $walkScope 'Own'
    $walkProtected = Join-Path $walkScope 'Protected'
    $walkPlain = Join-Path $walkScope 'Plain'
    $walkTarget = Join-Path $walkRoot 'LinkTarget'
    $walkLink = Join-Path $walkScope 'Link'
    foreach ($path in (Join-Path $walkSource 'Stale\Below'), (Join-Path $walkSource 'Shielded'), (Join-Path $walkOwn 'Child'),
        $walkProtected, (Join-Path $walkTarget 'Child'), $walkPlain) {
        $null = [IO.Directory]::CreateDirectory($path)
    }
    [IO.File]::WriteAllText((Join-Path $walkSource 'stale.txt'), 'fixture')
    foreach ($index in 1..260) { [IO.File]::WriteAllText((Join-Path $walkPlain "$index.txt"), 'fixture') }
    $inheritableSource = New-TestRule $source 'ReadData' 'Allow' 'ContainerInherit, ObjectInherit'
    foreach ($path in $walkSource, $walkOwn, $walkTarget) { Add-TestRules $path @($inheritableSource) }
    Set-TestProtectedDacl $walkProtected @((New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'))
    $lockedPaths.Add($walkProtected)
    # Shielded keeps an inherited source ACE, but below a protected folder no write to Scope reaches it.
    [IO.Directory]::Move((Join-Path $walkSource 'Shielded'), (Join-Path $walkProtected 'Shielded'))
    $null = New-Item -ItemType Junction -Path $walkLink -Target $walkTarget
    $junctions.Add($walkLink)
    $scopeDacl = (Get-ShareAclDescriptor (Get-Acl -LiteralPath $walkScope)).DiscretionaryAcl
    $progress = [System.Collections.Generic.List[string]]::new()
    $walk = Find-ShareAclInheritedSource $walkScope $scopeDacl $source $true { param($Checked, $Root) $progress.Add("$Checked|$Root") }
    # Own passes on what it inherits as well as its own source ACE, so the walk checks
    # Own\Child too, and accepts the access Own's own ACE passes down to it.
    Assert-Test ($walk.Found -eq 0 -and $walk.Unreadable -eq 0 -and $walk.Checked -eq 265) `
        "The walk entered a protected or linked folder, skipped an explicitly inheriting one, or reported its legitimate inheritance: $($walk | ConvertTo-Json -Compress)"
    Assert-Test (($progress -join ',') -ceq "250|$walkScope") "Unexpected walk progress: $($progress -join ',')"
    # Same-volume moves keep the inherited source ACEs, which is what a skipped propagation leaves.
    [IO.Directory]::Move((Join-Path $walkSource 'Stale'), (Join-Path $walkScope 'Stale'))
    [IO.File]::Move((Join-Path $walkSource 'stale.txt'), (Join-Path $walkScope 'stale.txt'))
    $walk = Find-ShareAclInheritedSource $walkScope $scopeDacl $source $true $null
    Assert-Test ($walk.Found -eq 2 -and $walk.Example -in (Join-Path $walkScope 'Stale'), (Join-Path $walkScope 'stale.txt')) `
        "The walk did not count only the top-most leftovers: $($walk | ConvertTo-Json -Compress)"
    $walk = Find-ShareAclInheritedSource $walkScope $scopeDacl $source $false $null
    Assert-Test ($walk.Found -eq 1 -and $walk.Example -eq (Join-Path $walkScope 'Stale')) 'A folder-only walk checked files.'

    # CREATOR OWNER gives whatever the source owns an inherited ACE for the source, and
    # NTFS merges the ACEs one SID inherits; neither is a leftover. The current user
    # stands in for a source that owns its files, which a test cannot otherwise set up.
    $ownerDacl = "D:P(A;;FA;;;$currentUser)(A;OICIIO;0x1200a9;;;$source)(A;OICIIO;0x1301bf;;;CO)"
    $staleCases = @(
        @{ Name = 'a CREATOR OWNER ACE for a source owner'; Owner = $source; Container = $false; Dacl = "D:AI(A;ID;0x1301bf;;;$source)"; Stale = $false }
        @{ Name = 'a merged CREATOR OWNER and inherited ACE'; Owner = $source; Container = $true
            Dacl = "D:AI(A;ID;0x1301bf;;;$source)(A;OICIIOID;0x1301bf;;;CO)(A;OICIIOID;0x1200a9;;;$source)"; Stale = $false }
        @{ Name = 'more access than the parent passes on'; Owner = $currentUser; Container = $true; Dacl = "D:AI(A;OICIID;0x1301bf;;;$source)"; Stale = $true }
        @{ Name = 'an inheritable leftover on a folder the source owns'; Owner = $source; Container = $true
            Dacl = "D:AI(A;OICIID;0x1301bf;;;$source)(A;OICIIOID;0x1301bf;;;CO)"; Stale = $true }
        @{ Name = 'a leftover Deny'; Owner = $source; Container = $false; Dacl = "D:AI(D;ID;0x2;;;$source)(A;ID;0x1301bf;;;$source)"; Stale = $true }
    )
    $ownerParentDacl = ([System.Security.AccessControl.RawSecurityDescriptor]::new("O:$currentUser$ownerDacl")).DiscretionaryAcl
    foreach ($case in $staleCases) {
        $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new("O:$($case.Owner)$($case.Dacl)")
        $actual = Test-ShareAclStaleSourceAce $ownerParentDacl $descriptor $source $case.Container
        Assert-Test ($actual -is [bool] -and $actual -eq $case.Stale) "Test-ShareAclStaleSourceAce returned '$actual' for $($case.Name)."
    }
    $ownedScope = Join-Path $walkRoot 'Owned'
    $elsewhere = Join-Path $walkRoot 'Elsewhere'
    $null = [IO.Directory]::CreateDirectory((Join-Path $elsewhere 'Home'))
    $null = [IO.Directory]::CreateDirectory((Join-Path $ownedScope 'Folder'))
    [IO.File]::WriteAllText((Join-Path $ownedScope 'Folder\file.txt'), 'fixture')
    $lockedPaths.Add($ownedScope)
    $lockedPaths.Add($elsewhere)
    Set-TestSddl $ownedScope "D:PAI(A;OICIIO;GA;;;CO)(A;;FA;;;$currentUser)"
    Set-TestSddl $elsewhere "D:PAI(A;OICI;FA;;;$currentUser)"
    [IO.Directory]::Move((Join-Path $elsewhere 'Home'), (Join-Path $ownedScope 'Home'))
    $ownedDacl = (Get-ShareAclDescriptor (Get-Acl -LiteralPath $ownedScope)).DiscretionaryAcl
    $walk = Find-ShareAclInheritedSource $ownedScope $ownedDacl $currentUser $true $null
    Assert-Test ($walk.Found -eq 1 -and $walk.Example -eq (Join-Path $ownedScope 'Home') -and $walk.Checked -eq 3) `
        "CREATOR OWNER access was reported as a leftover, or a moved folder was missed: $($walk | ConvertTo-Json -Compress)"
    Write-Host 'PASS: The leftover walk skips links and protected folders, walks through explicitly inheriting ones, accepts CREATOR OWNER access, and counts top-most leftovers'

    # A conditional ACE grants only while its condition holds, so conditional access,
    # unconditional access, and access under another condition never stand in for each
    # other. Source ACE kinds the comparison does not model leave the entry unchecked
    # ($null), and an ACE of an unknown type may be the source's; a leftover found
    # beside them is still a leftover.
    $sales = "(@User.Department == `"Sales`")"
    $finance = "(@User.Department == `"Finance`")"
    $objectType = 'bf967aba-0de6-11d0-a285-00aa003049e2'
    $sourceIdentity = [System.Security.Principal.SecurityIdentifier]::new($source)
    $conditionalParent = "D:P(A;OICI;FA;;;$currentUser)(XA;OICI;FR;;;$source;$sales)"
    $plainParent = "D:P(A;OICI;FA;;;$currentUser)(A;OICI;FR;;;$source)"
    # These encodings differ only in letter case, which a case-insensitive key would ignore.
    $lowerCondition = [byte[]](0, 0, 0, 0)
    $upperCondition = [byte[]](0x68, 0, 0, 0)
    Assert-Test ([Convert]::ToBase64String($lowerCondition) -ieq [Convert]::ToBase64String($upperCondition) -and
        [Convert]::ToBase64String($lowerCondition) -cne [Convert]::ToBase64String($upperCondition)) 'The condition encodings do not differ only in case.'
    $conditionCases = @(
        @{ Name = 'an unconditional ACE under a conditional rule'; Parent = $conditionalParent; Dacl = "D:AI(A;OICIID;FR;;;$source)"; Stale = $true }
        @{ Name = 'a conditional ACE under an unconditional rule'; Parent = $plainParent; Dacl = "D:AI(XA;OICIID;FR;;;$source;$sales)"; Stale = $true }
        @{ Name = 'a different condition'; Parent = $conditionalParent; Dacl = "D:AI(XA;OICIID;FR;;;$source;$finance)"; Stale = $true }
        @{ Name = 'conditions whose encodings differ only in case'; Parent = "D:P(A;OICI;FA;;;$currentUser)"; Dacl = 'D:AI'; Stale = $true
            ParentAce = [System.Security.AccessControl.CommonAce]::new('ContainerInherit, ObjectInherit', 'AccessAllowed', 0x120089, $sourceIdentity, $true, $lowerCondition)
            Ace = [System.Security.AccessControl.CommonAce]::new('ContainerInherit, ObjectInherit, Inherited', 'AccessAllowed', 0x120089, $sourceIdentity, $true, $upperCondition) }
        @{ Name = 'the same condition'; Parent = $conditionalParent; Dacl = "D:AI(XA;OICIID;FR;;;$source;$sales)"; Stale = $false }
        @{ Name = 'a file with the same condition'; Parent = $conditionalParent; Container = $false; Dacl = "D:AI(XA;ID;FR;;;$source;$sales)"; Stale = $false }
        @{ Name = 'an unconditional ACE under an unconditional rule'; Parent = $plainParent; Dacl = "D:AI(A;OICIID;FR;;;$source)"; Stale = $false }
        @{ Name = 'an object ACE'; Parent = $plainParent; Dacl = "D:AI(A;OICIID;FR;;;$source)(OA;OICIID;FR;$objectType;;$source)"; Stale = $null }
        @{ Name = 'another principal''s object ACE'; Parent = $plainParent; Dacl = "D:AI(A;OICIID;FR;;;$source)(OA;OICIID;FR;$objectType;;$other)"; Stale = $false }
        @{ Name = 'a leftover after an object ACE'; Parent = $plainParent; Dacl = "D:AI(OA;OICIID;FR;$objectType;;$source)(A;OICIID;FA;;;$source)"; Stale = $true }
        @{ Name = 'a compound ACE'; Parent = $plainParent; Dacl = "D:AI(A;OICIID;FR;;;$source)"; Stale = $null
            Ace = [System.Security.AccessControl.CompoundAce]::new('Inherited', 0x120089, 'Impersonation', $sourceIdentity) }
        @{ Name = 'an ACE of an unknown type'; Parent = $plainParent; Dacl = "D:AI(A;OICIID;FR;;;$source)"; Stale = $null
            Ace = [System.Security.AccessControl.CustomAce]::new([Enum]::ToObject([System.Security.AccessControl.AceType], 0x14), 'Inherited', [byte[]]::new(4)) }
    )
    foreach ($case in $conditionCases) {
        $parentDacl = ([System.Security.AccessControl.RawSecurityDescriptor]::new("O:$currentUser$($case.Parent)")).DiscretionaryAcl
        $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new("O:$currentUser$($case.Dacl)")
        if ($null -ne $case.ParentAce) { $parentDacl.InsertAce($parentDacl.Count, $case.ParentAce) }
        if ($null -ne $case.Ace) { $descriptor.DiscretionaryAcl.InsertAce($descriptor.DiscretionaryAcl.Count, $case.Ace) }
        $container = if ($case.ContainsKey('Container')) { $case.Container } else { $true }
        $actual = Test-ShareAclStaleSourceAce $parentDacl $descriptor $source $container
        $matched = if ($null -eq $case.Stale) { $null -eq $actual } else { $actual -is [bool] -and $actual -eq $case.Stale }
        Assert-Test $matched "Test-ShareAclStaleSourceAce returned '$actual' for $($case.Name)."
    }
    Write-Host 'PASS: The leftover check compares conditional source access by its condition and leaves source ACE kinds it cannot compare unchecked'

    # The finding's case on NTFS: Moved inherited the source's Allow from Donor, then
    # moved below Scope, whose source Allow of the same rights is conditional. Sibling
    # and sibling.txt inherit Scope's condition. A CREATOR OWNER rule with generic
    # rights checks that the prediction carries conditions through every inherited form.
    $conditionRoot = Join-Path $base 'Conditional'
    $salesAce = "(XA;OICI;FR;;;$source;$sales)"
    $movedCases = @(
        @{ Name = 'Unconditional'; Scope = $salesAce; Donor = "(A;OICI;FR;;;$source)"; Found = 1 }
        @{ Name = 'SameCondition'; Scope = $salesAce; Donor = $salesAce; Found = 0 }
        @{ Name = 'OtherCondition'; Scope = $salesAce; Donor = "(XA;OICI;FR;;;$source;$finance)"; Found = 1 }
        @{ Name = 'ConditionalLeftover'; Scope = "(A;OICI;FR;;;$source)"; Donor = $salesAce; Found = 1 }
    )
    foreach ($case in $movedCases) {
        $scope = Join-Path $conditionRoot "$($case.Name)\Scope"
        $donor = Join-Path $conditionRoot "$($case.Name)\Donor"
        $moved = Join-Path $scope 'Moved'
        $sibling = Join-Path $scope 'Sibling'
        $siblingFile = Join-Path $scope 'sibling.txt'
        foreach ($path in (Join-Path $donor 'Moved'), $scope) { $null = [IO.Directory]::CreateDirectory($path) }
        Set-TestSddl $scope "D:PAI(A;OICI;FA;;;$currentUser)(XA;OICIIO;GR;;;CO;$sales)$($case.Scope)"
        Set-TestSddl $donor "D:PAI(A;OICI;FA;;;$currentUser)$($case.Donor)"
        [IO.Directory]::Move((Join-Path $donor 'Moved'), $moved)
        $null = [IO.Directory]::CreateDirectory($sibling)
        [IO.File]::WriteAllText($siblingFile, 'fixture')
        $scopeDacl = (Get-ShareAclDescriptor (Get-Acl -LiteralPath $scope)).DiscretionaryAcl
        foreach ($child in @{ Path = $sibling; Container = $true }, @{ Path = $siblingFile; Container = $false }) {
            $childDescriptor = Get-ShareAclDescriptor (Get-Acl -LiteralPath $child.Path)
            $predicted = @(Get-ShareAclInheritedAces $scopeDacl $child.Container $childDescriptor.Owner | ForEach-Object { (ConvertTo-TestAce $_).Binary }) -join '|'
            $actual = @($childDescriptor.DiscretionaryAcl | ForEach-Object { (ConvertTo-TestAce $_).Binary }) -join '|'
            Assert-Test ($actual -and $predicted -ceq $actual) "The predicted conditional inheritance differs from NTFS at $($child.Path): $((Get-Acl -LiteralPath $child.Path).Sddl)"
        }
        # Only the condition tells Moved's inherited access from what Scope passes down.
        $isInheritedSource = { $_.Sid -eq $source -and $_.Inherited }
        $sameAce = (Get-TestSequence @(Get-TestAces $moved) $isInheritedSource) -ceq (Get-TestSequence @(Get-TestAces $sibling) $isInheritedSource)
        Assert-Test ($sameAce -eq ($case.Found -eq 0) -and (Get-TestInheritedMask $moved $source) -eq 0x120089 -and
            (Get-TestInheritedMask $sibling $source) -eq 0x120089) "The $($case.Name) move did not keep Donor's inherited source ACE."
        $walk = Find-ShareAclInheritedSource $scope $scopeDacl $source $true $null
        $example = if ($case.Found) { $moved } else { $null }
        Assert-Test ($walk.Found -eq $case.Found -and $walk.Example -eq $example -and $walk.Unreadable -eq 0 -and $walk.Checked -eq 3 -and -not $walk.Error) `
            "The walk misjudged the $($case.Name) folder: $($walk | ConvertTo-Json -Compress)"
    }

    # NTFS stores and propagates object ACEs, which the comparison does not model:
    # Moved, holding the source's inherited object ACE, is unchecked rather than clean,
    # and the walk still judges what is below it against its DACL.
    $objectScope = Join-Path $conditionRoot 'Object\Scope'
    $objectDonor = Join-Path $conditionRoot 'Object\Donor'
    $plainDonor = Join-Path $conditionRoot 'Object\PlainDonor'
    $objectMoved = Join-Path $objectScope 'Moved'
    $objectInner = Join-Path $objectMoved 'Inner'
    foreach ($path in (Join-Path $objectDonor 'Moved'), (Join-Path $plainDonor 'Inner'), $objectScope) { $null = [IO.Directory]::CreateDirectory($path) }
    Set-TestSddl $objectScope "D:PAI(A;OICI;FA;;;$currentUser)$salesAce"
    Set-TestSddl $objectDonor "D:PAI(A;OICI;FA;;;$currentUser)(OA;OICI;FR;$objectType;;$source)"
    Set-TestSddl $plainDonor "D:PAI(A;OICI;FA;;;$currentUser)(A;OICI;FR;;;$source)"
    [IO.Directory]::Move((Join-Path $objectDonor 'Moved'), $objectMoved)
    $movedObjectAces = @((Get-ShareAclDescriptor (Get-Acl -LiteralPath $objectMoved)).DiscretionaryAcl | Where-Object {
        $_ -is [System.Security.AccessControl.ObjectAce] -and $_.SecurityIdentifier.Value -eq $source -and
            ($_.AceFlags -band [System.Security.AccessControl.AceFlags]::Inherited) })
    Assert-Test ($movedObjectAces.Count -eq 1) 'NTFS did not keep the inherited source object ACE on the moved folder.'
    $objectWritten = Get-ShareAclDescriptor (Get-Acl -LiteralPath $objectScope)
    $objectRules = @(Get-ShareAclExplicitRules $objectWritten.DiscretionaryAcl $source)
    $result = Add-ShareAclResidueCheck @{ Code = 'ok'; Detail = 'Removed 1 explicit rule(s).' } $objectScope $source $objectRules $objectWritten $null
    Assert-Test ($result.Code -eq 'ok' -and $result.Detail -ceq 'Removed 1 explicit rule(s). 1 descendant(s) could not be checked.') `
        "A source object ACE was not reported as unchecked: $($result.Code) $($result.Detail)"
    [IO.Directory]::Move((Join-Path $plainDonor 'Inner'), $objectInner)
    $walk = Find-ShareAclInheritedSource $objectScope $objectWritten.DiscretionaryAcl $source $true $null
    Assert-Test ($walk.Found -eq 1 -and $walk.Example -eq $objectInner -and $walk.Unreadable -eq 1 -and $walk.Checked -eq 2) `
        "The walk did not go on below an unchecked folder: $($walk | ConvertTo-Json -Compress)"

    # NTFS refuses ACE types it does not know, but another SMB server could return one.
    # Its principal cannot be read, so an entry inheriting one is unchecked even when
    # it has no recognisable source ACE.
    $unknownScope = Join-Path $conditionRoot 'Unknown'
    $null = [IO.Directory]::CreateDirectory((Join-Path $unknownScope 'Plain'))
    Set-TestSddl $unknownScope "D:PAI(A;OICI;FA;;;$currentUser)"
    $unknownDacl = (Get-ShareAclDescriptor (Get-Acl -LiteralPath $unknownScope)).DiscretionaryAcl
    $walk = & {
        $realDescriptor = ${function:Get-ShareAclDescriptor}
        function Get-ShareAclDescriptor {
            param($Acl)
            $read = & $realDescriptor $Acl
            $read.DiscretionaryAcl.InsertAce($read.DiscretionaryAcl.Count,
                [System.Security.AccessControl.CustomAce]::new([Enum]::ToObject([System.Security.AccessControl.AceType], 0x14), 'Inherited', [byte[]]::new(4)))
            $read
        }
        Find-ShareAclInheritedSource $unknownScope $unknownDacl $source $true $null
    }
    Assert-Test ($walk.Found -eq 0 -and $walk.Unreadable -eq 1 -and $walk.Checked -eq 1) `
        "An inherited ACE of an unknown type was not left unchecked: $($walk | ConvertTo-Json -Compress)"
    Write-Host 'PASS: On NTFS the leftover walk finds source access kept under another condition, or none, and reports object and unknown ACE types as unchecked'

    $reparseRoot = Join-Path $base 'Reparse'
    $realDir = Join-Path $reparseRoot 'Real'
    $realChild = Join-Path $realDir 'Child'
    $null = [IO.Directory]::CreateDirectory($realChild)
    Add-TestRules $realChild @((New-TestRule $source 'ReadData'))
    $link = Join-Path $reparseRoot 'Link'
    $null = New-Item -ItemType Junction -Path $link -Target $realDir
    $junctions.Add($link)
    $realBefore = Get-TestDescriptorText $realChild
    $approvedChild = Get-TestSignature $realChild $source
    foreach ($path in (Join-Path $link 'Child'), $link) {
        $result = Invoke-ShareAclRemoval $path $source $approvedChild
        Assert-Test ($result.Code -eq 'skip' -and $result.Detail -ceq $reparseDetail) "A path through a junction was not skipped: $path"
    }
    Assert-Test ((Get-TestDescriptorText $realChild) -ceq $realBefore) 'A junction path changed the real folder.'
    $direct = Invoke-ShareAclRemoval $realChild $source $approvedChild
    Assert-Test ($direct.Code -eq 'ok' -and -not (Get-TestSignature $realChild $source)) 'The same folder without a junction was not changed.'
    Write-Host 'PASS: Paths through or at a junction are skipped without a change'

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    if ([System.Security.Principal.WindowsPrincipal]::new($identity).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $auditFile = Join-Path $base 'Audited\audited.txt'
        $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $auditFile))
        [IO.File]::WriteAllText($auditFile, 'fixture')
        Add-TestRules $auditFile @((New-TestRule $source 'ReadData'), (New-TestRule $source 'WriteData' 'Deny'))
        $auditSection = [System.Security.AccessControl.AccessControlSections]::Audit
        $audit = [System.Security.AccessControl.FileSecurity]::new()
        $audit.SetAuditRuleProtection($true, $false)
        $audit.AddAuditRule([System.Security.AccessControl.FileSystemAuditRule]::new(
            $identity.User, [System.Security.AccessControl.FileSystemRights]::ReadData, [System.Security.AccessControl.AuditFlags]::Success))
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($auditFile), $audit)
        $auditBefore = (Get-Acl -LiteralPath $auditFile -Audit).GetSecurityDescriptorSddlForm($auditSection)
        Assert-Test ($auditBefore -like 'S:P*(*') 'The elevated fixture could not seed a protected audit rule.'
        $result = Invoke-ShareAclRemoval $auditFile $source (Get-TestSignature $auditFile $source)
        Assert-Test ($result.Code -eq 'ok' -and -not (Get-TestSignature $auditFile $source)) 'The elevated removal did not apply.'
        Assert-Test ((Get-Acl -LiteralPath $auditFile -Audit).GetSecurityDescriptorSddlForm($auditSection) -ceq $auditBefore) 'Removal changed the protected audit rule.'
        Write-Host 'PASS: Elevated NTFS removal preserves the protected SACL'
    } else {
        Write-Host 'SKIP: Elevated SACL preservation (run from an elevated session to cover it)'
    }

    $legacyDb = Join-Path $base 'legacy-swap.db'
    Invoke-SqliteQuery -DataSource $legacyDb -Query @'
CREATE TABLE swap_runs (
    run_id          TEXT PRIMARY KEY,
    started_utc     TEXT NOT NULL,
    completed_utc   TEXT,
    operator        TEXT NOT NULL,
    host            TEXT NOT NULL,
    source_sid      TEXT NOT NULL,
    source_name     TEXT,
    target_sid      TEXT NOT NULL,
    target_name     TEXT,
    scope_root      TEXT NOT NULL,
    based_on_scan   INTEGER REFERENCES scans(scan_id),
    discovery_mode  TEXT NOT NULL CHECK (discovery_mode IN ('scan','live')),
    folder_count    INTEGER NOT NULL DEFAULT 0,
    ok_count        INTEGER NOT NULL DEFAULT 0,
    fail_count      INTEGER NOT NULL DEFAULT 0
);
INSERT INTO swap_runs(run_id, started_utc, operator, host, source_sid, source_name, target_sid, target_name, scope_root,
                      discovery_mode, folder_count, ok_count)
VALUES ('legacy-run', 'then', 'DOMAIN\op', 'HOST', 'S-1-5-21-1-2-3-1', 'Old', 'S-1-5-21-1-2-3-2', 'New', 'D:\Data', 'live', 3, 3);
CREATE TABLE swap_results (
    result_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id     TEXT NOT NULL REFERENCES swap_runs(run_id),
    path       TEXT NOT NULL,
    result     TEXT NOT NULL CHECK (result IN ('ok','fail','skip','noop')),
    detail     TEXT,
    when_utc   TEXT NOT NULL
);
INSERT INTO swap_results(run_id, path, result, detail, when_utc)
VALUES ('legacy-run', 'D:\Data\A', 'ok', 'Replaced 1 explicit rule(s).', 'then');
'@ | Out-Null
    Initialize-ShareAclDatabaseFile $legacyDb
    Initialize-ShareAclDatabaseFile $legacyDb
    $resultColumns = @(Invoke-SqliteQuery -DataSource $legacyDb -Query "PRAGMA table_info('swap_results')")
    $rulesColumn = @($resultColumns | Where-Object name -eq 'source_rules')
    Assert-Test ($rulesColumn.Count -eq 1 -and $rulesColumn[0].type -eq 'TEXT' -and $rulesColumn[0].notnull -eq 0 -and
        ($null -eq $rulesColumn[0].dflt_value -or $rulesColumn[0].dflt_value -is [DBNull])) 'The migrated source_rules column has the wrong definition.'
    $legacyResult = Invoke-SqliteQuery -DataSource $legacyDb -Query 'SELECT path, result, source_rules IS NULL AS no_rules FROM swap_results'
    Assert-Test (@($legacyResult).Count -eq 1 -and $legacyResult.path -eq 'D:\Data\A' -and $legacyResult.result -eq 'ok' -and $legacyResult.no_rules -eq 1) `
        'The migration lost or changed a legacy swap result.'
    $columns = @(Invoke-SqliteQuery -DataSource $legacyDb -Query "PRAGMA table_info('swap_runs')")
    $operationColumn = @($columns | Where-Object name -eq 'operation')
    Assert-Test ($operationColumn.Count -eq 1 -and $operationColumn[0].type -eq 'TEXT' -and $operationColumn[0].notnull -eq 1 -and
        $operationColumn[0].dflt_value -eq "'replace'") 'The migrated operation column has the wrong definition.'
    $legacyRow = Invoke-SqliteQuery -DataSource $legacyDb -Query "SELECT * FROM swap_runs WHERE run_id = 'legacy-run'"
    Assert-Test ($legacyRow.operation -eq 'replace' -and $legacyRow.target_sid -eq 'S-1-5-21-1-2-3-2' -and $legacyRow.ok_count -eq 3) `
        'The migrated legacy run was not read as a replacement.'
    $insertRun = @'
INSERT INTO swap_runs(run_id, started_utc, operator, host, source_sid, target_sid, target_name, scope_root, discovery_mode, operation)
VALUES (@id, 'now', 'op', 'host', 'S-1-5-21-1-2-3-1', '', NULL, 'D:\Data', 'live', @operation)
'@
    $rejected = $null
    try { Invoke-SqliteQuery -DataSource $legacyDb -Query $insertRun -SqlParameters @{ id = 'bogus'; operation = 'bogus' } | Out-Null }
    catch { $rejected = $_ }
    Assert-Test ("$($rejected.Exception.Message)" -like '*CHECK constraint failed*') "An unknown operation was accepted: $($rejected.Exception.Message)"
    $rejected = $null
    try { Invoke-SqliteQuery -DataSource $legacyDb -Query $insertRun -SqlParameters @{ id = 'null-op'; operation = [DBNull]::Value } | Out-Null }
    catch { $rejected = $_ }
    Assert-Test ("$($rejected.Exception.Message)" -like '*NOT NULL constraint failed*') "A NULL operation was accepted: $($rejected.Exception.Message)"
    Invoke-SqliteQuery -DataSource $legacyDb -Query $insertRun -SqlParameters @{ id = 'removal'; operation = 'remove' } | Out-Null
    $removalRow = Invoke-SqliteQuery -DataSource $legacyDb -Query @'
SELECT operation, target_sid, target_name IS NULL AS no_name FROM swap_runs WHERE run_id = 'removal'
'@
    Assert-Test ($removalRow.operation -eq 'remove' -and $removalRow.target_sid -ceq '' -and $removalRow.no_name -eq 1) 'A removal run could not be recorded.'
    $count = Invoke-SqliteQuery -DataSource $legacyDb -Query 'SELECT COUNT(*) FROM swap_runs' -As SingleValue
    Assert-Test ($count -eq 2) "Expected 2 swap runs after the rejected inserts, found $count."

    $freshDb = Join-Path $base 'fresh.db'
    Initialize-ShareAclDatabaseFile $freshDb
    Initialize-ShareAclDatabaseFile $freshDb
    $freshColumns = @(Invoke-SqliteQuery -DataSource $freshDb -Query "PRAGMA table_info('swap_runs')" | ForEach-Object name) -join ','
    Assert-Test ($freshColumns -ceq (@($columns | ForEach-Object name) -join ',')) 'New and migrated swap_runs tables have different columns.'
    $freshResultColumns = @(Invoke-SqliteQuery -DataSource $freshDb -Query "PRAGMA table_info('swap_results')" | ForEach-Object name) -join ','
    Assert-Test ($freshResultColumns -ceq (@($resultColumns | ForEach-Object name) -join ',')) 'New and migrated swap_results tables have different columns.'
    Invoke-SqliteQuery -DataSource $freshDb -Query @'
INSERT INTO swap_runs(run_id, started_utc, operator, host, source_sid, target_sid, scope_root, discovery_mode)
VALUES ('default', 'now', 'op', 'host', 'S-1-5-21-1-2-3-1', 'S-1-5-21-1-2-3-2', 'D:\Data', 'scan')
'@ | Out-Null
    $defaultOperation = Invoke-SqliteQuery -DataSource $freshDb -Query "SELECT operation FROM swap_runs WHERE run_id = 'default'" -As SingleValue
    Assert-Test ($defaultOperation -eq 'replace') 'A new database did not default the operation to replace.'

    $preSwapDb = Join-Path $base 'pre-swap.db'
    Initialize-ShareAclDatabaseFile $preSwapDb
    Invoke-SqliteQuery -DataSource $preSwapDb -Query 'DROP TABLE swap_results; DROP TABLE swap_runs;' | Out-Null
    Update-ShareAclSchema -Database $preSwapDb
    $swapTables = Invoke-SqliteQuery -DataSource $preSwapDb -Query "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('swap_runs', 'swap_results')" -As SingleValue
    Assert-Test ($swapTables -eq 0) 'The resolver migration created a partial swap_runs or swap_results table.'
    Initialize-ShareAclDatabaseFile $preSwapDb
    $preSwapColumns = @(Invoke-SqliteQuery -DataSource $preSwapDb -Query "PRAGMA table_info('swap_runs')" | ForEach-Object name)
    Assert-Test ('operation' -in $preSwapColumns) 'Initialization did not create swap_runs with the operation column.'
    $preSwapResultColumns = @(Invoke-SqliteQuery -DataSource $preSwapDb -Query "PRAGMA table_info('swap_results')" | ForEach-Object name)
    Assert-Test ('source_rules' -in $preSwapResultColumns) 'Initialization did not create swap_results with the source_rules column.'
    Write-Host 'PASS: swap_runs operation and swap_results source_rules columns migrate additively; operation defaults to replace and rejects unknown values'

    $theme = Import-TestXaml (Join-Path $repo 'ShareAcl.GUI/WorkbenchTheme.xaml')
    $layoutPage = Import-TestXaml (Join-Path $repo 'ShareAcl.GUI/Pages/SwapView.xaml')
    $layoutPage.Resources.MergedDictionaries.Add($theme)
    $shortSize = [Windows.Size]::new(729, 406)
    $layoutPage.Measure($shortSize)
    $layoutPage.Arrange([Windows.Rect]::new($shortSize))
    $layoutPage.UpdateLayout()
    Assert-Test ($layoutPage.FindName('GrdPreview').ActualHeight -gt 120) "The action row shrank the compact preview to $($layoutPage.FindName('GrdPreview').ActualHeight)px."
    Assert-Test ($layoutPage.FindName('SwapViewport').ScrollableHeight -gt 0) 'The compact layout hid the confirmation controls.'
    foreach ($name in 'RbOpReplace', 'RbOpRemove', 'TxtConfirmLabel') {
        Assert-Test ($layoutPage.FindName($name).ActualWidth -gt 0) "$name was not laid out in the compact window."
    }
    Write-Host 'PASS: Compact layout keeps the action choice, preview rows, and confirmation reachable'

    # Exercise the page's real callbacks with an in-process stand-in for the GUI shell.
    $pageFiles = Join-Path $base 'Gui/Pages'
    $auditPath = Join-Path $base 'Gui/Logs/swap-audit.jsonl'
    $null = [IO.Directory]::CreateDirectory($pageFiles)
    foreach ($name in 'SwapView.ps1', 'SwapView.xaml', 'SwapAcl.ps1') {
        Copy-Item -LiteralPath (Join-Path $repo "ShareAcl.GUI/Pages/$name") -Destination $pageFiles
    }
    $uiDb = Join-Path $base 'swap.db'
    Initialize-ShareAclDatabaseFile $uiDb
    $uiScope = ConvertTo-ShareAclPath (Join-Path $base 'Ui/Scope')
    $alpha = Join-Path $uiScope 'Alpha'
    $notes = Join-Path $alpha 'notes.txt'
    $blockedFile = Join-Path $uiScope 'Blocked.txt'
    $null = [IO.Directory]::CreateDirectory($alpha)
    $null = [IO.Directory]::CreateDirectory((Join-Path $uiScope 'Plain'))
    Add-TestRules $alpha @(
        (New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit')
        (New-TestRule $source 'Delete' 'Deny')
        (New-TestRule $other 'ReadData')
    )
    [IO.File]::WriteAllText($notes, 'fixture')
    Add-TestRules $notes @((New-TestRule $source 'ReadData'))
    [IO.File]::WriteAllText($blockedFile, 'fixture')
    $lockedPaths.Add($blockedFile)
    Set-TestProtectedDacl $blockedFile @((New-TestRule $source 'FullControl'))
    $blockedBefore = Get-TestDescriptorText $blockedFile
    $sourcePick = [pscustomobject]@{ Sid = $source; Name = 'Source User'; Type = 'User'; Sam = 'source' }
    $targetPick = [pscustomobject]@{ Sid = $targetLike; Name = 'Target User'; Type = 'User'; Sam = 'target' }

    $ui = New-TestApp $uiDb
    $page = New-TestSwapPage $ui
    $state = $page.Tag.State
    $replaceRadio = $page.FindName('RbOpReplace')
    $removeRadio = $page.FindName('RbOpRemove')
    $pickTarget = $page.FindName('BtnPickTarget')
    $targetText = $page.FindName('TxtTarget')
    $confirmLabel = $page.FindName('TxtConfirmLabel')
    $confirmBox = $page.FindName('TxtConfirm')
    $previewGrid = $page.FindName('GrdPreview')
    $noteColumn = @($previewGrid.Columns | Where-Object Header -eq 'Note')
    $automationName = { [System.Windows.Automation.AutomationProperties]::GetName($confirmBox) }
    Assert-Test ($replaceRadio.IsChecked -eq $true -and $removeRadio.IsChecked -eq $false -and $pickTarget.IsEnabled) 'Replace was not the default action.'
    Assert-Test ($targetText.Text -ceq 'Choose a replacement principal' -and $confirmLabel.Text -ceq 'Type APPLY to confirm' -and
        (& $automationName) -ceq 'Type APPLY to confirm') 'The replace prompts are wrong.'
    Assert-Test ($noteColumn.Count -eq 1 -and $noteColumn[0].Visibility -eq 'Collapsed') 'The Note column is missing or shown in replace mode.'

    $ui.NextPick = $sourcePick
    Invoke-TestClick $page 'BtnPickSource'
    Assert-Test ($ui.PickTitles[-1] -ceq 'Pick the source principal (to be replaced)' -and
        $page.FindName('TxtSource').Text -ceq "Source User   [User]   $source") 'The replace-mode source pick is wrong.'
    $page.FindName('TxtScope').Text = $uiScope
    $includeFiles = $page.FindName('ChkIncludeFiles')
    Assert-Test ($page.FindName('RbModeLive').IsChecked -and $includeFiles.IsEnabled) 'Live discovery was not selected without a scan.'
    $includeFiles.IsChecked = $true
    $includeFiles.RaiseEvent([System.Windows.RoutedEventArgs]::new($clickEvent))
    Invoke-TestClick $page 'BtnPreview'
    Assert-UiError $ui 'ACL Swap preview failed - Choose distinct source and target principals.' 'a replace preview without a target'

    $removeRadio.IsChecked = $true
    $muted = $page.FindResource('MutedBrush')
    Assert-Test ($replaceRadio.IsChecked -eq $false -and -not $pickTarget.IsEnabled) 'Remove mode left the target picker available.'
    Assert-Test ($targetText.Text -ceq 'Not used. Explicit source rules will be removed.' -and
        [object]::ReferenceEquals($targetText.Foreground, $muted)) 'Remove mode did not mark the target as unused.'
    Assert-Test ($confirmLabel.Text -ceq 'Type REMOVE to confirm' -and (& $automationName) -ceq 'Type REMOVE to confirm') 'The remove prompts are wrong.'
    Assert-Test ($noteColumn[0].Visibility -eq 'Visible') 'The Note column is hidden in remove mode.'
    Invoke-TestClick $page 'BtnPickSource'
    Assert-Test ($ui.PickTitles[-1] -ceq 'Pick the source principal (to be removed)') 'The remove-mode source picker title is wrong.'

    Invoke-TestClick $page 'BtnPreview'
    Assert-NoUiError $ui 'a remove preview without a target'
    $rows = @($previewGrid.ItemsSource)
    $expectedRows = @{ $alpha = @(2, 'Y', ''); $notes = @(1, 'Y', ''); $blockedFile = @(1, 'N', $blockedNote) }
    Assert-Test ($rows.Count -eq 3) "Expected 3 preview rows, got $($rows.Count): $($rows.Path -join ', ')"
    foreach ($path in $expectedRows.Keys) {
        $row = @(Get-TestPreviewRow $page $path)
        $expected = $expectedRows[$path]
        Assert-Test ($row.Count -eq 1 -and $row[0].AceCount -eq $expected[0] -and $row[0].Inh -ceq $expected[1] -and $row[0].Note -ceq $expected[2]) `
            "Unexpected preview row for ${path}: $($row | ConvertTo-Json -Compress)"
    }
    Assert-Test ($page.FindName('TxtPreviewSummary').Text -ceq
        'Checked 5 path(s). 2 will have explicit source rules removed, 1 blocked (no Allow rules would remain on the path or below it), 0 reparse path(s) skipped, 0 read or enumeration error(s).') `
        "Unexpected remove summary: $($page.FindName('TxtPreviewSummary').Text)"
    Assert-Test ($page.FindName('TxtPreviewStatus').Text -ceq 'Preview ready. Type REMOVE to enable Execute.' -and
        $ui.Status -ceq 'ACL removal preview: 2 path(s) to change, 1 blocked, 0 error(s).') 'The remove preview status is wrong.'
    Assert-Test ($state.Preview.Inputs.Operation -eq 'remove' -and $state.Preview.Inputs.TargetSid -ceq '' -and
        $null -eq $state.Preview.Inputs.TargetName) 'The remove preview carried a target.'
    $previewEvent = @(Get-TestAuditEvents | Where-Object event -eq 'preview')
    Assert-Test ($previewEvent.Count -eq 1 -and $previewEvent[0].operation -eq 'remove' -and $previewEvent[0].targetSid -ceq '' -and
        $previewEvent[0].blocked -eq 1 -and $previewEvent[0].folderCount -eq 3) 'The remove preview audit event is wrong.'

    foreach ($word in 'APPLY', 'remove', 'Remove', 'REMOVEX', '') {
        Assert-Test (-not (Test-ExecuteEnabled $page $word)) "'$word' enabled a remove execution."
    }
    Assert-Test (Test-ExecuteEnabled $page '  REMOVE ') 'The trimmed REMOVE confirmation did not enable Execute.'
    $confirmBox.Text = 'APPLY'
    Invoke-TestClick $page 'BtnExecute'
    $runs = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM swap_runs' -As SingleValue
    Assert-Test ($runs -eq 0 -and (Get-TestSignature $alpha $source)) 'Execute ran in remove mode with the APPLY confirmation.'

    Assert-Test (Test-ExecuteEnabled $page 'REMOVE') 'REMOVE did not enable Execute again.'
    $replaceRadio.IsChecked = $true
    Assert-Test ($null -eq $state.Preview -and -not $page.FindName('BtnExecute').IsEnabled -and $confirmBox.Text -ceq '' -and
        $null -eq $previewGrid.ItemsSource -and $page.FindName('TxtPreviewStatus').Text -ceq 'Preview required before execute.') `
        'Switching the operation kept the preview or confirmation.'
    Assert-Test ($targetText.Text -ceq 'Choose a replacement principal' -and $pickTarget.IsEnabled -and $noteColumn[0].Visibility -eq 'Collapsed' -and
        $targetText.ReadLocalValue([System.Windows.Controls.TextBlock]::ForegroundProperty) -eq [System.Windows.DependencyProperty]::UnsetValue) `
        'Switching back to replace did not restore the target prompt.'
    $confirmBox.Text = 'REMOVE'
    Invoke-TestClick $page 'BtnExecute'
    $runs = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM swap_runs' -As SingleValue
    Assert-Test ($runs -eq 0 -and -not (Test-ExecuteEnabled $page 'APPLY')) 'An invalidated preview could still execute.'

    $ui.NextPick = $targetPick
    Invoke-TestClick $page 'BtnPickTarget'
    Assert-Test ($targetText.Text -ceq "Target User   [User]   $targetLike") 'The picked target was not shown.'
    $removeRadio.IsChecked = $true
    Assert-Test ($targetText.Text -ceq 'Not used. Explicit source rules will be removed.' -and $state.Target.Sid -eq $targetLike) 'Remove mode discarded the picked target.'
    $replaceRadio.IsChecked = $true
    Assert-Test ($targetText.Text -ceq "Target User   [User]   $targetLike") 'Replace mode did not restore the picked target.'
    $removeRadio.IsChecked = $true

    $state.Target = [pscustomobject]@{ Sid = 'S-1-1-0'; Name = 'Everyone'; Type = 'WellKnown' }
    Invoke-TestClick $page 'BtnPreview'
    Assert-NoUiError $ui 'a remove preview with a protected target kept in state'
    Assert-Test ($null -ne $state.Preview -and $state.Preview.Inputs.TargetSid -ceq '') 'Remove mode validated or carried the unused target.'
    $state.Target = $targetPick
    $state.Source = [pscustomobject]@{ Sid = 'S-1-5-18'; Name = 'SYSTEM' }
    Invoke-TestClick $page 'BtnPreview'
    Assert-UiError $ui 'ACL Swap preview failed - The source is a protected well-known SID. An override is required.' 'a protected remove source'
    $state.Source = $null
    Invoke-TestClick $page 'BtnPreview'
    Assert-UiError $ui 'ACL Swap preview failed - Choose a source principal.' 'a remove preview without a source'
    $state.Source = $sourcePick
    $page.FindName('TxtScope').Text = [IO.Path]::GetPathRoot($uiScope)
    Invoke-TestClick $page 'BtnPreview'
    Assert-UiError $ui 'ACL Swap preview failed - Choose a scope below the drive, share, or system folder root.' 'a remove preview at a drive root'
    $page.FindName('TxtScope').Text = $uiScope
    Assert-Test ($null -eq $state.Preview) 'A failed validation left a preview behind.'
    Write-Host 'PASS: Remove mode controls, target-free preview with lockout notes, and REMOVE-only confirmation'

    $principalsBefore = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM principals' -As SingleValue
    Invoke-TestClick $page 'BtnPreview'
    Assert-NoUiError $ui 'the remove preview before execution'
    $removalPreview = @($state.Preview.Rows)
    Assert-Test (Test-ExecuteEnabled $page 'REMOVE') 'The remove preview did not enable Execute.'
    # After the preview blocked it, another principal gains access to the file. The
    # source rules are unchanged, so only the preview stands between it and removal.
    $grant = [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($blockedFile), [System.Security.AccessControl.AccessControlSections]::Access)
    $grant.AddAccessRule((New-TestRule $other 'ReadAndExecute'))
    Write-TestSecurity $blockedFile $grant
    $blockedBefore = Get-TestDescriptorText $blockedFile
    Assert-Test ((Get-ShareAclRemovalBlock $blockedFile (Get-ShareAclDescriptor (Get-Acl -LiteralPath $blockedFile)) $source $false) -ceq '') `
        'The blocked file would still fail the live guard, so the case proves nothing.'
    # Write-ahead: each path's record, with its approved rules, is inserted while the
    # path still has them, so no change can happen without one.
    $recorded = [System.Collections.Generic.List[object]]::new()
    $ui.QueryHook = {
        param($Sql, $Parameters)
        if ($Sql -match 'INSERT INTO swap_results') {
            $recorded.Add([pscustomobject]@{ Path = $Parameters.path; Live = Get-TestSignature $Parameters.path $source; Rules = $Parameters.rules })
        }
    }
    try {
        Invoke-TestClick $page 'BtnExecute'
    } finally {
        $ui.QueryHook = $null
    }
    Assert-NoUiError $ui 'remove execution'
    Assert-Test ($recorded.Count -eq $removalPreview.Count) "Expected $($removalPreview.Count) execute records, got $($recorded.Count)."
    foreach ($row in $removalPreview) {
        $record = @($recorded | Where-Object Path -eq $row.Path)
        Assert-Test ($record.Count -eq 1 -and $record[0].Rules -ceq $row.Signature -and $record[0].Live -ceq $row.Signature) `
            "The execute record for $($row.Path) was not written before its explicit source rules changed: $($record | ConvertTo-Json -Compress)"
    }
    $run = Invoke-SqliteQuery -DataSource $uiDb -Query @'
SELECT run_id, operation, source_sid, source_name, target_sid, target_name IS NULL AS no_target_name, scope_root,
       based_on_scan IS NULL AS no_scan, discovery_mode, folder_count, ok_count, fail_count, completed_utc IS NOT NULL AS completed
FROM swap_runs
'@
    Assert-Test (@($run).Count -eq 1 -and $run.operation -ceq 'remove' -and $run.target_sid -ceq '' -and $run.no_target_name -eq 1 -and
        $run.source_sid -eq $source -and $run.source_name -ceq 'Source User' -and $run.scope_root -eq $uiScope -and $run.no_scan -eq 1 -and
        $run.discovery_mode -eq 'live' -and $run.folder_count -eq 3 -and $run.ok_count -eq 2 -and $run.fail_count -eq 0 -and $run.completed -eq 1) `
        "Unexpected removal run row: $($run | ConvertTo-Json -Compress)"
    $results = @(Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT path, result, detail FROM swap_results WHERE run_id = @id' -SqlParameters @{ id = $run.run_id })
    $expectedResults = @{ $alpha = @('ok', 'Removed 2 explicit rule(s).'); $notes = @('ok', 'Removed 1 explicit rule(s).'); $blockedFile = @('skip', $previewObjectDetail) }
    Assert-Test ($results.Count -eq 3) "Expected 3 swap results, got $($results.Count)."
    $log = @($page.FindName('GrdExecute').ItemsSource)
    foreach ($path in $expectedResults.Keys) {
        $expected = $expectedResults[$path]
        $stored = @($results | Where-Object path -eq $path)
        $logged = @($log | Where-Object Path -eq $path)
        Assert-Test ($stored.Count -eq 1 -and $stored[0].result -ceq $expected[0] -and $stored[0].detail -ceq $expected[1]) "Unexpected stored result for $path."
        Assert-Test ($logged.Count -eq 1 -and $logged[0].Result -ceq $expected[0].ToUpperInvariant() -and $logged[0].Detail -ceq $expected[1]) "Unexpected execute log row for $path."
    }
    foreach ($path in $alpha, $notes) {
        Assert-Test (@(Get-TestAces $path | Where-Object Sid -eq $source).Count -eq 0) "Source access remains on $path after removal."
    }
    Assert-Test (@(Get-TestAces $alpha | Where-Object { $_.Sid -eq $other -and -not $_.Inherited }).Count -eq 1) 'Removal dropped another principal''s rule.'
    Assert-Test ((Get-TestDescriptorText $blockedFile) -ceq $blockedBefore -and @(Get-TestAces $blockedFile | Where-Object Sid -eq $source).Count -eq 1) `
        'A path the preview blocked was changed after its live permissions began to pass the guard.'
    Assert-Test ($ui.Status -ceq 'ACL removal complete: 2 removed, 0 failed, 1 skipped or changed since preview.') "Unexpected completion status: $($ui.Status)"
    $principalsAfter = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM principals' -As SingleValue
    Assert-Test ($principalsAfter -eq $principalsBefore) 'A removal recorded a target principal.'
    $runEvents = @(Get-TestAuditEvents | Where-Object runId -eq $run.run_id)
    Assert-Test ((@($runEvents.event) -join ',') -ceq 'execute_begin,execute_op,execute_op,execute_op,execute_end' -and
        @($runEvents | Where-Object operation -cne 'remove').Count -eq 0) 'The removal audit events are wrong.'
    Assert-Test (@($runEvents | Where-Object { $_.event -eq 'execute_op' -and -not [string]::IsNullOrEmpty($_.expectedTargetRules) }).Count -eq 0) `
        'A removal recorded expected target rules.'
    Assert-TestSourceRulesAudited $uiDb $run.run_id $removalPreview
    Assert-Test ($page.FindName('BtnVerify').IsEnabled -and $null -eq $state.Preview -and -not $page.FindName('BtnExecute').IsEnabled) 'Execution left the page in the wrong state.'

    Invoke-TestClick $page 'BtnVerify'
    $verify = @($page.FindName('GrdVerify').ItemsSource)
    $expectedVerify = @{ $alpha = @('OK', 'Explicit source rules removed.'); $notes = @('OK', 'Explicit source rules removed.'); $blockedFile = @('NOT_APPLIED', $previewObjectDetail) }
    foreach ($path in $expectedVerify.Keys) {
        $row = @($verify | Where-Object Path -eq $path)
        Assert-Test ($row.Count -eq 1 -and $row[0].Status -ceq $expectedVerify[$path][0] -and $row[0].Detail -ceq $expectedVerify[$path][1]) "Unexpected verify row for $path."
    }
    Assert-Test ($page.FindName('TxtVerifySummary').Text -ceq "Run $($run.run_id): 2 verified, 1 not verified.") 'The removal verify summary is wrong.'
    $verifyEvent = @(Get-TestAuditEvents | Where-Object { $_.runId -eq $run.run_id -and $_.event -eq 'verify' })
    Assert-Test ($verifyEvent.Count -eq 1 -and $verifyEvent[0].operation -ceq 'remove' -and $verifyEvent[0].clean -eq 2) 'The removal verify audit event is wrong.'
    Add-TestRules $alpha @((New-TestRule $source 'ReadData'))
    Remove-Item -LiteralPath $notes -Force
    Invoke-TestClick $page 'BtnVerify'
    $verify = @($page.FindName('GrdVerify').ItemsSource)
    $alphaVerify = @($verify | Where-Object Path -eq $alpha)
    $notesVerify = @($verify | Where-Object Path -eq $notes)
    Assert-Test ($alphaVerify[0].Status -ceq 'SOURCE_REMAINS' -and $alphaVerify[0].Detail -ceq '1 explicit source rule(s) remain.') 'A re-added source rule was verified.'
    Assert-Test ($notesVerify[0].Status -ceq 'ERROR') 'An unreadable path was verified.'
    Assert-NoUiError $ui 'removal verification'
    Write-Host 'PASS: Remove execution records operation=remove, skips the lockout path, audits, and verifies on real NTFS'

    $page.FindName('TxtScope').Text = $alpha
    $replaceRadio.IsChecked = $true
    Invoke-TestClick $page 'BtnPreview'
    Assert-NoUiError $ui 'the replace preview'
    $replaceRows = @($previewGrid.ItemsSource)
    Assert-Test ($replaceRows.Count -eq 1 -and $replaceRows[0].Path -eq $alpha -and $replaceRows[0].Note -ceq '') 'The replace preview rows are wrong.'
    Assert-Test ($page.FindName('TxtPreviewSummary').Text -ceq 'Checked 1 path(s). 1 will change, 0 reparse path(s) skipped, 0 read or enumeration error(s).' -and
        $page.FindName('TxtPreviewStatus').Text -ceq 'Preview ready. Type APPLY to enable Execute.') 'The replace preview text changed.'
    foreach ($word in 'REMOVE', 'apply', '') {
        Assert-Test (-not (Test-ExecuteEnabled $page $word)) "'$word' enabled a replace execution."
    }
    Assert-Test (Test-ExecuteEnabled $page 'APPLY') 'APPLY did not enable a replace execution.'
    $replacePreview = @($state.Preview.Rows)
    Invoke-TestClick $page 'BtnExecute'
    Assert-NoUiError $ui 'replace execution'
    $replaceRun = Invoke-SqliteQuery -DataSource $uiDb -Query @'
SELECT run_id, operation, target_sid, target_name, ok_count FROM swap_runs WHERE run_id <> @id
'@ -SqlParameters @{ id = $run.run_id }
    Assert-Test (@($replaceRun).Count -eq 1 -and $replaceRun.operation -ceq 'replace' -and $replaceRun.target_sid -eq $targetLike -and
        $replaceRun.target_name -ceq 'Target User' -and $replaceRun.ok_count -eq 1) "Unexpected replacement run row: $($replaceRun | ConvertTo-Json -Compress)"
    Assert-Test (-not (Get-TestSignature $alpha $source) -and (Get-TestSignature $alpha $targetLike)) 'The replacement did not move the rule to the target.'
    Assert-Test ($ui.Status -ceq 'ACL Swap complete: 1 replaced, 0 failed, 0 skipped or changed since preview.') "Unexpected replace status: $($ui.Status)"
    $targetRow = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT name FROM principals WHERE sid = @sid' -SqlParameters @{ sid = $targetLike }
    Assert-Test ($targetRow.name -ceq 'Target User') 'The replacement did not record the target principal.'
    $replaceEvents = @(Get-TestAuditEvents | Where-Object runId -eq $replaceRun.run_id)
    Assert-Test ($replaceEvents.Count -eq 3 -and @($replaceEvents | Where-Object operation -cne 'replace').Count -eq 0) 'The replacement audit events are wrong.'
    Assert-TestSourceRulesAudited $uiDb $replaceRun.run_id $replacePreview
    Invoke-TestClick $page 'BtnVerify'
    $replaceVerify = @($page.FindName('GrdVerify').ItemsSource)
    Assert-Test ($replaceVerify.Count -eq 1 -and $replaceVerify[0].Status -ceq 'OK' -and
        $replaceVerify[0].Detail -ceq 'Explicit source rules removed and target rules match.') 'The replacement did not verify.'
    Write-Host 'PASS: Replace mode still requires APPLY, records operation=replace, and verifies the target'

    $blockedScope = ConvertTo-ShareAclPath (Join-Path $base 'Ui/BlockedScope')
    $blockedOnly = Join-Path $blockedScope 'BlockedOnly.txt'
    $null = [IO.Directory]::CreateDirectory($blockedScope)
    [IO.File]::WriteAllText($blockedOnly, 'fixture')
    $lockedPaths.Add($blockedOnly)
    Set-TestProtectedDacl $blockedOnly @((New-TestRule $source 'FullControl'), (New-TestRule $other 'WriteData' 'Deny'))
    $blockedOnlyBefore = Get-TestDescriptorText $blockedOnly
    $removeRadio.IsChecked = $true
    $page.FindName('TxtScope').Text = $blockedScope
    $previewEvents = @(Get-TestAuditEvents | Where-Object event -eq 'preview').Count
    Invoke-TestClick $page 'BtnPreview'
    Assert-NoUiError $ui 'an all-blocked preview'
    $blockedRows = @($previewGrid.ItemsSource)
    Assert-Test ($blockedRows.Count -eq 1 -and $blockedRows[0].Note -ceq $blockedNote -and $null -eq $state.Preview) 'An all-blocked preview offered execution.'
    Assert-Test ($page.FindName('TxtPreviewStatus').Text -ceq 'Nothing to execute. Every matched path is blocked because no Allow rules would remain on it or below it.' -and
        $page.FindName('TxtPreviewSummary').Text -ceq 'Checked 2 path(s). 0 will have explicit source rules removed, 1 blocked (no Allow rules would remain on the path or below it), 0 reparse path(s) skipped, 0 read or enumeration error(s).') `
        'The all-blocked preview text is wrong.'
    Assert-Test (-not (Test-ExecuteEnabled $page 'REMOVE')) 'REMOVE enabled an all-blocked preview.'
    $runsBefore = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM swap_runs' -As SingleValue
    Invoke-TestClick $page 'BtnExecute'
    $runsAfter = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM swap_runs' -As SingleValue
    Assert-Test ($runsAfter -eq $runsBefore -and (Get-TestDescriptorText $blockedOnly) -ceq $blockedOnlyBefore) 'An all-blocked preview executed.'
    Assert-Test (@(Get-TestAuditEvents | Where-Object event -eq 'preview').Count -eq $previewEvents) 'An all-blocked preview was audited as executable.'
    Write-Host 'PASS: A preview where every path is blocked is not executable'

    $guardApp = New-TestApp $uiDb
    $guardPage = New-TestSwapPage $guardApp
    $guardState = $guardPage.Tag.State
    $guardState.Source = $sourcePick
    $guardState.Target = $targetPick

    # Moved keeps ACEs inherited from Old, but New passes nothing down to it, so the
    # write would leave it empty. Dept's other Allow is this folder only, so Child,
    # which inherits only the source's rule, would be left empty. Team's other Allow
    # passes on to Child, so its removal goes ahead.
    $guardScope = ConvertTo-ShareAclPath (Join-Path $base 'Ui/GuardScope')
    $oldParent = Join-Path $guardScope 'Old'
    $newParent = Join-Path $guardScope 'New'
    $moved = Join-Path $newParent 'Moved'
    $dept = Join-Path $guardScope 'Dept'
    $deptChild = Join-Path $dept 'Child'
    $team = Join-Path $guardScope 'Team'
    $teamChild = Join-Path $team 'Child'
    foreach ($path in (Join-Path $oldParent 'Moved'), $newParent, $deptChild, $teamChild) { $null = [IO.Directory]::CreateDirectory($path) }
    foreach ($path in $moved, $deptChild, $dept, $teamChild, $team) { $lockedPaths.Add($path) }
    Set-TestProtectedDacl $oldParent @(
        (New-TestRule $other 'ReadAndExecute' 'Allow' 'ContainerInherit, ObjectInherit'),
        (New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'))
    Set-TestProtectedDacl $newParent @((New-TestRule $currentUser 'FullControl'), (New-TestRule $other 'ReadAndExecute'))
    Add-TestRules (Join-Path $oldParent 'Moved') @((New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit'))
    [IO.Directory]::Move((Join-Path $oldParent 'Moved'), $moved)
    Set-TestProtectedDacl $dept @(
        (New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $other 'FullControl'), (New-TestRule $currentUser 'FullControl'))
    Add-TestRules $teamChild @((New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'))
    Set-TestProtectedDacl $team @(
        (New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit'),
        (New-TestRule $other 'ReadAndExecute' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $currentUser 'FullControl'))
    $movedDescriptor = Get-ShareAclDescriptor (Get-Acl -LiteralPath $moved)
    Assert-Test (@(Get-TestAces $moved | Where-Object { $_.Sid -eq $other -and $_.Inherited }).Count -eq 1 -and
        (Test-ShareAclRemovalLeavesAccess $movedDescriptor.DiscretionaryAcl $source)) 'The moved folder did not keep its stale inherited Allow ACEs.'
    $deptChildAces = @(Get-TestAces $deptChild)
    Assert-Test ($deptChildAces.Count -eq 1 -and $deptChildAces[0].Sid -eq $source -and $deptChildAces[0].Inherited) 'Dept\Child does not inherit only the source rule.'
    $movedBefore = Get-TestDescriptorText $moved
    $deptBefore = Get-TestDescriptorText $dept
    $deptChildBefore = Get-TestDescriptorText $deptChild

    $guardPage.FindName('RbOpRemove').IsChecked = $true
    $guardPage.FindName('TxtScope').Text = $guardScope
    Invoke-TestClick $guardPage 'BtnPreview'
    Assert-NoUiError $guardApp 'the guard preview'
    $guardPreview = @($guardState.Preview.Rows)
    $expectedNotes = @{ $moved = $blockedNote; $dept = $descendantsNote; $team = '' }
    Assert-Test ($guardPreview.Count -eq 3) "Expected 3 guard preview rows, got: $($guardPreview.Path -join ', ')"
    foreach ($path in $expectedNotes.Keys) {
        $row = @($guardPreview | Where-Object Path -eq $path)
        Assert-Test ($row.Count -eq 1 -and $row[0].Note -ceq $expectedNotes[$path]) "Unexpected guard preview note for ${path}: '$($row.Note)'"
    }
    # Dept\Child grants the current user nothing, so listing it is the one enumeration error.
    Assert-Test ($guardPage.FindName('TxtPreviewSummary').Text -ceq
        'Checked 8 path(s). 1 will have explicit source rules removed, 2 blocked (no Allow rules would remain on the path or below it), 0 reparse path(s) skipped, 1 read or enumeration error(s).') `
        "Unexpected guard preview summary: $($guardPage.FindName('TxtPreviewSummary').Text)"
    Assert-Test ($guardApp.Status -ceq 'ACL removal preview: 1 path(s) to change, 2 blocked, 1 error(s).') "Unexpected guard preview status: $($guardApp.Status)"
    Assert-Test (Test-ExecuteEnabled $guardPage 'REMOVE') 'The guard preview did not enable Execute.'
    Invoke-TestClick $guardPage 'BtnExecute'
    Assert-NoUiError $guardApp 'the guard run'
    $guardRun = $guardState.LastRun.Id
    $guardResults = @(Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT path, result, detail FROM swap_results WHERE run_id = @id' -SqlParameters @{ id = $guardRun })
    $expectedGuard = @{ $moved = @('skip', $previewObjectDetail); $dept = @('skip', $previewDescendantsDetail); $team = @('ok', 'Removed 1 explicit rule(s).') }
    foreach ($path in $expectedGuard.Keys) {
        $stored = @($guardResults | Where-Object path -eq $path)
        Assert-Test ($stored.Count -eq 1 -and $stored[0].result -ceq $expectedGuard[$path][0] -and $stored[0].detail -ceq $expectedGuard[$path][1]) `
            "Unexpected guard result for ${path}: $($stored | ConvertTo-Json -Compress)"
    }
    Assert-Test ((Get-TestDescriptorText $moved) -ceq $movedBefore) 'The moved folder with stale inherited ACEs changed.'
    Assert-Test ((Get-TestDescriptorText $dept) -ceq $deptBefore -and (Get-TestDescriptorText $deptChild) -ceq $deptChildBefore) 'Dept or its child changed.'
    $teamChildAces = @(Get-TestAces $teamChild)
    Assert-Test (@($teamChildAces | Where-Object Sid -eq $source).Count -eq 0 -and
        @($teamChildAces | Where-Object { $_.Sid -eq $other -and $_.Inherited }).Count -eq 1) 'Team\Child did not lose the source and keep the covering rule.'
    Assert-TestSourceRulesAudited $uiDb $guardRun $guardPreview
    Invoke-TestClick $guardPage 'BtnVerify'
    $teamVerify = @($guardPage.FindName('GrdVerify').ItemsSource | Where-Object Path -eq $team)
    Assert-Test ($teamVerify.Count -eq 1 -and $teamVerify[0].Status -ceq 'OK' -and $teamVerify[0].Detail -ceq 'Explicit source rules removed.') 'Team did not verify.'
    Write-Host 'PASS: Preview and execute block removals that the write or its inheritance would leave without Allow rules'

    # OWNER RIGHTS takes away the owner's implicit rights, so the current user cannot
    # rewrite Stuck (Deny WRITE_DAC) or read Unreadable (Deny READ_CONTROL). The DACL
    # write still succeeds and skips them; Bulk makes the walk report progress.
    $residueScope = ConvertTo-ShareAclPath (Join-Path $base 'Ui/ResidueScope')
    $share = Join-Path $residueScope 'Share'
    $reached = Join-Path $share 'Reached'
    $stuck = Join-Path $share 'Stuck'
    $bulk = Join-Path $share 'Bulk'
    $unreadable = Join-Path $share 'Unreadable'
    foreach ($path in $reached, $stuck, $bulk, $unreadable) { $null = [IO.Directory]::CreateDirectory($path) }
    [IO.File]::WriteAllText((Join-Path $reached 'reached.txt'), 'fixture')
    foreach ($index in 1..260) { [IO.File]::WriteAllText((Join-Path $bulk "$index.txt"), 'fixture') }
    $lockedPaths.Add($share)
    $deniedDirectories.Add($stuck)
    $deniedDirectories.Add($unreadable)
    Set-TestProtectedDacl $share @(
        (New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit'))
    Set-TestSddl $stuck "D:AI(D;;WD;;;$currentUser)(A;;FR;;;OW)"
    Set-TestSddl $unreadable "D:AI(D;;RC;;;$currentUser)(A;;0x1;;;OW)"
    Assert-Test (@(Get-TestAces $stuck | Where-Object { $_.Sid -eq $source -and $_.Inherited }).Count -eq 1) 'Stuck does not inherit the source rule.'

    $guardApp.StatusLog.Clear()
    $guardPage.FindName('TxtScope').Text = $residueScope
    Invoke-TestClick $guardPage 'BtnPreview'
    Assert-NoUiError $guardApp 'the residue preview'
    $residuePreview = @($guardState.Preview.Rows)
    Assert-Test ($residuePreview.Count -eq 1 -and $residuePreview[0].Path -eq $share -and $residuePreview[0].Note -ceq '') 'Unexpected residue preview rows.'
    Assert-Test (Test-ExecuteEnabled $guardPage 'REMOVE') 'The residue preview did not enable Execute.'
    Invoke-TestClick $guardPage 'BtnExecute'
    Assert-NoUiError $guardApp 'the residue removal'
    $residueRun = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT run_id, ok_count, fail_count FROM swap_runs WHERE run_id = @id' -SqlParameters @{ id = $guardState.LastRun.Id }
    $residueResult = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT result, detail FROM swap_results WHERE run_id = @id' -SqlParameters @{ id = $residueRun.run_id }
    $residueDetail = "DACL written, but 1 descendant(s) still inherit the source rules, e.g. $stuck. Reset their permissions, then verify again. 1 descendant(s) could not be checked."
    Assert-Test ($residueResult.result -ceq 'fail' -and $residueResult.detail -ceq $residueDetail -and $residueRun.ok_count -eq 0 -and $residueRun.fail_count -eq 1) `
        "The skipped propagation was not reported: $($residueResult | ConvertTo-Json -Compress)"
    Assert-Test ($guardApp.Status -ceq 'ACL removal complete: 0 removed, 1 failed, 0 skipped or changed since preview.') "Unexpected residue status: $($guardApp.Status)"
    Assert-Test ($guardApp.StatusLog -ccontains "Checking inherited rules below ${share}: 250 item(s) so far$([char]0x2026)") 'The descendant walk did not report progress.'
    foreach ($path in $reached, (Join-Path $reached 'reached.txt'), $bulk, (Join-Path $bulk '1.txt')) {
        Assert-Test (@(Get-TestAces $path | Where-Object Sid -eq $source).Count -eq 0) "Propagation did not reach $path."
    }
    Assert-Test (@(Get-TestAces $stuck | Where-Object { $_.Sid -eq $source -and $_.Inherited }).Count -eq 1) 'The fixture no longer blocks propagation to Stuck.'
    Assert-TestSourceRulesAudited $uiDb $residueRun.run_id $residuePreview
    $residueEvent = @(Get-TestAuditEvents | Where-Object { $_.runId -eq $residueRun.run_id -and $_.event -eq 'execute_op' })
    Assert-Test ($residueEvent[0].result -ceq 'fail' -and $residueEvent[0].detail -ceq $residueDetail) 'The residue failure was not audited.'

    $verifySteps = @(
        @{ Status = 'INHERITED_SOURCE_REMAINS'; Detail = "1 descendant(s) still inherit the source rules, e.g. $stuck."; Then = { [IO.Directory]::Delete($stuck) } }
        @{ Status = 'UNVERIFIED'; Detail = 'Explicit source rules removed, but 1 descendant(s) could not be checked.'; Then = { [IO.Directory]::Delete($unreadable) } }
        @{ Status = 'OK'; Detail = 'Explicit source rules removed.'; Then = {} }
    )
    # Verify must refuse to start while another swap operation holds the window.
    $verifyGrid = $guardPage.FindName('GrdVerify')
    $verifyBefore = $verifyGrid.ItemsSource
    $guardApp.SwapExecuting = $true
    Invoke-TestClick $guardPage 'BtnVerify'
    Assert-Test ([object]::ReferenceEquals($verifyGrid.ItemsSource, $verifyBefore)) 'Verify ran while another swap operation was in progress.'
    $guardApp.SwapExecuting = $false
    foreach ($step in $verifySteps) {
        $guardApp.WalkStates.Clear()
        Invoke-TestClick $guardPage 'BtnVerify'
        Assert-Test ($guardApp.WalkStates.Count -gt 0 -and @($guardApp.WalkStates | Where-Object { $_ -cne 'enabled=False executing=True' }).Count -eq 0) `
            "Verify pumped the dispatcher without holding the window: $($guardApp.WalkStates -join '; ')"
        Assert-Test ($guardApp.Window.IsEnabled -and -not $guardApp.SwapExecuting) 'Verify did not release the window.'
        $verifyRow = @($guardPage.FindName('GrdVerify').ItemsSource)
        Assert-Test ($verifyRow.Count -eq 1 -and $verifyRow[0].Status -ceq $step.Status -and $verifyRow[0].Detail -ceq $step.Detail) `
            "Expected verify status $($step.Status), got: $($verifyRow | ConvertTo-Json -Compress)"
        & $step.Then
    }
    Assert-Test ($guardPage.FindName('TxtVerifySummary').Text -ceq "Run $($residueRun.run_id): 1 verified, 0 not verified.") 'The residue verify summary is wrong.'
    Assert-NoUiError $guardApp 'the residue verification'
    Write-Host 'PASS: A removal whose propagation skipped descendants fails, and Verify reports them until they are fixed'

    $replaceScope = ConvertTo-ShareAclPath (Join-Path $base 'Ui/ReplaceResidue')
    $replaceShare = Join-Path $replaceScope 'Share'
    $replaceReached = Join-Path $replaceShare 'Reached'
    $replaceStuck = Join-Path $replaceShare 'Stuck'
    foreach ($path in $replaceReached, $replaceStuck) { $null = [IO.Directory]::CreateDirectory($path) }
    $lockedPaths.Add($replaceShare)
    $deniedDirectories.Add($replaceStuck)
    Set-TestProtectedDacl $replaceShare @(
        (New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit'))
    Set-TestSddl $replaceStuck "D:AI(D;;WD;;;$currentUser)(A;;FR;;;OW)"
    $guardPage.FindName('RbOpReplace').IsChecked = $true
    $guardPage.FindName('TxtScope').Text = $replaceScope
    Invoke-TestClick $guardPage 'BtnPreview'
    Assert-NoUiError $guardApp 'the replace residue preview'
    $replaceResiduePreview = @($guardState.Preview.Rows)
    Assert-Test (Test-ExecuteEnabled $guardPage 'APPLY') 'The replace residue preview did not enable Execute.'
    Invoke-TestClick $guardPage 'BtnExecute'
    Assert-NoUiError $guardApp 'the replace residue run'
    $replaceResidueRun = $guardState.LastRun.Id
    $replaceResult = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT result, detail FROM swap_results WHERE run_id = @id' -SqlParameters @{ id = $replaceResidueRun }
    Assert-Test ($replaceResult.result -ceq 'fail' -and $replaceResult.detail -ceq
        "DACL written, but 1 descendant(s) still inherit the source rules, e.g. $replaceStuck. Reset their permissions, then verify again.") `
        "The skipped replacement propagation was not reported: $($replaceResult | ConvertTo-Json -Compress)"
    $reachedAces = @(Get-TestAces $replaceReached)
    $stuckAces = @(Get-TestAces $replaceStuck)
    Assert-Test (@($reachedAces | Where-Object Sid -eq $source).Count -eq 0 -and @($reachedAces | Where-Object Sid -eq $targetLike).Count -eq 1 -and
        @($stuckAces | Where-Object Sid -eq $source).Count -eq 1 -and @($stuckAces | Where-Object Sid -eq $targetLike).Count -eq 0) `
        'The replacement fixture did not split propagation as expected.'
    Assert-TestSourceRulesAudited $uiDb $replaceResidueRun $replaceResiduePreview
    Invoke-TestClick $guardPage 'BtnVerify'
    $verifyRow = @($guardPage.FindName('GrdVerify').ItemsSource)
    Assert-Test ($verifyRow[0].Status -ceq 'INHERITED_SOURCE_REMAINS' -and $verifyRow[0].Detail -ceq "1 descendant(s) still inherit the source rules, e.g. $replaceStuck.") `
        "The replacement leftovers were verified: $($verifyRow | ConvertTo-Json -Compress)"
    [IO.Directory]::Delete($replaceStuck)
    Invoke-TestClick $guardPage 'BtnVerify'
    $verifyRow = @($guardPage.FindName('GrdVerify').ItemsSource)
    Assert-Test ($verifyRow[0].Status -ceq 'OK' -and $verifyRow[0].Detail -ceq 'Explicit source rules removed and target rules match.') `
        "The cleaned-up replacement did not verify: $($verifyRow | ConvertTo-Json -Compress)"
    Assert-NoUiError $guardApp 'the replace residue verification'
    Write-Host 'PASS: A replacement whose propagation skipped descendants fails, and Verify reports them'

    # Intermediate has its own inheritable source Read, but still passes on the Modify
    # it inherits from Ancestor. Changing Ancestor's rule must not stop the leftover
    # check at Intermediate: a Grandchild that cannot be rewritten (Deny WRITE_DAC, made
    # effective by OWNER RIGHTS) keeps Ancestor's Modify. Scan mode previews only
    # Ancestor, as a scan that listed it would. Reached is the control: its Grandchild
    # is rewritten and keeps only the Read that Intermediate legitimately passes down.
    $modifyMask = 0x1301bf
    $readMask = 0x120089
    $layeredDb = Join-Path $base 'layered.db'
    Initialize-ShareAclDatabaseFile $layeredDb
    Invoke-SqliteQuery -DataSource $layeredDb -Query "INSERT INTO scans(scan_id, started_utc, root_paths_json, status) VALUES (1, 'now', '[]', 'completed')" | Out-Null
    $layeredRoot = ConvertTo-ShareAclPath (Join-Path $base 'Ui/Layered')
    $layeredCases = @(
        @{ Name = 'RemoveStuck'; Operation = 'remove'; Stuck = $true }
        @{ Name = 'ReplaceStuck'; Operation = 'replace'; Stuck = $true }
        @{ Name = 'RemoveReached'; Operation = 'remove'; Stuck = $false }
        @{ Name = 'ReplaceReached'; Operation = 'replace'; Stuck = $false }
    )
    foreach ($case in $layeredCases) {
        $case.Scope = Join-Path $layeredRoot $case.Name
        $case.Ancestor = Join-Path $case.Scope 'Ancestor'
        $case.Intermediate = Join-Path $case.Ancestor 'Intermediate'
        $case.Grandchild = Join-Path $case.Intermediate 'Grandchild'
        $null = [IO.Directory]::CreateDirectory($case.Grandchild)
        $lockedPaths.Add($case.Scope)
        Set-TestProtectedDacl $case.Scope @((New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'))
        Add-TestRules $case.Ancestor @((New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit'))
        Add-TestRules $case.Intermediate @((New-TestRule $source 'Read' 'Allow' 'ContainerInherit, ObjectInherit'))
        if ($case.Stuck) {
            $deniedDirectories.Add($case.Grandchild)
            Set-TestSddl $case.Grandchild "D:AI(D;;WD;;;$currentUser)(A;;FR;;;OW)"
        }
        Assert-Test ((Get-TestSignature $case.Intermediate $source) -and (Get-TestInheritedMask $case.Intermediate $source) -eq $modifyMask -and
            (Get-TestInheritedMask $case.Grandchild $source) -eq $modifyMask) "The $($case.Name) fixture does not pass Ancestor's Modify through Intermediate."
        Invoke-SqliteQuery -DataSource $layeredDb -Query @'
INSERT INTO folders(scan_id, path, depth, inheritance_enabled, visited_utc) VALUES (1, @path, 0, 1, 'now');
INSERT INTO aces(folder_id, trustee_sid, access_control_type, rights_text, rights_mask, inheritance_flags, propagation_flags, is_inherited)
VALUES (last_insert_rowid(), @sid, 'Allow', 'Modify', @mask, 'ContainerInherit, ObjectInherit', 'None', 0);
'@ -SqlParameters @{ path = $case.Ancestor; sid = $source; mask = $modifyMask } | Out-Null
    }

    $layeredApp = New-TestApp $layeredDb
    $layeredApp.CurrentScanId = 1
    $layeredPage = New-TestSwapPage $layeredApp
    $layeredState = $layeredPage.Tag.State
    $layeredState.Source = $sourcePick
    $layeredState.Target = $targetPick
    Assert-Test ($layeredPage.FindName('RbModeScan').IsChecked) 'Scan discovery was not selected with a scan.'
    foreach ($case in $layeredCases) {
        $removing = $case.Operation -eq 'remove'
        $layeredPage.FindName($(if ($removing) { 'RbOpRemove' } else { 'RbOpReplace' })).IsChecked = $true
        $layeredPage.FindName('TxtScope').Text = $case.Scope
        Invoke-TestClick $layeredPage 'BtnPreview'
        Assert-NoUiError $layeredApp "the $($case.Name) preview"
        $layeredPreview = @($layeredState.Preview.Rows)
        Assert-Test ($layeredPreview.Count -eq 1 -and $layeredPreview[0].Path -eq $case.Ancestor -and $layeredPreview[0].Note -ceq '') `
            "Unexpected $($case.Name) preview rows: $($layeredPreview.Path -join ', ')"
        Assert-Test (Test-ExecuteEnabled $layeredPage $(if ($removing) { 'REMOVE' } else { 'APPLY' })) "The $($case.Name) preview did not enable Execute."
        Invoke-TestClick $layeredPage 'BtnExecute'
        Assert-NoUiError $layeredApp "the $($case.Name) run"
        $layeredRun = $layeredState.LastRun.Id
        $layeredResult = @(Invoke-SqliteQuery -DataSource $layeredDb -Query 'SELECT path, result, detail FROM swap_results WHERE run_id = @id' -SqlParameters @{ id = $layeredRun })
        Assert-Test (@(Get-TestAces $case.Intermediate | Where-Object { $_.Sid -eq $source -and $_.Inherited }).Count -eq 0 -and
            (Get-TestSignature $case.Intermediate $source)) "Propagation did not reach $($case.Name)\Intermediate, or removed its own rule."
        if ($case.Stuck) {
            Assert-Test ((Get-TestInheritedMask $case.Grandchild $source) -eq $modifyMask) "The $($case.Name) fixture no longer blocks propagation to Grandchild."
            $expected = @('fail', "DACL written, but 1 descendant(s) still inherit the source rules, e.g. $($case.Grandchild). Reset their permissions, then verify again.")
            $expectedVerify = @('INHERITED_SOURCE_REMAINS', "1 descendant(s) still inherit the source rules, e.g. $($case.Grandchild).")
        } else {
            Assert-Test ((Get-TestInheritedMask $case.Grandchild $source) -eq $readMask) "The $($case.Name) Grandchild does not keep only Intermediate's Read."
            $verb = if ($removing) { 'Removed' } else { 'Replaced' }
            $expected = @('ok', "$verb 1 explicit rule(s).")
            $verified = if ($removing) { 'Explicit source rules removed.' } else { 'Explicit source rules removed and target rules match.' }
            $expectedVerify = @('OK', $verified)
        }
        Assert-Test ($layeredResult.Count -eq 1 -and $layeredResult[0].path -eq $case.Ancestor -and $layeredResult[0].result -ceq $expected[0] -and
            $layeredResult[0].detail -ceq $expected[1]) "Unexpected $($case.Name) result: $($layeredResult | ConvertTo-Json -Compress)"
        Invoke-TestClick $layeredPage 'BtnVerify'
        $verifyRow = @($layeredPage.FindName('GrdVerify').ItemsSource)
        Assert-Test ($verifyRow.Count -eq 1 -and $verifyRow[0].Status -ceq $expectedVerify[0] -and $verifyRow[0].Detail -ceq $expectedVerify[1]) `
            "Unexpected $($case.Name) verification: $($verifyRow | ConvertTo-Json -Compress)"
        Assert-NoUiError $layeredApp "the $($case.Name) verification"
    }
    Write-Host 'PASS: Leftovers below a folder with its own inheritable source rule fail Remove and Replace and Verify; legitimate inheritance from it does not'

    # Scope membership compares paths ignoring case, but a case-sensitive directory can
    # hold Team and team as different folders, so a path below team would pass for one
    # below Team. The preview refuses such a scope in both modes, and Execute refuses,
    # before it records or writes anything, when the duplicate appears after the preview.
    $ambiguousRefusal = {
        param([string]$Parent, [string]$Scope)
        "The scope is ambiguous: $Parent contains names that differ only by case, so ACL Swap cannot limit changes to $Scope safely. Rename them so they differ by more than case, or choose another scope."
    }
    $caseDb = Join-Path $base 'case.db'
    Initialize-ShareAclDatabaseFile $caseDb
    Invoke-SqliteQuery -DataSource $caseDb -Query "INSERT INTO scans(scan_id, started_utc, root_paths_json, status) VALUES (1, 'now', '[]', 'completed')" | Out-Null
    $countCaseRuns = { Invoke-SqliteQuery -DataSource $caseDb -Query 'SELECT COUNT(*) FROM swap_runs' -As SingleValue }
    $modifyRule = New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit'

    $caseRoot = ConvertTo-ShareAclPath (Join-Path $base 'Ui/CaseSensitive')
    $caseTeam = Join-Path $caseRoot 'Team'
    $null = [IO.Directory]::CreateDirectory($caseRoot)
    # The flag is set while the folder is empty. Whether it took is judged by its effect.
    try { $null = & fsutil.exe file setCaseSensitiveInfo $caseRoot enable 2>&1 } catch { }
    $null = [IO.Directory]::CreateDirectory($caseTeam)
    if ([IO.Directory]::Exists((Join-Path $caseRoot 'TEAM'))) {
        Write-Host 'SKIP: Case-sensitive NTFS scope (this session could not mark a folder case-sensitive; the listing seam below covers the logic)'
    } else {
        # The finding's case: the scan recorded both folders, and only team holds the source rule.
        $caseLower = Join-Path $caseRoot 'team'
        $null = [IO.Directory]::CreateDirectory($caseLower)
        Add-TestRules $caseLower @($modifyRule)
        Assert-Test (-not (Get-TestSignature $caseTeam $source) -and (Get-TestSignature $caseLower $source) -and
            (Test-ShareAclPathInScope $caseLower $caseTeam)) 'The case-sensitive fixture does not put team in the scope of a different Team.'
        Add-TestScanFolder $caseDb $caseTeam $false
        Add-TestScanFolder $caseDb $caseLower $true
        $lowerBefore = Get-TestDescriptorText $caseLower
        $caseApp = New-TestApp $caseDb
        $caseApp.CurrentScanId = 1
        $casePage = New-TestSwapPage $caseApp
        $casePage.Tag.State.Source = $sourcePick
        $casePage.FindName('RbOpRemove').IsChecked = $true
        $casePage.FindName('TxtScope').Text = $caseTeam
        Assert-TestAmbiguousPreview $caseApp $casePage (& $ambiguousRefusal $caseRoot $caseTeam) 'a Team scope beside team'
        Assert-Test ((Get-TestDescriptorText $caseLower) -ceq $lowerBefore) 'A refused preview of Team changed team.'

        # Dept previews while no other name in the folder matches it, despite Team and
        # team beside it. Then dept appears before Execute.
        $caseDept = Join-Path $caseRoot 'Dept'
        $null = [IO.Directory]::CreateDirectory($caseDept)
        Add-TestRules $caseDept @($modifyRule)
        Add-TestScanFolder $caseDb $caseDept $true
        $deptApproval = Get-TestSignature $caseDept $source
        $casePage.FindName('TxtScope').Text = $caseDept
        $casePage.FindName('RbModeScan').IsChecked = $true
        Invoke-TestClick $casePage 'RbModeScan'
        Invoke-TestClick $casePage 'BtnPreview'
        Assert-NoUiError $caseApp 'a Dept preview in a case-sensitive folder'
        Assert-Test (@($casePage.Tag.State.Preview.Rows).Count -eq 1 -and $casePage.Tag.State.Preview.Rows[0].Path -eq $caseDept -and
            (Test-ExecuteEnabled $casePage 'REMOVE')) 'The unambiguous Dept scope did not preview.'
        $runsBefore = & $countCaseRuns
        $null = [IO.Directory]::CreateDirectory((Join-Path $caseRoot 'dept'))
        Invoke-TestClick $casePage 'BtnExecute'
        Assert-UiError $caseApp "ACL Swap stopped - $(& $ambiguousRefusal $caseRoot $caseDept) No change made." 'an execute after dept appeared'
        Assert-Test ((Get-TestSignature $caseDept $source) -ceq $deptApproval -and (& $countCaseRuns) -eq $runsBefore) `
            'Execute recorded or changed a scope that became ambiguous.'
        Write-Host 'PASS: On case-sensitive NTFS, a scope beside a case-only duplicate is refused in both preview modes, and by Execute when the duplicate appears after the preview'
    }

    # The page's own copy of SwapAcl.ps1 shadows the listing, so the seam reaches the
    # preview's worker runspace and Execute alike. Each line of case-variants.txt is an
    # entry that the listing of its folder reports beside the real ones.
    $seamFiles = Join-Path $base 'CaseGui/Pages'
    $null = [IO.Directory]::CreateDirectory($seamFiles)
    foreach ($name in 'SwapView.ps1', 'SwapView.xaml', 'SwapAcl.ps1') {
        Copy-Item -LiteralPath (Join-Path $repo "ShareAcl.GUI/Pages/$name") -Destination $seamFiles
    }
    [IO.File]::AppendAllText((Join-Path $seamFiles 'SwapAcl.ps1'), @'

${function:Get-RealShareAclDirectoryEntries} = ${function:Get-ShareAclDirectoryEntries}
function Get-ShareAclDirectoryEntries {
    param([string]$Directory)
    Get-RealShareAclDirectoryEntries $Directory
    $variants = Join-Path $PSScriptRoot 'case-variants.txt'
    if ([IO.File]::Exists($variants)) {
        foreach ($entry in [IO.File]::ReadAllLines($variants)) {
            if ([IO.Path]::GetDirectoryName($entry) -eq $Directory) { $entry }
        }
    }
}
'@)
    $variantList = Join-Path $seamFiles 'case-variants.txt'
    $seamRoot = ConvertTo-ShareAclPath (Join-Path $base 'Ui/CaseSeam')
    $seamTeam = Join-Path $seamRoot 'Team'
    $seamRefusal = & $ambiguousRefusal $seamRoot $seamTeam
    $null = [IO.Directory]::CreateDirectory($seamTeam)
    Add-TestRules $seamTeam @($modifyRule)
    Add-TestScanFolder $caseDb $seamTeam $true
    $seamApp = New-TestApp $caseDb
    $seamApp.CurrentScanId = 1
    $seamPage = New-TestSwapPage $seamApp $seamFiles
    $seamState = $seamPage.Tag.State
    $seamState.Source = $sourcePick
    $seamPage.FindName('RbOpRemove').IsChecked = $true
    $seamPage.FindName('TxtScope').Text = $seamTeam
    [IO.File]::WriteAllText($variantList, (Join-Path $seamRoot 'team'))
    Assert-TestAmbiguousPreview $seamApp $seamPage $seamRefusal 'a Team scope beside a listed team'

    # Without the variant, the same scope previews and executes.
    [IO.File]::Delete($variantList)
    $seamPage.FindName('RbModeScan').IsChecked = $true
    Invoke-TestClick $seamPage 'RbModeScan'
    Invoke-TestClick $seamPage 'BtnPreview'
    Assert-NoUiError $seamApp 'a Team preview without a case variant'
    Assert-Test (@($seamState.Preview.Rows).Count -eq 1 -and $seamState.Preview.Rows[0].Path -eq $seamTeam -and
        (Test-ExecuteEnabled $seamPage 'REMOVE')) 'The unambiguous Team scope did not preview.'
    Invoke-TestClick $seamPage 'BtnExecute'
    Assert-NoUiError $seamApp 'a Team execution without a case variant'
    $seamRun = $seamState.LastRun
    Assert-Test ($seamRun.Outcomes.Count -eq 1 -and $seamRun.Outcomes[0].Result -ceq 'OK' -and -not (Get-TestSignature $seamTeam $source)) `
        'The unambiguous Team scope did not execute.'

    # A variant that appears after the preview stops Execute before it records or
    # writes anything, and the previous run stays the one to verify.
    Add-TestRules $seamTeam @($modifyRule)
    Invoke-TestClick $seamPage 'BtnPreview'
    Assert-NoUiError $seamApp 'a second Team preview'
    Assert-Test (Test-ExecuteEnabled $seamPage 'REMOVE') 'The second Team preview did not enable Execute.'
    [IO.File]::WriteAllText($variantList, (Join-Path $seamRoot 'team'))
    $seamBefore = Get-TestDescriptorText $seamTeam
    $runsBefore = & $countCaseRuns
    $seamLog = $seamPage.FindName('GrdExecute').ItemsSource
    Invoke-TestClick $seamPage 'BtnExecute'
    Assert-UiError $seamApp "ACL Swap stopped - $seamRefusal No change made." 'an execute after team appeared'
    Assert-Test ((Get-TestDescriptorText $seamTeam) -ceq $seamBefore -and (& $countCaseRuns) -eq $runsBefore) 'Execute recorded or changed a scope that became ambiguous.'
    Assert-Test ([object]::ReferenceEquals($seamState.LastRun, $seamRun) -and [object]::ReferenceEquals($seamPage.FindName('GrdExecute').ItemsSource, $seamLog) -and
        $seamPage.FindName('BtnVerify').IsEnabled) 'A refused execute replaced the previous run.'
    Assert-Test ($null -eq $seamState.Preview -and -not (Test-ExecuteEnabled $seamPage 'REMOVE') -and $seamApp.Window.IsEnabled -and -not $seamApp.SwapExecuting) `
        'A refused execute kept its preview or held the window.'

    # A scope whose folders can no longer be listed cannot be checked, so it is refused too.
    [IO.File]::Delete($variantList)
    Invoke-TestClick $seamPage 'BtnPreview'
    Assert-NoUiError $seamApp 'a third Team preview'
    Assert-Test (Test-ExecuteEnabled $seamPage 'REMOVE') 'The third Team preview did not enable Execute.'
    $movedSeam = "$seamRoot-Moved"
    [IO.Directory]::Move($seamRoot, $movedSeam)
    try {
        Invoke-TestClick $seamPage 'BtnExecute'
    } finally {
        [IO.Directory]::Move($movedSeam, $seamRoot)
    }
    Assert-UiError $seamApp "ACL Swap stopped - The scope could not be checked: Could not find a part of the path '$seamRoot'. No change made." 'an execute after the scope moved'
    Assert-Test ((Get-TestDescriptorText $seamTeam) -ceq $seamBefore -and (& $countCaseRuns) -eq $runsBefore -and $null -eq $seamState.Preview) `
        'Execute recorded or changed a scope it could not check.'
    Write-Host 'PASS: A listing that shows a case-only duplicate of the scope makes preview refuse in both modes, and Execute refuse it or a scope it cannot check before recording or writing; without one the scope previews and executes'

    # The check lists each folder on the way to the scope once, compares names as the
    # scope check does, and looks only for duplicates of the scope's own path.
    $listed = [System.Collections.Generic.List[string]]::new()
    $checkScope = {
        param([string]$Scope, [hashtable]$Listing)
        $listed.Clear()
        & {
            function Get-ShareAclDirectoryEntries {
                param([string]$Directory)
                $listed.Add($Directory)
                foreach ($name in $Listing[$Directory]) { [IO.Path]::Combine($Directory, $name) }
            }
            Get-ShareAclAmbiguousScopeRefusal $Scope
        }
    }
    $tree = @{ 'D:\' = @('Shares', 'Other'); 'D:\Shares' = @('Dept', 'HR', 'hr'); 'D:\Shares\Dept' = @('Team', 'Finance') }
    $teams = @{ 'D:\' = @('Shares'); 'D:\Shares' = @('Dept'); 'D:\Shares\Dept' = @('team', 'Team', 'Finance') }
    $accented = "$([char]0xC9)quipe"
    $scopeCases = @(
        @{ Name = 'unique names beside unrelated duplicates'; Scope = 'D:\Shares\Dept\Team'; Listing = $tree; Parent = ''; Listed = 'D:\|D:\Shares|D:\Shares\Dept' }
        @{ Name = 'a scope typed in another case'; Scope = 'D:\SHARES\dept\TEAM'; Listing = $tree; Parent = ''; Listed = 'D:\|D:\SHARES|D:\SHARES\dept' }
        @{ Name = 'Team beside team'; Scope = 'D:\Shares\Dept\Team'; Listing = $teams; Parent = 'D:\Shares\Dept'; Listed = 'D:\|D:\Shares|D:\Shares\Dept' }
        @{ Name = 'a name typed in neither case'; Scope = 'D:\Shares\Dept\TEAM'; Listing = $teams; Parent = 'D:\Shares\Dept'; Listed = 'D:\|D:\Shares|D:\Shares\Dept' }
        @{ Name = 'duplicates inside the scope'; Scope = 'D:\Shares\Dept'; Listing = $teams; Parent = ''; Listed = 'D:\|D:\Shares' }
        @{ Name = 'a duplicate of the top folder'; Scope = 'D:\Shares\Dept\Team'; Listing = @{ 'D:\' = @('Shares', 'SHARES') }; Parent = 'D:\'; Listed = 'D:\' }
        @{ Name = 'accented duplicates'; Scope = "D:\$accented"; Listing = @{ 'D:\' = @($accented, $accented.ToLowerInvariant()) }; Parent = 'D:\'; Listed = 'D:\' }
        @{ Name = 'a UNC scope'; Scope = '\\server\share\Dept\Team'; Listing = @{ '\\server\share' = @('Dept'); '\\server\share\Dept' = @('Team', 'TEAM') }
            Parent = '\\server\share\Dept'; Listed = '\\server\share|\\server\share\Dept' }
    )
    foreach ($case in $scopeCases) {
        $actual = & $checkScope $case.Scope $case.Listing
        $expected = if ($case.Parent) { & $ambiguousRefusal $case.Parent $case.Scope } else { $null }
        Assert-Test ("$actual" -ceq "$expected" -and ($listed -join '|') -ceq $case.Listed) `
            "The case check misjudged $($case.Name): '$actual' after listing $($listed -join '|')."
    }
    $listingRoot = Join-Path $base 'Listing'
    $hiddenEntry = Join-Path $listingRoot 'Hidden'
    $null = [IO.Directory]::CreateDirectory($hiddenEntry)
    [IO.File]::SetAttributes($hiddenEntry, [IO.FileAttributes]'Directory, Hidden, System')
    $entries = @(Get-ShareAclDirectoryEntries $listingRoot)
    Assert-Test ($entries.Count -eq 1 -and $entries[0] -ceq $hiddenEntry) "The listing missed a hidden system entry: $($entries -join ', ')"
    Write-Host 'PASS: The case check lists each folder on the way to the scope once, including hidden entries, and refuses only case-only duplicates of the scope''s own path'

    # A failed audit append after a change stops the run, but the database already
    # holds that path's outcome and approved rules. A failed write-ahead insert stops
    # the run before its path is touched.
    $aheadScope = ConvertTo-ShareAclPath (Join-Path $base 'Ui/WriteAhead')
    $aheadFirst = Join-Path $aheadScope 'First'
    $aheadSecond = Join-Path $aheadScope 'Second'
    foreach ($path in $aheadFirst, $aheadSecond) { $null = [IO.Directory]::CreateDirectory($path) }
    $lockedPaths.Add($aheadScope)
    Set-TestProtectedDacl $aheadScope @((New-TestRule $currentUser 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'))
    foreach ($path in $aheadFirst, $aheadSecond) { Add-TestRules $path @((New-TestRule $source 'Modify' 'Allow' 'ContainerInherit, ObjectInherit')) }
    $aheadApp = New-TestApp $uiDb
    $aheadPage = New-TestSwapPage $aheadApp
    $aheadState = $aheadPage.Tag.State
    $aheadState.Source = $sourcePick
    $aheadPage.FindName('RbOpRemove').IsChecked = $true
    $aheadPage.FindName('TxtScope').Text = $aheadScope
    Invoke-TestClick $aheadPage 'BtnPreview'
    Assert-NoUiError $aheadApp 'the write-ahead preview'
    $aheadPreview = @($aheadState.Preview.Rows)
    Assert-Test ($aheadPreview.Count -eq 2 -and $aheadPreview[0].Path -eq $aheadFirst -and $aheadPreview[1].Path -eq $aheadSecond) `
        "Unexpected write-ahead preview rows: $($aheadPreview.Path -join ', ')"
    $realAudit = $aheadState.WriteAudit
    $auditFailures = @{ Thrown = 0 }
    $aheadState.WriteAudit = {
        param([hashtable]$Event)
        if ($Event.event -eq 'execute_op' -and $auditFailures.Thrown -eq 0) {
            $auditFailures.Thrown++
            throw 'Simulated audit failure'
        }
        & $realAudit $Event
    }.GetNewClosure()
    Assert-Test (Test-ExecuteEnabled $aheadPage 'REMOVE') 'The write-ahead preview did not enable Execute.'
    Invoke-TestClick $aheadPage 'BtnExecute'
    $aheadState.WriteAudit = $realAudit
    $aheadRun = $aheadState.LastRun.Id
    Assert-UiError $aheadApp "ACL Swap stopped - Run $aheadRun. Simulated audit failure Review the execute log for paths already processed." 'a failed execute_op append'
    Assert-Test ($auditFailures.Thrown -eq 1 -and -not (Get-TestSignature $aheadFirst $source)) 'The first path was not changed before its audit append failed.'
    $aheadResults = @(Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT path, result, detail, source_rules FROM swap_results WHERE run_id = @id' -SqlParameters @{ id = $aheadRun })
    Assert-Test ($aheadResults.Count -eq 1 -and $aheadResults[0].path -eq $aheadFirst -and $aheadResults[0].result -ceq 'ok' -and
        $aheadResults[0].detail -ceq 'Removed 1 explicit rule(s).' -and $aheadResults[0].source_rules -ceq $aheadPreview[0].Signature) `
        "The database lost the completed removal when its audit append failed: $($aheadResults | ConvertTo-Json -Compress)"
    Assert-Test ((Get-TestSignature $aheadSecond $source) -ceq $aheadPreview[1].Signature) 'The run went on after its audit append failed.'
    Assert-Test ((@(Get-TestAuditEvents | Where-Object runId -eq $aheadRun | ForEach-Object event) -join ',') -ceq 'execute_begin') `
        'Unexpected audit events for the stopped run.'
    $aheadRunRow = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT completed_utc IS NULL AS unfinished FROM swap_runs WHERE run_id = @id' -SqlParameters @{ id = $aheadRun }
    Assert-Test ($aheadRunRow.unfinished -eq 1) 'The stopped run was marked completed.'
    $aheadLog = @($aheadPage.FindName('GrdExecute').ItemsSource)
    Assert-Test ($aheadLog.Count -eq 1 -and $aheadLog[0].Result -ceq 'OK' -and $aheadPage.FindName('BtnVerify').IsEnabled -and
        $aheadApp.Window.IsEnabled -and -not $aheadApp.SwapExecuting) 'The stopped run left the page in the wrong state.'

    Invoke-TestClick $aheadPage 'BtnPreview'
    Assert-NoUiError $aheadApp 'the second write-ahead preview'
    Assert-Test (@($aheadState.Preview.Rows).Count -eq 1 -and $aheadState.Preview.Rows[0].Path -eq $aheadSecond) 'The second write-ahead preview rows are wrong.'
    $aheadApp.QueryHook = { param($Sql, $Parameters) if ($Sql -match 'INSERT INTO swap_results') { throw 'Simulated database failure' } }
    Assert-Test (Test-ExecuteEnabled $aheadPage 'REMOVE') 'The second write-ahead preview did not enable Execute.'
    try {
        Invoke-TestClick $aheadPage 'BtnExecute'
    } finally {
        $aheadApp.QueryHook = $null
    }
    $insertRun = $aheadState.LastRun.Id
    Assert-Test ($aheadApp.Errors.Count -eq 1 -and $aheadApp.Errors[0].StartsWith("ACL Swap stopped - Run $insertRun. ", [StringComparison]::Ordinal) -and
        $aheadApp.Errors[0] -like '*Simulated database failure*') "A failed write-ahead insert was not reported: $($aheadApp.Errors -join ' | ')"
    $aheadApp.Errors.Clear()
    Assert-Test ((Get-TestSignature $aheadSecond $source) -ceq $aheadPreview[1].Signature) 'A path was changed although its execute record could not be written.'
    $insertResults = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM swap_results WHERE run_id = @id' -SqlParameters @{ id = $insertRun } -As SingleValue
    Assert-Test ($insertResults -eq 0 -and -not $aheadPage.FindName('BtnVerify').IsEnabled) 'The run without an execute record recorded or offered a result.'
    Write-Host 'PASS: Execute records each path before changing it, keeps the outcome when the audit append fails, and stops before a path it cannot record'

    $findingsDb = Join-Path $base 'findings.db'
    $findingPath = 'D:\Shares\Finance'
    Initialize-ShareAclDatabaseFile $findingsDb
    Invoke-SqliteQuery -DataSource $findingsDb -Query @'
INSERT INTO scans(scan_id, started_utc, root_paths_json, status) VALUES (1, 'now', '[]', 'completed');
INSERT INTO folders(folder_id, scan_id, path, depth, inheritance_enabled, visited_utc) VALUES (1, 1, @path, 0, 1, 'now');
INSERT INTO principals(sid, name, principal_type, last_resolved_utc, orphan_confirmed)
VALUES (@orphan, NULL, 'Orphaned', 'now', 1), (@user, 'Direct User', 'User', 'now', 0);
INSERT INTO aces(folder_id, trustee_sid, access_control_type, rights_text, rights_mask, inheritance_flags, propagation_flags, is_inherited)
VALUES (1, @orphan, 'Allow', 'Modify', 1245631, 'ContainerInherit, ObjectInherit', 'None', 0),
       (1, @user, 'Allow', 'ReadData', 1, 'None', 'None', 0);
'@ -SqlParameters @{ path = $findingPath; orphan = $orphan; user = $directUser } | Out-Null
    $findingsApp = New-TestApp $findingsDb
    $findingsApp.CurrentScanId = 1
    $findingsPage = Import-TestXaml (Join-Path $repo 'ShareAcl.GUI/Pages/FindingsView.xaml')
    $findingsPage.Resources.MergedDictionaries.Add((Import-TestXaml (Join-Path $repo 'ShareAcl.GUI/WorkbenchTheme.xaml')))
    $findingsPage.Tag = [pscustomobject]@{ State = $null; Operations = @{} }
    & (Join-Path $repo 'ShareAcl.GUI/Pages/FindingsView.ps1') -Page $findingsPage -App $findingsApp
    Assert-NoUiError $findingsApp 'loading Findings'
    $findingList = $findingsPage.FindName('LstFindings')
    $detailGrid = $findingsPage.FindName('GrdDetail')
    $navigation = @{}
    foreach ($case in @(@{ Id = 'orphaned'; Sid = $orphan }, @{ Id = 'direct_user_aces'; Sid = $directUser })) {
        $finding = @($findingList.ItemsSource | Where-Object Id -eq $case.Id)
        Assert-Test ($finding.Count -eq 1 -and $finding[0].Count -eq 1) "The $($case.Id) finding did not count its row."
        $findingList.SelectedItem = $finding[0]
        $detail = @($detailGrid.ItemsSource | Where-Object Sid -eq $case.Sid)
        Assert-Test ($detail.Count -eq 1) "The $($case.Id) finding did not list $($case.Sid)."
        $detailGrid.SelectedItem = $detail[0]
        Assert-Test $findingsPage.FindName('BtnSwapPrincipal').IsEnabled "The $($case.Id) row did not enable the swap button."
        $findingsApp.NavContext = $null
        $findingsApp.Navigated = $null
        Invoke-TestClick $findingsPage 'BtnSwapPrincipal'
        Assert-NoUiError $findingsApp "opening ACL Swap from $($case.Id)"
        $context = $findingsApp.NavContext
        Assert-Test ($findingsApp.Navigated -eq 'SwapView' -and $context.SourceSid -eq $case.Sid -and $context.Scope -eq $findingPath) `
            "The $($case.Id) finding did not prefill ACL Swap."
        $navigation[$case.Id] = $context
    }
    Assert-Test ($navigation['orphaned'].Operation -ceq 'remove') 'An orphaned SID did not open ACL Swap in remove mode.'
    Assert-Test (-not $navigation['direct_user_aces'].ContainsKey('Operation')) 'A non-orphan finding preselected an operation.'

    $navApp = New-TestApp $uiDb
    $navApp.NavContext = $navigation['orphaned']
    $navPage = New-TestSwapPage $navApp
    Assert-Test ($navPage.FindName('RbOpRemove').IsChecked -eq $true -and $navPage.FindName('RbOpReplace').IsChecked -eq $false -and
        -not $navPage.FindName('BtnPickTarget').IsEnabled -and $navPage.FindName('TxtConfirmLabel').Text -ceq 'Type REMOVE to confirm') `
        'NavContext Operation=remove did not preselect remove mode.'
    Assert-Test ($navPage.FindName('TxtSource').Text -ceq "$orphan   [from Findings]   $orphan" -and $navPage.FindName('TxtScope').Text -ceq $findingPath -and
        $null -eq $navApp.NavContext) 'The Findings prefill was not applied or not consumed.'
    $navApp.NavContext = $navigation['direct_user_aces']
    $navPage = New-TestSwapPage $navApp
    Assert-Test ($navPage.FindName('RbOpReplace').IsChecked -eq $true -and $navPage.FindName('BtnPickTarget').IsEnabled -and
        $navPage.FindName('TxtSource').Text -ceq "Direct User   [from Findings]   $directUser") 'A NavContext without an operation did not keep replace mode.'
    Add-TestRules $alpha @((New-TestRule $source 'ReadData'))
    $navApp.NavContext = @{ SourceSid = $source; SourceName = 'Source User'; Scope = $uiScope; Operation = 'remove' }
    $navPage = New-TestSwapPage $navApp
    $navPage.FindName('ChkIncludeFiles').IsChecked = $true
    Invoke-TestClick $navPage 'BtnPreview'
    Assert-NoUiError $navApp 'a preview prefilled from NavContext'
    Assert-Test ($navPage.Tag.State.Preview.Inputs.Operation -ceq 'remove' -and @($navPage.FindName('GrdPreview').ItemsSource).Count -eq 2) `
        'A NavContext-prefilled removal did not preview.'
    Write-Host 'PASS: Orphaned-SID findings open ACL Swap in remove mode; other findings keep replace'
} finally {
    # A failed SQLite statement keeps its database file open until the command is
    # finalized. Cleanup problems are reported as warnings so they never replace
    # the failure that ended the run.
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    [System.Data.SQLite.SQLiteConnection]::ClearAllPools()
    foreach ($path in $deniedDirectories) {
        try { if ([IO.Directory]::Exists($path)) { Remove-TestDeniedDirectory $path } }
        catch { Write-Warning "Could not remove the denied fixture ${path}: $($_.Exception.Message)" }
    }
    foreach ($path in $lockedPaths) {
        try { if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) { Reset-TestDacl $path } }
        catch { Write-Warning "Could not reset the fixture ACL on ${path}: $($_.Exception.Message)" }
    }
    $junctionsRemoved = $true
    foreach ($link in $junctions) {
        try { if ([IO.Directory]::Exists($link)) { [IO.Directory]::Delete($link) } }
        catch { $junctionsRemoved = $false; Write-Warning "Could not remove the junction ${link}: $($_.Exception.Message)" }
    }
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if ($junctionsRemoved -and
        [IO.Path]::GetFullPath($base).StartsWith("${tempRoot}shareacl-swapremoval-", [StringComparison]::OrdinalIgnoreCase)) {
        try { Remove-Item -LiteralPath $base -Recurse -Force }
        catch { Write-Warning "Could not remove the test directory ${base}: $($_.Exception.Message)" }
    }
}
