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
$reparseDetail = 'Reparse point in the path. No change made.'
$noSourceDetail = 'No explicit source rules found. No change made.'
$blockedNote = 'Blocked: no Allow rules would remain'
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
        Status = ''; Progress = 0; AsyncRuns = 0; NextPick = $null; Navigated = $null
        PickTitles = [System.Collections.Generic.List[string]]::new()
        Errors = [System.Collections.Generic.List[string]]::new()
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
    $app | Add-Member ScriptMethod SetStatus { param($Message) $this.Status = $Message }
    $app | Add-Member ScriptMethod ShowError { param($Title, $Message) $this.Errors.Add("$Title - $Message") }
    $app | Add-Member ScriptMethod Navigate { param($Name) $this.Navigated = $Name }
    $app | Add-Member ScriptMethod PickPrincipal {
        param($Title, $DefaultSource)
        $this.PickTitles.Add($Title)
        $this.NextPick
    }
    $app | Add-Member ScriptMethod Query {
        param($Sql, $Parameters)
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

function New-TestSwapPage($App) {
    $page = Import-TestXaml (Join-Path $pageFiles 'SwapView.xaml')
    $page.Resources.MergedDictionaries.Add((Import-TestXaml (Join-Path $repo 'ShareAcl.GUI/WorkbenchTheme.xaml')))
    $page.Tag = [pscustomobject]@{ State = $null }
    & (Join-Path $pageFiles 'SwapView.ps1') -Page $page -App $App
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

$junctions = [System.Collections.Generic.List[string]]::new()
$lockedPaths = [System.Collections.Generic.List[string]]::new()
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

    $lockRoot = Join-Path $base 'Lockout'
    $lockCases = @(
        @{ Name = 'OnlySource'; Leaves = $false; Rules = @(
            (New-TestRule $source 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $other 'Write' 'Deny')) }
        @{ Name = 'InheritOnly'; Leaves = $false; Rules = @(
            (New-TestRule $source 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'),
            (New-TestRule $other 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit' 'InheritOnly')) }
        @{ Name = 'Applicable'; Leaves = $true; Rules = @(
            (New-TestRule $source 'FullControl' 'Allow' 'ContainerInherit, ObjectInherit'), (New-TestRule $other 'ReadData')) }
    )
    foreach ($case in $lockCases) {
        $path = Join-Path $lockRoot $case.Name
        $null = [IO.Directory]::CreateDirectory($path)
        $lockedPaths.Add($path)
        Set-TestProtectedDacl $path $case.Rules
        $acl = Get-Acl -LiteralPath $path
        Assert-Test ($acl.AreAccessRulesProtected -and @(Get-TestAces $path | Where-Object Inherited).Count -eq 0) "The $($case.Name) fixture is not protected."
        $leaves = Test-ShareAclRemovalLeavesAccess (Get-ShareAclDescriptor $acl).DiscretionaryAcl $source
        Assert-Test ($leaves -eq $case.Leaves) "The guard returned $leaves for the $($case.Name) folder."
        $before = Get-TestDescriptorText $path
        $result = Invoke-ShareAclRemoval $path $source (Get-TestSignature $path $source)
        if ($case.Leaves) {
            Assert-Test ($result.Code -eq 'ok' -and $result.Detail -ceq 'Removed 1 explicit rule(s).') "The $($case.Name) folder was not changed: $($result.Detail)"
            $after = @(Get-TestAces $path)
            Assert-Test ($after.Count -eq 1 -and $after[0].Sid -eq $other -and $after[0].Qualifier -eq 'AccessAllowed') 'The remaining Allow rule was not kept alone.'
            Assert-Test ((Get-Acl -LiteralPath $path).AreAccessRulesProtected) 'Removal re-enabled inheritance on a protected folder.'
        } else {
            Assert-Test ($result.Code -eq 'skip' -and $result.Detail -ceq $lockoutDetail) "The $($case.Name) folder was not skipped: $($result.Code) $($result.Detail)"
            Assert-Test ((Get-TestDescriptorText $path) -ceq $before) "The skipped $($case.Name) folder changed."
        }
        Reset-TestDacl $path
    }
    Write-Host 'PASS: Lockout guard skips protected folders left without an applicable Allow ACE'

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
'@ | Out-Null
    Initialize-ShareAclDatabaseFile $legacyDb
    Initialize-ShareAclDatabaseFile $legacyDb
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
    $swapTables = Invoke-SqliteQuery -DataSource $preSwapDb -Query "SELECT COUNT(*) FROM sqlite_master WHERE name = 'swap_runs'" -As SingleValue
    Assert-Test ($swapTables -eq 0) 'The resolver migration created a partial swap_runs table.'
    Initialize-ShareAclDatabaseFile $preSwapDb
    $preSwapColumns = @(Invoke-SqliteQuery -DataSource $preSwapDb -Query "PRAGMA table_info('swap_runs')" | ForEach-Object name)
    Assert-Test ('operation' -in $preSwapColumns) 'Initialization did not create swap_runs with the operation column.'
    Write-Host 'PASS: swap_runs operation column migrates additively, defaults to replace, and rejects unknown values'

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
        'Checked 5 path(s). 2 will have explicit source rules removed, 1 blocked (no Allow rules would remain), 0 reparse path(s) skipped, 0 read or enumeration error(s).') `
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
    Assert-Test (Test-ExecuteEnabled $page 'REMOVE') 'The remove preview did not enable Execute.'
    Invoke-TestClick $page 'BtnExecute'
    Assert-NoUiError $ui 'remove execution'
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
    $expectedResults = @{ $alpha = @('ok', 'Removed 2 explicit rule(s).'); $notes = @('ok', 'Removed 1 explicit rule(s).'); $blockedFile = @('skip', $lockoutDetail) }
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
    Assert-Test ((Get-TestDescriptorText $blockedFile) -ceq $blockedBefore) 'The blocked file changed.'
    Assert-Test ($ui.Status -ceq 'ACL removal complete: 2 removed, 0 failed, 1 skipped or changed since preview.') "Unexpected completion status: $($ui.Status)"
    $principalsAfter = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM principals' -As SingleValue
    Assert-Test ($principalsAfter -eq $principalsBefore) 'A removal recorded a target principal.'
    $runEvents = @(Get-TestAuditEvents | Where-Object runId -eq $run.run_id)
    Assert-Test ((@($runEvents.event) -join ',') -ceq 'execute_begin,execute_op,execute_op,execute_op,execute_end' -and
        @($runEvents | Where-Object operation -cne 'remove').Count -eq 0) 'The removal audit events are wrong.'
    Assert-Test (@($runEvents | Where-Object { $_.event -eq 'execute_op' -and -not [string]::IsNullOrEmpty($_.expectedTargetRules) }).Count -eq 0) `
        'A removal recorded expected target rules.'
    Assert-Test ($page.FindName('BtnVerify').IsEnabled -and $null -eq $state.Preview -and -not $page.FindName('BtnExecute').IsEnabled) 'Execution left the page in the wrong state.'

    Invoke-TestClick $page 'BtnVerify'
    $verify = @($page.FindName('GrdVerify').ItemsSource)
    $expectedVerify = @{ $alpha = @('OK', 'Explicit source rules removed.'); $notes = @('OK', 'Explicit source rules removed.'); $blockedFile = @('NOT_APPLIED', $lockoutDetail) }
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
    Assert-Test ($page.FindName('TxtPreviewStatus').Text -ceq 'Nothing to execute. Every matched path is blocked because no Allow rules would remain.' -and
        $page.FindName('TxtPreviewSummary').Text -ceq 'Checked 2 path(s). 0 will have explicit source rules removed, 1 blocked (no Allow rules would remain), 0 reparse path(s) skipped, 0 read or enumeration error(s).') `
        'The all-blocked preview text is wrong.'
    Assert-Test (-not (Test-ExecuteEnabled $page 'REMOVE')) 'REMOVE enabled an all-blocked preview.'
    $runsBefore = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM swap_runs' -As SingleValue
    Invoke-TestClick $page 'BtnExecute'
    $runsAfter = Invoke-SqliteQuery -DataSource $uiDb -Query 'SELECT COUNT(*) FROM swap_runs' -As SingleValue
    Assert-Test ($runsAfter -eq $runsBefore -and (Get-TestDescriptorText $blockedOnly) -ceq $blockedOnlyBefore) 'An all-blocked preview executed.'
    Assert-Test (@(Get-TestAuditEvents | Where-Object event -eq 'preview').Count -eq $previewEvents) 'An all-blocked preview was audited as executable.'
    Write-Host 'PASS: A preview where every path is blocked is not executable'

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
