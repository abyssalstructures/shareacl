#Requires -Version 7.0
#Requires -Modules PSSQLite

# Folder tree export lifecycle tests: how Export-ShareAclFolderTree replaces,
# refuses and cancels, and how Folder view runs an export through the real GUI
# shell's async runner. The shell part runs in a child process of this script
# (with -ShellDatabase) so its WPF application and script state stay isolated.

[CmdletBinding()]
param(
    # Internal: set by this script to run the GUI shell part in a child process.
    [string] $ShellDatabase,
    [string] $ShellDirectory
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$libraryPath = Join-Path $repo 'ShareAcl.FolderTree.ps1'
. (Join-Path $repo 'ShareAcl.Database.ps1')
. $libraryPath

function Assert-Lifecycle([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Get-TemporaryFiles([string]$Directory) {
    @([IO.Directory]::GetFiles($Directory, '.shareacl-tree-*.tmp'))
}

function New-LifecycleDatabase([string]$Path, [int]$Leaves) {
    # One completed scan: E:\Big, 200 department folders and $Leaves folders
    # below them, each with one explicit ACE.
    Initialize-ShareAclDatabaseFile $Path
    Invoke-SqliteQuery -DataSource $Path -SqlParameters @{ leaves = $Leaves } -Query @'
INSERT INTO scans(scan_id, started_utc, completed_utc, root_paths_json, host, operator, status, folder_count, ace_count, error_count)
VALUES (1, '2026-11-20T08:15:00Z', '2026-11-20T09:15:00Z', '["E:\\Big"]', 'AUDIT01', 'CONTOSO\auditor', 'completed', 201 + @leaves, 201 + @leaves, 0);
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, visited_utc)
VALUES (1, 1, 'E:\Big', NULL, 0, 1, 1, '2026-11-20T08:16:00Z');
WITH RECURSIVE d(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM d WHERE i < 199)
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, visited_utc)
SELECT 2 + i, 1, printf('E:\Big\D%03d', i), 1, 1, 1, 1, '2026-11-20T08:16:00Z' FROM d;
WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < @leaves - 1)
INSERT INTO folders(folder_id, scan_id, path, parent_id, depth, inheritance_enabled, explicit_ace_count, visited_utc)
SELECT 202 + i, 1, printf('E:\Big\D%03d\F%05d', i % 200, i), 2 + (i % 200), 2, 1, 1, '2026-11-20T08:16:00Z' FROM n;
INSERT INTO aces(folder_id, trustee_sid, access_control_type, rights_text, rights_mask, inheritance_flags, propagation_flags, is_inherited)
SELECT folder_id, 'S-1-5-21-1-2-3-1001', 'Allow', 'Modify, Synchronize', 1245631, 'ContainerInherit, ObjectInherit', 'None', 0 FROM folders;
'@ | Out-Null
}

# Pumps the WPF dispatcher (async completions are timer ticks) until the
# condition holds.
function Wait-ShellCondition([scriptblock]$Condition, [string]$Description, [int]$TimeoutSeconds = 60) {
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while (-not (& $Condition)) {
        if ([DateTime]::UtcNow -gt $deadline) { throw "Timed out after $TimeoutSeconds s waiting for $Description." }
        $frame = [Windows.Threading.DispatcherFrame]::new()
        $timer = [Windows.Threading.DispatcherTimer]::new([Windows.Threading.DispatcherPriority]::Background)
        $timer.Interval = [TimeSpan]::FromMilliseconds(20)
        $timer.Add_Tick({ $frame.Continue = $false }.GetNewClosure())
        $timer.Start()
        try { [Windows.Threading.Dispatcher]::PushFrame($frame) } finally { $timer.Stop() }
    }
}

function Invoke-ShellClick($Control) {
    # Raised directly, the handler runs even when the button is disabled,
    # which is how the guards against a second export are exercised.
    $Control.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
}

if ($ShellDatabase) {
    # -------------------------------------------------------------------------
    # Child process: drive the real shell inside its own modal dispatcher, as
    # tests/Invoke-WorkbenchNavigationTest.ps1 does.
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    $exports = Join-Path $ShellDirectory 'exports'
    $null = [IO.Directory]::CreateDirectory($exports)
    $oldContent = 'OLD EXPORT FROM LAST WEEK'
    $signalPrefix = 'shareacl-lifecycle-' + [guid]::NewGuid().ToString('N')
    $committedSignal = [System.Threading.EventWaitHandle]::new($false, [System.Threading.EventResetMode]::ManualReset, "$signalPrefix-committed")
    $releaseSignal = [System.Threading.EventWaitHandle]::new($false, [System.Threading.EventResetMode]::ManualReset, "$signalPrefix-release")
    $tokenSignal = [System.Threading.EventWaitHandle]::new($false, [System.Threading.EventResetMode]::ManualReset, "$signalPrefix-token")
    # The worker loads this instead of the library for one export: the real
    # library, with a commit step that pauses after committing so the test can
    # cancel between the commit and the worker reporting back. It also reports
    # whether the token it was given has been cancelled by then.
    $wrapperPath = Join-Path $ShellDirectory 'lifecycle-library.ps1'
    [IO.File]::WriteAllText($wrapperPath, @'
. '__LIBRARY__'
$publishTreeFile = ${function:Publish-ShareAclTreeFile}
function Publish-ShareAclTreeFile {
    param($Temporary, $Target, $Replace, $CancellationToken, $Status)
    & $publishTreeFile @PSBoundParameters
    $committed = [System.Threading.EventWaitHandle]::OpenExisting('__PREFIX__-committed')
    $release = [System.Threading.EventWaitHandle]::OpenExisting('__PREFIX__-release')
    $token = [System.Threading.EventWaitHandle]::OpenExisting('__PREFIX__-token')
    try {
        [void]$committed.Set()
        [void]$release.WaitOne(60000)
        if ($CancellationToken.IsCancellationRequested) { [void]$token.Set() }
    } finally {
        $committed.Dispose()
        $release.Dispose()
        $token.Dispose()
    }
}
'@.Replace('__LIBRARY__', $libraryPath.Replace("'", "''")).Replace('__PREFIX__', $signalPrefix))

    $state = @{
        Failure = $null; Completed = $false; NextOptions = $null; RealOpen = $null; ClosingOperation = $null; ClosingFile = $null
        Prompts = [System.Collections.Generic.List[object]]::new()
        Opened = [System.Collections.Generic.List[string]]::new()
        Launched = [System.Collections.Generic.List[object]]::new()
        ShownErrors = [System.Collections.Generic.List[string]]::new()
        StatusHistory = [System.Collections.Generic.List[string]]::new()
        Passed = [System.Collections.Generic.List[string]]::new()
    }
    $exercise = {
        $window = [Windows.Application]::Current.MainWindow
        try {
            $window.ShowInTaskbar = $false
            $window.Left = -10000
            $model = $window.DataContext
            # A modal error dialog would block this test; record it instead.
            # LogError, the non-modal log, stays real.
            $model | Add-Member -NotePropertyName ShownErrors -NotePropertyValue $state.ShownErrors
            $model | Add-Member -Force -MemberType ScriptMethod -Name ShowError -Value {
                param($Title, $Message)
                $this.ShownErrors.Add("$Title - $Message")
            }
            $history = $state.StatusHistory
            [System.ComponentModel.DependencyPropertyDescriptor]::FromProperty([Windows.Controls.TextBlock]::TextProperty, [Windows.Controls.TextBlock]).
                AddValueChanged($model.StatusBar, [EventHandler]{ param($sender, $eventArgs) $history.Add([string]$sender.Text) }.GetNewClosure())

            $window.FindName('TxtDbPath').Text = $ShellDatabase
            Invoke-ShellClick ($window.FindName('BtnOpenDb'))
            Assert-Lifecycle ($model.CurrentScanId -eq 1 -and $model.CurrentPageName -eq 'FindingsView') 'The fixture database did not open on scan 1.'

            # Opens Folder view with the export prompt and the opener stubbed.
            $openFolderView = {
                $model.Navigate('FolderView')
                Wait-ShellCondition { $model.CurrentPageName -eq 'FolderView' -and $model.CurrentPage.Operations.Count -eq 0 } 'Folder view to load'
                $page = $model.CurrentPage.State
                $state.RealOpen = $page.OpenTreeExport
                $page.PromptTreeExport = {
                    param($View)
                    $state.Prompts.Add($state.NextOptions)
                    if ($null -eq $state.NextOptions) { return $null }
                    $state.NextOptions.Clone()
                }.GetNewClosure()
                $page.OpenTreeExport = { param($Path) $state.Opened.Add($Path) }.GetNewClosure()
                $page
            }
            $startExport = {
                param($Page, [hashtable]$Options)
                $state.NextOptions = $Options
                $promptsBefore = $state.Prompts.Count
                Invoke-ShellClick $Page.Controls.BtnExportTree
                $started = $Page.Context.Operations['FolderTreeExport']
                Assert-Lifecycle ($state.Prompts.Count -eq $promptsBefore + 1 -and $null -ne $started) "Export tree… did not start an export to $($Options.OutFile)."
                Assert-Lifecycle (-not $Page.Controls.BtnExportTree.IsEnabled) 'Export tree… stayed enabled while an export ran.'
                $started
            }
            $waitForProgress = { Wait-ShellCondition { $model.BusyText.Text -like 'Exporting folder tree: *' } 'the export to report progress' }
            $exportEntries = { @($model.ErrorLog | Where-Object { $_.Source -eq 'FolderTreeExport' }) }
            $statusCount = { param([string]$Text) @($state.StatusHistory | Where-Object { $_ -ceq $Text }).Count }
            $withOptions = {
                param([hashtable]$Defaults, [hashtable]$Changes)
                $options = $Defaults.Clone()
                foreach ($key in $Changes.Keys) { $options[$key] = $Changes[$key] }
                $options
            }
            $fullScan = @{ RootPath = $null; ChangesOnly = $false; MaxDepth = $null; IncludeAces = $true; Format = 'Html'; OpenWhenDone = $true }
            $subtree = @{ RootPath = 'E:\Big\D002'; ChangesOnly = $false; MaxDepth = $null; IncludeAces = $true; Format = 'Html'; OpenWhenDone = $true }

            # --- Refresh scans during an export of an existing file.
            $view = & $openFolderView
            $button = $view.Controls.BtnExportTree
            Assert-Lifecycle $button.IsEnabled 'Export tree… was not available for the selected scan.'
            $existing = Join-Path $exports 'existing.html'
            [IO.File]::WriteAllText($existing, $oldContent)
            $operation = & $startExport $view (& $withOptions $fullScan @{ OutFile = $existing })
            Invoke-ShellClick $button
            Assert-Lifecycle ($state.Prompts.Count -eq 1 -and $model.StatusBar.Text -ceq 'A folder tree export is already running.' -and
                [object]::ReferenceEquals($view.Context.Operations['FolderTreeExport'], $operation)) 'A second Export tree… click was not refused.'
            & $waitForProgress
            Invoke-ShellClick ($window.FindName('BtnRefreshScans'))
            Assert-Lifecycle ($operation.CancelRequested -and [object]::ReferenceEquals($view.Context.Operations['FolderTreeExport'], $operation)) 'Refresh scans did not cancel the running export.'
            Assert-Lifecycle (-not $button.IsEnabled) 'Reloading the folder list re-enabled Export tree… while the export was still running.'
            Wait-ShellCondition { $operation.Completed -and $view.Context.Operations.Count -eq 0 } 'the cancelled export and the folder reload to finish'
            $message = "Folder tree export to $existing was cancelled. The file was not changed."
            $entries = @(& $exportEntries)
            Assert-Lifecycle ($entries.Count -eq 1 -and $entries[0].Summary -ceq $message) "The cancellation was not logged exactly once: $(@($entries | ForEach-Object Summary) -join ' | ')"
            Assert-Lifecycle ((& $statusCount $message) -eq 1) "The status bar did not report the cancellation: $($state.StatusHistory -join ' | ')"
            Assert-Lifecycle ([IO.File]::ReadAllText($existing) -ceq $oldContent -and (Get-TemporaryFiles $exports).Count -eq 0) 'The cancelled export changed the existing file or left a temporary file.'
            Assert-Lifecycle ($button.IsEnabled -and $state.ShownErrors.Count -eq 0 -and $state.Opened.Count -eq 0) "After the cancellation the button stayed disabled, a dialog was shown or the file was opened: $($state.ShownErrors -join ' | ')"
            $state.Passed.Add('Refresh scans mid-export: one log entry and a truthful status, the file unchanged, no temporary file; the button stays disabled and a second click is refused until the export ends')

            # --- Navigate away during an export of a new file.
            $fresh = Join-Path $exports 'fresh.html'
            $operation = & $startExport $view (& $withOptions $fullScan @{ OutFile = $fresh })
            & $waitForProgress
            $model.Navigate('FindingsView')
            Wait-ShellCondition { $operation.Completed } 'the export cancelled by navigation to finish'
            $message = "Folder tree export to $fresh was cancelled. The file was not changed."
            $entries = @(& $exportEntries)
            Assert-Lifecycle ($entries.Count -eq 2 -and $entries[1].Summary -ceq $message -and (& $statusCount $message) -eq 1) "Navigating away did not report the cancellation once: $(@($entries | ForEach-Object Summary) -join ' | ')"
            Assert-Lifecycle (-not [IO.File]::Exists($fresh) -and (Get-TemporaryFiles $exports).Count -eq 0 -and $state.ShownErrors.Count -eq 0) 'Navigating away left a file, a temporary file or a dialog.'
            $state.Passed.Add('Navigating away mid-export reports the cancellation without a dialog and writes nothing')

            # --- The commit lands, then the export is cancelled before the
            # worker reports back: the status must say the file was written.
            $view = & $openFolderView
            $view.TreeLibraryPath = $wrapperPath
            $committedFile = Join-Path $exports 'committed.html'
            [IO.File]::WriteAllText($committedFile, $oldContent)
            $operation = & $startExport $view (& $withOptions $subtree @{ OutFile = $committedFile })
            Wait-ShellCondition { $committedSignal.WaitOne(0) } 'the export to commit its file'
            $model.Navigate('FindingsView')
            [void]$releaseSignal.Set()
            Wait-ShellCondition { $operation.Completed } 'the export cancelled after its commit to finish'
            $message = "Folder tree export to $committedFile finished before it was cancelled."
            $entries = @(& $exportEntries)
            Assert-Lifecycle ($entries.Count -eq 3 -and $entries[2].Summary -ceq $message -and (& $statusCount $message) -eq 1) "A cancel after the commit was misreported: $(@($entries | ForEach-Object Summary) -join ' | ')"
            Assert-Lifecycle ([IO.File]::ReadAllText($committedFile).StartsWith('<!DOCTYPE html>') -and (Get-TemporaryFiles $exports).Count -eq 0 -and $state.Opened.Count -eq 0) 'The committed export was not in place, left a temporary file or was opened.'
            Assert-Lifecycle ($tokenSignal.WaitOne(0)) 'Leaving the page did not cancel the token that the export was given.'
            $state.Passed.Add('A cancel that lands after the file was committed is reported as finished, not as unchanged; the export receives the operation''s token and leaving the page cancels it')

            # --- A completed export to an extension that is never opened.
            $view = & $openFolderView
            $button = $view.Controls.BtnExportTree
            $commandFile = Join-Path $exports 'tree.cmd'
            $null = & $startExport $view (& $withOptions $subtree @{ Format = 'Text'; OutFile = $commandFile })
            Wait-ShellCondition { $button.IsEnabled } 'the export to finish'
            Assert-Lifecycle ($model.StatusBar.Text -ceq "Exported 201 folder(s) to $commandFile. It was not opened: only .html, .htm and .txt files are opened automatically.") "Unexpected status: $($model.StatusBar.Text)"
            Assert-Lifecycle ([IO.File]::Exists($commandFile) -and $state.Opened.Count -eq 0 -and $state.ShownErrors.Count -eq 0 -and @(& $exportEntries).Count -eq 3) 'A .cmd export was opened, or the export failed.'
            $state.Passed.Add('A completed export re-enables the button and is not opened unless it is .html, .htm or .txt')

            # --- Open when done takes bracketed names literally.
            $view.OpenTreeExport = $state.RealOpen
            $view.ShellExecute = {
                param($StartInfo)
                # A real Process object; once disposed, get_Id() throws.
                $process = [System.Diagnostics.Process]::GetCurrentProcess()
                $state.Launched.Add([pscustomobject]@{ FileName = $StartInfo.FileName; UseShellExecute = $StartInfo.UseShellExecute; Process = $process })
                $process
            }.GetNewClosure()
            $neighbour = Join-Path $exports 'tree1.html'
            [IO.File]::WriteAllText($neighbour, $oldContent)
            foreach ($name in 'tree[.html', 'tree[1].html') {
                $bracketed = Join-Path $exports $name
                $launchedBefore = $state.Launched.Count
                $null = & $startExport $view (& $withOptions $subtree @{ OutFile = $bracketed })
                Wait-ShellCondition { $button.IsEnabled } "the export to $name to finish"
                Assert-Lifecycle ($state.ShownErrors.Count -eq 0) "Opening $name failed: $($state.ShownErrors -join ' | ')"
                Assert-Lifecycle ($state.Launched.Count -eq $launchedBefore + 1) "$name was not opened exactly once."
                $launch = $state.Launched[$launchedBefore]
                # The getter method, because PowerShell hides property getter exceptions.
                $disposed = try { $null = $launch.Process.get_Id(); $false } catch { $true }
                Assert-Lifecycle ($launch.FileName -ceq $bracketed -and $launch.UseShellExecute -and $disposed) "$name was not opened literally through ShellExecute, or the process was not disposed: $($launch.FileName) shell=$($launch.UseShellExecute) disposed=$disposed"
                Assert-Lifecycle ([IO.File]::ReadAllText($bracketed).StartsWith('<!DOCTYPE html>') -and $model.StatusBar.Text -ceq "Exported 201 folder(s) to $bracketed.") "The export to $name did not complete."
            }
            Assert-Lifecycle ([IO.File]::ReadAllText($neighbour) -ceq $oldContent) 'Exporting tree[1].html touched tree1.html.'
            $state.Passed.Add('Open when done passes bracketed names to ShellExecute literally and disposes the process')

            # --- A failed export reports once and re-enables the button.
            $view.OpenTreeExport = { param($Path) $state.Opened.Add($Path) }.GetNewClosure()
            $missing = Join-Path $exports 'missing.html'
            $null = & $startExport $view (& $withOptions $subtree @{ RootPath = 'X:\Missing'; OutFile = $missing })
            Wait-ShellCondition { $button.IsEnabled } 'the failed export to finish'
            Assert-Lifecycle ($state.ShownErrors.Count -eq 1 -and $state.ShownErrors[0] -ceq 'Folder tree export failed - Folder not found in scan 1: X:\Missing' -and
                -not [IO.File]::Exists($missing)) "The failure was not reported once: $($state.ShownErrors -join ' | ')"
            $state.ShownErrors.Clear()
            $state.Passed.Add('A failed export is reported and re-enables the button')

            # --- Close the window mid-export: the synchronous stop path. The
            # results are checked after the shell returns.
            $state.ClosingFile = Join-Path $exports 'closing.html'
            [IO.File]::WriteAllText($state.ClosingFile, $oldContent)
            $state.ClosingOperation = & $startExport $view (& $withOptions $fullScan @{ OutFile = $state.ClosingFile })
            & $waitForProgress
            $state.Completed = $true
        } catch {
            $state.Failure = $_
        } finally {
            $window.Close()
        }
    }.GetNewClosure()

    try {
        [void][Windows.Threading.Dispatcher]::CurrentDispatcher.BeginInvoke(
            [Windows.Threading.DispatcherPriority]::ApplicationIdle, [Action]$exercise)
        & (Join-Path $repo 'ShareAcl.GUI/Start-ShareAclGui.ps1')
    } finally {
        $committedSignal.Dispose()
        $releaseSignal.Dispose()
        $tokenSignal.Dispose()
    }
    if ($state.Failure) { throw $state.Failure }
    Assert-Lifecycle $state.Completed 'The shell closed before the lifecycle test finished.'
    $message = "Folder tree export to $($state.ClosingFile) was cancelled. The file was not changed."
    Assert-Lifecycle ($state.ClosingOperation.Completed -and @($state.StatusHistory | Where-Object { $_ -ceq $message }).Count -eq 1) "Closing the window did not run the cancellation notice exactly once: $($state.StatusHistory -join ' | ')"
    Assert-Lifecycle ([IO.File]::ReadAllText($state.ClosingFile) -ceq $oldContent -and (Get-TemporaryFiles $exports).Count -eq 0 -and $state.ShownErrors.Count -eq 0) 'Closing the window changed the file, left a temporary file or showed a dialog.'
    $state.Passed.Add('Closing the window mid-export stops it synchronously, runs the cancellation notice once without a dialog during shutdown, and leaves the file unchanged')
    foreach ($line in $state.Passed) { Write-Host "PASS: $line" }
    Write-Host 'SHAREACL-LIFECYCLE-SHELL-COMPLETE'
    return
}

$base = [IO.Directory]::CreateTempSubdirectory('shareacl-lifecycle-').FullName
try {
    $database = Join-Path $base 'lifecycle.db'
    New-LifecycleDatabase $database 400
    $original = 'ORIGINAL CONTENT'

    # -------------------------------------------------------------------------
    # Replacing an existing export keeps its protected DACL, attributes and
    # streams. A rename over it would give it the folder's inherited ACL.
    $aclDirectory = Join-Path $base 'acl'
    $null = [IO.Directory]::CreateDirectory($aclDirectory)
    $locked = Join-Path $aclDirectory 'tree.html'
    [IO.File]::WriteAllText($locked, $original)
    [IO.File]::WriteAllText("${locked}:shareacl.note", 'stream')
    $ownerOnly = [System.Security.AccessControl.FileSecurity]::new()
    $ownerOnly.SetAccessRuleProtection($true, $false)
    $ownerOnly.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User, [System.Security.AccessControl.FileSystemRights]::FullControl, 'Allow'))
    [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($locked), $ownerOnly)
    [IO.File]::SetAttributes($locked, [IO.File]::GetAttributes($locked) -bor [IO.FileAttributes]::Hidden)
    $readDacl = { [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($locked), [System.Security.AccessControl.AccessControlSections]::Access) }
    $before = (& $readDacl).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    Assert-Lifecycle ((& $readDacl).AreAccessRulesProtected) 'The fixture DACL is not protected.'
    $summary = Export-ShareAclFolderTree -Database $database -OutFile $locked -Format Html
    $after = & $readDacl
    Assert-Lifecycle ($summary.NodeCount -eq 601 -and [IO.File]::ReadAllText($locked).StartsWith('<!DOCTYPE html>')) 'The export did not replace the locked file.'
    Assert-Lifecycle ($after.AreAccessRulesProtected -and $after.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access) -ceq $before) (
        "Replacing the export changed its DACL.`n  before: $before`n  after:  $($after.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access))")
    Assert-Lifecycle (([IO.File]::GetAttributes($locked) -band [IO.FileAttributes]::Hidden) -ne 0) 'Replacing the export dropped the Hidden attribute.'
    Assert-Lifecycle ([IO.File]::ReadAllText("${locked}:shareacl.note") -ceq 'stream') 'Replacing the export dropped an alternate data stream.'
    Assert-Lifecycle ((Get-TemporaryFiles $aclDirectory).Count -eq 0) 'Replacing the export left a temporary file.'

    # A file that existed at the start and was deleted mid-export is created.
    $vanishing = Join-Path $aclDirectory 'vanishing.html'
    [IO.File]::WriteAllText($vanishing, $original)
    & {
        function ConvertTo-ShareAclFolderTreeHtml { param($Tree) [IO.File]::Delete($vanishing); '<!DOCTYPE html><html></html>' }
        $null = Export-ShareAclFolderTree -Database $database -OutFile $vanishing -Format Html
    }
    Assert-Lifecycle ([IO.File]::ReadAllText($vanishing) -ceq '<!DOCTYPE html><html></html>' -and (Get-TemporaryFiles $aclDirectory).Count -eq 0) 'An export whose target was deleted mid-export was not written.'
    Write-Host 'PASS: Replacing an export keeps its protected DACL, Hidden attribute and streams; a target deleted mid-export is recreated'

    # -------------------------------------------------------------------------
    # A file that appears while the export runs is never overwritten, with or
    # without -NoClobber, because nobody chose to replace it.
    $raceDirectory = Join-Path $base 'race'
    $null = [IO.Directory]::CreateDirectory($raceDirectory)
    $raceTarget = Join-Path $raceDirectory 'race [1].html'
    foreach ($noClobber in $true, $false) {
        if ([IO.File]::Exists($raceTarget)) { [IO.File]::Delete($raceTarget) }
        $outcome = @{ Error = $null }
        & {
            function ConvertTo-ShareAclFolderTreeHtml { param($Tree) [IO.File]::WriteAllText($raceTarget, 'MID-EXPORT'); '<!DOCTYPE html><html></html>' }
            try {
                $null = Export-ShareAclFolderTree -Database $database -OutFile $raceTarget -Format Html -NoClobber:$noClobber
            } catch {
                $outcome.Error = $_.Exception.Message
            }
        }
        Assert-Lifecycle ($outcome.Error -ceq "The output file was created while the export was running: $raceTarget") "NoClobber=${noClobber}: a file created mid-export was not refused: $($outcome.Error)"
        Assert-Lifecycle ([IO.File]::ReadAllText($raceTarget) -ceq 'MID-EXPORT' -and (Get-TemporaryFiles $raceDirectory).Count -eq 0) "NoClobber=${noClobber}: the file created mid-export was changed or a temporary file was left."
    }
    Write-Host 'PASS: A file created while the export runs is kept, with and without -NoClobber, and no temporary file is left'

    # -------------------------------------------------------------------------
    # An export never replaces the database it reads, its SQLite side files, or
    # any other SQLite database, however the path is spelled.
    $guardDirectory = Join-Path $base 'guard'
    $null = [IO.Directory]::CreateDirectory((Join-Path $guardDirectory 'sub'))
    $guardDatabase = Join-Path $guardDirectory 'audit.db'
    New-LifecycleDatabase $guardDatabase 1
    $copy = Join-Path $guardDirectory 'copy.sqlite'
    [IO.File]::Copy($guardDatabase, $copy)
    $link = Join-Path $guardDirectory 'linked.html'
    $null = New-Item -ItemType HardLink -Path $link -Target $guardDatabase
    $fileHash = { param([string]$Path) (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
    $databaseHash = & $fileHash $guardDatabase
    $copyHash = & $fileHash $copy
    $sameFile = 'The output file cannot be the database or one of its SQLite files:*'
    $sqliteFile = 'The output file is a SQLite database and will not be replaced:*'
    $guardCases = @(
        @{ Target = $guardDatabase; Expected = $sameFile }
        @{ Target = $guardDatabase.ToUpperInvariant(); Expected = $sameFile }
        @{ Target = (Join-Path $guardDirectory 'sub\..\audit.db'); Expected = $sameFile }
        @{ Target = "$guardDatabase-wal"; Expected = $sameFile }
        @{ Target = "$guardDatabase-shm"; Expected = $sameFile }
        @{ Target = "$guardDatabase-journal"; Expected = $sameFile }
        @{ Target = $link; Expected = $sqliteFile }
        @{ Target = $copy; Expected = $sqliteFile }
    )
    foreach ($case in $guardCases) {
        foreach ($format in 'Html', 'Text') {
            $refusal = $null
            try { $null = Export-ShareAclFolderTree -Database $guardDatabase -OutFile $case.Target -Format $format }
            catch { $refusal = $_.Exception.Message }
            Assert-Lifecycle ($refusal -like $case.Expected) "A $format export to $($case.Target) was not refused: $refusal"
        }
    }
    $cli = [System.Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
    $cli.UseShellExecute = $false
    $cli.RedirectStandardError = $true
    foreach ($argument in '-NoProfile', '-NonInteractive', '-File', (Join-Path $repo 'Invoke-ShareAclTreeExport.ps1'),
        '-Database', $guardDatabase, '-OutFile', $guardDatabase, '-Format', 'Html', '-Force') { $cli.ArgumentList.Add($argument) }
    $process = [System.Diagnostics.Process]::Start($cli)
    try {
        $cliError = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(120000)) { $process.Kill($true); throw 'The CLI guard check did not finish within 2 minutes.' }
        $process.WaitForExit()
        Assert-Lifecycle ($process.ExitCode -eq 1 -and $cliError.GetAwaiter().GetResult() -like "*$($sameFile.TrimEnd('*'))*") `
            "The CLI with -Force did not refuse to write over its database (exit $($process.ExitCode))."
    } finally { $process.Dispose() }
    Assert-Lifecycle ((& $fileHash $guardDatabase) -ceq $databaseHash -and (& $fileHash $copy) -ceq $copyHash) 'A refused export changed a database.'
    Assert-Lifecycle ((Get-TemporaryFiles $guardDirectory).Count -eq 0) 'A refused export left a temporary file.'
    Assert-Lifecycle (-not [IO.File]::Exists("$guardDatabase-journal")) 'A refused export created a file next to the database.'
    Write-Host 'PASS: An export never replaces its own database, its SQLite side files, or another SQLite database, from the library or the CLI'

    # -------------------------------------------------------------------------
    # Cancellation through the token: checked between phases and immediately
    # before the commit; Status reports whether the file changed.
    $cancelDirectory = Join-Path $base 'cancel'
    $null = [IO.Directory]::CreateDirectory($cancelDirectory)
    $cancelTarget = Join-Path $cancelDirectory 'tree.html'
    [IO.File]::WriteAllText($cancelTarget, $original)
    $assertUntouched = {
        param([string]$Case)
        Assert-Lifecycle ([IO.File]::ReadAllText($cancelTarget) -ceq $original -and (Get-TemporaryFiles $cancelDirectory).Count -eq 0) "${Case}: the file changed or a temporary file was left."
    }

    $source = [System.Threading.CancellationTokenSource]::new()
    try {
        $source.Cancel()
        $queue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
        $outcome = @{ Error = $null }
        try {
            $null = Export-ShareAclFolderTree -Database $database -OutFile $cancelTarget -Format Html -ProgressQueue $queue -CancellationToken $source.Token
        } catch {
            $outcome.Error = $_.Exception
        }
        Assert-Lifecycle ($outcome.Error -is [System.OperationCanceledException] -and $queue.Count -eq 0) "An export cancelled before it started did work or did not throw OperationCanceledException: $($outcome.Error)"
        & $assertUntouched 'Cancelled before starting'
    } finally {
        $source.Dispose()
    }

    $source = [System.Threading.CancellationTokenSource]::new()
    try {
        $queue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
        $outcome = @{ Error = $null }
        & {
            function ConvertTo-ShareAclFolderTreeHtml { param($Tree) $source.Cancel(); '<!DOCTYPE html><html></html>' }
            try {
                $null = Export-ShareAclFolderTree -Database $database -OutFile $cancelTarget -Format Html -ProgressQueue $queue -CancellationToken $source.Token
            } catch {
                $outcome.Error = $_.Exception
            }
        }
        $phases = @($queue.ToArray() | ForEach-Object { $_.Phase })
        Assert-Lifecycle ($outcome.Error -is [System.OperationCanceledException] -and $phases -contains 'Rendering HTML' -and $phases -notcontains 'Writing file') "A cancel during rendering still wrote the file: $($phases -join ', ')"
        & $assertUntouched 'Cancelled while rendering'
    } finally {
        $source.Dispose()
    }

    # Between the write and the commit, through the commit seam: the real
    # commit step must refuse a cancelled token and the temporary file must go.
    $realPublish = ${function:Publish-ShareAclTreeFile}
    $source = [System.Threading.CancellationTokenSource]::new()
    try {
        $outcome = @{ Error = $null; TemporaryWritten = $false; Status = @{ Committed = $false } }
        & {
            function Publish-ShareAclTreeFile {
                param($Temporary, $Target, $Replace, $CancellationToken, $Status)
                $outcome.TemporaryWritten = [IO.File]::Exists($Temporary) -and ([IO.FileInfo]::new($Temporary)).Length -gt 0
                $source.Cancel()
                & $realPublish @PSBoundParameters
            }
            try {
                $null = Export-ShareAclFolderTree -Database $database -OutFile $cancelTarget -Format Html -CancellationToken $source.Token -Status $outcome.Status
            } catch {
                $outcome.Error = $_.Exception
            }
        }
        Assert-Lifecycle ($outcome.TemporaryWritten) 'The commit step ran before the temporary file was written.'
        Assert-Lifecycle ($outcome.Error -is [System.OperationCanceledException]) "A cancel between write and commit did not throw OperationCanceledException: $($outcome.Error)"
        Assert-Lifecycle (-not $outcome.Status.Committed) 'A cancelled export reported its file as committed.'
        & $assertUntouched 'Cancelled between write and commit'
    } finally {
        $source.Dispose()
    }

    $committedStatus = @{ Committed = $false }
    $null = Export-ShareAclFolderTree -Database $database -OutFile $cancelTarget -Format Html -Status $committedStatus
    Assert-Lifecycle ($committedStatus.Committed -and [IO.File]::ReadAllText($cancelTarget).StartsWith('<!DOCTYPE html>')) 'A successful export did not report its commit.'
    [IO.File]::WriteAllText($cancelTarget, $original)

    # A stopped pipeline (the GUI shell stops its worker) skips catch blocks:
    # the temporary file must still be removed. The stop is requested while
    # the commit step is about to run and is honoured at its next command.
    $ready = [System.Threading.ManualResetEventSlim]::new($false)
    $release = [System.Threading.ManualResetEventSlim]::new($false)
    $initialState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    $initialState.ImportPSModule('PSSQLite')
    $runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($initialState)
    $shell = [System.Management.Automation.PowerShell]::Create()
    try {
        $runspace.Open()
        $shell.Runspace = $runspace
        [void]$shell.AddScript(@'
param($Library, $Database, $OutFile, $Ready, $Release)
. $Library
function Publish-ShareAclTreeFile {
    [void]$Ready.Set()
    if (-not $Release.Wait(60000)) { throw 'The test never released the export.' }
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while ([DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 10 }
    throw 'The pipeline stop was never honoured.'
}
Export-ShareAclFolderTree -Database $Database -OutFile $OutFile -Format Html
'@).AddArgument($libraryPath).AddArgument($database).AddArgument($cancelTarget).AddArgument($ready).AddArgument($release)
        $handle = $shell.BeginInvoke()
        Assert-Lifecycle ($ready.Wait(60000)) 'The export never reached its commit step.'
        Assert-Lifecycle ((Get-TemporaryFiles $cancelDirectory).Count -eq 1) 'No temporary file existed before the commit.'
        [void]$shell.BeginStop($null, $null)
        $release.Set()
        Assert-Lifecycle ($handle.AsyncWaitHandle.WaitOne(60000)) 'The stopped export did not finish.'
        try { $null = $shell.EndInvoke($handle) } catch { }
        Assert-Lifecycle ($shell.InvocationStateInfo.State -eq 'Stopped') "The export pipeline ended as $($shell.InvocationStateInfo.State), not Stopped: $($shell.InvocationStateInfo.Reason)"
        & $assertUntouched 'Pipeline stopped between write and commit'
    } finally {
        $shell.Dispose()
        $runspace.Dispose()
        $ready.Dispose()
        $release.Dispose()
    }
    Write-Host 'PASS: Cancellation before work, while rendering and between write and commit throws OperationCanceledException, and a stopped pipeline still removes its temporary file'

    # -------------------------------------------------------------------------
    # The GUI shell, in a child process with a time limit. The fixture is
    # large enough that a whole-scan export runs for several seconds.
    $shellDatabase = Join-Path $base 'shell.db'
    New-LifecycleDatabase $shellDatabase 40000
    $start = [System.Diagnostics.ProcessStartInfo]::new([Environment]::ProcessPath)
    foreach ($argument in @('-NoProfile', '-File', $PSCommandPath, '-ShellDatabase', $shellDatabase, '-ShellDirectory', $base)) {
        $start.ArgumentList.Add($argument)
    }
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $process = [System.Diagnostics.Process]::Start($start)
    try {
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(300000)) {
            $process.Kill($true)
            [void]$process.WaitForExit(10000)
            throw 'The GUI shell lifecycle test did not finish within 300 seconds.'
        }
        $process.WaitForExit()
        $exitCode = $process.ExitCode
        $output = $outputTask.GetAwaiter().GetResult()
        $errorText = $errorTask.GetAwaiter().GetResult()
    } finally {
        $process.Dispose()
    }
    foreach ($line in $output -split '\r?\n') {
        if ($line.StartsWith('PASS: ', [StringComparison]::Ordinal)) { Write-Host $line }
    }
    Assert-Lifecycle ($exitCode -eq 0 -and $output.Contains('SHAREACL-LIFECYCLE-SHELL-COMPLETE')) "The GUI shell lifecycle test failed:`n$errorText`n$output"
} finally {
    try { [System.Data.SQLite.SQLiteConnection]::ClearAllPools() } catch { }
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if ([IO.Path]::GetFullPath($base).StartsWith("${tempRoot}shareacl-lifecycle-", [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $base -Recurse -Force
    }
}
