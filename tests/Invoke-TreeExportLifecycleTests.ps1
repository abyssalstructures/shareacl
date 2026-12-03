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
    # The export's temporary files and the backups its commit step keeps.
    @([IO.Directory]::GetFiles($Directory, '.shareacl-tree-*'))
}

function New-EvidenceDatabase([string]$Path, [string]$Value) {
    # A small database in rollback-journal mode holding one row.
    Invoke-SqliteQuery -DataSource $Path -SqlParameters @{ value = $Value } -Query @'
CREATE TABLE evidence(v TEXT NOT NULL);
INSERT INTO evidence(v) VALUES (@value);
'@ | Out-Null
}

function Get-EvidenceCount([string]$Path, [string]$Value) {
    [int](Invoke-SqliteQuery -DataSource $Path -SqlParameters @{ value = $Value } -Query 'SELECT COUNT(*) AS n FROM evidence WHERE v = @value').n
}

function Copy-SharedFile([string]$Source, [string]$Destination) {
    # Copies a file that SQLite holds open, sharing it as SQLite does.
    $from = [IO.FileStream]::new($Source, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
        $to = [IO.FileStream]::new($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $from.CopyTo($to) } finally { $to.Dispose() }
    } finally {
        $from.Dispose()
    }
}

function Invoke-LifecycleCli([string[]]$Arguments, [string]$Script = (Join-Path $repo 'Invoke-ShareAclTreeExport.ps1')) {
    # The CLI (or a copy of it) in a child process: its exit code, standard output and standard error.
    $cli = [System.Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
    $cli.UseShellExecute = $false
    $cli.RedirectStandardOutput = $true
    $cli.RedirectStandardError = $true
    foreach ($argument in @('-NoProfile', '-NonInteractive', '-File', $Script) + $Arguments) {
        $cli.ArgumentList.Add($argument)
    }
    $process = [System.Diagnostics.Process]::Start($cli)
    try {
        $cliOutput = $process.StandardOutput.ReadToEndAsync()
        $cliError = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(120000)) { $process.Kill($true); throw 'The CLI did not finish within 2 minutes.' }
        $process.WaitForExit()
        [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $cliOutput.GetAwaiter().GetResult(); Error = $cliError.GetAwaiter().GetResult() }
    } finally {
        $process.Dispose()
    }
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
    # Another worker library: the real one, with the replaced file's backup
    # held open, without delete sharing, until the commit step has returned,
    # so the export succeeds but cannot delete the backup.
    $heldBackupLibraryPath = Join-Path $ShellDirectory 'held-backup-library.ps1'
    [IO.File]::WriteAllText($heldBackupLibraryPath, @'
. '__LIBRARY__'
$realSqliteCheck = ${function:Test-ShareAclTreeSqliteData}
$realPublish = ${function:Publish-ShareAclTreeFile}
$heldBackups = [System.Collections.Generic.List[object]]::new()
function Test-ShareAclTreeSqliteData {
    param([string]$Path)
    $checked = & $realSqliteCheck -Path $Path
    if ([IO.Path]::GetFileName($Path) -like '.shareacl-tree-*.bak') {
        $heldBackups.Add([IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    }
    $checked
}
function Publish-ShareAclTreeFile {
    param($Temporary, $Target, $Replace, $CancellationToken, $Status)
    try {
        & $realPublish @PSBoundParameters
    } finally {
        foreach ($heldBackup in $heldBackups) { $heldBackup.Dispose() }
        $heldBackups.Clear()
    }
}
'@.Replace('__LIBRARY__', $libraryPath.Replace("'", "''")))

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

            # --- The export succeeds but cannot delete the file it replaced:
            # the warning goes to the status bar and Recent errors, not a dialog.
            $realLibraryPath = $view.TreeLibraryPath
            $view.TreeLibraryPath = $heldBackupLibraryPath
            $warned = Join-Path $exports 'warned.html'
            [IO.File]::WriteAllText($warned, $oldContent)
            $entriesBefore = @(& $exportEntries).Count
            $null = & $startExport $view (& $withOptions $subtree @{ OutFile = $warned })
            Wait-ShellCondition { $button.IsEnabled } 'the export that leaves its backup to finish'
            $view.TreeLibraryPath = $realLibraryPath
            $leftover = @(Get-TemporaryFiles $exports)
            Assert-Lifecycle ($leftover.Count -eq 1 -and [IO.File]::ReadAllText($leftover[0]) -ceq $oldContent -and [IO.File]::ReadAllText($warned).StartsWith('<!DOCTYPE html>')) (
                "The export did not replace the file and leave exactly its backup: $($leftover -join ', ') | $($state.ShownErrors -join ' | ')")
            $entries = @(& $exportEntries)
            $warning = if ($entries.Count -gt 0) { [string]$entries[-1].Summary } else { '' }
            Assert-Lifecycle ($entries.Count -eq $entriesBefore + 1 -and $warning.StartsWith("The previous version of the output file could not be deleted and is kept as $($leftover[0]): ", [StringComparison]::Ordinal)) (
                "Recent errors did not get one entry naming the backup: $(@($entries | ForEach-Object Summary) -join ' | ')")
            Assert-Lifecycle ($model.StatusBar.Text -ceq "Exported 201 folder(s) to $warned. $warning") "The status bar did not show the warning: $($model.StatusBar.Text)"
            Assert-Lifecycle ($state.ShownErrors.Count -eq 0 -and $state.Opened.Count -eq 1 -and $state.Opened[0] -ceq $warned) (
                "The warning was shown in a dialog, or the finished export was not opened: $($state.ShownErrors -join ' | ')")
            [IO.File]::Delete($leftover[0])
            $state.Opened.Clear()
            $state.Passed.Add('An export that cannot delete the file it replaced succeeds and names the backup in the status bar and Recent errors, without a dialog')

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
    # Re-exporting a private report in a folder that everyone can read: the
    # temporary file carries the report's own DACL from the moment it exists,
    # so the new report is never readable through the folder's inheritable
    # permissions, before or after it is published.
    $privateDirectory = Join-Path $base 'private'
    $null = [IO.Directory]::CreateDirectory($privateDirectory)
    $everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $folderSecurity = [IO.FileSystemAclExtensions]::GetAccessControl([IO.DirectoryInfo]::new($privateDirectory))
    $folderSecurity.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $everyone, [System.Security.AccessControl.FileSystemRights]::ReadData, 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($privateDirectory), $folderSecurity)
    $accessSection = [System.Security.AccessControl.AccessControlSections]::Access
    $fileAcl = { param([string]$Path) [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($Path), $accessSection) }
    # The ACEs alone: a DACL set through the API is also flagged auto-inherited, one given at creation is not.
    $aceText = { param($Acl) $sddl = $Acl.GetSecurityDescriptorSddlForm($accessSection); $sddl.Substring($sddl.IndexOf('(')) }
    $grantsEveryone = {
        param($Acl)
        @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $everyone }).Count -gt 0
    }
    # Without this, the case below would prove nothing.
    $newReport = Join-Path $privateDirectory 'new.html'
    $null = Export-ShareAclFolderTree -Database $database -OutFile $newReport -Format Html
    Assert-Lifecycle (& $grantsEveryone (& $fileAcl $newReport)) 'A new export in the folder did not inherit its Everyone ACE.'
    $publishFile = ${function:Publish-ShareAclTreeFile}
    foreach ($case in @(@{ Format = 'Html'; Name = 'private.html' }, @{ Format = 'Text'; Name = 'private.txt' })) {
        $private = Join-Path $privateDirectory $case.Name
        [IO.File]::WriteAllText($private, $original)
        # A new object: a FileSecurity that has been persisted once writes nothing again.
        $privateSecurity = [System.Security.AccessControl.FileSecurity]::new()
        $privateSecurity.SetAccessRuleProtection($true, $false)
        $privateSecurity.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            [System.Security.Principal.WindowsIdentity]::GetCurrent().User, [System.Security.AccessControl.FileSystemRights]::FullControl, 'Allow'))
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($private), $privateSecurity)
        $privateAcl = & $fileAcl $private
        Assert-Lifecycle ($privateAcl.AreAccessRulesProtected -and -not (& $grantsEveryone $privateAcl)) "$($case.Format): the fixture report is not owner-only."
        $privateSddl = $privateAcl.GetSecurityDescriptorSddlForm($accessSection)
        $staged = @{ Aces = $null; Protected = $false; GrantsEveryone = $true; Bytes = $null }
        & {
            # Looks at the temporary file once it holds the report, just before it is published.
            function Publish-ShareAclTreeFile {
                param($Temporary, $Target, $Replace, $CancellationToken, $Status)
                $acl = & $fileAcl $Temporary
                $staged.Aces = & $aceText $acl
                $staged.Protected = $acl.AreAccessRulesProtected
                $staged.GrantsEveryone = & $grantsEveryone $acl
                $staged.Bytes = [IO.File]::ReadAllBytes($Temporary)
                & $publishFile @PSBoundParameters
            }
            $null = Export-ShareAclFolderTree -Database $database -OutFile $private -Format $case.Format
        }
        $prefix = if ($case.Format -eq 'Html') { [Text.Encoding]::UTF8.GetBytes('<!DOCTYPE html>') } else { [byte[]](0xEF, 0xBB, 0xBF) + [Text.Encoding]::UTF8.GetBytes('ShareACL folder tree') }
        Assert-Lifecycle ($null -ne $staged.Bytes -and $staged.Bytes.Length -gt $prefix.Length -and
            [System.Linq.Enumerable]::SequenceEqual([byte[]]$staged.Bytes[0..($prefix.Length - 1)], [byte[]]$prefix)) "$($case.Format): the temporary file did not hold the report with the expected encoding when it was published."
        Assert-Lifecycle (-not $staged.GrantsEveryone -and $staged.Protected -and $staged.Aces -ceq (& $aceText $privateAcl)) (
            "$($case.Format): the temporary file holding the report did not carry the report's DACL.`n  report:    $privateSddl`n  temporary: $($staged.Aces) (protected: $($staged.Protected))")
        $after = & $fileAcl $private
        Assert-Lifecycle ($after.AreAccessRulesProtected -and $after.GetSecurityDescriptorSddlForm($accessSection) -ceq $privateSddl -and -not (& $grantsEveryone $after)) (
            "$($case.Format): the published report did not keep its owner-only DACL: $($after.GetSecurityDescriptorSddlForm($accessSection))")
        Assert-Lifecycle ([System.Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($private), [byte[]]$staged.Bytes)) "$($case.Format): the published report differs from the temporary file."
        Assert-Lifecycle ((Get-TemporaryFiles $privateDirectory).Count -eq 0) "$($case.Format): the export left a temporary file."
    }

    # An output file whose DACL cannot be read is not replaced, and nothing is
    # written: the temporary file could not be given that DACL. OWNER RIGHTS
    # takes away the owner's implicit right to read the DACL.
    $unreadable = Join-Path $privateDirectory 'unreadable.html'
    [IO.File]::WriteAllText($unreadable, $original)
    try {
        $noReadControl = [System.Security.AccessControl.FileSecurity]::new()
        $noReadControl.SetAccessRuleProtection($true, $false)
        $noReadControl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            [System.Security.Principal.SecurityIdentifier]::new('S-1-3-4'),
            [System.Security.AccessControl.FileSystemRights]'ReadData, WriteData, ReadAttributes, WriteAttributes, Delete, Synchronize', 'Allow'))
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($unreadable), $noReadControl)
        $sqliteCheck = ${function:Test-ShareAclTreeSqliteData}
        $outcome = @{ Error = $null; Rendered = $false; Published = $false }
        & {
            # Opening the file to check its content also asks to read its DACL,
            # so the check is let through to reach the export's own DACL read.
            function Test-ShareAclTreeSqliteData { param([string]$Path) if ($Path -ceq $unreadable) { return $false }; & $sqliteCheck -Path $Path }
            function ConvertTo-ShareAclFolderTreeHtml { param($Tree) $outcome.Rendered = $true; '<!DOCTYPE html><html></html>' }
            function Publish-ShareAclTreeFile {
                param($Temporary, $Target, $Replace, $CancellationToken, $Status)
                $outcome.Published = $true
                & $publishFile @PSBoundParameters
            }
            try {
                $null = Export-ShareAclFolderTree -Database $database -OutFile $unreadable -Format Html
            } catch {
                $outcome.Error = $_.Exception.Message
            }
        }
        Assert-Lifecycle (([string]$outcome.Error).StartsWith("The permissions of the output file could not be read, so it was not replaced: $unreadable. ", [StringComparison]::Ordinal)) "An output file with an unreadable DACL was not refused: $($outcome.Error)"
        Assert-Lifecycle (-not $outcome.Rendered -and -not $outcome.Published -and (Get-TemporaryFiles $privateDirectory).Count -eq 0) 'The export did work or wrote a temporary file before failing on the unreadable DACL.'
        Assert-Lifecycle ([IO.FileInfo]::new($unreadable).Length -eq $original.Length) 'The output file with an unreadable DACL was changed.'
    } finally {
        # Its DACL can no longer be changed, but it can be deleted.
        [IO.File]::Delete($unreadable)
    }
    Write-Host 'PASS: Re-exporting a private report in a folder everyone can read writes it only to a temporary file with the report''s own DACL, keeps the owner-only DACL and both encodings; an unreadable DACL fails before anything is written'

    # -------------------------------------------------------------------------
    # Re-exporting an EFS-encrypted report in an unencrypted folder that
    # everyone can read: the temporary file, which carries the report's DACL
    # and so Everyone's read access, is encrypted while it is still empty, so
    # no part of the new report is ever written in plaintext. When it cannot
    # be encrypted, the export is refused before anything is written.
    $encryptedDirectory = Join-Path $base 'encrypted'
    $null = [IO.Directory]::CreateDirectory($encryptedDirectory)
    $folderSecurity = [IO.FileSystemAclExtensions]::GetAccessControl([IO.DirectoryInfo]::new($encryptedDirectory))
    $folderSecurity.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $everyone, [System.Security.AccessControl.FileSystemRights]::ReadData, 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($encryptedDirectory), $folderSecurity)
    $isEncrypted = { param([string]$Path) [IO.File]::GetAttributes($Path).HasFlag([IO.FileAttributes]::Encrypted) }
    $realProtect = ${function:Protect-ShareAclTreeStagingFile}
    $efsProbe = Join-Path $encryptedDirectory 'probe.txt'
    [IO.File]::WriteAllText($efsProbe, 'probe')
    $efsUnavailable = $null
    try {
        [IO.File]::Encrypt($efsProbe)
        if (-not (& $isEncrypted $efsProbe)) { $efsUnavailable = 'a file it encrypted was not marked as encrypted' }
    } catch {
        $efsUnavailable = $_.Exception.GetBaseException().Message
    }
    [IO.File]::Delete($efsProbe)

    # An unencrypted report is staged as before, without encrypting it.
    $plain = Join-Path $encryptedDirectory 'plain.html'
    [IO.File]::WriteAllText($plain, $original)
    $outcome = @{ Protected = 0 }
    & {
        function Protect-ShareAclTreeStagingFile { param([string]$Path) $outcome.Protected++; & $realProtect -Path $Path }
        $null = Export-ShareAclFolderTree -Database $database -OutFile $plain -Format Html
    }
    Assert-Lifecycle ($outcome.Protected -eq 0 -and [IO.File]::ReadAllText($plain).StartsWith('<!DOCTYPE html>') -and (Get-TemporaryFiles $encryptedDirectory).Count -eq 0) (
        "An unencrypted report was encrypted ($($outcome.Protected) calls), not replaced, or left a temporary file.")

    if ($null -eq $efsUnavailable) {
        foreach ($case in @(@{ Format = 'Html'; Name = 'encrypted.html' }, @{ Format = 'Text'; Name = 'encrypted.txt' })) {
            $report = Join-Path $encryptedDirectory $case.Name
            [IO.File]::WriteAllText($report, $original)
            [IO.File]::Encrypt($report)
            Assert-Lifecycle ((& $isEncrypted $report) -and (& $grantsEveryone (& $fileAcl $report))) "$($case.Format): the fixture report is not encrypted and readable by Everyone."
            $staged = @{ Protected = 0; LengthWhenEncrypted = -1; Encrypted = $false; GrantsEveryone = $false; Bytes = $null }
            & {
                function Protect-ShareAclTreeStagingFile {
                    param([string]$Path)
                    $staged.Protected++
                    $staged.LengthWhenEncrypted = [IO.FileInfo]::new($Path).Length
                    & $realProtect -Path $Path
                }
                # Looks at the temporary file once it holds the report, just before it is published.
                function Publish-ShareAclTreeFile {
                    param($Temporary, $Target, $Replace, $CancellationToken, $Status)
                    $staged.Encrypted = & $isEncrypted $Temporary
                    $staged.GrantsEveryone = & $grantsEveryone (& $fileAcl $Temporary)
                    $staged.Bytes = [IO.File]::ReadAllBytes($Temporary)
                    & $publishFile @PSBoundParameters
                }
                $null = Export-ShareAclFolderTree -Database $database -OutFile $report -Format $case.Format
            }
            $prefix = if ($case.Format -eq 'Html') { [Text.Encoding]::UTF8.GetBytes('<!DOCTYPE html>') } else { [byte[]](0xEF, 0xBB, 0xBF) + [Text.Encoding]::UTF8.GetBytes('ShareACL folder tree') }
            Assert-Lifecycle ($staged.Protected -eq 1 -and $staged.LengthWhenEncrypted -eq 0) (
                "$($case.Format): the temporary file was not encrypted while it was empty (encryption calls $($staged.Protected), length $($staged.LengthWhenEncrypted)).")
            Assert-Lifecycle ($null -ne $staged.Bytes -and $staged.Bytes.Length -gt $prefix.Length -and
                [System.Linq.Enumerable]::SequenceEqual([byte[]]$staged.Bytes[0..($prefix.Length - 1)], [byte[]]$prefix)) "$($case.Format): the temporary file did not hold the report with the expected encoding when it was published."
            Assert-Lifecycle ($staged.Encrypted -and $staged.GrantsEveryone) (
                "$($case.Format): the temporary file held the report without encryption (encrypted $($staged.Encrypted), readable by Everyone $($staged.GrantsEveryone)).")
            Assert-Lifecycle ((& $isEncrypted $report) -and [System.Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($report), [byte[]]$staged.Bytes)) (
                "$($case.Format): the published report is not encrypted or differs from the temporary file.")
            Assert-Lifecycle ((Get-TemporaryFiles $encryptedDirectory).Count -eq 0) "$($case.Format): the export left a temporary or backup file."
        }
        Write-Host 'PASS: Re-exporting an EFS-encrypted report in a folder everyone can read encrypts the temporary file while it is empty, so the report is never written in plaintext; both encodings are kept and the published report stays encrypted'
    } else {
        Write-Host "SKIP: Re-exporting a really EFS-encrypted report (EFS is not available here: $efsUnavailable); the refusal below is still checked"
    }

    # Encryption that fails, or that leaves the file unencrypted: refused
    # before any of the report is written. The output file is reported as
    # encrypted through the seam, so this runs where EFS is not available too.
    $refused = Join-Path $encryptedDirectory 'refused.html'
    foreach ($case in @(
        @{ Name = 'Encryption that fails'; Encrypt = { throw 'Simulated encryption failure.' }; Reason = 'Simulated encryption failure' }
        @{ Name = 'Encryption that does nothing'; Encrypt = { }; Reason = 'EFS did not mark the temporary file as encrypted' }
    )) {
        [IO.File]::WriteAllText($refused, $original)
        $outcome = @{ Error = $null; Protected = 0; LengthWhenEncrypted = -1; Published = $false; Status = @{ Committed = $false } }
        & {
            function Test-ShareAclTreeFileEncrypted { param([string]$Path) $Path -ceq $refused }
            function Protect-ShareAclTreeStagingFile {
                param([string]$Path)
                $outcome.Protected++
                $outcome.LengthWhenEncrypted = [IO.FileInfo]::new($Path).Length
                & $case.Encrypt
            }
            function Publish-ShareAclTreeFile {
                param($Temporary, $Target, $Replace, $CancellationToken, $Status)
                $outcome.Published = $true
                & $publishFile @PSBoundParameters
            }
            try {
                $null = Export-ShareAclFolderTree -Database $database -OutFile $refused -Format Html -Status $outcome.Status
            } catch {
                $outcome.Error = $_.Exception.Message
            }
        }
        $expected = "The output file is encrypted, and the new report could not be encrypted before writing: $($case.Reason). It was not replaced: $refused."
        Assert-Lifecycle ($outcome.Error -ceq $expected) "$($case.Name) was not refused with the expected message: $($outcome.Error)"
        Assert-Lifecycle ($outcome.Protected -eq 1 -and $outcome.LengthWhenEncrypted -eq 0 -and -not $outcome.Published -and -not $outcome.Status.Committed) (
            "$($case.Name): the report was written before encryption, or the export went on to publish (encryption calls $($outcome.Protected), length $($outcome.LengthWhenEncrypted), published $($outcome.Published)).")
        Assert-Lifecycle ([IO.File]::ReadAllText($refused) -ceq $original -and (Get-TemporaryFiles $encryptedDirectory).Count -eq 0) "$($case.Name): the output file changed or a temporary or backup file was left."
    }
    Write-Host 'PASS: An encrypted report whose replacement cannot be encrypted is refused before any of the report is written; the file is unchanged and no temporary or backup file is left'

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
    $sqliteFile = 'The output file is a SQLite database file and will not be replaced:*'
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
    $run = Invoke-LifecycleCli @('-Database', $guardDatabase, '-OutFile', $guardDatabase, '-Format', 'Html', '-Force')
    Assert-Lifecycle ($run.ExitCode -eq 1 -and $run.Error -like "*$($sameFile.TrimEnd('*'))*") `
        "The CLI with -Force did not refuse to write over its database (exit $($run.ExitCode))."
    Assert-Lifecycle ((& $fileHash $guardDatabase) -ceq $databaseHash -and (& $fileHash $copy) -ceq $copyHash) 'A refused export changed a database.'
    Assert-Lifecycle ((Get-TemporaryFiles $guardDirectory).Count -eq 0) 'A refused export left a temporary file.'
    Assert-Lifecycle (-not [IO.File]::Exists("$guardDatabase-journal")) 'A refused export created a file next to the database.'
    Write-Host 'PASS: An export never replaces its own database, its SQLite side files, or another SQLite database, from the library or the CLI'

    # -------------------------------------------------------------------------
    # A junction gives a database's WAL a path that no string comparison
    # matches. A database whose last committed row exists only in its WAL is
    # copied with that WAL (as evidence is copied while a collector runs), and
    # an export to the WAL through a junction must be refused.
    $walSource = Join-Path $base 'wal-source'
    $walCopy = Join-Path $base 'wal-copy'
    $walAlone = Join-Path $base 'wal-alone'
    $walAlias = Join-Path $base 'wal-alias'
    foreach ($folder in $walSource, $walCopy, $walAlone) { $null = [IO.Directory]::CreateDirectory($folder) }
    $sourceDatabase = Join-Path $walSource 'audit.db'
    $copiedDatabase = Join-Path $walCopy 'copy.db'
    $walOnly = 'committed, only in the WAL'
    $builder = [System.Data.SQLite.SQLiteConnectionStringBuilder]::new()
    $builder.DataSource = [string]$sourceDatabase
    $connection = [System.Data.SQLite.SQLiteConnection]::new($builder.ConnectionString, $true)
    try {
        $connection.Open()
        $statements = @(
            @{ Sql = 'PRAGMA journal_mode = WAL' }
            @{ Sql = 'PRAGMA wal_autocheckpoint = 0' }
            @{ Sql = 'CREATE TABLE evidence(v TEXT NOT NULL)' }
            @{ Sql = 'PRAGMA wal_checkpoint(TRUNCATE)' }
            @{ Sql = 'INSERT INTO evidence(v) VALUES (@value)'; Value = $walOnly }
        )
        foreach ($statement in $statements) {
            $command = $connection.CreateCommand()
            try {
                $command.CommandText = $statement.Sql
                if ($statement.ContainsKey('Value')) { [void]$command.Parameters.AddWithValue('@value', $statement.Value) }
                [void]$command.ExecuteNonQuery()
            } finally {
                $command.Dispose()
            }
        }
        # Copied while the connection is open, so the row is not checkpointed.
        Copy-SharedFile $sourceDatabase $copiedDatabase
        Copy-SharedFile "$sourceDatabase-wal" "$copiedDatabase-wal"
    } finally {
        $connection.Dispose()
    }
    Copy-SharedFile $copiedDatabase (Join-Path $walAlone 'alone.db')
    Assert-Lifecycle ((Get-EvidenceCount (Join-Path $walAlone 'alone.db') $walOnly) -eq 0) 'The fixture row is not only in the WAL.'
    Assert-Lifecycle (Test-ShareAclTreeSqliteData -Path "$copiedDatabase-wal") 'A real write-ahead log was not recognised.'
    $walFiles = @($copiedDatabase, "$copiedDatabase-wal")
    $walHashes = @($walFiles | ForEach-Object { & $fileHash $_ })
    $null = New-Item -ItemType Junction -Path $walAlias -Target $walCopy
    try {
        $aliasWal = Join-Path $walAlias 'copy.db-wal'
        Assert-Lifecycle ([IO.File]::Exists($aliasWal)) 'The junction does not lead to the copied WAL.'
        $walRefusal = "The output file is a SQLite database file and will not be replaced: $aliasWal"
        # From another database, and from the copied database itself, whose
        # WAL the path checks cannot recognise through the junction.
        foreach ($case in @(
            @{ Database = $database; Format = 'Html' }
            @{ Database = $database; Format = 'Text' }
            @{ Database = $copiedDatabase; Format = 'Html' }
        )) {
            $refusal = $null
            try { $null = Export-ShareAclFolderTree -Database $case.Database -OutFile $aliasWal -Format $case.Format }
            catch { $refusal = $_.Exception.Message }
            Assert-Lifecycle ($refusal -ceq $walRefusal) "A $($case.Format) export from $($case.Database) to a WAL through a junction was not refused: $refusal"
        }
        $run = Invoke-LifecycleCli @('-Database', $database, '-OutFile', $aliasWal, '-Format', 'Html', '-Force')
        Assert-Lifecycle ($run.ExitCode -eq 1 -and $run.Error.Contains($walRefusal)) "The CLI with -Force did not refuse a WAL through a junction (exit $($run.ExitCode)): $($run.Error)"
    } finally {
        # Only the junction itself, never what it leads to.
        if ([IO.Directory]::Exists($walAlias)) { [IO.Directory]::Delete($walAlias) }
    }
    for ($i = 0; $i -lt $walFiles.Length; $i++) {
        Assert-Lifecycle ((& $fileHash $walFiles[$i]) -ceq $walHashes[$i]) "A refused export changed $($walFiles[$i])."
    }
    Assert-Lifecycle ((Get-TemporaryFiles $walCopy).Count -eq 0) 'A refused export left a temporary file next to the WAL.'
    Assert-Lifecycle ((Get-EvidenceCount $copiedDatabase $walOnly) -eq 1) 'The row committed only in the WAL was lost.'
    Write-Host 'PASS: An export to a copied database''s WAL through a junction is refused from the library and the CLI with -Force; the WAL is unchanged and its committed row survives'

    # -------------------------------------------------------------------------
    # The signature check itself: SQLite databases, write-ahead logs and
    # rollback journals by content; everything else, however short, is not.
    $signatureDirectory = Join-Path $base 'signatures'
    $null = [IO.Directory]::CreateDirectory($signatureDirectory)
    $ascii = [Text.Encoding]::ASCII
    $tail = [byte[]]::new(48)
    $databaseHeader = $ascii.GetBytes("SQLite format 3`0")
    $walHeader = [byte[]](0x37, 0x7F, 0x06, 0x82)
    $journalHeader = [byte[]](0xD9, 0xD5, 0x05, 0xF9, 0x20, 0xA1, 0x63, 0xD7)
    $signatureCases = @(
        @{ Name = 'a database header'; Bytes = $databaseHeader + $tail; Expected = $true }
        @{ Name = 'a database header and nothing else'; Bytes = $databaseHeader; Expected = $true }
        @{ Name = 'a write-ahead log header (0x377F0682)'; Bytes = $walHeader + $tail; Expected = $true }
        @{ Name = 'a write-ahead log header (0x377F0683)'; Bytes = [byte[]](0x37, 0x7F, 0x06, 0x83) + $tail; Expected = $true }
        @{ Name = 'a write-ahead log magic and nothing else'; Bytes = $walHeader; Expected = $true }
        @{ Name = 'a rollback journal header'; Bytes = $journalHeader + $tail; Expected = $true }
        @{ Name = 'a rollback journal magic and nothing else'; Bytes = $journalHeader; Expected = $true }
        @{ Name = 'an empty file'; Bytes = @(); Expected = $false }
        @{ Name = 'a one-byte file'; Bytes = @(0x53); Expected = $false }
        @{ Name = 'a database header without its NUL'; Bytes = $databaseHeader[0..14]; Expected = $false }
        @{ Name = 'a database header ending in a space'; Bytes = $ascii.GetBytes('SQLite format 3 ') + $tail; Expected = $false }
        @{ Name = 'a lower-case database header'; Bytes = $ascii.GetBytes("sqlite format 3`0") + $tail; Expected = $false }
        @{ Name = 'three bytes of the write-ahead log magic'; Bytes = $walHeader[0..2]; Expected = $false }
        @{ Name = 'another write-ahead log version (0x377F0684)'; Bytes = [byte[]](0x37, 0x7F, 0x06, 0x84) + $tail; Expected = $false }
        @{ Name = 'a little-endian write-ahead log magic'; Bytes = [byte[]](0x82, 0x06, 0x7F, 0x37) + $tail; Expected = $false }
        @{ Name = 'seven bytes of the rollback journal magic'; Bytes = $journalHeader[0..6]; Expected = $false }
        @{ Name = 'a rollback journal magic with another last byte'; Bytes = [byte[]](0xD9, 0xD5, 0x05, 0xF9, 0x20, 0xA1, 0x63, 0xD6) + $tail; Expected = $false }
        @{ Name = 'a zeroed rollback journal header'; Bytes = [byte[]]::new(28); Expected = $false }
        @{ Name = 'an HTML report'; Bytes = [Text.Encoding]::UTF8.GetBytes('<!DOCTYPE html><html></html>'); Expected = $false }
        @{ Name = 'a text report with a BOM'; Bytes = [byte[]](0xEF, 0xBB, 0xBF) + [Text.Encoding]::UTF8.GetBytes('ShareACL folder tree'); Expected = $false }
    )
    for ($i = 0; $i -lt $signatureCases.Length; $i++) {
        $case = $signatureCases[$i]
        $file = Join-Path $signatureDirectory "case$i.bin"
        [IO.File]::WriteAllBytes($file, [byte[]]$case.Bytes)
        $result = Test-ShareAclTreeSqliteData -Path $file
        Assert-Lifecycle ($result -is [bool] -and $result -eq $case.Expected) "The SQLite signature check returned $result for $($case.Name)."
    }
    Assert-Lifecycle (Test-ShareAclTreeSqliteData -Path $database) 'A ShareACL database was not recognised.'
    # A file that cannot be read is never reported as safe to replace.
    $unreadable = Join-Path $signatureDirectory 'locked.html'
    [IO.File]::WriteAllText($unreadable, $original)
    $lock = [IO.File]::Open($unreadable, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    try {
        $checked = try { Test-ShareAclTreeSqliteData -Path $unreadable } catch { 'threw' }
    } finally {
        $lock.Dispose()
    }
    Assert-Lifecycle ($checked -ceq 'threw') "The SQLite signature check returned $checked for a file it could not read."
    Write-Host 'PASS: The SQLite signature check recognises databases, write-ahead logs and rollback journals, rejects other and short files, and fails on a file it cannot read'

    # -------------------------------------------------------------------------
    # A SQLite database moved over an ordinary report while the export renders
    # is never replaced: the commit step checks the file again immediately
    # before replacing it, and checks the file it displaced before deleting it.
    $arrivalDirectory = Join-Path $base 'arrival'
    $null = [IO.Directory]::CreateDirectory($arrivalDirectory)
    $evidence = 'arrived while the export rendered'

    # Refused by the check immediately before the replace.
    $report = Join-Path $arrivalDirectory 'refused.html'
    $arriving = Join-Path $base 'arriving-refused.db'
    [IO.File]::WriteAllText($report, $original)
    New-EvidenceDatabase $arriving $evidence
    $arrivingHash = & $fileHash $arriving
    $outcome = @{ Error = $null; Status = @{ Committed = $false } }
    & {
        function ConvertTo-ShareAclFolderTreeHtml { param($Tree) [IO.File]::Move($arriving, $report, $true); '<!DOCTYPE html><html></html>' }
        try {
            $null = Export-ShareAclFolderTree -Database $database -OutFile $report -Format Html -Status $outcome.Status
        } catch {
            $outcome.Error = $_.Exception.Message
        }
    }
    Assert-Lifecycle ($outcome.Error -ceq "The output file became a SQLite database file while the export was running and was not replaced: $report") "A database moved over the report during rendering was not refused: $($outcome.Error)"
    Assert-Lifecycle ((& $fileHash $report) -ceq $arrivingHash -and (Get-EvidenceCount $report $evidence) -eq 1) 'The database moved over the report during rendering was changed.'
    Assert-Lifecycle (-not $outcome.Status.Committed -and (Get-TemporaryFiles $arrivalDirectory).Count -eq 0) 'The refused export reported a commit or left a temporary or backup file.'

    # Past that check (as if it arrived just after it), the database is
    # displaced, recognised in the backup and put back with its own DACL,
    # attributes and streams.
    $realCheck = ${function:Test-ShareAclTreeSqliteData}
    $report = Join-Path $arrivalDirectory 'restored.html'
    $arriving = Join-Path $base 'arriving-restored.db'
    [IO.File]::WriteAllText($report, $original)
    New-EvidenceDatabase $arriving $evidence
    $ownerOnly = [System.Security.AccessControl.FileSecurity]::new()
    $ownerOnly.SetAccessRuleProtection($true, $false)
    $ownerOnly.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User, [System.Security.AccessControl.FileSystemRights]::FullControl, 'Allow'))
    [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($arriving), $ownerOnly)
    [IO.File]::WriteAllText("${arriving}:shareacl.note", 'stream')
    [IO.File]::SetAttributes($arriving, [IO.File]::GetAttributes($arriving) -bor [IO.FileAttributes]::Hidden)
    $accessSddl = {
        param([string]$Path)
        [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($Path), [System.Security.AccessControl.AccessControlSections]::Access).
            GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    }
    $arrivingHash = & $fileHash $arriving
    $arrivingSddl = & $accessSddl $arriving
    $outcome = @{ Error = $null; Rendered = $false; LetThrough = 0; Backups = [System.Collections.Generic.List[string]]::new(); Status = @{ Committed = $false } }
    & {
        function ConvertTo-ShareAclFolderTreeHtml { param($Tree) [IO.File]::Move($arriving, $report, $true); $outcome.Rendered = $true; '<!DOCTYPE html><html></html>' }
        function Test-ShareAclTreeSqliteData {
            param([string]$Path)
            if ($outcome.Rendered -and $Path -ceq $report) { $outcome.LetThrough += 1; return $false }
            if ([IO.Path]::GetFileName($Path) -like '.shareacl-tree-*.bak') { $outcome.Backups.Add($Path) }
            & $realCheck -Path $Path
        }
        try {
            $null = Export-ShareAclFolderTree -Database $database -OutFile $report -Format Html -Status $outcome.Status
        } catch {
            $outcome.Error = $_.Exception.Message
        }
    }
    Assert-Lifecycle ($outcome.LetThrough -eq 1 -and $outcome.Backups.Count -eq 1) "The database did not get past the check before the replace, or the displaced file was not checked (let through $($outcome.LetThrough), backups checked $($outcome.Backups.Count))."
    Assert-Lifecycle ($outcome.Error -ceq "The output file became a SQLite database file while the export was running. It was put back and not replaced: $report") "A displaced database was not reported: $($outcome.Error)"
    Assert-Lifecycle ((& $fileHash $report) -ceq $arrivingHash) 'The displaced database did not come back unchanged.'
    Assert-Lifecycle ((& $accessSddl $report) -ceq $arrivingSddl) "The displaced database came back with another DACL.`n  before: $arrivingSddl`n  after:  $(& $accessSddl $report)"
    Assert-Lifecycle ((([IO.File]::GetAttributes($report) -band [IO.FileAttributes]::Hidden) -ne 0) -and [IO.File]::ReadAllText("${report}:shareacl.note") -ceq 'stream') 'The displaced database came back without its Hidden attribute or its alternate data stream.'
    Assert-Lifecycle ((Get-EvidenceCount $report $evidence) -eq 1) 'The displaced database lost its row.'
    Assert-Lifecycle (-not $outcome.Status.Committed -and (Get-TemporaryFiles $arrivalDirectory).Count -eq 0) 'The export reported a commit after putting the database back, or left a temporary or backup file.'

    # A displaced file that cannot be checked is put back too.
    $report = Join-Path $arrivalDirectory 'unchecked.html'
    [IO.File]::WriteAllText($report, $original)
    $outcome = @{ Error = $null; Status = @{ Committed = $false } }
    & {
        function Test-ShareAclTreeSqliteData {
            param([string]$Path)
            if ([IO.Path]::GetFileName($Path) -like '.shareacl-tree-*.bak') { throw 'Simulated read failure.' }
            & $realCheck -Path $Path
        }
        try {
            $null = Export-ShareAclFolderTree -Database $database -OutFile $report -Format Html -Status $outcome.Status
        } catch {
            $outcome.Error = $_.Exception.Message
        }
    }
    Assert-Lifecycle ($outcome.Error -ceq "The output file could not be checked for SQLite data after it was replaced, so it was put back: $report. Simulated read failure.") "An unchecked displaced file was not reported: $($outcome.Error)"
    Assert-Lifecycle ([IO.File]::ReadAllText($report) -ceq $original -and -not $outcome.Status.Committed -and (Get-TemporaryFiles $arrivalDirectory).Count -eq 0) 'An unchecked displaced file was not put back, the export reported a commit, or a temporary or backup file was left.'

    # An ordinary report is checked in the backup and then deleted.
    $outcome = @{ Backups = [System.Collections.Generic.List[string]]::new(); Status = @{ Committed = $false } }
    & {
        function Test-ShareAclTreeSqliteData {
            param([string]$Path)
            if ([IO.Path]::GetFileName($Path) -like '.shareacl-tree-*.bak') { $outcome.Backups.Add($Path) }
            & $realCheck -Path $Path
        }
        $null = Export-ShareAclFolderTree -Database $database -OutFile $report -Format Html -Status $outcome.Status
    }
    Assert-Lifecycle ($outcome.Backups.Count -eq 1 -and $outcome.Status.Committed -and [IO.File]::ReadAllText($report).StartsWith('<!DOCTYPE html>')) 'Replacing an ordinary report did not check the displaced file or did not commit.'
    Assert-Lifecycle ((Get-TemporaryFiles $arrivalDirectory).Count -eq 0) 'Replacing an ordinary report left its backup.'
    Write-Host 'PASS: A database moved over the report while the export renders is refused before the replace, or put back unchanged with its DACL when it gets past that check; a displaced file that cannot be checked is put back; no temporary or backup file is left'

    # -------------------------------------------------------------------------
    # A second database arrives while the first is being put back. Neither may
    # be lost: a displaced file goes back only over the export's own content,
    # and whatever that swap displaces is kept.
    $secondDirectory = Join-Path $base 'second-arrival'
    $null = [IO.Directory]::CreateDirectory($secondDirectory)
    $realHash = ${function:Get-ShareAclTreeFileHash}
    $first = 'arrived first'
    $second = 'arrived second'

    # The first database arrives just after the check before the replace and
    # is displaced into the backup; the second arrives over the published
    # export while that backup is inspected. The first stays in its backup,
    # the second stays at the output path, and the error says where the first is.
    $report = Join-Path $secondDirectory 'occupied.html'
    $firstDatabase = Join-Path $base 'first-occupied.db'
    $secondDatabase = Join-Path $base 'second-occupied.db'
    [IO.File]::WriteAllText($report, $original)
    New-EvidenceDatabase $firstDatabase $first
    New-EvidenceDatabase $secondDatabase $second
    $firstHash = & $fileHash $firstDatabase
    $secondHash = & $fileHash $secondDatabase
    $outcome = @{ Error = $null; Rendered = $false; Backup = $null; Status = @{ Committed = $false } }
    & {
        function ConvertTo-ShareAclFolderTreeHtml { param($Tree) $outcome.Rendered = $true; '<!DOCTYPE html><html></html>' }
        function Test-ShareAclTreeSqliteData {
            param([string]$Path)
            if ($outcome.Rendered -and $Path -ceq $report) {
                $checked = & $realCheck -Path $Path
                [IO.File]::Move($firstDatabase, $report, $true)
                return $checked
            }
            if ([IO.Path]::GetFileName($Path) -like '.shareacl-tree-*.bak') {
                $outcome.Backup = $Path
                [IO.File]::Move($secondDatabase, $report, $true)
            }
            & $realCheck -Path $Path
        }
        try {
            $null = Export-ShareAclFolderTree -Database $database -OutFile $report -Format Html -Status $outcome.Status
        } catch {
            $outcome.Error = $_.Exception.Message
        }
    }
    $expected = "The output file became a SQLite database file while the export was running, and another file took the export's place before it could be put back. It is kept as $($outcome.Backup), and $report was left as it is."
    Assert-Lifecycle ($null -ne $outcome.Backup -and $outcome.Error -ceq $expected) "A database displaced while another arrived was not reported with its backup path: $($outcome.Error)"
    Assert-Lifecycle ((& $fileHash $report) -ceq $secondHash -and (Get-EvidenceCount $report $second) -eq 1) 'The database that arrived second was replaced.'
    Assert-Lifecycle ((& $fileHash $outcome.Backup) -ceq $firstHash -and (Get-EvidenceCount $outcome.Backup $first) -eq 1) 'The database that arrived first is not intact in the backup that the error names.'
    $left = @(Get-TemporaryFiles $secondDirectory)
    Assert-Lifecycle ($left.Count -eq 1 -and $left[0] -ceq $outcome.Backup) "Files other than the first database's backup were left: $($left -join ', ')"
    Assert-Lifecycle ($outcome.Status.Committed) 'The export reported the output file as unchanged, although its file was displaced and not put back.'
    [IO.File]::Delete($outcome.Backup)

    # The second database arrives after the export's content was confirmed at
    # the output path, just before the first is swapped back. The swap keeps
    # the second in a backup of its own, and the error says where.
    $report = Join-Path $secondDirectory 'late.html'
    $firstDatabase = Join-Path $base 'first-late.db'
    $secondDatabase = Join-Path $base 'second-late.db'
    [IO.File]::WriteAllText($report, $original)
    New-EvidenceDatabase $firstDatabase $first
    New-EvidenceDatabase $secondDatabase $second
    $firstHash = & $fileHash $firstDatabase
    $secondHash = & $fileHash $secondDatabase
    $outcome = @{ Error = $null; Rendered = $false; Backup = $null; Confirmed = $false; Status = @{ Committed = $false } }
    & {
        function ConvertTo-ShareAclFolderTreeHtml { param($Tree) $outcome.Rendered = $true; '<!DOCTYPE html><html></html>' }
        function Test-ShareAclTreeSqliteData {
            param([string]$Path)
            if ($outcome.Rendered -and $Path -ceq $report) {
                $checked = & $realCheck -Path $Path
                [IO.File]::Move($firstDatabase, $report, $true)
                return $checked
            }
            if ([IO.Path]::GetFileName($Path) -like '.shareacl-tree-*.bak') { $outcome.Backup = $Path }
            & $realCheck -Path $Path
        }
        function Get-ShareAclTreeFileHash {
            param([string]$Path)
            $hash = & $realHash -Path $Path
            if ($null -ne $outcome.Backup -and -not $outcome.Confirmed -and $Path -ceq $report) {
                $outcome.Confirmed = $true
                [IO.File]::Move($secondDatabase, $report, $true)
            }
            $hash
        }
        try {
            $null = Export-ShareAclFolderTree -Database $database -OutFile $report -Format Html -Status $outcome.Status
        } catch {
            $outcome.Error = $_.Exception.Message
        }
    }
    $left = @(Get-TemporaryFiles $secondDirectory)
    Assert-Lifecycle ($left.Count -eq 1 -and $left[0] -cne $outcome.Backup) "The swap did not keep exactly one backup of its own: $($left -join ', ') | $($outcome.Error)"
    $expected = "The output file became a SQLite database file while the export was running. It was put back and not replaced: $report. Another file that arrived at $report while it was being put back is kept as $($left[0])."
    Assert-Lifecycle ($outcome.Confirmed -and $outcome.Error -ceq $expected) "A database displaced while it was put back was not reported with its backup path: $($outcome.Error)"
    Assert-Lifecycle ((& $fileHash $report) -ceq $firstHash -and (Get-EvidenceCount $report $first) -eq 1) 'The database that arrived first was not put back.'
    Assert-Lifecycle ((& $fileHash $left[0]) -ceq $secondHash -and (Get-EvidenceCount $left[0] $second) -eq 1) 'The database that arrived second is not intact in the backup that the error names.'
    Assert-Lifecycle (-not $outcome.Status.Committed) 'The export reported a commit after putting the first database back.'
    [IO.File]::Delete($left[0])
    Write-Host 'PASS: A database that arrives while a displaced database is being put back is never replaced: the displaced one stays in its backup, or the swap keeps the newcomer in a backup of its own; the error names the backup and no other file is left'

    # -------------------------------------------------------------------------
    # The replaced file's backup is deleted once it is known to hold no SQLite
    # data. A process that holds it open for a moment (a virus scanner, the
    # search indexer) is waited out; one that holds it longer leaves it behind,
    # and the export still succeeds and names it in a warning.
    $cleanupDirectory = Join-Path $base 'cleanup'
    $null = [IO.Directory]::CreateDirectory($cleanupDirectory)

    # Held for a moment: the retry deletes the backup, with no warning.
    $report = Join-Path $cleanupDirectory 'briefly-held.html'
    [IO.File]::WriteAllText($report, $original)
    $holder = [PowerShell]::Create()
    $held = [System.Threading.ManualResetEventSlim]::new($false)
    try {
        $outcome = @{ Summary = $null; Backup = $null; Handle = $null }
        & {
            function Test-ShareAclTreeSqliteData {
                param([string]$Path)
                $checked = & $realCheck -Path $Path
                if ([IO.Path]::GetFileName($Path) -like '.shareacl-tree-*.bak') {
                    $outcome.Backup = $Path
                    [void]$holder.AddScript({
                        param($Path, $Held)
                        # Another process reads the backup, without delete sharing.
                        $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                        try {
                            $Held.Set()
                            Start-Sleep -Milliseconds 300
                            # Still there: every delete tried while it was held failed.
                            [IO.File]::Exists($Path)
                        } finally {
                            $stream.Dispose()
                        }
                    }.ToString()).AddArgument($Path).AddArgument($held)
                    $outcome.Handle = $holder.BeginInvoke()
                    if (-not $held.Wait(30000)) { throw 'The backup was never held open.' }
                }
                $checked
            }
            $outcome.Summary = Export-ShareAclFolderTree -Database $database -OutFile $report -Format Html
        }
        $heldThroughout = @($holder.EndInvoke($outcome.Handle))
        Assert-Lifecycle ($heldThroughout.Count -eq 1 -and $heldThroughout[0] -eq $true) "The backup was gone before it was released, so no delete was retried: $($holder.Streams.Error)"
        Assert-Lifecycle ($outcome.Summary.Warnings -is [string[]] -and $outcome.Summary.Warnings.Count -eq 0) "An export whose backup was deleted on a retry warned: $($outcome.Summary.Warnings)"
        Assert-Lifecycle (-not [IO.File]::Exists($outcome.Backup) -and (Get-TemporaryFiles $cleanupDirectory).Count -eq 0) 'A backup held open for a moment was not deleted once it was released.'
        Assert-Lifecycle ([IO.File]::ReadAllText($report).StartsWith('<!DOCTYPE html>')) 'The export whose backup was held for a moment did not replace the report.'
    } finally {
        $holder.Dispose()
        $held.Dispose()
    }

    # Held throughout: the export succeeds and its warning names the backup,
    # which still holds the previous report.
    $report = Join-Path $cleanupDirectory 'held.html'
    [IO.File]::WriteAllText($report, $original)
    $outcome = @{ Summary = $null; Backup = $null; Held = $null }
    try {
        & {
            function Test-ShareAclTreeSqliteData {
                param([string]$Path)
                $checked = & $realCheck -Path $Path
                if ([IO.Path]::GetFileName($Path) -like '.shareacl-tree-*.bak') {
                    $outcome.Backup = $Path
                    $outcome.Held = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                }
                $checked
            }
            $outcome.Summary = Export-ShareAclFolderTree -Database $database -OutFile $report -Format Html
        }
        $warnings = @($outcome.Summary.Warnings)
        Assert-Lifecycle ($warnings.Count -eq 1 -and $warnings[0].StartsWith("The previous version of the output file could not be deleted and is kept as $($outcome.Backup): ", [StringComparison]::Ordinal)) (
            "A backup that could not be deleted was not named in a warning: $($warnings -join ' | ')")
        Assert-Lifecycle ([IO.File]::ReadAllText($report).StartsWith('<!DOCTYPE html>')) 'The export whose backup could not be deleted did not replace the report.'
    } finally {
        if ($null -ne $outcome.Held) { $outcome.Held.Dispose() }
    }
    Assert-Lifecycle ([IO.File]::ReadAllText($outcome.Backup) -ceq $original -and (Get-TemporaryFiles $cleanupDirectory).Count -eq 1) 'The backup that the warning names does not hold the previous report, or other files were left.'
    [IO.File]::Delete($outcome.Backup)

    # The CLI prints the warning on standard error and still exits 0. A copy
    # of it loads a library that holds the backup open until the process ends.
    $cliSeam = Join-Path $base 'cli-seam'
    $null = [IO.Directory]::CreateDirectory($cliSeam)
    [IO.File]::Copy((Join-Path $repo 'Invoke-ShareAclTreeExport.ps1'), (Join-Path $cliSeam 'Invoke-ShareAclTreeExport.ps1'))
    [IO.File]::WriteAllText((Join-Path $cliSeam 'ShareAcl.FolderTree.ps1'), @'
. '__LIBRARY__'
$realSqliteCheck = ${function:Test-ShareAclTreeSqliteData}
$heldBackups = [System.Collections.Generic.List[object]]::new()
function Test-ShareAclTreeSqliteData {
    param([string]$Path)
    $checked = & $realSqliteCheck -Path $Path
    if ([IO.Path]::GetFileName($Path) -like '.shareacl-tree-*.bak') {
        $heldBackups.Add([IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    }
    $checked
}
'@.Replace('__LIBRARY__', $libraryPath.Replace("'", "''")))
    $report = Join-Path $cleanupDirectory 'cli.html'
    [IO.File]::WriteAllText($report, $original)
    $run = Invoke-LifecycleCli @('-Database', $database, '-OutFile', $report, '-Force') (Join-Path $cliSeam 'Invoke-ShareAclTreeExport.ps1')
    $left = @(Get-TemporaryFiles $cleanupDirectory)
    Assert-Lifecycle ($run.ExitCode -eq 0 -and $run.Output.Contains("to $report (Html).") -and [IO.File]::ReadAllText($report).StartsWith('<!DOCTYPE html>')) "The CLI export did not succeed (exit $($run.ExitCode)): $($run.Error)"
    Assert-Lifecycle ($left.Count -eq 1 -and $run.Error.StartsWith("Warning: The previous version of the output file could not be deleted and is kept as $($left[0]): ", [StringComparison]::Ordinal)) (
        "The CLI did not name the backup it left in a warning on standard error: $($run.Error)")
    Assert-Lifecycle ([IO.File]::ReadAllText($left[0]) -ceq $original) 'The backup that the CLI names does not hold the previous report.'
    [IO.File]::Delete($left[0])
    Write-Host 'PASS: A replaced file held open for a moment is deleted on a retry; one held longer leaves the export successful, with a warning naming the backup from the library and on the CLI''s standard error'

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
