[CmdletBinding()]
param(
    [Parameter(Mandatory)] $Page,
    [Parameter(Mandatory)] $App
)

$controls = $App.GetControls($Page, @(
    'TxtSource', 'TxtTarget', 'TxtScope', 'BtnPickSource', 'BtnPickTarget', 'BtnBrowseScope',
    'RbOpReplace', 'RbOpRemove', 'ChkIncludeFiles', 'ChkOverrideGuard', 'RbModeScan', 'RbModeLive', 'BtnPreview',
    'BtnExecute', 'BtnVerify', 'TxtPreviewStatus', 'TxtConfirmLabel', 'TxtConfirm', 'GrdPreview',
    'TxtPreviewSummary', 'TxtEmptyPreview', 'GrdExecute', 'PbExecute', 'GrdVerify', 'TxtVerifySummary'
))
$helperPath = Join-Path $PSScriptRoot 'SwapAcl.ps1'
$state = [pscustomobject]@{
    Source = $null
    Target = $null
    Generation = 0
    Preview = $null
    LastRun = $null
    RefreshForScan = $null
    WriteAudit = $null
}
$Page.Tag.State = $state
$auditPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Logs\swap-audit.jsonl'
$protectedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-1-0', 'S-1-5-11')
$confirmWords = @{ replace = 'APPLY'; remove = 'REMOVE' }
$noteColumn = $controls.GrdPreview.Columns | Where-Object Header -eq 'Note'

$writeAudit = {
    param([hashtable]$Event)

    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($auditPath))
    $Event.ts = [DateTime]::UtcNow.ToString('o')
    $Event.operator = "$env:USERDOMAIN\$env:USERNAME"
    $Event.host = $env:COMPUTERNAME
    Add-Content -LiteralPath $auditPath -Value ($Event | ConvertTo-Json -Compress) -Encoding UTF8 -ErrorAction Stop
}.GetNewClosure()
# Every audit line goes through the page state, so a test can make one append fail.
$state.WriteAudit = $writeAudit

$formatPrincipal = {
    param($Principal)

    "$($Principal.Name)   [$($Principal.Type)]   $($Principal.Sid)"
}

$invalidate = {
    $state.Generation++
    $state.Preview = $null
    $App.CancelAsync($Page.Tag, 'SwapPreview')
    $controls.GrdPreview.ItemsSource = $null
    $controls.TxtConfirm.Clear()
    $controls.BtnExecute.IsEnabled = $false
    $controls.TxtPreviewStatus.Text = 'Preview required before execute.'
    $controls.TxtPreviewSummary.Text = ''
    $controls.TxtEmptyPreview.Text = 'Run a preview to list affected paths.'
}.GetNewClosure()

$setMode = {
    $controls.RbModeScan.IsEnabled = $null -ne $App.CurrentScanId
    if (-not $controls.RbModeScan.IsEnabled) { $controls.RbModeLive.IsChecked = $true }
    $controls.ChkIncludeFiles.IsEnabled = [bool]$controls.RbModeLive.IsChecked
    if (-not $controls.ChkIncludeFiles.IsEnabled) { $controls.ChkIncludeFiles.IsChecked = $false }
}.GetNewClosure()

$getOperation = {
    if ($controls.RbOpRemove.IsChecked) { 'remove' } else { 'replace' }
}.GetNewClosure()

$setOperation = {
    $operation = & $getOperation
    $removing = $operation -eq 'remove'
    $controls.BtnPickTarget.IsEnabled = -not $removing
    if ($removing) {
        $controls.TxtTarget.Text = 'Not used. Explicit source rules will be removed.'
        $controls.TxtTarget.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'MutedBrush')
    } else {
        $controls.TxtTarget.Text = if ($state.Target) { & $formatPrincipal $state.Target } else { 'Choose a replacement principal' }
        $controls.TxtTarget.ClearValue([System.Windows.Controls.TextBlock]::ForegroundProperty)
    }
    $noteColumn.Visibility = if ($removing) { 'Visible' } else { 'Collapsed' }
    $prompt = "Type $($confirmWords[$operation]) to confirm"
    $controls.TxtConfirmLabel.Text = $prompt
    [System.Windows.Automation.AutomationProperties]::SetName($controls.TxtConfirm, $prompt)
}.GetNewClosure()

$state.RefreshForScan = {
    & $invalidate
    & $setMode
    $state.LastRun = $null
    $controls.BtnVerify.IsEnabled = $false
    $controls.GrdExecute.ItemsSource = $null
    $controls.GrdVerify.ItemsSource = $null
    $controls.TxtVerifySummary.Text = ''
}.GetNewClosure()

$contextMatches = {
    param($Inputs)

    $Inputs.Generation -eq $state.Generation -and
        $Inputs.DbPath -eq $App.DbPath -and $Inputs.ScanId -eq $App.CurrentScanId
}.GetNewClosure()

$applyPreview = {
    param($Result, $Owner)

    if (-not (& $contextMatches $Result.Inputs)) { return }

    $inputs = $Result.Inputs
    $count = $Result.Rows.Count
    $actionable = $count - $Result.Blocked
    $controls.GrdPreview.ItemsSource = $Result.Rows
    if ($inputs.Operation -eq 'remove') {
        $controls.TxtPreviewSummary.Text = "Checked $($Result.Visited) path(s). $actionable will have explicit source rules removed, $($Result.Blocked) blocked (no Allow rules would remain on the path or below it), $($Result.Skipped) reparse path(s) skipped, $($Result.Errors) read or enumeration error(s)."
        $App.SetStatus("ACL removal preview: $actionable path(s) to change, $($Result.Blocked) blocked, $($Result.Errors) error(s).")
    } else {
        $controls.TxtPreviewSummary.Text = "Checked $($Result.Visited) path(s). $count will change, $($Result.Skipped) reparse path(s) skipped, $($Result.Errors) read or enumeration error(s)."
        $App.SetStatus("ACL Swap preview: $count affected path(s), $($Result.Errors) error(s).")
    }
    if ($count -eq 0) {
        $controls.TxtPreviewStatus.Text = 'No explicit source rules found.'
        $controls.TxtEmptyPreview.Text = 'No affected paths matched the selected source and scope.'
        return
    }
    if ($actionable -eq 0) {
        $controls.TxtPreviewStatus.Text = 'Nothing to execute. Every matched path is blocked because no Allow rules would remain on it or below it.'
        return
    }

    & $state.WriteAudit @{
        event = 'preview'; operation = $inputs.Operation; mode = $inputs.Mode; scope = $inputs.Scope
        sourceSid = $inputs.SourceSid; targetSid = $inputs.TargetSid
        folderCount = $count; blocked = $Result.Blocked; errors = $Result.Errors
    }
    $state.Preview = $Result
    $controls.TxtPreviewStatus.Text = "Preview ready. Type $($confirmWords[$inputs.Operation]) to enable Execute."
}.GetNewClosure()

$reportProgress = {
    param($Progress, $Owner)

    $message = "Checked $($Progress.Visited) path(s), $($Progress.Matches) match(es), $($Progress.Errors) error(s)."
    $controls.TxtPreviewSummary.Text = "$message`nCurrent: $($Progress.Path)"
    $App.BusyText.Text = $message
    $App.SetStatus($message)
}.GetNewClosure()

$runPreview = {
    & $invalidate
    try {
        . $helperPath
        $operation = & $getOperation
        $removing = $operation -eq 'remove'
        if ($removing) {
            if (-not $state.Source -or -not $state.Source.Sid) { throw 'Choose a source principal.' }
        } elseif (-not $state.Source -or -not $state.Target -or $state.Source.Sid -eq $state.Target.Sid) {
            throw 'Choose distinct source and target principals.'
        }
        if ($state.Source.Sid -in $protectedSids -and -not $controls.ChkOverrideGuard.IsChecked) {
            throw 'The source is a protected well-known SID. An override is required.'
        }
        if (-not $removing -and $state.Target.Sid -in $protectedSids) { throw 'The target is a protected well-known SID.' }
        $scope = ConvertTo-ShareAclPath $controls.TxtScope.Text
        $protectedPaths = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, (Split-Path -Parent $env:USERPROFILE))
        if ($scope.TrimEnd('\') -eq [IO.Path]::GetPathRoot($scope).TrimEnd('\') -or $scope -in $protectedPaths) {
            throw 'Choose a scope below the drive, share, or system folder root.'
        }

        $mode = if ($controls.RbModeScan.IsChecked) { 'scan' } else { 'live' }
        if ($mode -eq 'scan' -and $null -eq $App.CurrentScanId) { throw 'Select a scan first.' }
        $request = @{
            Generation = $state.Generation; ScanId = $App.CurrentScanId; Mode = $mode; Scope = $scope
            Operation = $operation
            SourceSid = [string]$state.Source.Sid; SourceName = [string]$state.Source.Name
            TargetSid = ''; TargetName = $null; TargetSam = $null; TargetType = $null
            IncludeFiles = $mode -eq 'live' -and [bool]$controls.ChkIncludeFiles.IsChecked
            HelperPath = $helperPath
        }
        if (-not $removing) {
            $request.TargetSid = [string]$state.Target.Sid
            $request.TargetName = [string]$state.Target.Name
            $request.TargetSam = $state.Target.Sam
            $request.TargetType = $state.Target.Type
        }
        $controls.TxtPreviewStatus.Text = 'Checking live rules…'

        [void]$App.StartAsync($Page.Tag, 'SwapPreview', "Checking $scope…", $request, {
            param($Ctx)

            . $Ctx.HelperPath
            if ((Test-ShareAclReparsePath $Ctx.Scope) -or -not [IO.Directory]::Exists($Ctx.Scope)) {
                throw "The scope must be an accessible directory without reparse points: $($Ctx.Scope)"
            }
            $ambiguity = Get-ShareAclAmbiguousScopeRefusal $Ctx.Scope
            if ($ambiguity) { throw $ambiguity }
            $queue = [System.Collections.Generic.Queue[string]]::new()
            $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $errors = 0
            $skipped = 0
            $blocked = 0
            if ($Ctx.Mode -eq 'scan') {
                $candidates = Invoke-SqliteQuery -DataSource $Ctx.DbPath -Query @'
SELECT DISTINCT f.path
FROM aces a JOIN folders f ON f.folder_id = a.folder_id
WHERE f.scan_id = @scan AND a.trustee_sid = @sid AND a.is_inherited = 0
ORDER BY f.path
'@ -SqlParameters @{ scan = $Ctx.ScanId; sid = $Ctx.SourceSid }
                foreach ($candidate in $candidates) {
                    try {
                        $path = ConvertTo-ShareAclPath $candidate.path
                        if (Test-ShareAclPathInScope $path $Ctx.Scope) { $queue.Enqueue($path) }
                    } catch { $errors++ }
                }
            } else {
                $queue.Enqueue($Ctx.Scope)
            }

            $rows = [System.Collections.Generic.List[object]]::new()
            while ($queue.Count -gt 0) {
                $path = $queue.Dequeue()
                if (-not $visited.Add($path)) { continue }
                if (($visited.Count % 25) -eq 0 -and $null -ne $Ctx.ProgressQueue) {
                    $Ctx.ProgressQueue.Enqueue(@{ Visited = $visited.Count; Matches = $rows.Count; Errors = $errors; Path = $path })
                }

                try {
                    if (Test-ShareAclReparsePath $path) { $skipped++; continue }
                    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
                    if (-not $item.PSIsContainer -and -not $Ctx.IncludeFiles) { continue }
                } catch { $errors++; continue }

                try {
                    $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
                    $descriptor = Get-ShareAclDescriptor $acl
                    $source = @(Get-ShareAclExplicitRules $descriptor.DiscretionaryAcl $Ctx.SourceSid)
                    if ($source.Count -gt 0) {
                        $note = ''
                        if ($Ctx.Operation -eq 'remove') {
                            # The same check as execute, so a row that previews unblocked is not skipped later.
                            switch (Get-ShareAclRemovalBlock $path $descriptor $Ctx.SourceSid $item.PSIsContainer) {
                                'object' { $note = 'Blocked: no Allow rules would remain' }
                                'descendants' { $note = 'Blocked: subfolders or files would be left without Allow rules' }
                            }
                            if ($note) { $blocked++ }
                        }
                        $rows.Add([pscustomobject]@{
                            Path = $path; Inh = if ($acl.AreAccessRulesProtected) { 'N' } else { 'Y' }
                            AceCount = $source.Count; Signature = Get-ShareAclRuleSignature $source
                            SourceRights = ($source | ForEach-Object {
                                '{0} {1} ({2})' -f $_.AceType, ([System.Security.AccessControl.FileSystemRights]$_.AccessMask), $_.AceFlags
                            }) -join '; '
                            Note = $note
                        })
                    }
                } catch { $errors++ }

                if ($Ctx.Mode -eq 'live' -and $item.PSIsContainer) {
                    try {
                        foreach ($child in Get-ChildItem -LiteralPath $path -Force -ErrorAction Stop) {
                            if ($child.PSIsContainer -or $Ctx.IncludeFiles) { $queue.Enqueue($child.FullName) }
                        }
                    } catch { $errors++ }
                }
            }

            [pscustomobject]@{
                Inputs = $Ctx; Rows = $rows.ToArray(); Visited = $visited.Count
                Errors = $errors; Skipped = $skipped; Blocked = $blocked
            }
        }, $applyPreview, 'ACL Swap preview failed', $reportProgress)
    } catch {
        $App.ShowError('ACL Swap preview failed', $_.Exception.Message)
    }
}.GetNewClosure()

# Execute and Verify run on the dispatcher thread. The descendant walk after each
# write calls this every few hundred entries so the window keeps painting.
$pumpWalk = {
    param($Checked, $Root)

    $App.SetStatus("Checking inherited rules below ${Root}: $Checked item(s) so far…")
    $Page.Dispatcher.Invoke([Action]{}, 'Background')
}.GetNewClosure()

$runExecute = {
    $preview = $state.Preview
    if ($App.SwapExecuting -or $null -eq $preview -or -not (& $contextMatches $preview.Inputs) -or
        $controls.TxtConfirm.Text.Trim() -cne $confirmWords[$preview.Inputs.Operation]) { return }

    . $helperPath
    # A folder created or renamed since the preview can make its scope ambiguous.
    # Nothing is recorded or written for a scope that cannot be checked.
    try {
        $ambiguity = Get-ShareAclAmbiguousScopeRefusal $preview.Inputs.Scope
    } catch {
        $ambiguity = "The scope could not be checked: $($_.Exception.GetBaseException().Message)"
    }
    if ($ambiguity) {
        & $invalidate
        $App.ShowError('ACL Swap stopped', "$ambiguity No change made.")
        return
    }
    # The run follows the operation that was previewed and confirmed, never the live radio state.
    $inputs = $preview.Inputs
    $operation = $inputs.Operation
    $removing = $operation -eq 'remove'
    $runId = [guid]::NewGuid().ToString()
    $outcomes = [System.Collections.ObjectModel.ObservableCollection[object]]::new()
    $controls.GrdExecute.ItemsSource = $outcomes
    $controls.PbExecute.Maximum = $preview.Rows.Count
    $controls.PbExecute.Value = 0
    $state.LastRun = $null
    $controls.BtnVerify.IsEnabled = $false
    $App.SwapExecuting = $true
    $App.Window.IsEnabled = $false
    try {
        & $invalidate
        $App.Query(@'
INSERT INTO swap_runs(run_id, started_utc, operator, host, source_sid, source_name,
                      target_sid, target_name, scope_root, based_on_scan, discovery_mode, folder_count, operation)
VALUES (@id, @started, @op, @hostname, @source, @sourceName, @target, @targetName, @scope, @scan, @mode, @count, @operation)
'@, @{
            id = $runId; started = [DateTime]::UtcNow.ToString('o'); op = "$env:USERDOMAIN\$env:USERNAME"
            hostname = $env:COMPUTERNAME; source = $inputs.SourceSid; sourceName = $inputs.SourceName
            target = if ($removing) { '' } else { $inputs.TargetSid }
            targetName = if ($removing) { [DBNull]::Value } else { $inputs.TargetName }
            scope = $inputs.Scope
            scan = if ($inputs.Mode -eq 'scan') { $inputs.ScanId } else { [DBNull]::Value }
            mode = $inputs.Mode; count = $preview.Rows.Count; operation = $operation
        }) | Out-Null
        & $state.WriteAudit @{ event = 'execute_begin'; runId = $runId; operation = $operation; mode = $inputs.Mode; folderCount = $preview.Rows.Count }

        $ok = 0
        $failed = 0
        foreach ($row in $preview.Rows) {
            # Write ahead: the approved rules are on record before the path is touched, so
            # a change is never left without them. If the run stops before this row is
            # completed below, it stays a failure to verify. A failed insert stops the
            # run here, before the path is touched.
            $resultId = $App.Query(@'
INSERT INTO swap_results(run_id, path, result, detail, when_utc, source_rules)
VALUES (@id, @path, 'fail', @detail, @when, @rules);
SELECT last_insert_rowid() AS result_id;
'@, @{
                id = $runId; path = $row.Path; when = [DateTime]::UtcNow.ToString('o'); rules = $row.Signature
                detail = 'Not completed: the outcome of this path was not recorded. Its permissions may have changed; verify it.'
            }).result_id
            if ($null -eq $resultId -or $resultId -is [DBNull]) { throw "The execute record for $($row.Path) was not created, so it was not changed." }
            try {
                if (-not (Test-ShareAclPathInScope $row.Path $inputs.Scope)) { throw "Path is outside scope: $($row.Path)" }
                $result = if ($row.Note) {
                    # The preview is what was confirmed. A path it showed as blocked is never
                    # changed, even if its live permissions would now pass the guard.
                    @{ Code = 'skip'; Detail = "The preview blocked this path ($($row.Note -replace '^Blocked: ', '')). No change made." }
                } elseif ($removing) {
                    Invoke-ShareAclRemoval $row.Path $inputs.SourceSid $row.Signature $pumpWalk
                } else {
                    Invoke-ShareAclReplacement $row.Path $inputs.SourceSid $inputs.TargetSid $row.Signature $pumpWalk
                }
            } catch {
                $result = @{ Code = 'fail'; Detail = $_.Exception.Message }
            }
            if ($result.Code -eq 'ok') { $ok++ }
            if ($result.Code -eq 'fail') { $failed++ }
            $outcomes.Add([pscustomobject]@{
                When = [DateTime]::Now.ToString('HH:mm:ss'); Path = $row.Path
                Result = $result.Code.ToUpperInvariant(); Detail = $result.Detail; Expected = $result.Expected
                SourceRules = $row.Signature; Written = [bool]$result.Written
            })
            $App.Query(@'
UPDATE swap_results SET result = @result, detail = @detail, when_utc = @when WHERE result_id = @resultId
'@, @{ resultId = $resultId; result = $result.Code; detail = $result.Detail; when = [DateTime]::UtcNow.ToString('o') }) | Out-Null
            # The approved source rules are the only record of what a removal took away.
            # The database already holds them and the outcome, so a failed append stops
            # the run without losing this path.
            & $state.WriteAudit @{
                event = 'execute_op'; runId = $runId; operation = $operation; path = $row.Path
                result = $result.Code; detail = $result.Detail; expectedTargetRules = $result.Expected
                sourceRules = $row.Signature; sourceRights = $row.SourceRights
            }
            $controls.PbExecute.Value++
            $Page.Dispatcher.Invoke([Action]{}, 'Background')
        }

        & $state.WriteAudit @{ event = 'execute_end'; runId = $runId; operation = $operation; ok = $ok; failed = $failed }
        $App.Query(@'
UPDATE swap_runs SET completed_utc = @done, ok_count = @ok, fail_count = @failed WHERE run_id = @id
'@, @{ id = $runId; done = [DateTime]::UtcNow.ToString('o'); ok = $ok; failed = $failed }) | Out-Null
        if (-not $removing -and $ok -gt 0) {
            $App.Query(@'
INSERT INTO principals(sid, name, domain, sam_account_name, principal_type, is_well_known, last_resolved_utc)
VALUES (@sid, @name, @domain, @sam, @type, 0, @now) ON CONFLICT(sid) DO NOTHING
'@, @{
                sid = $inputs.TargetSid; name = $inputs.TargetName; domain = $env:USERDOMAIN
                sam = $inputs.TargetSam; type = $inputs.TargetType; now = [DateTime]::UtcNow.ToString('o')
            }) | Out-Null
        }
        $notApplied = $outcomes.Count - $ok - $failed
        if ($removing) {
            $App.SetStatus("ACL removal complete: $ok removed, $failed failed, $notApplied skipped or changed since preview.")
        } else {
            $App.SetStatus("ACL Swap complete: $ok replaced, $failed failed, $notApplied skipped or changed since preview.")
        }
    } catch {
        $App.Window.IsEnabled = $true
        $App.ShowError('ACL Swap stopped', "Run $runId. $($_.Exception.Message) Review the execute log for paths already processed.")
    } finally {
        $state.LastRun = [pscustomobject]@{ Id = $runId; Inputs = $inputs; Outcomes = $outcomes }
        $controls.BtnVerify.IsEnabled = $outcomes.Count -gt 0
        $App.Window.IsEnabled = $true
        $App.SwapExecuting = $false
    }
}.GetNewClosure()

$runVerify = {
    $run = $state.LastRun
    if ($null -eq $run -or $App.SwapExecuting) { return }
    . $helperPath
    $removing = $run.Inputs.Operation -eq 'remove'
    $clean = 0
    # The descendant walk pumps the dispatcher, so hold the window like Execute does:
    # no second Verify, no navigation, and no close while it runs.
    $App.SwapExecuting = $true
    $App.Window.IsEnabled = $false
    try {
        $rows = foreach ($row in $run.Outcomes) {
            $status = 'NOT_APPLIED'
            $detail = $row.Detail
            # A write that left inherited source rules below it failed, but its DACL changed.
            if ($row.Result -eq 'OK' -or $row.Written) {
                try {
                    if (Test-ShareAclReparsePath $row.Path) { throw 'A reparse point is now present in the path.' }
                    $descriptor = Get-ShareAclDescriptor (Get-Acl -LiteralPath $row.Path -ErrorAction Stop)
                    $source = @(Get-ShareAclExplicitRules $descriptor.DiscretionaryAcl $run.Inputs.SourceSid)
                    $mismatch = $false
                    if (-not $removing) {
                        $target = @(Get-ShareAclExplicitRules $descriptor.DiscretionaryAcl $run.Inputs.TargetSid)
                        $mismatch = $target.Count -eq 0 -or (Get-ShareAclRuleSignature $target) -cne $row.Expected
                    }
                    if ($source.Count -gt 0) {
                        $status = 'SOURCE_REMAINS'
                        $detail = "$($source.Count) explicit source rule(s) remain."
                    } elseif ($mismatch) {
                        $status = 'TARGET_MISMATCH'
                        $detail = 'The explicit target rules differ from the recorded replacement.'
                    } else {
                        $verified = if ($removing) { 'Explicit source rules removed' } else { 'Explicit source rules removed and target rules match' }
                        $rules = @(ConvertFrom-ShareAclRuleSignature $row.SourceRules)
                        $residue = Get-ShareAclPropagationResidue $row.Path $run.Inputs.SourceSid $rules $descriptor $pumpWalk
                        if ($residue.Found -gt 0) {
                            $status = 'INHERITED_SOURCE_REMAINS'
                            $detail = "$($residue.Found) descendant(s) still inherit the source rules, e.g. $($residue.Example)."
                        } elseif ($residue.Error) {
                            $status = 'UNVERIFIED'
                            $detail = "$verified, but its descendants could not be checked: $($residue.Error)"
                        } elseif ($residue.Unreadable -gt 0) {
                            $status = 'UNVERIFIED'
                            $detail = "$verified, but $($residue.Unreadable) descendant(s) could not be checked."
                        } else {
                            $status = 'OK'
                            $detail = "$verified."
                            $clean++
                        }
                    }
                } catch {
                    $status = 'ERROR'
                    $detail = $_.Exception.Message
                }
            }
            [pscustomobject]@{ Path = $row.Path; Status = $status; Detail = $detail }
        }
    } finally {
        $App.Window.IsEnabled = $true
        $App.SwapExecuting = $false
    }
    $controls.GrdVerify.ItemsSource = @($rows)
    $controls.TxtVerifySummary.Text = "Run $($run.Id): $clean verified, $($run.Outcomes.Count - $clean) not verified."
    $App.SetStatus($controls.TxtVerifySummary.Text)
    try {
        & $state.WriteAudit @{
            event = 'verify'; runId = $run.Id; operation = $run.Inputs.Operation
            clean = $clean; notVerified = $run.Outcomes.Count - $clean
        }
    } catch { $App.ShowError('Verify audit failed', $_.Exception.Message) }
}.GetNewClosure()

$controls.BtnPickSource.Add_Click({
    $defaultSource = if ($App.CurrentScanId) { 'Database' } else { 'ActiveDirectory' }
    $title = if ((& $getOperation) -eq 'remove') {
        'Pick the source principal (to be removed)'
    } else {
        'Pick the source principal (to be replaced)'
    }
    $pick = $App.PickPrincipal($title, $defaultSource)
    if ($pick) {
        $state.Source = $pick
        $controls.TxtSource.Text = & $formatPrincipal $pick
        & $invalidate
    }
}.GetNewClosure())
$controls.BtnPickTarget.Add_Click({
    $pick = $App.PickPrincipal('Pick the target principal (replacement)', 'ActiveDirectory')
    if ($pick) {
        $state.Target = $pick
        $controls.TxtTarget.Text = & $formatPrincipal $pick
        & $invalidate
    }
}.GetNewClosure())
$controls.BtnBrowseScope.Add_Click({
    $dialog = [System.Windows.Forms.FolderBrowserDialog]::new()
    try {
        $dialog.Description = 'Pick the scope root for the substitution'
        $dialog.SelectedPath = $controls.TxtScope.Text
        if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $controls.TxtScope.Text = $dialog.SelectedPath }
    } finally { $dialog.Dispose() }
}.GetNewClosure())
$controls.TxtScope.Add_TextChanged($invalidate)
$controls.ChkIncludeFiles.Add_Click($invalidate)
$controls.ChkOverrideGuard.Add_Click($invalidate)
$modeChanged = { & $setMode; & $invalidate }.GetNewClosure()
$controls.RbModeScan.Add_Click($modeChanged)
$controls.RbModeLive.Add_Click($modeChanged)
# Checked also fires for programmatic changes, so no path can switch the operation
# without discarding a preview and confirmation made for the other one.
$operationChanged = { & $setOperation; & $invalidate }.GetNewClosure()
$controls.RbOpReplace.Add_Checked($operationChanged)
$controls.RbOpRemove.Add_Checked($operationChanged)
$controls.TxtConfirm.Add_TextChanged({
    $preview = $state.Preview
    $controls.BtnExecute.IsEnabled = -not $App.SwapExecuting -and $null -ne $preview -and
        (& $contextMatches $preview.Inputs) -and
        $controls.TxtConfirm.Text.Trim() -ceq $confirmWords[$preview.Inputs.Operation]
}.GetNewClosure())
$controls.BtnPreview.Add_Click($runPreview)
$controls.BtnExecute.Add_Click($runExecute)
$controls.BtnVerify.Add_Click($runVerify)
$Page.Add_Unloaded({
    $App.CancelAsync($Page.Tag, 'SwapPreview')
    foreach ($grid in @($controls.GrdPreview, $controls.GrdExecute, $controls.GrdVerify)) { $grid.ItemsSource = $null }
    $state.Preview = $null
    $state.LastRun = $null
}.GetNewClosure())

$controls.RbModeScan.IsChecked = $null -ne $App.CurrentScanId
$controls.RbModeLive.IsChecked = -not $controls.RbModeScan.IsChecked
& $setMode
& $setOperation
& $invalidate

if ($App.NavContext) {
    $context = $App.NavContext
    $App.NavContext = $null
    if ($context.Scope) { $controls.TxtScope.Text = [string]$context.Scope }
    if ($context.SourceSid) {
        $state.Source = @{ Sid = [string]$context.SourceSid; Name = [string]$context.SourceName }
        $controls.TxtSource.Text = "$($state.Source.Name)   [from Findings]   $($state.Source.Sid)"
    }
    if ($context.Operation -eq 'remove') { $controls.RbOpRemove.IsChecked = $true }
}
