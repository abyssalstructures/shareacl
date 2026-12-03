[CmdletBinding()]
param(
    [Parameter(Mandatory)] $Page,
    [Parameter(Mandatory)] $App
)

$pageContext = $Page.Tag
if ($null -eq $pageContext) {
    throw 'FolderView was created without a page context.'
}

$controls = $App.GetControls($Page, @(
    'TxtPathFilter',
    'ChkBrokenOnly',
    'ChkExplicitOnly',
    'BtnRefresh',
    'BtnExportCsv',
    'BtnExportTree',
    'GrdFolders',
    'GrdAces'
))

# DataContext keeps one durable reference to everything this page needs. Event
# handlers retrieve it from their sender instead of depending on script scope.
$view = [pscustomobject]@{
    App            = $App
    Context        = $pageContext
    Controls       = $controls
    LoadFolders    = $null
    LoadAces       = $null
    RefreshForScan = $null
    ApplyFolders   = $null
    ApplyAces      = $null
    ExportSql      = $null
    ExportParams   = $null
    # Folder tree export. The library lives at the repository root because the
    # CLI shares it; the background worker dot-sources it by this path.
    TreeLibraryPath            = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'ShareAcl.FolderTree.ps1'
    TreeDialogPath             = Join-Path $PSScriptRoot 'TreeExportDialog.xaml'
    ReadTreeExportOptions      = $null
    InitializeTreeExportDialog = $null
    ShowTreeExportDialog       = $null
    PickTreeExportFile         = $null
    PromptTreeExport           = $null
    UpdateTreeExportButton     = $null
    StartTreeExport            = $null
    ApplyTreeExport            = $null
    ReportTreeExportProgress   = $null
    ReportTreeExportCancelled  = $null
    OpenTreeExport             = $null
    ShellExecute               = $null
}
$Page.DataContext  = $view
$pageContext.State = $view

$view.ApplyFolders = {
    param($Rows, $Owner)

    $view = $Owner.State
    # A zero-row query must remain an empty collection. Filtering nulls also
    # protects the DataGrid from malformed provider output being treated as a
    # selectable blank row.
    $items = @($Rows | Where-Object { $null -ne $_ })
    $view.Controls.GrdFolders.ItemsSource = $items
    $view.Controls.GrdAces.ItemsSource    = @()
    $view.Controls.BtnExportCsv.IsEnabled = ($items.Count -gt 0)
    $view.App.SetStatus(("Folder view: {0:N0} rows" -f $items.Count))
}

$view.ApplyAces = {
    param($Rows, $Owner)

    $view = $Owner.State
    $view.Controls.GrdAces.ItemsSource = @($Rows | Where-Object { $null -ne $_ })
}

$view.LoadFolders = {
    param($View)

    $controls = $View.Controls
    $scanId   = $View.App.CurrentScanId

    $View.App.CancelAsync($View.Context, 'FolderAces')
    $controls.GrdAces.ItemsSource = @()
    # The tree export covers the whole scan, so it does not depend on the
    # filtered grid having rows.
    & $View.UpdateTreeExportButton $View

    if ($null -eq $scanId) {
        $View.App.CancelAsync($View.Context, 'FolderList')
        $controls.GrdFolders.ItemsSource = @()
        $controls.BtnExportCsv.IsEnabled = $false
        $View.App.SetStatus('Folder view: no scan selected.')
    } else {
        $where      = [System.Collections.Generic.List[string]]::new()
        $parameters = @{ scan = $scanId }
        $where.Add('f.scan_id = @scan')

        $pathFilter = $controls.TxtPathFilter.Text.Trim()
        if ($pathFilter.Length -gt 0) {
            $where.Add('f.path LIKE @path')
            $parameters.path = "%$pathFilter%"
        }
        if ($controls.ChkBrokenOnly.IsChecked) {
            $where.Add('f.inheritance_enabled = 0')
        }
        if ($controls.ChkExplicitOnly.IsChecked) {
            $where.Add('f.explicit_ace_count > 0')
        }

        $sql = @"
SELECT f.folder_id AS FolderId,
       f.path AS Path,
       CASE f.inheritance_enabled WHEN 1 THEN 'Y' ELSE 'N' END AS Inh,
       f.explicit_ace_count AS Explicit
FROM folders f
WHERE $($where -join ' AND ')
ORDER BY f.path
LIMIT 5000
"@

        # Export the same filtered folder set, flattened with the trustee detail.
        # Scan roots and broken folders produce one row per ACE. Inherited child
        # folders start with a parent-reference row, followed by every explicit ACE.
        $View.ExportSql = @"
WITH selected_folders AS (
    SELECT f.folder_id, f.path, f.parent_id, f.depth, f.inheritance_enabled, f.explicit_ace_count
    FROM folders f
    WHERE $($where -join ' AND ')
    ORDER BY f.path
    LIMIT 5000
), detail_rows AS (
    SELECT sf.folder_id, sf.path, sf.inheritance_enabled, sf.explicit_ace_count,
           a.trustee_sid, COALESCE(p.name, a.trustee_sid) AS trustee,
           a.access_control_type, a.rights_text, a.is_inherited, a.inherited_from,
           1 AS row_order
    FROM selected_folders sf
    JOIN aces a ON a.folder_id = sf.folder_id
               AND (sf.depth = 0 OR sf.inheritance_enabled = 0 OR a.is_inherited = 0)
    LEFT JOIN principals p ON p.sid = a.trustee_sid
), parent_rows AS (
    SELECT sf.folder_id, sf.path, sf.inheritance_enabled, sf.explicit_ace_count,
           NULL AS trustee_sid, 'Inherited from parent' AS trustee,
           NULL AS access_control_type, NULL AS rights_text, 1 AS is_inherited,
           parent.path AS inherited_from, 0 AS row_order
    FROM selected_folders sf
    LEFT JOIN folders parent ON parent.folder_id = sf.parent_id
    WHERE sf.depth > 0 AND sf.inheritance_enabled = 1
), export_rows AS (
    SELECT * FROM parent_rows
    UNION ALL
    SELECT * FROM detail_rows
)
SELECT er.path AS Path,
       CASE er.inheritance_enabled WHEN 1 THEN 'Y' ELSE 'N' END AS Inh,
       er.explicit_ace_count AS Explicit,
       er.trustee AS Trustee,
       er.trustee_sid AS Sid,
       er.access_control_type AS AceType,
       er.rights_text AS Rights,
       CASE er.is_inherited WHEN 1 THEN 'Y' ELSE 'N' END AS Inherited,
       CASE WHEN LOWER(COALESCE(er.inherited_from, '')) LIKE '%unknown paren%'
            THEN 'Parent out of scope'
            ELSE COALESCE(er.inherited_from, '') END AS InheritedFrom
FROM export_rows er
ORDER BY er.path, er.row_order, er.is_inherited, er.trustee
"@
        $View.ExportParams = $parameters.Clone()

        $controls.GrdFolders.ItemsSource = @()
        $controls.BtnExportCsv.IsEnabled = $false

        [void]$View.App.StartAsync(
            $View.Context,
            'FolderList',
            'Loading folders…',
            @{ Sql = $sql; Params = $parameters },
            {
                param($Ctx)
                Invoke-SqliteQuery -DataSource $Ctx.DbPath `
                    -Query $Ctx.Sql -SqlParameters $Ctx.Params
            },
            $View.ApplyFolders,
            'Folder query failed'
        )
    }
}

$view.LoadAces = {
    param($View, [int]$FolderId)

    $sql = @"
SELECT COALESCE(p.name, a.trustee_sid) AS Trustee,
       a.trustee_sid AS Sid,
       a.access_control_type AS AceType,
       a.rights_text AS Rights,
       CASE a.is_inherited WHEN 1 THEN 'Y' ELSE 'N' END AS Inherited,
       CASE WHEN LOWER(COALESCE(a.inherited_from, '')) LIKE '%unknown paren%'
            THEN 'Parent out of scope'
            ELSE COALESCE(a.inherited_from, '') END AS InheritedFrom
FROM aces a
LEFT JOIN principals p ON p.sid = a.trustee_sid
WHERE a.folder_id = @folder
ORDER BY a.is_inherited, Trustee
"@

    $View.Controls.GrdAces.ItemsSource = @()
    [void]$View.App.StartAsync(
        $View.Context,
        'FolderAces',
        'Loading ACEs…',
        @{ Sql = $sql; Params = @{ folder = $FolderId } },
        {
            param($Ctx)
            Invoke-SqliteQuery -DataSource $Ctx.DbPath `
                -Query $Ctx.Sql -SqlParameters $Ctx.Params
        },
        $View.ApplyAces,
        'ACE query failed'
    )
}

$view.RefreshForScan = {
    param($View)
    & $View.LoadFolders $View
}

# Reads the tree export dialog. It touches nothing but the given controls so
# validation can be tested without showing the dialog.
$view.ReadTreeExportOptions = {
    param($Controls, [string]$SelectedPath)

    $maxDepth = $null
    $depthText = ([string]$Controls.TxtMaxDepth.Text).Trim()
    if ($depthText.Length -gt 0) {
        $parsed = 0
        # NumberStyles.None accepts ASCII digits only: no sign, spaces or separators.
        if (-not [int]::TryParse($depthText, [System.Globalization.NumberStyles]::None,
                [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed)) {
            return [pscustomobject]@{
                Options = $null
                Error   = 'Depth limit must be blank for unlimited, or a whole number from 0 to 2147483647.'
            }
        }
        $maxDepth = $parsed
    }

    $fromSelected = [bool]$Controls.RbRootSelected.IsChecked
    if ($fromSelected -and [string]::IsNullOrWhiteSpace($SelectedPath)) {
        return [pscustomobject]@{
            Options = $null
            Error   = 'Select a folder in Folder view to start there, or choose All scan roots.'
        }
    }

    [pscustomobject]@{
        Options = @{
            RootPath     = if ($fromSelected) { $SelectedPath } else { $null }
            ChangesOnly  = [bool]$Controls.RbChangesOnly.IsChecked
            MaxDepth     = $maxDepth
            IncludeAces  = [bool]$Controls.ChkIncludeAces.IsChecked
            Format       = if ($Controls.RbText.IsChecked) { 'Text' } else { 'Html' }
            OpenWhenDone = [bool]$Controls.ChkOpenWhenDone.IsChecked
        }
        Error   = $null
    }
}

$view.InitializeTreeExportDialog = {
    param($Controls, [string]$SelectedPath)

    $hasSelection = -not [string]::IsNullOrWhiteSpace($SelectedPath)
    $Controls.RbRootSelected.IsEnabled = $hasSelection
    $Controls.RbRootSelected.IsChecked = $hasSelection
    $Controls.RbRootAll.IsChecked = -not $hasSelection
    $Controls.TxtSelectedPath.Text = if ($hasSelection) {
        $SelectedPath
    } else {
        'Select a folder in the list to export only that folder and its subfolders.'
    }
    $Controls.TxtValidation.Text = ''
    $Controls.TxtValidation.Visibility = [System.Windows.Visibility]::Collapsed
}

# Shows the options dialog modally. Returns the options, or $null on cancel.
$view.ShowTreeExportDialog = {
    param($View, [string]$SelectedPath)

    $reader = [System.Xml.XmlReader]::Create($View.TreeDialogPath)
    try {
        $dialog = [System.Windows.Markup.XamlReader]::Load($reader)
    } finally {
        $reader.Dispose()
    }
    $dialogControls = $View.App.GetControls($dialog, @(
        'RbRootAll', 'RbRootSelected', 'TxtSelectedPath', 'RbAllFolders', 'RbChangesOnly', 'TxtMaxDepth',
        'ChkIncludeAces', 'RbHtml', 'RbText', 'ChkOpenWhenDone', 'TxtValidation', 'BtnExport', 'BtnCancel'
    ))
    & $View.InitializeTreeExportDialog $dialogControls $SelectedPath

    $dialogState = [pscustomobject]@{
        View         = $View
        Controls     = $dialogControls
        SelectedPath = $SelectedPath
        Options      = $null
    }
    $dialog.DataContext = $dialogState

    $dialogControls.BtnExport.Add_Click({
        param($sender, $eventArgs)

        $state = $sender.DataContext
        $reading = & $state.View.ReadTreeExportOptions $state.Controls $state.SelectedPath
        if ($null -ne $reading.Error) {
            # Keep the dialog open so the entry can be corrected.
            $state.Controls.TxtValidation.Text = $reading.Error
            $state.Controls.TxtValidation.Visibility = [System.Windows.Visibility]::Visible
            return
        }
        $state.Options = $reading.Options
        [System.Windows.Window]::GetWindow($sender).DialogResult = $true
    })
    $dialogControls.TxtMaxDepth.Add_TextChanged({
        param($sender, $eventArgs)
        $sender.DataContext.Controls.TxtValidation.Visibility = [System.Windows.Visibility]::Collapsed
    })

    if ($null -ne $View.App.Window) { $dialog.Owner = $View.App.Window }
    try {
        [void]$dialog.ShowDialog()
    } finally {
        $dialog.Owner = $null
        $dialog.DataContext = $null
    }
    $dialogState.Options
}

$view.PickTreeExportFile = {
    param($View, $Options)

    $dialog = [System.Windows.Forms.SaveFileDialog]::new()
    try {
        if ($Options.Format -eq 'Text') {
            $dialog.Filter = 'Text diagram (*.txt)|*.txt'
            $extension = 'txt'
        } else {
            $dialog.Filter = 'HTML page (*.html;*.htm)|*.html;*.htm'
            $extension = 'html'
        }
        $dialog.DefaultExt = $extension
        $dialog.AddExtension = $true
        $dialog.OverwritePrompt = $true
        $dialog.FileName = "FolderTree_scan$($View.App.CurrentScanId).$extension"
        if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            return $dialog.FileName
        }
        $null
    } finally {
        $dialog.Dispose()
    }
}

# Options dialog, then the destination file. Returns the options including
# OutFile, or $null when either step is cancelled.
$view.PromptTreeExport = {
    param($View)

    $selected = $View.Controls.GrdFolders.SelectedItem
    $selectedPath = if ($null -ne $selected) { [string]$selected.Path } else { $null }
    $options = & $View.ShowTreeExportDialog $View $selectedPath
    if ($null -eq $options) { return $null }
    $outFile = & $View.PickTreeExportFile $View $options
    if ([string]::IsNullOrWhiteSpace($outFile)) { return $null }
    $options.OutFile = [string]$outFile
    $options
}

# Export tree… needs a scan and no export in progress: starting a second
# export would cancel the first.
$view.UpdateTreeExportButton = {
    param($View)
    $View.Controls.BtnExportTree.IsEnabled = ($null -ne $View.App.CurrentScanId) -and
        -not $View.Context.Operations.ContainsKey('FolderTreeExport')
}

$view.StartTreeExport = {
    param($View, $Options)

    $scanId = $View.App.CurrentScanId
    if ($null -eq $scanId) { throw 'Select a scan before exporting the folder tree.' }
    if (-not [IO.File]::Exists($View.TreeLibraryPath)) {
        throw "The folder tree export library is missing: $($View.TreeLibraryPath)"
    }

    $request = @{
        LibraryPath  = $View.TreeLibraryPath
        ScanId       = [int]$scanId
        OutFile      = [string]$Options.OutFile
        Format       = [string]$Options.Format
        RootPath     = if ([string]::IsNullOrWhiteSpace($Options.RootPath)) { $null } else { [string]$Options.RootPath }
        MaxDepth     = if ($null -eq $Options.MaxDepth) { $null } else { [int]$Options.MaxDepth }
        ChangesOnly  = [bool]$Options.ChangesOnly
        IncludeAces  = [bool]$Options.IncludeAces
        OpenWhenDone = [bool]$Options.OpenWhenDone
        # Shared with the worker. The export sets Committed the moment the file
        # is written, so a cancelled export can still be reported truthfully.
        Status       = [hashtable]::Synchronized(@{ Committed = $false })
    }
    $View.Controls.BtnExportTree.IsEnabled = $false
    $operation = $View.App.StartAsync(
        $View.Context,
        'FolderTreeExport',
        'Exporting folder tree…',
        $request,
        {
            param($Ctx)

            # Failures are returned rather than thrown so that ApplyTreeExport
            # reports them and makes Export tree… available again.
            try {
                # This runs in a fresh runspace that only has PSSQLite loaded.
                . $Ctx.LibraryPath
                $exportArguments = @{
                    Database    = $Ctx.DbPath
                    OutFile     = $Ctx.OutFile
                    Format      = $Ctx.Format
                    ScanId      = $Ctx.ScanId
                    ChangesOnly = [bool]$Ctx.ChangesOnly
                    IncludeAces = [bool]$Ctx.IncludeAces
                }
                if ($null -ne $Ctx.RootPath) { $exportArguments.RootPath = $Ctx.RootPath }
                if ($null -ne $Ctx.MaxDepth) { $exportArguments.MaxDepth = $Ctx.MaxDepth }
                if ($null -ne $Ctx.ProgressQueue) { $exportArguments.ProgressQueue = $Ctx.ProgressQueue }
                if ($null -ne $Ctx.CancellationToken) { $exportArguments.CancellationToken = $Ctx.CancellationToken }
                if ($null -ne $Ctx.Status) { $exportArguments.Status = $Ctx.Status }
                $summary = Export-ShareAclFolderTree @exportArguments
            } catch {
                return [pscustomobject]@{
                    Failed  = $true
                    Error   = $_.Exception.Message
                    Details = ($_ | Out-String)
                }
            }
            [pscustomobject]@{
                Failed       = $false
                Path         = $summary.Path
                Format       = $summary.Format
                ScanId       = $summary.ScanId
                NodeCount    = $summary.NodeCount
                Warnings     = @($summary.Warnings)
                OpenWhenDone = [bool]$Ctx.OpenWhenDone
            }
        },
        $View.ApplyTreeExport,
        'Folder tree export failed',
        $View.ReportTreeExportProgress,
        $View.ReportTreeExportCancelled
    )
    # The shell has already reported a failure to start.
    if ($null -eq $operation) { & $View.UpdateTreeExportButton $View }
}

$view.ReportTreeExportProgress = {
    param($Progress, $Owner)

    $view = $Owner.State
    $phase = [string]$Progress.Phase
    $message = if ([int]$Progress.Total -gt 0) {
        'Exporting folder tree: {0} ({1:N0} of {2:N0})…' -f $phase, [int]$Progress.Current, [int]$Progress.Total
    } elseif ([int]$Progress.Current -gt 0) {
        'Exporting folder tree: {0} ({1:N0})…' -f $phase, [int]$Progress.Current
    } else {
        "Exporting folder tree: $phase…"
    }
    if ($null -ne $view.App.BusyText) { $view.App.BusyText.Text = $message }
    $view.App.SetStatus($message)
}

$view.ApplyTreeExport = {
    param($Result, $Owner)

    $view = $Owner.State
    & $view.UpdateTreeExportButton $view
    if ($Result.Failed) {
        $view.App.ShowError('Folder tree export failed', [string]$Result.Error, [string]$Result.Details, 'FolderTreeExport')
        return
    }
    $message = 'Exported {0:N0} folder(s) to {1}.' -f [int]$Result.NodeCount, $Result.Path
    # The export succeeded but left a file behind: worth knowing, not worth a
    # dialog. Each warning stays in Recent errors after the status changes.
    foreach ($warning in @($Result.Warnings)) {
        if ([string]::IsNullOrWhiteSpace($warning)) { continue }
        $view.App.LogError('Folder tree export warning', [string]$warning, [string]$warning, 'FolderTreeExport')
        $message += " $warning"
    }
    $view.App.SetStatus($message)
    if ($Result.OpenWhenDone) {
        # Opening runs the program registered for the extension, and the file
        # holds folder names chosen by anyone who can create folders.
        if ([IO.Path]::GetExtension([string]$Result.Path) -notin '.html', '.htm', '.txt') {
            $view.App.SetStatus("$message It was not opened: only .html, .htm and .txt files are opened automatically.")
            return
        }
        try {
            & $view.OpenTreeExport $Result.Path $view
        } catch {
            # The file is complete; only opening it failed.
            $view.App.ShowError('Unable to open the folder tree',
                "The folder tree was exported to $($Result.Path), but it could not be opened. $($_.Exception.Message)",
                $_.Exception.ToString(), 'Folder view tree export')
            $view.App.SetStatus($message)
        }
    }
}

# A cancelled export: the page was left, the scan or database changed, or the
# window closed. This can run while another page loads or during shutdown, so
# it reports without a dialog.
$view.ReportTreeExportCancelled = {
    param($Request, $Owner)

    $view = $Owner.State
    & $view.UpdateTreeExportButton $view
    $message = if ([bool]$Request.Status['Committed']) {
        "Folder tree export to $($Request.OutFile) finished before it was cancelled."
    } else {
        "Folder tree export to $($Request.OutFile) was cancelled. The file was not changed."
    }
    $view.App.LogError('Folder tree export cancelled', $message, $message, 'FolderTreeExport')
    $view.App.SetStatus($message)
}

$view.OpenTreeExport = {
    param([string]$Path, $View)

    # ShellExecute takes the path literally. Start-Process would treat [ and ]
    # as wildcards and could open a different file.
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new($Path)
    $startInfo.UseShellExecute = $true
    $process = & $View.ShellExecute $startInfo
    if ($null -ne $process) { $process.Dispose() }
}

$view.ShellExecute = {
    param([System.Diagnostics.ProcessStartInfo]$StartInfo)
    [System.Diagnostics.Process]::Start($StartInfo)
}

$controls.BtnRefresh.Add_Click({
    param($sender, $eventArgs)
    $view = $sender.DataContext
    & $view.LoadFolders $view
})

$controls.TxtPathFilter.Add_KeyDown({
    param($sender, $eventArgs)
    if ($eventArgs.Key -eq [System.Windows.Input.Key]::Return) {
        $view = $sender.DataContext
        & $view.LoadFolders $view
    }
})

foreach ($checkBox in @($controls.ChkBrokenOnly, $controls.ChkExplicitOnly)) {
    $checkBox.Add_Click({
        param($sender, $eventArgs)
        $view = $sender.DataContext
        & $view.LoadFolders $view
    })
}

$controls.GrdFolders.Add_SelectionChanged({
    param($sender, $eventArgs)

    $view = $sender.DataContext
    $selected = $sender.SelectedItem
    if ($null -ne $selected) {
        & $view.LoadAces $view ([int]$selected.FolderId)
    } else {
        $view.App.CancelAsync($view.Context, 'FolderAces')
        $view.Controls.GrdAces.ItemsSource = @()
    }
})

$controls.BtnExportCsv.Add_Click({
    param($sender, $eventArgs)

    $view = $sender.DataContext
    $rows = @($view.Controls.GrdFolders.ItemsSource)
    if ($rows.Count -gt 0) {
        $dialog = [System.Windows.Forms.SaveFileDialog]::new()
        try {
            $dialog.Filter   = 'CSV (*.csv)|*.csv'
            $dialog.FileName = "FolderView_scan$($view.App.CurrentScanId).csv"
            if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $exportRows = @($view.App.Query($view.ExportSql, $view.ExportParams))
                $exportRows | Export-Csv -NoTypeInformation -Path $dialog.FileName -Encoding UTF8
                $view.App.SetStatus("Exported to $($dialog.FileName)")
            }
        } catch {
            $view.App.ShowError('Folder CSV export failed', $_.Exception.Message, $_.Exception.ToString(), 'Folder view export')
        } finally {
            $dialog.Dispose()
        }
    }
})

$controls.BtnExportTree.Add_Click({
    param($sender, $eventArgs)

    $view = $sender.DataContext
    # The button is disabled during an export, but a second export would
    # silently cancel the first, so never rely on that alone.
    if ($view.Context.Operations.ContainsKey('FolderTreeExport')) {
        $view.App.SetStatus('A folder tree export is already running.')
        return
    }
    try {
        $options = & $view.PromptTreeExport $view
        if ($null -ne $options) {
            & $view.StartTreeExport $view $options
        }
    } catch {
        $view.App.ShowError('Folder tree export failed', $_.Exception.Message, $_.Exception.ToString(), 'Folder view tree export')
    }
})

$Page.Add_Unloaded({
    param($sender, $eventArgs)

    $view = $sender.DataContext
    if ($null -ne $view) {
        $view.App.CancelPageAsync($view.Context, $false)
        $view.Controls.GrdFolders.ItemsSource = $null
        $view.Controls.GrdAces.ItemsSource    = $null
    }
})

# Preserve the Findings -> Folder drill-through feature.
$navigationContext = $App.NavContext
if ($null -ne $navigationContext -and $navigationContext.PathFilter) {
    $controls.TxtPathFilter.Text = [string]$navigationContext.PathFilter
    $App.NavContext = $null
}

& $view.LoadFolders $view
