# ShareACL

ShareACL is a PowerShell 7 application for Windows that audits NTFS permissions at scale. It captures folder ACLs in a portable SQLite database, resolves Active Directory identities and group membership, and provides focused views for investigation and controlled ACL substitutions.

**[Quick start](#quick-start)** · **[Features](#features)** · **[Operations guide](#operations-guide)** · **[Safety](#operational-safety)**

> ShareACL is an audit and change-support tool. Treat scan results as evidence, verify conclusions against the live filesystem where appropriate, and use normal change control for ACL changes.

![ShareACL Findings with the catalogue and matching permission entries](doc/images/workbench/Findings.png)

**More screenshots** · [Folder view](doc/images/workbench/Folder.png) · [Folder tree export](doc/images/workbench/FolderTree.png) · [Account view](doc/images/workbench/Account.png) · [ACL Swap](doc/images/workbench/Swap.png) · [New scan](doc/images/workbench/NewScan.png) · [Run resolver](doc/images/workbench/Resolver.png)

## Features

| Capability | What it helps you do |
| --- | --- |
| 📁 **Folder view** | Filter and review up to 5,000 matching folders at a time, inspect each folder’s ACEs, identify broken inheritance and explicit permissions, and export the folder and trustee detail to CSV. |
| 🌳 **Folder tree export** | Export a scan’s folder hierarchy as an interactive HTML page or a text diagram, with broken inheritance, explicit ACEs, scan errors, and reparse points marked, optional ACE detail, clickable group membership drill-down, and light/dark mode switching. |
| 👤 **Account view** | Find recorded ACEs for a user, group, or computer, see which groups contributed matches, and optionally check live effective access. |
| 📋 **Findings** | Prioritise common permission risks such as orphaned SIDs, broad access, direct user ACEs, Deny ACEs, and scan errors. |
| 🔎 **Collector and resolver** | Scan one or more roots to SQLite, then resolve SIDs and transitive group membership from Active Directory. Run them from the GUI or independently. |
| 🔃 **ACL Swap** | Preview, execute, audit, and verify the replacement of one explicit trustee with another, or the removal of a trustee’s explicit ACEs without a replacement. Supports scan-based discovery and a live filesystem walk. |
| 🧾 **Audit and diagnostics** | Record swap activity in SQLite and JSONL, and inspect bounded session errors from the clickable status-bar indicator. |

### A typical workflow

1. Scan one or more folder roots into a local SQLite database.
2. Run the resolver to replace raw SIDs with identities and record group membership.
3. Start in **Findings** to identify higher-risk patterns.
4. Use **Folder view** for folder-focused investigation and **Account view** for principal-focused investigation.
5. Export a focused CSV, or a folder tree that shows where permissions change, when a result needs review outside ShareACL.
6. Use **ACL Swap** only after previewing, approving, and narrowing the required change.

## Requirements

Run ShareACL from a Windows device that can reach the relevant file shares and, for identity resolution, Active Directory domain controllers.

| Requirement | Used for |
| --- | --- |
| PowerShell 7+ (Tested on 7.6.3) | GUI, collector, and resolver |
| [PSSQLite](https://www.powershellgallery.com/packages/PSSQLite) | ShareACL database access |
| [NTFSSecurity](https://www.powershellgallery.com/packages/NTFSSecurity) | Collecting NTFS ACLs and checking live effective access |
| ActiveDirectory module / RSAT | Resolving principals, group memberships, and live AD principal search |

Check the environment before first use:

```powershell
$PSVersionTable.PSVersion
Get-Module -ListAvailable ActiveDirectory, PSSQLite, NTFSSecurity
```

If permitted in your environment, install PowerShell Gallery modules for the current user:

```powershell
Install-Module PSSQLite -Scope CurrentUser
Install-Module NTFSSecurity -Scope CurrentUser
```

The account running a scan needs read access to the folders being audited. Access-denied and path errors do not stop the scan, but they are audit gaps and appear in **Findings** and the scan error records.

## Quick start

1. Clone or extract the repository on a workstation with the required access.
2. Start the isolated GUI launcher:

   ```powershell
   Set-ExecutionPolicy Bypass -Scope Process
   .\ShareAcl.GUI\Start-ShareAcl.ps1
   ```

   The launcher starts the GUI in its own PowerShell process, keeping each GUI session isolated from previous runs.

3. Choose **New database** and save a database, for example `C:\Temp\shareacl.db`. To review an existing database, choose **Choose database…**, browse to the file or enter its path, and select **Open**.
4. Select **New scan**, add one or more UNC or local roots, and start the scan.
5. Leave **Run resolver after** enabled unless identity resolution is being performed separately.
6. Choose the completed scan from the **Scan** list. ShareACL opens **Findings** on the first scan selection. Use the sidebar to switch between **Findings**, **Folder view**, and **Account view**.

Use UNC paths where possible:

```text
\\fileserver01\Finance
\\fileserver01\HR
```

For a first validation, scan one small representative root. After confirming that the workstation, account, modules, and database location work as expected, expand the scope.

## Operations guide

### Create, open, and select scans

The top bar controls the active database and scan. Opening a database validates the ShareACL tables and applies supported additive migrations. The current scan determines the data available in the reporting views.

New scans report progress in two phases:

- **Counting** estimates folder count and completion time.
- **Running** records folders, ACLs, owners, inheritance state, and scan errors.

Use **Run resolver…** to resolve outstanding principals and group memberships for the current scan or the whole database without running another collection.

While resolution is running, the GUI reports the current phase and item, elapsed time, recent activity, and the child process ID. If progress stops for an extended period, the status changes to indicate that the process is still alive but may be waiting on Active Directory, the database, or may have stalled.

Folder, Account, and Findings queries load in the background; ShareACL shows a busy overlay while results are being retrieved.

### Folder view

Use **Folder view** to investigate a path or permission structure.

1. Enter part of a path and press <kbd>Enter</kbd>, or choose **Refresh**.
2. Optionally select **Broken inheritance only** or **Explicit ACEs only**.
3. Select a folder to inspect its trustee, SID, type, rights, inheritance, and source details.
4. Choose **Export CSV…** to export the current filtered set.

Folder CSV exports include the trustee/ACE detail needed for review:

- Scan roots list their recorded ACEs, including inherited ACEs.
- Inherited child folders include an **Inherited from parent** row, followed by any explicit ACE rows.
- Broken-inheritance folders include one row per ACE.
- Inheritance that originates above the scan root is labelled **Parent out of scope**.

#### Folder tree export

Choose **Export tree…** to save the scan’s folder hierarchy as a visual tree. The export reads the selected scan, not the current filter, and runs in the background.

| Option | Choices |
| --- | --- |
| **Start at** | **All scan roots**, or the **Selected folder** and its subfolders. |
| **Folders** | **All folders**, or **Permission changes only**: folders with broken inheritance, explicit ACEs, or scan errors, plus the parent folders that connect them. Connecting folders are marked *context*. |
| **Depth limit** | Blank for unlimited. `0` exports only the starting folders. |
| **Include ACE details** | Lists every ACE for starting folders and folders with inheritance disabled, and the explicit ACEs for other folders, matching the CSV export. |
| **Format** | **Interactive HTML** or **Text diagram**. |

Each folder is marked **NO INHERIT** (inheritance disabled), **EXPLICIT n** (explicit ACEs), **ERROR** (scan error), or **REPARSE** (reparse point, not descended). Folders left out by the depth limit or the permission-changes filter are counted on their parent as *n more subfolders not shown*, so an export never omits folders silently.

- **Interactive HTML** is a single file that works offline in any modern browser. It loads no external resources and its content security policy blocks network access. Expand folders, search full paths, reveal every permission change, switch between light and dark mode, and select a folder to see its owner, flags, and ACEs. Click any group (trustee or folder owner) to inspect its direct members in a modal, filter members, and drill down into nested groups using breadcrumbs and the back button. Group memberships come from the resolver; re-run the resolver on older databases to populate per-group rows for nested drill-down. Search and **Reveal changes** list at most 20,000 folders at a time and say when results were limited.
- **Text diagram** is a UTF-8 tree drawn with box characters, suitable for tickets and email.

Both formats show the scan’s error count. If a scan counted explicit ACEs that it did not record (scans collected before v1.0 skipped ACEs for SIDs without an account name), the export says so on the affected folders instead of implying they have none.

Exports are limited to 200,000 folders. Narrow a larger export with a starting folder, a depth limit, or permission changes only. The output file is written only when the export succeeds. Replacing an existing export keeps that file’s permissions and attributes, which matters because the export is a permission map of the share: the new report is staged in a temporary file that already carries the existing file’s permissions, and if those permissions cannot be read the export fails without writing anything. If the existing file is encrypted (EFS), the temporary file is encrypted before anything is written to it; if it cannot be, the export fails and the file is left unchanged. If the previous version cannot be deleted afterwards (for example a scanner holds it open), the export still succeeds and the leftover hidden `.shareacl-tree-*.bak` file is named in the status bar and in **Recent errors**.

**Export tree…** is unavailable while an export runs. Leaving Folder view, refreshing or changing the scan, opening a different database, or finishing a **New scan** or **Run resolver** cancels a running export; the cancellation is recorded in **Recent errors** and the status bar says whether the file was changed. Closing ShareACL also cancels a running export, without a record; an existing file is left unchanged unless the export had already finished writing it. **Open the file when the export finishes** opens `.html`, `.htm`, and `.txt` files only.

The export never changes the database’s contents, and the database may be on a UNC path. It never replaces or deletes a SQLite database, write-ahead log (`-wal`), or rollback journal (`-journal`), whichever path reaches it, including one moved to the output path while the export runs. If such a file cannot be put back safely, it is kept beside the output as a `.shareacl-tree-*.bak` file and the error names it.

### Account view

Use **Account view** to find recorded ACEs that match a principal directly or through a group. Its result count and CSV describe matching ACEs. Live effective access checks the current filesystem.

1. Choose **Pick principal…**.
2. Search the resolved database identities or Active Directory. The search box receives focus automatically; double-click a result to select it.
3. Filter by path or restrict the historical matches to Allow and/or explicit ACEs. The Allow filter hides Deny matches.
4. Review the **Via** column and membership chain to understand direct and group-derived access.
5. Select a result and use **Live effective access** when a current filesystem check is needed.

The resolver is important here: without resolved group membership, Account view cannot show access granted through groups.

### Findings

Use **Findings** as a first-pass permission review. It groups and prioritises patterns including:

- Orphaned SIDs confirmed by a deleted Active Directory object or an unmapped SID absent from its own domain
- Trustees awaiting a conclusive identity lookup
- Everyone exposure
- Non-admin Full Control
- Explicit Full Control for administrative principals
- Unreachable folders
- Broad principal exposure
- Direct user ACEs
- Deny ACEs
- Scan errors

Select a catalogue item to load its matching rows. Depending on the finding, you can open a selected path in Folder view, copy its path, export the rows, or pre-fill ACL Swap with a selected trustee and scope. ACL Swap opens in **Remove without replacement** mode for an orphaned SID, because it has no account left to keep.

### Recent errors

When a GUI operation reports an error, **Recent errors (n)** appears in the status bar. Select it to review the session log, including timestamps, source, summary, and technical details. Entries can be copied or cleared; the in-memory log is capped at 500 entries and 32 KiB of detail per entry.

### ACL Swap

ACL Swap changes the explicit ACEs of one principal, the source, within a folder scope. Choose an **Action**:

- **Replace with target** replaces the source’s explicit ACEs with equivalent ACEs for another principal.
- **Remove without replacement** removes the source’s explicit ACEs and adds nothing. Use it to clean up orphaned SIDs or remove a principal that should no longer have access.

ACL Swap changes only the source’s explicit ACEs; remove or replace a principal at the folder where its ACE is explicit. Writing a folder that inherits permissions re-applies inheritance from its current parent, as any Windows permissions editor does, so inherited ACEs that no longer match the parent (for example after a folder was moved within the volume) are reset for every principal on that folder and below it. A database is always required so the operation can be recorded, even when discovery uses the live filesystem.

Live-walk discovery runs in the background and reports folders scanned, matches, and enumeration errors while the application remains responsive.

1. Open **ACL Swap**, choose the action, then choose a source principal, a target principal (Replace only), and a scope.
2. Use **Loaded scan** to find candidate folders from the selected scan. Use **Live filesystem** to discover current candidates, including files when **Include files in live walk** is enabled. Both skip paths that pass through a junction or other reparse point. Case-sensitive folders (rare on Windows file servers) are only partly supported: a scope whose path passes through a folder holding names that differ only by case is refused (**The scope is ambiguous**) at preview and again before Execute writes, and inside a scope only one of two folders whose names differ only by case is previewed and changed.
3. Choose **Preview (dry run)** and review the live explicit rules. If a source rule changes before execution, the path requires a new preview. ShareACL also re-reads each path’s permissions immediately before writing and leaves the path unchanged if anything changed while the write was prepared (**Permissions changed while the change was being prepared**). Windows has no compare-and-swap for permissions, so an edit made in the same instant can still be overwritten. Changing the action, principals, scope, or discovery options discards the preview.
4. Type `APPLY` to replace or `REMOVE` to remove, in capitals, then choose **Execute**.
5. Choose **Verify** to confirm the live permissions match the run.

#### Removal safety

A removal is blocked, marked in the preview, and skipped by Execute without a change when, after the write:

- no other principal would keep an Allow ACE that applies to the path itself (**Blocked: no Allow rules would remain**), or
- the removed ACE passed access down to subfolders or files and no other principal’s Allow ACE would pass access down as far (**Blocked: subfolders or files would be left without Allow rules**).

The check judges the DACL as the write will leave it, including the inheritance it will receive from the parent folder, so ACEs inherited before a folder was moved do not count. The source’s own ACEs never count as remaining access. If a written DACL nevertheless has no Allow ACE for another principal, ShareACL restores the original rules in one write and reports the path as failed. If the written DACL cannot be read back, usually because the removal took away the operator’s own access, the removal is kept and reported as failed and unchecked; verify it with an account that can read the path.

#### Propagation and Verify

Windows silently skips subfolders and files it cannot update when a changed DACL propagates. After each replacement or removal of an inheritable rule, ShareACL checks the whole inheriting subtree, including folders below a folder with its own rule for the source, and compares each subfolder, and each file when the rule applies to files, with what its own parent passes down. Inherited copies of the source rules that the parent no longer passes down are reported: the path fails with the first example. On large trees this check can take as long as the write itself, and longer when the scope has many nested rules for the source; progress appears in the status bar.

Verify reports one status per executed path:

| Status | Meaning |
| --- | --- |
| **OK** | No explicit source rules remain, the target rules match the run (Replace), and no descendant still inherits the source rules. |
| **SOURCE_REMAINS** | Explicit source rules are back on the path. |
| **TARGET_MISMATCH** | The explicit target rules differ from those the run wrote (Replace). |
| **INHERITED_SOURCE_REMAINS** | Some descendants still inherit the source rules. Reset their permissions, then verify again. |
| **UNVERIFIED** | The path is correct, but some descendants could not be read, or hold source ACEs (object or unknown ACE types) that could not be compared. Conditional ACEs are compared by their condition as well as their rights. |
| **NOT_APPLIED** / **ERROR** | The path was not changed, or could not be checked. |

Swap activity, including the action and the exact source rules approved for each path, is written to the database and to `ShareAcl.GUI\Logs\swap-audit.jsonl`. The recorded rules make a removal reconstructable. Each path’s database record, with its approved rules, is written before the path is changed and completed afterwards, so a run that stops part-way still lists every path it may have changed; such a path reads **Not completed: the outcome of this path was not recorded**. If the audit log cannot be written, the run stops.

## Operational safety

- Run ACL Swap as an administrator where possible. Successful writes still depend on the caller’s rights to the target folders.
- Do not use ACL Swap against a drive root or share root without a clear, approved change request.
- Preview every change. If the preview is broader than expected, stop and narrow the scope.
- The tool blocks selected dangerous well-known SID substitutions and removals unless an override is explicitly selected, and it will not use broad identities such as Everyone or Authenticated Users as a target.
- Removing a principal can remove access that users rely on, and removing its Deny ACEs lifts the restrictions they imposed. Review the source ACEs in the preview, including any Deny entries, before typing `REMOVE`.
- A completed scan is historical evidence. Use **Live effective access** or **Verify** when you need to validate the filesystem’s current state.
- Keep the database in a location that can be backed up and is not being written by another process.

## Command-line use

The collector, resolver, and folder tree export can run without the GUI. Each script exits with code 0 on success and 1 on failure.

Collect one or more roots:

```powershell
pwsh -NoProfile -File .\Invoke-ShareAclCollector.ps1 `
  -RootPath "\\fileserver01\Finance","\\fileserver01\HR" `
  -Database "C:\Temp\shareacl.db"
```

Resolve outstanding principals and group memberships:

```powershell
pwsh -NoProfile -File .\Invoke-ShareAclResolver.ps1 `
  -Database "C:\Temp\shareacl.db"
```

Resume a specific interrupted scan using its ID from the scan list:

```powershell
pwsh -NoProfile -File .\Invoke-ShareAclCollector.ps1 `
  -Database "C:\Temp\shareacl.db" `
  -Resume -ScanId 42
```

Limit depth for a smaller test scan:

```powershell
pwsh -NoProfile -File .\Invoke-ShareAclCollector.ps1 `
  -RootPath "\\fileserver01\Finance" `
  -Database "C:\Temp\shareacl-test.db" `
  -MaxDepth 3
```

Export the most recent completed scan as an interactive folder tree that shows only permission changes, with ACE detail:

```powershell
pwsh -NoProfile -File .\Invoke-ShareAclTreeExport.ps1 `
  -Database "C:\Temp\shareacl.db" `
  -OutFile "C:\Temp\finance-tree.html" `
  -ChangesOnly -IncludeAces
```

Export part of a specific scan as a text diagram, three levels deep:

```powershell
pwsh -NoProfile -File .\Invoke-ShareAclTreeExport.ps1 `
  -Database "C:\Temp\shareacl.db" -ScanId 42 `
  -RootPath "\\fileserver01\Finance\Projects" -MaxDepth 3 `
  -OutFile "C:\Temp\projects-tree.txt"
```

The format follows the file extension (`.html` or `.htm` for HTML, anything else for text) unless `-Format Html` or `-Format Text` is given. The export never changes the database’s contents. When no other program has the database open, SQLite merges pending `-wal` data into the database file as the export finishes and removes the `-wal` and `-shm` files; to keep copied evidence byte-for-byte unchanged, make the database file read-only first and the export opens it read-only. An existing output file is replaced only with `-Force`, and a file that someone else creates while the export runs is never replaced. An export never replaces or deletes a SQLite database, write-ahead log, or rollback journal, whichever path reaches it. An export that succeeds but has to leave a file behind still exits 0 and prints a `Warning:` line naming the file on standard error.

## Troubleshooting

### The GUI does not start

Confirm that `pwsh` is PowerShell 7, then check that PSSQLite is available:

```powershell
pwsh -NoProfile -Command '$PSVersionTable.PSVersion; Get-Module -ListAvailable PSSQLite'
```

Run the launcher from a PowerShell 7 terminal and check the displayed error for a missing module or assembly.

If you are having unexplained issues with your version of PowerShell 7, please update to the latest before reporting an issue.

### The scan reports access-denied errors

The account could not read one or more folders. The rest of the scan can still be useful, but the inaccessible paths are audit gaps. Use an account with sufficient read access if those paths must be included.

### Findings show SIDs instead of names

Run the resolver from **Run resolver…** or execute `Invoke-ShareAclResolver.ps1` against the database.

### An older scan has no folder owners or is missing orphaned SIDs

Scans collected by releases before v1.0 did not record folder owners, and skipped ACEs whose trustee SID has no account name: orphaned, untrusted-domain, app-package, and capability SIDs. The scan errors list those ACEs as *Skipped ACE with unresolvable trustee*, and folder tree exports note them as counted but not recorded. Run a new scan of the affected roots, then the resolver, to capture them.

### Account view does not show expected group access

Run the resolver and confirm the workstation can query Active Directory. Group membership comes from the resolver, not the collector.

### ACL Swap preview is slow

Prefer **Loaded scan** discovery. **Live filesystem** reads the filesystem directly and can be slow on large trees.

### ACL Swap Execute or Verify is slow

Changing an inheritable rule propagates through the whole subtree, and ShareACL then checks that subtree for skipped descendants. Both take longer on large trees and over SMB. Narrow the scope, or change the rule at a lower folder.

## Project status

ShareACL v1.0.1 is focused on safe permission discovery, investigation, and controlled substitution or removal. See the [CHANGELOG](CHANGELOG) for release detail and [Issues](https://github.com/abyssalstructures/shareacl/issues) for planned work.

The release identifier is maintained in the repository-level [VERSION](VERSION) file. The GUI reads this single source of truth and includes it in the main window title automatically.

The tool comes with no support and is distributed AS-IS. No liability for damage caused by using or misusing the tool is accepted by Stellar Systems or any of the contributors.

## License

Copyright 2026 abyssalstructures. Licensed under the [Apache License, Version 2.0](LICENSE).
