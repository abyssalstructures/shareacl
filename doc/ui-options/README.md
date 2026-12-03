# ShareACL redesign options

These three PowerShell/WPF design studies show the same moment in the Findings view. Scan #042 has six Allow ACEs for Everyone. The first result, `\\FS-01\Shares\Archive`, is selected. The screenshots use fictional data.

For comparison, see the [original Findings view](../images/shareacl_findings_example.png).

| Option | Best fit | Layout trade-off |
| --- | --- | --- |
| **Workbench** | Daily administration. The left rail keeps the views and operations visible, and the catalogue sits beside the ACE table. | The two navigation columns leave less room for long paths. |
| **Console** | Inspecting deep UNC paths. A full-width table keeps the path, rights, ACE type, and inheritance together. The selected entry’s trustee and SID sit below. | The catalogue folds into a selector, so comparing finding categories takes another step. |
| **Review desk** | Triaging a scan. All ten finding categories, severities, and counts line up beside an explanation and the matching paths. | The results table shows paths and rights. The other two layouts also surface ACE type and inheritance. |

### Workbench

![Workbench with persistent navigation, catalogue and ACE table](Workbench.png)

### Console

![Dark Console with a wide path table and selected-entry inspector](Console.png)

### Review desk

![Review desk with a findings ledger and focused detail pane](Review.png)

## Preview on Windows

Run from the repository root with PowerShell 7. Choose `Workbench`, `Console`, or `Review`.

```powershell
pwsh -STA -File .\doc\ui-options\Show-UiOption.ps1 -Option Workbench
```

The preview loads loose XAML and a shared JSON fixture. The controls illustrate a single review state. Database, scan, and ACL actions are illustrative.

Add `-ExportPng` to regenerate the selected option’s 1280 × 800 screenshot beside its XAML file.
