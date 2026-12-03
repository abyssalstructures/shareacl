#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $EmptyDatabase,
    [Parameter(Mandatory)] [string] $RecordedDatabase
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

function Assert-Shell([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Invoke-Button($Window, [string]$Name) {
    $button = $Window.FindName($Name)
    Assert-Shell ($button.IsVisible -and $button.IsEnabled) "Unavailable button: $Name"
    $button.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent))
}

# Run inside the real shell's modal dispatcher so this covers the production
# click handlers and their ordering when a database is opened.
$testResult = @{ Completed = $false; Failure = $null }
$exercise = {
    $window = [Windows.Application]::Current.MainWindow
    try {
        $window.ShowInTaskbar = $false
        $window.Left = -10000
        $model = $window.DataContext
        $model | Add-Member -NotePropertyName ReportedError -NotePropertyValue $null
        $model | Add-Member -Force -MemberType ScriptMethod -Name ShowError -Value {
            param($Title, $Message)
            $this.ReportedError = "$Title - $Message"
        }
        $welcome = $window.FindName('WelcomePanel')
        $editor = $window.FindName('DatabaseEditor')
        Assert-Shell ($welcome.IsVisible -and -not $editor.IsVisible) 'Expected the initial database prompt.'
        Invoke-Button $window 'BtnWelcome'
        Assert-Shell $editor.IsVisible 'The welcome action did not open the path editor.'
        $window.FindName('TxtDbPath').Text = $EmptyDatabase
        Invoke-Button $window 'BtnOpenDb'
        Assert-Shell ($welcome.IsVisible -and -not $editor.IsVisible -and $model.DbPath -eq $EmptyDatabase -and
            $window.FindName('BtnWelcome').Content -eq 'New scan…') 'Expected the first-scan prompt for an empty database.'

        Invoke-Button $window 'BtnDatabase'
        $window.FindName('TxtDbPath').Text = $RecordedDatabase
        Invoke-Button $window 'BtnOpenDb'
        $findings = $window.FindName('NavFindings')
        Assert-Shell ($null -ne $model.CurrentScanId -and $model.CurrentPageName -eq 'FindingsView' -and
            [Windows.Controls.Primitives.Selector]::GetIsSelected($findings) -and -not $welcome.IsVisible) 'The first scan did not open Findings.'
        Assert-Shell (-not $model.ReportedError) "Unexpected shell error: $($model.ReportedError)"

        $model.Navigate('MissingRegressionTestView')
        Assert-Shell ($model.ReportedError -like 'Page load failed*' -and $null -eq $model.CurrentPage -and
            $welcome.IsVisible -and -not [Windows.Controls.Primitives.Selector]::GetIsSelected($findings)) 'Failed navigation did not restore the welcome actions.'
        $model.ReportedError = $null
        Invoke-Button $window 'BtnWelcome'
        Assert-Shell ($model.CurrentPageName -eq 'FindingsView' -and -not $welcome.IsVisible -and -not $model.ReportedError) 'The welcome action did not recover Findings.'
        $testResult.Completed = $true
    } catch {
        $testResult.Failure = $_
    } finally {
        $window.Close()
    }
}.GetNewClosure()

[void][Windows.Threading.Dispatcher]::CurrentDispatcher.BeginInvoke(
    [Windows.Threading.DispatcherPriority]::ApplicationIdle, [Action]$exercise)
& (Join-Path (Split-Path $PSScriptRoot) 'ShareAcl.GUI/Start-ShareAclGui.ps1')
if ($testResult.Failure) { throw $testResult.Failure }
Assert-Shell $testResult.Completed 'The shell closed before the navigation test ran.'
