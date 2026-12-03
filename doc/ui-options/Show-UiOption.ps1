#Requires -Version 7.0
<#
.SYNOPSIS
Opens a ShareACL design study or writes a PNG of its WPF content.
.EXAMPLE
pwsh -STA -File .\doc\ui-options\Show-UiOption.ps1 -Option Workbench
.EXAMPLE
pwsh -STA -File .\doc\ui-options\Show-UiOption.ps1 -Option Console -ExportPng
#>
[CmdletBinding()]
param(
    [ValidateSet('Workbench', 'Console', 'Review')]
    [string]$Option = 'Workbench',
    [switch]$ExportPng
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or [Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    throw 'Run this WPF preview on Windows with pwsh -STA.'
}
Add-Type -AssemblyName PresentationFramework

$scan = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'sample-scan.json') -Raw | ConvertFrom-Json
foreach ($severity in 'High', 'Medium', 'Info') {
    $total = ($scan.Catalogue | Where-Object Severity -EQ $severity | Measure-Object Count -Sum).Sum
    $scan | Add-Member -NotePropertyName "${severity}Count" -NotePropertyValue ([int]$total)
    $weight = [Windows.GridLength]::new($total, [Windows.GridUnitType]::Star)
    $scan | Add-Member -NotePropertyName "${severity}Weight" -NotePropertyValue $weight
}

$reader = [Xml.XmlReader]::Create((Join-Path $PSScriptRoot "$Option.xaml"))
try {
    $view = [Windows.Markup.XamlReader]::Load($reader)
} finally {
    $reader.Dispose()
}

$width = 1280
$height = 800
$view.DataContext = $scan
$view.Width = $width
$view.Height = $height
$view.UseLayoutRounding = $true
[Windows.Media.TextOptions]::SetTextFormattingMode($view, 'Display')

if ($ExportPng) {
    $size = [Windows.Size]::new($width, $height)
    $view.Measure($size)
    $view.Arrange([Windows.Rect]::new($size))
    $view.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::ApplicationIdle)
    $view.UpdateLayout()

    $bitmap = [Windows.Media.Imaging.RenderTargetBitmap]::new(
        $width, $height, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($view)
    $encoder = [Windows.Media.Imaging.PngBitmapEncoder]::new()
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $path = Join-Path $PSScriptRoot "$Option.png"
    $stream = [IO.File]::Create($path)
    try {
        $encoder.Save($stream)
    } finally {
        $stream.Dispose()
    }
    Get-Item -LiteralPath $path
    return
}

$frame = [Windows.Controls.Viewbox]::new()
$frame.Child = $view
$frame.Stretch = 'Uniform'
$window = [Windows.Window]::new()
$window.Title = "ShareACL | $Option design preview | Sample data"
$window.WindowStartupLocation = 'CenterScreen'
$window.Width = [Math]::Min($width + 16, [Windows.SystemParameters]::WorkArea.Width)
$window.Height = [Math]::Min($height + 40, [Windows.SystemParameters]::WorkArea.Height)
$window.Background = $view.Background
$window.Content = $frame
[void]$window.ShowDialog()
