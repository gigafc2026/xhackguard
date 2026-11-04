# Captures the XHackGuard window to a PNG so the layout can be checked.
param(
    [string]$Out = "C:\Users\info\XHackGuard\tests\_out\ui.png"
)

Add-Type -AssemblyName System.Drawing, System.Windows.Forms

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W {
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }
}
"@

$proc = Get-Process python -ErrorAction SilentlyContinue |
        Where-Object { $_.MainWindowTitle -like 'XHackGuard*' } |
        Select-Object -First 1

if (-not $proc) {
    Write-Error "XHackGuard window not found"
    exit 1
}

[void][W]::SetForegroundWindow($proc.MainWindowHandle)
Start-Sleep -Milliseconds 700

$rect = New-Object W+RECT
[void][W]::GetWindowRect($proc.MainWindowHandle, [ref]$rect)
$w = $rect.Right - $rect.Left
$h = $rect.Bottom - $rect.Top
Write-Host "window: $w x $h at ($($rect.Left),$($rect.Top))"

$bmp = New-Object System.Drawing.Bitmap $w, $h
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $bmp.Size)

$dir = Split-Path $Out -Parent
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
Write-Host "saved: $Out"
