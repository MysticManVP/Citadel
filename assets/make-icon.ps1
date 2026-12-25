# Draws assets\app.ico: a citadel tower standing on a drive. Windows PowerShell 5.1, System.Drawing only.
param([string]$Out = (Join-Path $PSScriptRoot 'app.ico'))
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

function New-RoundRect([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = 2 * $r
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    $p
}

function New-IconBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.ScaleTransform($size / 256.0, $size / 256.0)

    $back = New-RoundRect 0 0 256 256 52
    $top = [System.Drawing.Color]::FromArgb(255, 37, 132, 246)
    $bottom = [System.Drawing.Color]::FromArgb(255, 20, 52, 140)
    $grad = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.PointF(0, 0)), (New-Object System.Drawing.PointF(256, 256)), $top, $bottom)
    $g.FillPath($grad, $back)
    $white = [System.Drawing.Brushes]::White

    # tower: three merlons on a keep. All edges are multiples of 16, so they are sharp at 16 px.
    foreach ($x in 48, 112, 176) { $g.FillRectangle($white, $x, 32, 32, 40) }
    $g.FillRectangle($white, 48, 64, 160, 32)
    $g.FillRectangle($white, 64, 96, 128, 64)
    if ($size -gt 24) {
        $door = New-RoundRect 108 108 40 72 20
        $g.FillPath($grad, $door)
        $door.Dispose()
    }

    # drive the tower stands on
    $gap = New-Object System.Drawing.SolidBrush($bottom)
    $drive = New-RoundRect 32 176 192 48 12
    $g.FillPath($white, $drive)
    $led = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 34, 197, 94))
    $g.FillRectangle($led, 176, 184, 32, 32)
    if ($size -gt 24) { $g.FillRectangle($gap, 52, 194, 88, 12) }

    $led.Dispose(); $gap.Dispose(); $grad.Dispose(); $back.Dispose(); $drive.Dispose(); $g.Dispose()
    $bmp
}

# 256 is stored as PNG; smaller sizes as 32-bit bitmaps, which every icon loader understands.
function Get-EntryBytes([System.Drawing.Bitmap]$bmp) {
    $ms = New-Object System.IO.MemoryStream
    $n = $bmp.Width
    if ($n -ge 256) {
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    } else {
        $w = New-Object System.IO.BinaryWriter($ms)
        $w.Write([int]40); $w.Write([int]$n); $w.Write([int](2 * $n))
        $w.Write([int16]1); $w.Write([int16]32)
        foreach ($i in 1..6) { $w.Write([int]0) }
        for ($y = $n - 1; $y -ge 0; $y--) {
            for ($x = 0; $x -lt $n; $x++) { $w.Write([int]$bmp.GetPixel($x, $y).ToArgb()) }
        }
        $maskRow = [int][math]::Floor(($n + 31) / 32) * 4
        $w.Write((New-Object byte[] ($maskRow * $n)))
        $w.Flush()
    }
    , $ms.ToArray()
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$images = @()
foreach ($s in $sizes) {
    $b = New-IconBitmap $s
    $images += , (Get-EntryBytes $b)
    $b.Dispose()
}

$file = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter($file)
$w.Write([int16]0); $w.Write([int16]1); $w.Write([int16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $dim = [byte]($sizes[$i] % 256)
    $w.Write($dim); $w.Write($dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([int16]1); $w.Write([int16]32)
    $w.Write([int]$images[$i].Length); $w.Write([int]$offset)
    $offset += $images[$i].Length
}
foreach ($img in $images) { $w.Write([byte[]]$img) }
$w.Flush()
[System.IO.File]::WriteAllBytes($Out, $file.ToArray())
Write-Host "Wrote $Out ($($file.Length) bytes)"
