param([ValidateSet("status", "scan")][string]$Mode = "status", [string]$LanguageTag = "ko")
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

# Windows PowerShell 5.1 supplies the WinRT projection used by the OS OCR API.
# Read image bytes from stdin; the helper never opens a document or writes a file.
try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
    $languages = @([Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages | ForEach-Object { $_.LanguageTag })
    if ($Mode -eq "status") {
        [Console]::Write((ConvertTo-Json -Compress -InputObject @{languages=$languages}))
        exit 0
    }
    $null = [Windows.Globalization.Language, Windows.Globalization, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
    $null = [Windows.Storage.Streams.IRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime]
    $null = [Windows.Media.Ocr.OcrResult, Windows.Foundation, ContentType=WindowsRuntime]
    $asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq "AsTask" -and $_.IsGenericMethod -and
        $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    } | Select-Object -First 1
    function Get-AsyncResult($operation, [Type]$type) {
        $task = $asTask.MakeGenericMethod($type).Invoke($null, @($operation))
        $task.Wait()
        return $task.Result
    }
    $memory = [System.IO.MemoryStream]::new()
    [Console]::OpenStandardInput().CopyTo($memory)
    $memory.Position = 0
    $stream = [System.IO.WindowsRuntimeStreamExtensions]::AsRandomAccessStream($memory)
    $decoder = Get-AsyncResult ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
    $bitmap = Get-AsyncResult ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
    $language = [Windows.Globalization.Language]::new($LanguageTag)
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($language)
    $result = Get-AsyncResult ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
    $items = [System.Collections.Generic.List[object]]::new()
    $total = 0
    foreach ($line in $result.Lines) {
        $words = @($line.Words)
        if (-not $words.Count) { continue }
        $total += $line.Text.Length
        if ($items.Count -ge 200 -or $total -gt 20000) { throw "OCR_LIMIT" }
        $left = [double]::MaxValue
        $top = [double]::MaxValue
        $right = 0
        $bottom = 0
        foreach ($word in $words) {
            $b = $word.BoundingRect
            $left = [Math]::Min($left, $b.X)
            $top = [Math]::Min($top, $b.Y)
            $right = [Math]::Max($right, $b.X + $b.Width)
            $bottom = [Math]::Max($bottom, $b.Y + $b.Height)
        }
        $items.Add(@{text=$line.Text; bbox=@(@($left,$top),@($right,$top),@($right,$bottom),@($left,$bottom))})
    }
    [Console]::Write((ConvertTo-Json -Depth 6 -Compress -InputObject @{items=$items}))
} catch {
    # Do not emit recognized text or the input from exception diagnostics.
    exit 1
}
