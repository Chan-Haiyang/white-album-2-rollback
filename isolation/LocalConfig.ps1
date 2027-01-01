#requires -Version 7.0
# Only data is read from the untracked local settings file.
function Get-WA2LocalConfig {
    $configFile=Join-Path (Split-Path -Parent $PSScriptRoot) 'wa2.local.json'
    if (![IO.File]::Exists($configFile)) {
        throw 'Missing private wa2.local.json. See README.md. Source checks do not need a game or configuration.'
    }
    $value=Get-Content -LiteralPath $configFile -Raw -Encoding utf8 -ErrorAction Stop |
        ConvertFrom-Json -AsHashtable -ErrorAction Stop
    foreach ($key in @('Game','Backup')) {
        if ($value[$key] -isnot [string] -or $value[$key] -notmatch '^[A-Za-z]:\\[^\\]' -or
            [IO.Path]::GetFullPath($value[$key]) -ine $value[$key]) {
            throw "Expected an absolute local folder for $key."
        }
    }
    if ($value.Game -ieq $value.Backup -or $value.ManifestSha256 -isnot [string] -or
        $value.ManifestSha256 -notmatch '^[a-f0-9]{64}$') {throw 'Invalid backup or manifest pin.'}
    return $value
}
