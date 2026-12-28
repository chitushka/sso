# Выполнять на защищённом узле с настроенным профилем AWS CLI и доступом к БД.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d{4}-\d{2}$')][string]$Month,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$')][string]$Bucket,
    [Parameter(Mandatory)][string]$Directory,
    [string]$Api = 'sso-api',
    [switch]$Prune
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Directory).Path
$base = "audit-$Month-$([guid]::NewGuid().ToString('N'))"
$source = Join-Path $root "$base.jsonl"
$restored = Join-Path $root "$base.restored"
$result = & $Api audit-archive export $Month $source
if ($LASTEXITCODE -ne 0 -or $result -notmatch '^events=(\d+) sha256=([a-f0-9]{64}) retain_until=(\S+)$') {
    throw 'Ошибка выгрузки аудита'
}
if ($Matches[1] -eq '0') { throw 'Пустой месяц, очистка отменена' }
$digest = $Matches[2]
# Запас на передачу, проверку и округление времени хранилищем.
$until = [DateTimeOffset]::Parse($Matches[3]).UtcDateTime.AddDays(1)
$expiry = $until.ToString('yyyy-MM-ddTHH:mm:ssZ')
$key = "audit/$Month/$digest.jsonl"
function Invoke-ArchiveStorage {
    param([string[]]$Arguments)
    $response = & aws s3api @Arguments --no-cli-pager --output json
    if ($LASTEXITCODE -ne 0) { throw 'Ошибка защищённого хранилища' }
    return ($response | ConvertFrom-Json)
}
$location = @('--bucket', $Bucket, '--key', $key)
$put = Invoke-ArchiveStorage (@('put-object') + $location + @(
    '--body', $source, '--checksum-algorithm', 'SHA256', '--server-side-encryption', 'AES256',
    '--object-lock-mode', 'COMPLIANCE', '--object-lock-retain-until-date', $expiry
))
if (!$put.VersionId -or $put.VersionId -eq 'null') { throw 'Хранилище не вернуло версию объекта' }
$version = $location + @('--version-id', $put.VersionId)
$lock = Invoke-ArchiveStorage (@('get-object-retention') + $version)
if ($lock.Retention.Mode -ne 'COMPLIANCE' -or [DateTimeOffset]::Parse($lock.Retention.RetainUntilDate).UtcDateTime -lt $until) {
    throw 'Не подтверждён срок неизменяемого хранения'
}
$null = Invoke-ArchiveStorage (@('get-object') + $version + @($restored))
& $Api audit-archive verify $Month $restored $digest
if ($LASTEXITCODE -ne 0) { throw 'Не удалось восстановить архив' }
Write-Output "s3://$Bucket/$key version=$($put.VersionId) retain_until=$expiry"
if ($Prune) {
    & $Api audit-archive prune $Month $restored $digest
    if ($LASTEXITCODE -ne 0) { throw 'Удаление из базы не подтверждено' }
}
