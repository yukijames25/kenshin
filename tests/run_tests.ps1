# powershell -ExecutionPolicy Bypass -File tests\run_tests.ps1
# 1) 正解表（tests/fixtures）の判定がすべて期待どおりか
# 2) kenshin.ps1 が設定を変えるコマンドを一つも使っていないか（構文解析で全コマンドを列挙して確かめる）
# 3) （-Live を付けたとき）この PC で実際に最後まで動くか
param([switch]$Live)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
. (Join-Path $root 'kenshin.ps1')
$script:passed = 0; $script:failed = 0
function Check($name, $cond, $detail) {
  if ($cond) { $script:passed++; Write-Host "  ok   $name" }
  else { $script:failed++; Write-Host "  FAIL $name"; if ($detail) { Write-Host "       $detail" } }
}

Write-Host '1. 正解表（架空の PC 5台 × チェックリスト19項目）'
$today = [datetime]'2026-11-29'
$total = 0; $agree = 0
foreach ($fx in Get-ChildItem (Join-Path $root 'tests\fixtures') -Filter *.json) {
  $f = Get-Content -Raw -Encoding UTF8 $fx.FullName | ConvertFrom-Json
  $res = Evaluate-Facts $f $today
  $bad = @()
  foreach ($p in $f._expect.PSObject.Properties) {
    $total++
    $item = $res.items | Where-Object { $_.id -eq $p.Name }
    if ($item -and $item.verdict -eq $p.Value) { $agree++ } else { $bad += "$($p.Name): 期待 $($p.Value) 実際 $(if ($item) { $item.verdict } else { 'なし' })" }
  }
  if ($f._extra.evidence) {
    foreach ($p in $f._extra.evidence.PSObject.Properties) {
      $item = $res.items | Where-Object { $_.id -eq $p.Name }
      if (-not ($item -and (($item.evidence -join ' ') -match [regex]::Escape($p.Value)))) { $bad += "$($p.Name) の根拠に「$($p.Value)」がない" }
    }
  }
  if ($f._extra.reference) {
    $n = @($res.reference | Where-Object { $_.level -eq '注意' }).Count
    if ($n -ne [int]$f._extra.reference.'注意') { $bad += "参考の注意 期待 $($f._extra.reference.'注意') 実際 $n" }
  }
  if ($f._extra.letter) {
    $letter = Build-VendorLetter $f $res
    foreach ($w in $f._extra.letter) { if ($letter -notmatch [regex]::Escape($w)) { $bad += "依頼文に「$w」がない" } }
  }
  if ($f._extra.next) {
    foreach ($p in $f._extra.next.PSObject.Properties) {
      $item = $res.items | Where-Object { $_.id -eq $p.Name }
      if (-not ($item -and $item.next -match [regex]::Escape($p.Value))) { $bad += "$($p.Name) の次にすることに「$($p.Value)」がない" }
    }
  }
  Check $fx.BaseName ($bad.Count -eq 0) ($bad -join ' / ')
  $html = Build-Html $f $res
  Check "$($fx.BaseName) の報告書（HTML）を作れる" ($html -match '<table>' -and $html -match '依頼文') ''
}
Write-Host "     判定の一致 $agree / $total"
Check '19項目すべてを毎回出す' ((Evaluate-Facts $f $today).items.Count -eq 19) ''

Write-Host '2. 読み取り専用であることを構文解析で確かめる'
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'kenshin.ps1'), [ref]$tokens, [ref]$errs)
Check '構文エラーがない' ($errs.Count -eq 0) ($errs -join '; ')
$cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique
$allowed = @('Get-ItemProperty','Get-HotFix','Get-LocalUser','Get-LocalGroupMember','Get-Service','Get-NetFirewallProfile','Get-CimInstance',
  'Get-MpComputerStatus','Get-BitLockerVolume','Get-Content','Get-Date','Get-ChildItem','Where-Object','ForEach-Object','Select-Object','Sort-Object',
  'Measure-Object','ConvertFrom-Csv','ConvertFrom-Json','ConvertTo-Json','Out-File','Write-Host','Test-Path','Join-Path','Split-Path',
  'Start-Process','New-Item','Remove-Item','net','secedit','auditpol',
  # kenshin.ps1 自身の関数
  'Try-Get','Get-RegValue','Test-IsAdmin','Get-NetAccountsPolicy','Get-PasswordComplexity','Get-AuditLogon','Get-InstalledProgramNames',
  'Collect-Facts','DaysBetween','New-Item-Result','Get-OsSupport','Evaluate-Facts','HtmlEnc','Build-VendorLetter','Build-Html','Num')
$unexpected = @($cmds | Where-Object { $allowed -notcontains $_ })
Check 'kenshin.ps1 が使うコマンドはすべて読み取り系（許可リストのみ）' ($unexpected.Count -eq 0) ($unexpected -join ', ')
# 書き込みに使うコマンドは、結果フォルダ・一時ファイル以外に向いていないか
$src = Get-Content -Raw -Encoding UTF8 (Join-Path $root 'kenshin.ps1')
Check 'secedit は /export だけ（/configure を使わない）' (($src -match 'secedit /export') -and ($src -notmatch 'secedit /configure')) ''
Check 'auditpol は /get だけ（/set を使わない）' (($src -match 'auditpol /get') -and ($src -notmatch 'auditpol /set')) ''
Check 'net は accounts の表示だけ' (-not ($src -match 'net (user|localgroup|share|accounts /)')) ''
Check 'Remove-Item は自分が作った一時ファイルだけ' (@([regex]::Matches($src, 'Remove-Item \$tmp')).Count -eq 1 -and @([regex]::Matches($src, 'Remove-Item')).Count -eq 1) ''

if ($Live) {
  Write-Host '3. この PC で実際に動かす（読み取りのみ）'
  $out = Join-Path $root 'local\live'
  $errFile = Join-Path $env:TEMP 'kenshin-live-err.txt'
  $p = Start-Process powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $root 'kenshin.ps1'), '-NoOpen', '-OutDir', $out -Wait -PassThru -NoNewWindow -RedirectStandardError $errFile -RedirectStandardOutput (Join-Path $env:TEMP 'kenshin-live-out.txt')
  $errText = (Get-Content -Raw $errFile -ErrorAction SilentlyContinue)
  Check '実行中にエラーを出さない' ([string]::IsNullOrWhiteSpace($errText)) $errText
  $j = Get-ChildItem $out -Filter *.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  $d = Get-Content -Raw -Encoding UTF8 $j.FullName | ConvertFrom-Json
  Check '最後まで動き、19項目を出した' ($d.result.items.Count -eq 19) ''
  $v6 = ($d.result.items | Where-Object { $_.id -eq '2-⑥' }).evidence -join ' '
  Check 'この PC の Windows の版を判定できた' ($v6 -notmatch '判定できませんでした') $v6
}

Write-Host ""
Write-Host "$script:passed passed, $script:failed failed"
if ($script:failed) { exit 1 }
