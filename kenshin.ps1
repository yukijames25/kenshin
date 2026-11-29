<#
  kenshin（健診）— 診療所・薬局の Windows PC を、厚労省「令和8年度版 医療機関・薬局における
  サイバーセキュリティ対策チェックリスト」の項目番号に沿って点検する（読み取り専用）。

  ・設定は一切変えません。読むだけです（Get- 系のコマンドとレジストリの読み取りのみ）。
  ・ネットワークには接続しません。結果は、このスクリプトと同じフォルダの kenshin-結果 に保存します。
  ・管理者として実行すると、監査ポリシーなど読める項目が増えます（読み取りのみ）。

  使い方:  kenshin.bat をダブルクリック
  開発用:  powershell -File kenshin.ps1 -FactsIn tests\fixtures\x.json -OutDir out   （集めた事実から判定だけ行う）
           powershell -File kenshin.ps1 -FactsOnly                                     （事実だけを JSON に保存）
#>
[CmdletBinding()]
param(
  [string]$FactsIn = '',
  [string]$OutDir = '',
  [switch]$FactsOnly,
  [switch]$NoOpen,
  [string]$Today = ''
)

$ErrorActionPreference = 'Continue'
$KenshinVersion = '0.1.0'

# ---------------------------------------------------------------------------
# Windows のサポート期限（Microsoft ライフサイクル、2026-11 時点）
#   HomePro = Home / Pro、Ent = Enterprise / Education
# ---------------------------------------------------------------------------
$WindowsSupport = @(
  @{ Build = 19045; Name = 'Windows 10 22H2';  HomePro = '2025-10-14'; Ent = '2025-10-14' },
  @{ Build = 19044; Name = 'Windows 10 21H2';  HomePro = '2023-06-13'; Ent = '2024-06-11' },
  @{ Build = 22621; Name = 'Windows 11 22H2';  HomePro = '2024-10-08'; Ent = '2025-10-14' },
  @{ Build = 22631; Name = 'Windows 11 23H2';  HomePro = '2025-11-11'; Ent = '2026-11-10' },
  @{ Build = 26100; Name = 'Windows 11 24H2';  HomePro = '2026-10-13'; Ent = '2027-10-12' },
  @{ Build = 26200; Name = 'Windows 11 25H2';  HomePro = '2027-10-12'; Ent = '2028-10-10' }
)

# リモート保守・遠隔操作に使われるソフト（2-② の手がかり。見つかっても「悪い」わけではない）
$RemoteToolPatterns = @('TeamViewer', 'AnyDesk', 'Splashtop', 'ScreenConnect', 'ConnectWise', 'RustDesk', 'LogMeIn',
  'Chrome Remote Desktop', 'UltraVNC', 'TightVNC', 'RealVNC', 'VNC Server', 'RemotePC', 'Zoho Assist', 'ISL Light',
  'Remote Utilities', 'MeshAgent', 'DWAgent', 'Supremo', 'BeyondTrust', 'Bomgar', 'Quick Assist', 'LMIGuardian',
  'RemoteView', 'Remote View', 'Synchroid', 'マジックコネクト', 'MagicConnect', 'TRUSTDELETE')

# ---------------------------------------------------------------------------
# 1. 事実を集める（読み取りのみ）
# ---------------------------------------------------------------------------

function Try-Get([scriptblock]$Block, $Default = $null) {
  try { $r = & $Block; if ($null -eq $r) { return $Default } else { return $r } } catch { return $Default }
}

function Get-RegValue([string]$Path, [string]$Name) {
  try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function Test-IsAdmin {
  try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  } catch { return $false }
}

function Get-NetAccountsPolicy {
  # net accounts の出力は言語で見出しが変わるので、行の順番で読む
  #  1 強制ログオフ / 2 最小有効期間 / 3 最大有効期間 / 4 最小の長さ / 5 履歴 / 6 ロックアウトのしきい値
  $lines = @(net accounts 2>$null | Where-Object { $_ -match ':' })
  if ($lines.Count -lt 6) { return $null }
  function Num($line) { $v = ($line -split ':', 2)[1].Trim(); if ($v -match '^\d+$') { return [int]$v } else { return $null } }
  return @{
    minLength = Num $lines[3]
    maxAgeDays = Num $lines[2]
    lockoutThreshold = Num $lines[5]
  }
}

function Get-PasswordComplexity {
  # secedit は管理者でないと読めない。読めたときだけ使う（一時ファイルに書き出して読む）
  $tmp = Join-Path $env:TEMP ('kenshin-sec-' + [guid]::NewGuid().ToString() + '.inf')
  try {
    $null = secedit /export /cfg $tmp /areas SECURITYPOLICY 2>$null
    if (-not (Test-Path $tmp)) { return $null }
    $line = Get-Content $tmp -Encoding Unicode | Where-Object { $_ -match '^PasswordComplexity\s*=' } | Select-Object -First 1
    if ($line) { return [int](($line -split '=')[1].Trim()) } else { return $null }
  } catch { return $null } finally { if (Test-Path $tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue } }
}

function Get-AuditLogon {
  # ログオンの監査（成功・失敗）。auditpol は管理者が必要
  $out = Try-Get { auditpol /get /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /r 2>$null }
  if (-not $out) { return $null }
  $rows = @($out | ConvertFrom-Csv)
  if ($rows.Count -lt 1) { return $null }
  $s = [string]$rows[0].'Inclusion Setting'
  if (-not $s) { $s = [string]($rows[0].PSObject.Properties | Select-Object -Index 4).Value }
  return @{
    raw = $s
    success = ($s -match 'Success|成功')
    failure = ($s -match 'Failure|失敗')
  }
}

function Get-InstalledProgramNames {
  $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
             'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
             'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
  $names = @()
  foreach ($p in $paths) {
    $names += @(Get-ItemProperty -Path $p -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object { [string]$_.DisplayName })
  }
  return @($names | Sort-Object -Unique)
}

function Collect-Facts {
  $now = Get-Date
  $isAdmin = Test-IsAdmin
  $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $build = [int](Try-Get { Get-RegValue $cv 'CurrentBuildNumber' } 0)
  $os = @{
    productName = [string](Get-RegValue $cv 'ProductName')
    editionId = [string](Get-RegValue $cv 'EditionID')
    displayVersion = [string](Get-RegValue $cv 'DisplayVersion')
    build = $build
  }
  # Windows 11 でも ProductName が「Windows 10」のままのことがあるので、ビルド番号で決める
  if ($build -ge 22000) { $os.productName = $os.productName -replace 'Windows 10', 'Windows 11' }

  $hotfix = Try-Get { Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1 }
  $lastUpdate = $null
  if ($hotfix) { $lastUpdate = ([datetime]$hotfix.InstalledOn).ToString('yyyy-MM-dd') }

  $users = @()
  $localUsers = Try-Get { Get-LocalUser } @()
  foreach ($u in $localUsers) {
    $sid = [string]$u.SID
    $users += @{
      name = [string]$u.Name
      enabled = [bool]$u.Enabled
      lastLogon = $(if ($u.LastLogon) { ([datetime]$u.LastLogon).ToString('yyyy-MM-dd') } else { $null })
      passwordRequired = [bool]$u.PasswordRequired
      builtin = $(if ($sid -match '-500$') { 'administrator' } elseif ($sid -match '-501$') { 'guest' } elseif ($sid -match '-50[34]$') { 'system' } else { '' })
    }
  }
  $admins = @(Try-Get { Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { [string]$_.Name } } @())

  $usbStart = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' 'Start'
  $denyAll = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' 'Deny_All'
  $remDenyWrite = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}' 'Deny_Write'
  $remDenyRead = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}' 'Deny_Read'

  $programs = Get-InstalledProgramNames
  $services = @(Try-Get { Get-Service | ForEach-Object { @{ name = [string]$_.Name; display = [string]$_.DisplayName; status = [string]$_.Status } } } @())
  $found = @()
  foreach ($pat in $RemoteToolPatterns) {
    $hits = @($programs | Where-Object { $_ -like "*$pat*" }) + @($services | Where-Object { $_.display -like "*$pat*" } | ForEach-Object { $_.display })
    if ($hits.Count) { $found += ($hits | Select-Object -Unique) }
  }
  $rr = $services | Where-Object { $_.name -eq 'RemoteRegistry' } | Select-Object -First 1
  $smb1 = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
  $smb1Driver = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'

  $rdpDeny = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
  $rdpNla = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
  $fw = @(Try-Get { Get-NetFirewallProfile | ForEach-Object { @{ profile = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') } } } @())

  $secLogMax = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security' 'MaxSize'
  $audit = $null
  if ($isAdmin) { $audit = Get-AuditLogon }

  $av = @(Try-Get { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { @{ name = [string]$_.displayName; state = [int]$_.productState } } } @())
  $mp = Try-Get { Get-MpComputerStatus }
  $defender = $null
  if ($mp) { $defender = @{ realtime = [bool]$mp.RealTimeProtectionEnabled; signatureAgeDays = [int]$mp.AntivirusSignatureAge } }

  $bitlocker = $null
  if ($isAdmin) {
    $bv = Try-Get { Get-BitLockerVolume -MountPoint $env:SystemDrive }
    if ($bv) { $bitlocker = @{ protection = ([string]$bv.ProtectionStatus -eq 'On') } }
  }
  $lockSecs = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
  $ssSecure = Get-RegValue 'HKCU:\Control Panel\Desktop' 'ScreenSaverIsSecure'
  $ssTimeout = Get-RegValue 'HKCU:\Control Panel\Desktop' 'ScreenSaveTimeOut'
  $helloPolicy = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\PassportForWork' 'Enabled'

  return [ordered]@{
    kenshin = $KenshinVersion
    collectedAt = $now.ToString('yyyy-MM-dd HH:mm')
    computerName = $env:COMPUTERNAME
    isAdmin = $isAdmin
    os = $os
    lastUpdate = $lastUpdate
    users = $users
    admins = $admins
    currentUser = "$env:USERDOMAIN\$env:USERNAME"
    passwordPolicy = (Get-NetAccountsPolicy)
    passwordComplexity = $(if ($isAdmin) { Get-PasswordComplexity } else { $null })
    usb = @{ usbstorStart = $usbStart; denyAll = $denyAll; denyRead = $remDenyRead; denyWrite = $remDenyWrite }
    remoteTools = @($found | Select-Object -Unique)
    remoteRegistryRunning = ($rr -and $rr.status -eq 'Running')
    smb1 = @{ server = $smb1; clientDriverStart = $smb1Driver }
    rdp = @{ enabled = ($rdpDeny -eq 0); nla = ($rdpNla -eq 1) }
    firewall = $fw
    securityLogMaxBytes = $secLogMax
    auditLogon = $audit
    antivirus = $av
    defender = $defender
    bitlocker = $bitlocker
    screenLock = @{ inactivitySecs = $lockSecs; screenSaverSecure = $ssSecure; screenSaverTimeout = $ssTimeout }
    helloForBusinessPolicy = $helloPolicy
  }
}

# ---------------------------------------------------------------------------
# 2. 判定（事実だけを見る。PC には触れない）
# ---------------------------------------------------------------------------

function DaysBetween([string]$from, [datetime]$to) {
  if (-not $from) { return $null }
  return [int][math]::Floor(($to - [datetime]::ParseExact($from, 'yyyy-MM-dd', $null)).TotalDays)
}

function New-Item-Result($id, $title, $verdict, $evidence, $next) {
  return [ordered]@{ id = $id; title = $title; verdict = $verdict; evidence = @($evidence); next = $next }
}

function Get-OsSupport($os, [datetime]$today) {
  $ed = [string]$os.editionId
  if ($ed -match 'EnterpriseS|IoTEnterpriseS|LTSC') { return @{ status = 'ltsc'; name = 'LTSC 版' } }
  $row = $WindowsSupport | Where-Object { $_.Build -eq [int]$os.build } | Select-Object -First 1
  if (-not $row) {
    $newest = ($WindowsSupport | ForEach-Object { [int]$_.Build } | Measure-Object -Maximum).Maximum
    if ([int]$os.build -gt $newest) { return @{ status = 'newer'; name = "ビルド $($os.build)" } }
    if ([int]$os.build -lt 19044) { return @{ status = 'ended'; name = "ビルド $($os.build)"; end = '（サポート終了済み）' } }
    return @{ status = 'unknown'; name = "ビルド $($os.build)" }
  }
  $isEnt = $ed -match 'Enterprise|Education'
  $end = $(if ($isEnt) { $row.Ent } else { $row.HomePro })
  $endDate = [datetime]::ParseExact($end, 'yyyy-MM-dd', $null)
  $status = $(if ($today -gt $endDate) { 'ended' } elseif (($endDate - $today).TotalDays -lt 120) { 'soon' } else { 'ok' })
  return @{ status = $status; name = $row.Name; end = $end }
}

function Evaluate-Facts($f, [datetime]$today) {
  $items = @()
  $notes = @()
  $adminNote = $(if ($f.isAdmin) { '' } else { '管理者として実行すると確認できます（読み取りのみ）。' })

  # 1-① 体制
  $items += New-Item-Result '1-①' '医療情報システム安全管理責任者を置いている' '書類' @() '院内（薬局内）で責任者を決め、名前をチェックリストの備考に書く'

  # 2-① 台帳
  $items += New-Item-Result '2-①' 'サーバ・端末・ネットワーク機器の台帳がある' '書類' @("この PC：$($f.computerName)（$($f.os.productName) $($f.os.displayVersion)、点検日 $($f.collectedAt)）") 'この報告書を台帳の「端末」の1行として使える。院内（薬局内）の全端末で実行して並べる'

  # 2-② リモート保守
  $rt = @($f.remoteTools)
  if ($rt.Count) {
    $items += New-Item-Result '2-②' 'リモートメンテナンスを使う機器の有無を事業者に確認した' '書類' @("この PC に遠隔操作・リモート保守のソフトがあります：$($rt -join '、')") '保守事業者に「この PC のリモート保守の有無と接続方法」を確認する（下の依頼文を使えます）。心当たりのないソフトなら、すぐに事業者へ連絡する'
  } else {
    $items += New-Item-Result '2-②' 'リモートメンテナンスを使う機器の有無を事業者に確認した' '書類' @('この PC には、よく使われる遠隔操作ソフトは見つかりませんでした（VPN 機器など PC の外の仕組みは見えません）') '保守事業者に、院内でリモート保守している機器の一覧をもらう（下の依頼文）'
  }

  # 2-③ MDS/SDS
  $items += New-Item-Result '2-③' '事業者から MDS/SDS（医療情報セキュリティ開示書：機器やサービスの安全対策を事業者が書いた書類）を提出してもらう' '書類' @() '保守事業者に提出を依頼する（下の依頼文）'

  # 2-④ 管理者権限
  $admins = @($f.admins)
  $curIsAdmin = [bool]($admins | Where-Object { $_ -ieq $f.currentUser })
  $ev = @("管理者グループ：$(if ($admins.Count) { $admins -join '、' } else { '（読めませんでした）' })")
  if ($curIsAdmin) { $ev += "今このスクリプトを実行しているアカウント（$($f.currentUser)）は管理者です" }
  $items += New-Item-Result '2-④' '職種・業務別にアクセス権限を設定し、管理者権限の対象者を明確にしている' $(if ($curIsAdmin) { 'いいえ' } else { '要確認' }) $ev $(if ($curIsAdmin) { '普段の受付・診療で使うアカウントは管理者にしない。管理者の一覧を規程に書く' } else { '上の管理者の一覧が意図どおりか確かめ、規程に書く' })

  # 2-⑤ 不要アカウント
  $stale = @(); $guest = $false; $never = @()
  $curName = ([string]$f.currentUser -split '\\')[-1]
  foreach ($u in @($f.users)) {
    if (-not $u.enabled -or $u.builtin -eq 'system') { continue }
    if ($u.name -ieq $curName) { continue }  # 今使っているアカウント
    if ($u.builtin -eq 'guest') { $guest = $true; continue }
    $d = DaysBetween $u.lastLogon $today
    if ($null -eq $d) { $never += $u.name } elseif ($d -gt 90) { $stale += "$($u.name)（最後のログオン $($u.lastLogon)）" }
  }
  $ev = @()
  if ($guest) { $ev += 'Guest アカウントが有効です' }
  if ($stale.Count) { $ev += "90日以上使われていない有効なアカウント：$($stale -join '、')" }
  if ($never.Count) { $ev += "最後のログオン日時が記録されていない有効なアカウント：$($never -join '、')（一度も使われていないか、Microsoft アカウントでサインインしているため。誰のものか確かめる）" }
  if ($guest -or $stale.Count) {
    $items += New-Item-Result '2-⑤' '退職者や使っていないアカウントを削除・無効化している' 'いいえ' $ev '自分では削除しない。保守事業者に「このアカウントを無効にしてほしい」と頼む（削除より無効化が安全。電子カルテなどアプリ側のアカウントも別に確認）'
  } elseif ($never.Count) {
    $items += New-Item-Result '2-⑤' '退職者や使っていないアカウントを削除・無効化している' '要確認' $ev '誰のアカウントか確かめ、使っていなければ事業者と相談して無効化する'
  } else {
    $items += New-Item-Result '2-⑤' '退職者や使っていないアカウントを削除・無効化している' 'はい' @('この PC の Windows アカウントに、長く使われていない有効なものはありませんでした') '電子カルテ・レセコンなどアプリ側のアカウントも事業者と確認する'
  }

  # 2-⑥ パッチ
  $sup = Get-OsSupport $f.os $today
  $ev = @()
  $verdict = 'はい'
  switch ($sup.status) {
    'ended'   { $verdict = 'いいえ'; $ev += "$($sup.name) は $($sup.end) でサポートが終わっています（更新プログラムが出ません）" }
    'soon'    { $ev += "$($sup.name) のサポートは $($sup.end) までです。早めに更新を" }
    'ok'      { $ev += "$($sup.name)（サポート期限 $($sup.end)）" }
    'newer'   { $ev += "$($sup.name)（この点検の期限表より新しい版です）" }
    'ltsc'    { $verdict = '要確認'; $ev += 'LTSC 版の Windows です。サポート期限は版ごとに違うので事業者に確認してください' }
    default   { $verdict = '要確認'; $ev += "Windows の版を判定できませんでした（$($sup.name)）" }
  }
  $days = DaysBetween $f.lastUpdate $today
  if ($null -eq $days) { if ($verdict -eq 'はい') { $verdict = '要確認' }; $ev += '最後に更新プログラムを入れた日を読めませんでした' }
  elseif ($days -gt 60) { $verdict = 'いいえ'; $ev += "最後の更新プログラムは $($f.lastUpdate)（$days 日前）です" }
  else { $ev += "最後の更新プログラムは $($f.lastUpdate)（$days 日前）$(if ($sup.status -eq 'ended') { '。ただしサポートが終わったので、これから新しいセキュリティ更新は出ません' })" }
  $items += New-Item-Result '2-⑥' 'セキュリティパッチ（更新プログラム）を適用している' $verdict $ev $(if ($sup.status -eq 'ended') { 'サポートが終わった Windows には更新プログラムが出ません。Windows 11 への更新か PC の買い替えを保守事業者と相談する（費用は院長が判断）' } elseif ($verdict -eq 'いいえ') { 'Windows Update を実行する（電子カルテ端末で更新を止めている場合は、事業者に適用の予定を確認する）' } else { 'ネットワーク機器（ルータ・VPN）のファームウェアは事業者に確認する' })

  # 2-⑦ パスワードの長さ
  $pp = $f.passwordPolicy
  $noPw = @($f.users | Where-Object { $_.enabled -and -not $_.passwordRequired -and $_.builtin -ne 'system' } | ForEach-Object { $_.name })
  $ev = @()
  if ($null -eq $pp -or $null -eq $pp.minLength) {
    $verdict = '要確認'; $ev += 'パスワードの規則を読めませんでした'
  } else {
    $ml = [int]$pp.minLength
    $ev += "Windows のパスワードの最小の長さ：$ml 文字"
    if ($ml -ge 13) { $verdict = 'はい' }
    elseif ($ml -ge 8) { $verdict = '要確認'; $ev += '8文字以上です。二要素認証（2-⑫）をまだ入れていなければ、13文字以上が必要です' }
    else { $verdict = 'いいえ'; $ev += '8文字より短いパスワードを設定できる状態です' }
  }
  if ($null -ne $f.passwordComplexity) {
    if ([int]$f.passwordComplexity -eq 1) { $ev += '複雑さの要件（英数字の混在など）：有効' } else { $ev += '複雑さの要件（英数字の混在など）：無効'; if ($verdict -eq 'はい') { $verdict = '要確認' } }
  } else { $ev += "英数字の混在の要件は読めませんでした。$adminNote" }
  if ($noPw.Count) { $verdict = 'いいえ'; $ev += "パスワードなしでログオンできる有効なアカウント：$($noPw -join '、')" }
  $next7 = '目安：13文字以上（二要素認証を入れた後は8文字以上）。保守事業者に「Windows のパスワードの最小の長さを13文字以上（二要素認証を入れた後は8文字以上でよい）、英数字の混在を必須に」と設定を依頼する'
  if ($noPw.Count) { $next7 = "パスワードのないアカウント（$($noPw -join '、')）にパスワードを付けてもらう。機械が使うアカウントなら、止まらない方法を事業者に相談する。あわせて、" + $next7 }
  $items += New-Item-Result '2-⑦' 'パスワードは英数字混在の8桁以上（二要素認証を入れるまでは13桁以上）' $verdict $ev ($next7 + '（電子カルテ・電子薬歴のパスワードは別に確認）')

  # 2-⑧
  $items += New-Item-Result '2-⑧' 'パスワードの使い回しを禁止している' '書類' @('PC の設定からは確認できません') '規程に「同じパスワードを他で使わない」と書き、職員に伝える'

  # 2-⑨ USB
  $u = $f.usb
  $usbBlocked = ($u.usbstorStart -eq 4) -or ($u.denyAll -eq 1) -or (($u.denyRead -eq 1) -and ($u.denyWrite -eq 1))
  $usbPartial = (-not $usbBlocked) -and ($u.denyWrite -eq 1)
  if ($usbBlocked) {
    $items += New-Item-Result '2-⑨' 'USB メモリなど外部記録媒体の接続を制限している' 'はい' @('USB ストレージは使えないように設定されています') '業務で必要な場合の手順（誰が・どの媒体を）を規程に書く'
  } elseif ($usbPartial) {
    $items += New-Item-Result '2-⑨' 'USB メモリなど外部記録媒体の接続を制限している' '要確認' @('USB メモリへの書き込みは禁止、読み込みは許可されています') '読み込みを残す理由（QR リーダーなど）と、使ってよい機器を規程と備考に書けば「はい」と言える。理由がなければ読み込みも制限する'
  } else {
    $items += New-Item-Result '2-⑨' 'USB メモリなど外部記録媒体の接続を制限している' 'いいえ' @('Windows の設定では、USB メモリを自由に使える状態です（別の管理ソフトで制限している場合は「要確認」）') '事業者と相談し、USB ストレージを無効にする（グループポリシーなど）'
  }

  # 2-⑩ 不要なサービス
  $ev = @(); $bad = $false
  if ($f.remoteRegistryRunning) { $bad = $true; $ev += 'リモートレジストリ（外から設定を読み書きできるサービス）が動いています' }
  $smbOn = ($f.smb1.server -eq 1) -or (($null -ne $f.smb1.clientDriverStart) -and ([int]$f.smb1.clientDriverStart -lt 4))
  if ($smbOn) { $bad = $true; $ev += '古いファイル共有の方式 SMBv1 が有効です（SMBv1 は、2017年に世界中の病院を止めたウイルス WannaCry が使った古い方式です）' }
  if ($rt.Count) { $ev += "遠隔操作ソフト：$($rt -join '、')（保守で使っていなければ不要）" }
  if ($bad) { $verdict = 'いいえ' } else { $verdict = '要確認'; $ev += '明らかに危ないサービスは見つかりませんでした。ほかに不要なソフトがないかは目で確認してください' }
  $items += New-Item-Result '2-⑩' 'バックグラウンドで動く不要なソフト・サービスを止めている' $verdict $ev '止めてよいかは事業者に確認してから止める（電子カルテが使っている場合がある）'

  # 2-⑪ アプリの二要素
  $items += New-Item-Result '2-⑪' '電子カルテなどアプリのログインに二要素認証（または令和9年度以降の更改時に予定）' '書類' @('PC の設定からは確認できません') '電子カルテ・電子薬歴・レセコンの事業者に、二要素認証の対応状況と予定を確認する'

  # 2-⑫ OS の二要素
  $ev = @('Windows のログインが二要素（顔・指紋・IC カード・セキュリティキーなど）かは、この点検では確定できません')
  if ($f.helloForBusinessPolicy -eq 1) { $ev += 'Windows Hello for Business がポリシーで有効になっています' }
  $items += New-Item-Result '2-⑫' 'Windows（OS）のログインに二要素認証（または令和9年度以降の更改時に予定）' '要確認' $ev '使っていなければ、事業者と導入時期を決めて目標日を書く。それまではパスワードを13文字以上にする（2-⑦）'

  # 2-⑬ アクセスログ
  $ev = @()
  if ($null -eq $f.auditLogon) {
    $verdict = '要確認'; $ev += "ログオンの記録（監査）の設定を読めませんでした。$adminNote"
  } elseif ($f.auditLogon.success -and $f.auditLogon.failure) {
    $verdict = 'はい'; $ev += 'Windows へのログオンの成功と失敗を記録しています'
  } else {
    $verdict = 'いいえ'
    if ($f.auditLogon.success -and -not $f.auditLogon.failure) { $ev += 'ログオンの成功は記録していますが、失敗は記録していません。パスワードを何度も試すような不正なログインに気づけません' }
    elseif ($f.auditLogon.failure -and -not $f.auditLogon.success) { $ev += 'ログオンの失敗は記録していますが、成功は記録していません。誰がいつ使ったかを後から追えません' }
    else { $ev += 'Windows へのログオンを記録していません' }
  }
  if ($f.securityLogMaxBytes) {
    $mb = [math]::Round([double]$f.securityLogMaxBytes / 1MB)
    $ev += "セキュリティログの最大サイズ：$mb MB"
    if ($mb -lt 64 -and $verdict -eq 'はい') { $ev += '小さいと古い記録がすぐ消えます（64MB 以上を推奨。サーバは事業者に確認）' }
  }
  $items += New-Item-Result '2-⑬' 'アクセスログを管理している' $verdict $ev 'サーバと電子カルテのログは事業者に保管方法を確認する'

  # 2-⑭ 接続元制限（ネットワーク機器）
  $ev = @('ルータ・VPN 機器の設定は PC からは見えません')
  $fwNames = @{ 'Domain' = 'ドメイン（院内の管理されたネットワーク用）'; 'Private' = 'プライベート（院内の LAN 用）'; 'Public' = 'パブリック（外出先・公共の回線用）' }
  $fwOff = @($f.firewall | Where-Object { -not $_.enabled } | ForEach-Object { $(if ($fwNames[$_.profile]) { $fwNames[$_.profile] } else { $_.profile }) })
  if ($fwOff.Count -or $f.rdp.enabled) { $ev += 'この PC 自体の外からの接続の設定は、下の「すぐに直すべきもの」を見てください' }
  $items += New-Item-Result '2-⑭' 'ネットワーク機器で接続元を制限している' '書類' $ev '事業者に、VPN・ルータで接続元を制限しているか確認する（下の依頼文）'

  # 3, 4
  $items += New-Item-Result '3-①' 'インシデント時の連絡体制図（院内・事業者・厚労省・警察など）がある' '書類' @() '連絡先を1枚にまとめ、PC の近くと紙で保管する'
  $items += New-Item-Result '3-②' '診療継続に必要な情報を検討し、バックアップを確保し、復旧手順を確認している' '書類' @() 'バックアップの場所（ネットワークから切り離した保管があるか）と復旧手順を事業者に確認する'
  $items += New-Item-Result '3-③' 'サイバー攻撃を想定した BCP を策定している' '書類' @() '厚労省・医師会・薬剤師会などの BCP のひな形を使い、サイバー攻撃（電子カルテ・電子薬歴が使えない）の場面を入れる'
  $items += New-Item-Result '4-①' '上の項目の実施方法を運用管理規程などに定めている' '書類' @() 'この報告書の「次にすること」を規程の下書きに使える'

  # 参考（チェックリスト外だが、ガイドラインで求められる基本の対策）
  $ref = @()
  $avNames = @($f.antivirus | ForEach-Object { $_.name })
  if ($f.defender) {
    if (-not $f.defender.realtime -and -not ($avNames | Where-Object { $_ -notmatch 'Defender' })) { $ref += @{ level = '注意'; text = 'ウイルス対策のリアルタイム保護が無効です' } }
    elseif ($f.defender.realtime -and $f.defender.signatureAgeDays -gt 7) { $ref += @{ level = '注意'; text = "ウイルス定義が $($f.defender.signatureAgeDays) 日更新されていません" } }
    else { $ref += @{ level = 'OK'; text = "ウイルス対策：$(if ($avNames.Count) { $avNames -join '、' } else { 'Microsoft Defender' })" } }
  } elseif ($avNames.Count) { $ref += @{ level = 'OK'; text = "ウイルス対策：$($avNames -join '、')" } }
  else { $ref += @{ level = '注意'; text = 'ウイルス対策ソフトを確認できませんでした' } }
  if ($null -eq $f.bitlocker) { $ref += @{ level = '不明'; text = "ディスクの暗号化（BitLocker）は確認できませんでした。$adminNote" } }
  elseif ($f.bitlocker.protection) { $ref += @{ level = 'OK'; text = 'ディスクは BitLocker で暗号化されています' } }
  else { $ref += @{ level = '注意'; text = 'ディスクが暗号化されていません（盗難・廃棄時に中身を読まれる）' } }
  if ($fwOff.Count) { $ref += @{ level = '注意'; text = "Windows ファイアウォールが無効です（$($fwOff -join '、')）。外からの接続を止める基本の仕組みです。保守事業者に確認して有効にする" } }
  if ($f.rdp.enabled) { $ref += @{ level = '注意'; text = "リモートデスクトップで外からこの PC を操作できる設定です$(if (-not $f.rdp.nla) { '（ログイン前の認証〔ネットワークレベル認証〕もなし）' })。保守で使っていなければ無効にする。ランサムウェアの入口として多い設定です" } }
  $sl = $f.screenLock
  $locked = ($sl.inactivitySecs -and [int]$sl.inactivitySecs -le 900) -or (($sl.screenSaverSecure -eq '1') -and $sl.screenSaverTimeout -and ([int]$sl.screenSaverTimeout -le 900))
  if ($locked) { $ref += @{ level = 'OK'; text = '一定時間操作しないと画面がロックされます' } } else { $ref += @{ level = '注意'; text = '席を離れたときに自動で画面がロックされる設定を確認できませんでした（15分以内を推奨）' } }

  return [ordered]@{ items = $items; reference = $ref }
}

# ---------------------------------------------------------------------------
# 3. 報告書（HTML）
# ---------------------------------------------------------------------------

function HtmlEnc([string]$s) { return [System.Net.WebUtility]::HtmlEncode($s) }

function Build-VendorLetter($f, $res) {
  $rt = @($f.remoteTools)
  $lines = @(
    '件名：サイバーセキュリティ対策チェックリスト（令和8年度版）のご確認のお願い【医療機関・薬局名】',
    '',
    '【保守事業者名】【ご担当者名】様',
    '',
    'いつもお世話になっております。【医療機関・薬局名】の【お名前】です。【立入検査の予定日】の立入検査に向けて、厚生労働省「令和8年度版 医療機関・薬局におけるサイバーセキュリティ対策チェックリスト」の対応を進めています。',
    'チェックリストには、事業者の方に記入していただく「事業者確認用」の様式があります（厚労省のページに掲載）。ご記入をお願いいたします。あわせて、次の点をご教示ください。',
    '',
    '1. 当院（当薬局）でリモートメンテナンス（保守）を行っている機器の一覧と接続方法（2-②）',
    '2. 製造業者／サービス事業者による医療情報セキュリティ開示書（MDS/SDS）のご提出（2-③）',
    '3. 電子カルテ・電子薬歴・レセコン等のアプリケーションログインの二要素認証の対応状況・予定（2-⑪）',
    '4. VPN・ルータ等ネットワーク機器での接続元制限、ファームウェア更新の状況（2-⑥・2-⑭）',
    '5. サーバ・電子カルテ・電子薬歴のアクセスログの保管方法と期間（2-⑬）',
    '6. バックアップの取得場所（ネットワークから切り離した保管の有無）と復旧手順（3-②）'
  )
  if ($rt.Count) { $lines += ''; $lines += "なお、院内の PC（$($f.computerName)）に次の遠隔操作ソフトが入っています。御社の保守で使用しているものかご確認ください：$($rt -join '、')" }
  $ng = @($res.items | Where-Object { $_.verdict -eq 'いいえ' -and $_.id -notmatch '^[134]-' })
  if ($ng.Count) {
    $lines += ''
    $lines += "また、PC（$($f.computerName)）を点検したところ、次の項目が満たせていませんでした。対応してよいか、時期と費用をご相談させてください。"
    foreach ($i in $ng) { $lines += "・$($i.id) $($i.title)：$(($i.evidence | Where-Object { $_ -notmatch '^参考' }) -join ' ／ ')" }
  }
  $warn = @($res.reference | Where-Object { $_.level -eq '注意' })
  if ($warn.Count) { foreach ($w in $warn) { $lines += "・（参考）$($w.text)" } }
  $lines += ''
  $lines += 'よろしくお願いいたします。'
  return ($lines -join "`r`n")
}

function Build-Html($f, $res) {
  $cnt = @{ 'はい' = 0; 'いいえ' = 0; '要確認' = 0; '書類' = 0 }
  foreach ($i in $res.items) { $cnt[$i.verdict]++ }
  $rows = foreach ($i in $res.items) {
    $cls = @{ 'はい' = 'yes'; 'いいえ' = 'no'; '要確認' = 'chk'; '書類' = 'doc' }[$i.verdict]
    $label = @{ 'はい' = 'はい'; 'いいえ' = 'いいえ'; '要確認' = '要確認'; '書類' = '書類で確認' }[$i.verdict]
    $ev = ($i.evidence | ForEach-Object { '<li>' + (HtmlEnc $_) + '</li>' }) -join ''
    "<tr class='$cls'><td class='id'>$(HtmlEnc $i.id)</td><td>$(HtmlEnc $i.title)</td><td class='v'><span>$label</span></td><td><ul>$ev</ul></td><td>$(HtmlEnc $i.next)</td></tr>"
  }
  $refs = ($res.reference | ForEach-Object { "<li class='r-$($_.level)'><b>$(HtmlEnc $_.level)</b> $(HtmlEnc $_.text)</li>" }) -join ''
  $letter = HtmlEnc (Build-VendorLetter $f $res)
  $adminMsg = $(if ($f.isAdmin) { '' } else { "<p class='warn'>管理者として実行していないため、読めなかった項目があります（「要確認」）。kenshin.bat を右クリック →「管理者として実行」で、もう一度点検すると増えます。設定は変えません。<b>保守契約のある PC（電子カルテ・レセコン・電子薬歴の端末など）は、先に保守事業者に「管理者として読み取りの点検をしてよいか」確認してください。</b></p>" })
  return @"
<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>kenshin 点検結果 $(HtmlEnc $f.computerName)</title>
<style>
body{font-family:"Yu Gothic UI","Meiryo",sans-serif;margin:24px;color:#1d2327;background:#fbfaf6;line-height:1.6}
h1{font-size:22px;margin:0 0 4px} .meta{color:#5f6a70;font-size:13px}
.sum{display:flex;gap:10px;margin:14px 0}.sum div{padding:8px 14px;border-radius:8px;font-weight:700;background:#fff;border:2px solid #ddd}
.sum .no{border-color:#d1492e;color:#d1492e}.sum .yes{border-color:#2f8f6b;color:#2f8f6b}.sum .chk{border-color:#d9902b;color:#b3721a}
table{border-collapse:collapse;width:100%;background:#fff;font-size:14px}th,td{border:1px solid #dcd8ce;padding:6px 8px;vertical-align:top}
th{background:#efece5;text-align:left} td.id{white-space:nowrap;font-weight:700} td.v span{display:inline-block;padding:2px 8px;border-radius:6px;font-weight:700;white-space:nowrap}
tr.no td.v span{background:#d1492e;color:#fff} tr.yes td.v span{background:#2f8f6b;color:#fff} tr.chk td.v span{background:#d9902b;color:#fff} tr.doc td.v span{background:#7a8a92;color:#fff}
ul{margin:0;padding-left:18px} .warn{background:#fff4e5;border:1px solid #d9902b;padding:8px 12px;border-radius:6px}
pre{white-space:pre-wrap;background:#fff;border:1px solid #dcd8ce;padding:12px;font-family:inherit;font-size:13px}
.r-注意 b{color:#d1492e}.r-OK b{color:#2f8f6b}.r-不明 b{color:#7a8a92}
@media print{body{margin:8mm;background:#fff}.noprint{display:none}}
</style></head><body>
<h1>kenshin 点検結果 — $(HtmlEnc $f.computerName)</h1>
<div class="meta">点検日時 $(HtmlEnc $f.collectedAt)｜$(HtmlEnc $f.os.productName) $(HtmlEnc $f.os.displayVersion)（ビルド $($f.os.build)）｜kenshin $KenshinVersion｜読み取り専用の点検です。設定は変更していません。</div>
<div class="sum"><div class="no">いいえ $($cnt['いいえ'])</div><div class="chk">要確認 $($cnt['要確認'])</div><div class="yes">はい $($cnt['はい'])</div><div>書類で確認 $($cnt['書類'])</div></div>
$adminMsg
<p><b>書き方：</b>「いいえ」はそのまま「いいえ」に。<b>要確認</b>＝PC の設定は読めたが、それが意図どおりかは院内でしか判断できない項目。<b>書類で確認</b>＝PC からは見えない項目で、規程・連絡体制図・事業者の書類で確かめます。書類がまだなければ「いいえ」に〇をつけます。「いいえ」の目標日には、令和8年度中（2027年3月31日まで）の日付を、保守事業者の返事を見て書きます。</p>
<p>項目番号は厚生労働省「令和8年度版 医療機関・薬局におけるサイバーセキュリティ対策チェックリスト（医療機関・薬局確認用）」に対応しています。チェックリスト本体への記入は、この結果と書類を見て院内で行ってください。「いいえ」には令和8年度中の対応目標日を書きます。</p>
<table><tr><th>項目</th><th>内容（要約）</th><th>この PC の判定</th><th>根拠</th><th>次にすること</th></tr>
$($rows -join "`n")
</table>
<h2>すぐに直すべきもの・基本の対策（チェックリストの外）</h2><p>「注意」はチェックリストの項目ではありませんが、ランサムウェアの入口になりやすいものです。立入検査を待たず、保守事業者にすぐ相談してください。</p><ul>$refs</ul>
<h2>保守事業者への確認依頼文（コピーして使えます）</h2><pre>$letter</pre>
<p class="meta">この報告書には PC 名とアカウント名が含まれます。院外に送るときは必要な部分だけにしてください。</p>
</body></html>
"@
}

# ---------------------------------------------------------------------------
# 実行
# ---------------------------------------------------------------------------

if ($MyInvocation.InvocationName -eq '.') { return }  # テストから関数だけ読み込むとき

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutDir) { $OutDir = Join-Path $here 'kenshin-結果' }
if (-not (Test-Path $OutDir)) { $null = New-Item -ItemType Directory -Path $OutDir }

if ($FactsIn) {
  $facts = Get-Content -Raw -Encoding UTF8 $FactsIn | ConvertFrom-Json
} else {
  Write-Host 'kenshin：この PC を点検しています（読み取りのみ。1分ほどかかります）...'
  $facts = Collect-Facts | ConvertTo-Json -Depth 6 | ConvertFrom-Json
}
$stamp = (Get-Date).ToString('yyyyMMdd-HHmm')
if ($FactsOnly) {
  $p = Join-Path $OutDir "facts-$stamp.json"
  $facts | ConvertTo-Json -Depth 6 | Out-File -Encoding utf8 $p
  Write-Host "事実を保存しました：$p"
  return
}
$todayDate = $(if ($Today) { [datetime]::ParseExact($Today, 'yyyy-MM-dd', $null) } else { Get-Date })
$result = Evaluate-Facts $facts $todayDate
$base = $(if ($FactsIn) { [IO.Path]::GetFileNameWithoutExtension($FactsIn) } else { "kenshin-$($facts.computerName)-$stamp" })
$htmlPath = Join-Path $OutDir "$base.html"
$jsonPath = Join-Path $OutDir "$base.json"
Build-Html $facts $result | Out-File -Encoding utf8 $htmlPath
[ordered]@{ facts = $facts; result = $result } | ConvertTo-Json -Depth 8 | Out-File -Encoding utf8 $jsonPath
Write-Host "点検が終わりました：$htmlPath"
if (-not $NoOpen -and -not $FactsIn) { Start-Process $htmlPath }
