"""Writes tests/fixtures/*.json: the 'facts' of five imaginary clinic PCs plus the expected verdict for
each checklist item (_expect) and extra expectations (_extra). Run: python tests/make_fixtures.py"""
import json, os

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')
BS = '\\'


def base(**kw):
    f = {"kenshin": "0.1.0", "collectedAt": "2026-11-29 10:00", "computerName": "UKETSUKE-PC", "isAdmin": False,
         "os": {"productName": "Windows 11 Pro", "editionId": "Professional", "displayVersion": "25H2", "build": 26200},
         "lastUpdate": "2026-11-20",
         "users": [{"name": "uketsuke", "enabled": True, "lastLogon": "2026-11-28", "passwordRequired": True, "builtin": ""},
                   {"name": "Administrator", "enabled": False, "lastLogon": None, "passwordRequired": True, "builtin": "administrator"},
                   {"name": "Guest", "enabled": False, "lastLogon": None, "passwordRequired": False, "builtin": "guest"},
                   {"name": "DefaultAccount", "enabled": False, "lastLogon": None, "passwordRequired": False, "builtin": "system"}],
         "admins": ["UKETSUKE-PC" + BS + "hoshu"], "currentUser": "UKETSUKE-PC" + BS + "uketsuke",
         "passwordPolicy": {"minLength": 14, "maxAgeDays": None, "lockoutThreshold": 10}, "passwordComplexity": None,
         "usb": {"usbstorStart": 4, "denyAll": None, "denyRead": None, "denyWrite": None},
         "remoteTools": [], "remoteRegistryRunning": False, "smb1": {"server": None, "clientDriverStart": 4},
         "rdp": {"enabled": False, "nla": True},
         "firewall": [{"profile": "Domain", "enabled": True}, {"profile": "Private", "enabled": True}, {"profile": "Public", "enabled": True}],
         "securityLogMaxBytes": 134217728, "auditLogon": None,
         "antivirus": [{"name": "Windows Defender", "state": 397568}], "defender": {"realtime": True, "signatureAgeDays": 1},
         "bitlocker": None, "screenLock": {"inactivitySecs": 600, "screenSaverSecure": None, "screenSaverTimeout": None},
         "helloForBusinessPolicy": None}
    f.update(kw)
    return f


DOCS = {k: "書類" for k in ["1-①", "2-①", "2-②", "2-③", "2-⑧", "2-⑪", "2-⑭", "3-①", "3-②", "3-③", "4-①"]}
cases = {}

# 1. 放置された Windows 10 の受付 PC（管理者でなく実行）
cases["01_neglected_win10"] = (base(
    os={"productName": "Windows 10 Pro", "editionId": "Professional", "displayVersion": "22H2", "build": 19045},
    lastUpdate="2025-09-09",
    users=[{"name": "uketsuke", "enabled": True, "lastLogon": "2026-11-28", "passwordRequired": True, "builtin": ""},
           {"name": "kyu-jimu", "enabled": True, "lastLogon": "2026-03-02", "passwordRequired": True, "builtin": ""},
           {"name": "Guest", "enabled": True, "lastLogon": None, "passwordRequired": False, "builtin": "guest"}],
    admins=["UKETSUKE-PC" + BS + "uketsuke", "UKETSUKE-PC" + BS + "Administrator"],
    passwordPolicy={"minLength": 0, "maxAgeDays": 42, "lockoutThreshold": None},
    usb={"usbstorStart": 3, "denyAll": None, "denyRead": None, "denyWrite": None},
    remoteTools=["TeamViewer 15"], remoteRegistryRunning=True, smb1={"server": 1, "clientDriverStart": 2},
    rdp={"enabled": True, "nla": False},
    firewall=[{"profile": "Domain", "enabled": True}, {"profile": "Private", "enabled": True}, {"profile": "Public", "enabled": False}],
    antivirus=[], defender={"realtime": False, "signatureAgeDays": 200},
    screenLock={"inactivitySecs": None, "screenSaverSecure": None, "screenSaverTimeout": None}),
    {**DOCS, "2-④": "いいえ", "2-⑤": "いいえ", "2-⑥": "いいえ", "2-⑦": "いいえ", "2-⑨": "いいえ", "2-⑩": "いいえ", "2-⑫": "要確認", "2-⑬": "要確認"},
    {"evidence": {"2-②": "TeamViewer", "2-⑭": "すぐに直すべきもの", "2-④": "管理者です", "2-⑤": "kyu-jimu"}, "reference": {"注意": 4},
     "letter": ["2-⑥", "2-⑨", "TeamViewer", "【医療機関・薬局名】", "ファイアウォール", "kyu-jimu", "SMBv1", "Guest"], "next": {"2-⑥": "買い替え"}})

# 2. きちんと設定した PC（管理者で実行）
cases["02_well_configured"] = (base(
    isAdmin=True, passwordComplexity=1,
    auditLogon={"raw": "Success and Failure", "success": True, "failure": True}, bitlocker={"protection": True}),
    {**DOCS, "2-④": "要確認", "2-⑤": "はい", "2-⑥": "はい", "2-⑦": "はい", "2-⑨": "はい", "2-⑩": "要確認", "2-⑫": "要確認", "2-⑬": "はい"},
    {"reference": {"注意": 0}})

# 3. 中くらい（24H2 Pro は 2026-10-13 で終了、8文字、書き込みだけ禁止、成功だけ監査、パスワードなし、日時の記録がないアカウント）
cases["03_middle"] = (base(
    isAdmin=True, passwordComplexity=0,
    os={"productName": "Windows 11 Pro", "editionId": "Professional", "displayVersion": "24H2", "build": 26100},
    lastUpdate="2026-11-10",
    users=[{"name": "uketsuke", "enabled": True, "lastLogon": "2026-11-28", "passwordRequired": True, "builtin": ""},
           {"name": "shinsatsu2", "enabled": True, "lastLogon": None, "passwordRequired": True, "builtin": ""},
           {"name": "kensa", "enabled": True, "lastLogon": "2026-11-27", "passwordRequired": False, "builtin": ""}],
    passwordPolicy={"minLength": 8, "maxAgeDays": None, "lockoutThreshold": 5},
    usb={"usbstorStart": 3, "denyAll": None, "denyRead": None, "denyWrite": 1},
    auditLogon={"raw": "成功", "success": True, "failure": False}, bitlocker={"protection": False}),
    {**DOCS, "2-④": "要確認", "2-⑤": "要確認", "2-⑥": "いいえ", "2-⑦": "いいえ", "2-⑨": "要確認", "2-⑩": "要確認", "2-⑫": "要確認", "2-⑬": "いいえ"},
    {"evidence": {"2-⑦": "kensa", "2-⑥": "新しいセキュリティ更新は出ません", "2-⑬": "失敗は記録していません"}, "reference": {"注意": 1}, "next": {"2-⑦": "kensa", "2-⑨": "QR リーダー"}})

# 4. Enterprise 23H2（Enterprise は 2026-11-10 で終了）、13文字、複雑さ有効、Deny_All
cases["04_enterprise_23h2"] = (base(
    isAdmin=True, passwordComplexity=1,
    os={"productName": "Windows 11 Enterprise", "editionId": "Enterprise", "displayVersion": "23H2", "build": 22631},
    passwordPolicy={"minLength": 13, "maxAgeDays": None, "lockoutThreshold": 5},
    usb={"usbstorStart": 3, "denyAll": 1, "denyRead": None, "denyWrite": None},
    auditLogon={"raw": "Success and Failure", "success": True, "failure": True}),
    {**DOCS, "2-④": "要確認", "2-⑤": "はい", "2-⑥": "いいえ", "2-⑦": "はい", "2-⑨": "はい", "2-⑩": "要確認", "2-⑫": "要確認", "2-⑬": "はい"},
    {"evidence": {"2-⑥": "2026-11-10"}})

# 5. LTSC の電子カルテ端末。今のユーザーは日時の記録がない（Microsoft アカウント等）、更新日とパスワード規則が読めない
cases["05_ltsc_unknown_update"] = (base(
    os={"productName": "Windows 10 Enterprise LTSC 2021", "editionId": "EnterpriseS", "displayVersion": "21H2", "build": 19044},
    lastUpdate=None, computerName="KARTE-01",
    users=[{"name": "karte", "enabled": True, "lastLogon": None, "passwordRequired": True, "builtin": ""}],
    currentUser="KARTE-01" + BS + "karte", passwordPolicy=None),
    {**DOCS, "2-④": "要確認", "2-⑤": "はい", "2-⑥": "要確認", "2-⑦": "要確認", "2-⑨": "はい", "2-⑩": "要確認", "2-⑫": "要確認", "2-⑬": "要確認"},
    {"evidence": {"2-⑥": "LTSC"}})

# 6. 期限表より新しい Windows（実機の点検で「判定できない」になった型）
cases["06_newer_build"] = (base(
    os={"productName": "Windows 11 Home", "editionId": "Core", "displayVersion": "26H2", "build": 26300}),
    {**DOCS, "2-④": "要確認", "2-⑤": "はい", "2-⑥": "はい", "2-⑦": "はい", "2-⑨": "はい", "2-⑩": "要確認", "2-⑫": "要確認", "2-⑬": "要確認"},
    {"evidence": {"2-⑥": "新しい版"}})

os.makedirs(HERE, exist_ok=True)
for name, (facts, expect, extra) in cases.items():
    facts["_expect"] = expect
    facts["_extra"] = extra
    with open(os.path.join(HERE, name + ".json"), "w", encoding="utf-8") as fp:
        json.dump(facts, fp, ensure_ascii=False, indent=2)
print(len(cases), "fixtures")
