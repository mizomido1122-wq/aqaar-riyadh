$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host ''
Write-Host '==========================================' -ForegroundColor Yellow
Write-Host '   إعداد ونشر موقع عقار الرياض PRO' -ForegroundColor Yellow
Write-Host '==========================================' -ForegroundColor Yellow
Write-Host 'هذا الإعداد ينشئ قاعدة البيانات ومساحة الصور ثم ينشر الموقع.'
Write-Host 'لن يطلب منك كلمة مرور Roblox.'
Write-Host ''

if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'ثبّت Node.js 20 أو أحدث أولاً: https://nodejs.org/' }
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw 'لم يتم العثور على npm. أعد تثبيت Node.js ثم افتح PowerShell من جديد.' }

Write-Host '[1/7] تثبيت أدوات النشر...' -ForegroundColor Cyan
npm install

Write-Host '[2/7] ربط حساب Cloudflare...' -ForegroundColor Cyan
npx wrangler login

$TomlPath = Join-Path $Root 'wrangler.toml'
$Toml = Get-Content $TomlPath -Raw

if ($Toml -match 'database_id\s*=\s*"REPLACE_WITH_YOUR_D1_DATABASE_ID"') {
  Write-Host '[3/7] إنشاء قاعدة البيانات...' -ForegroundColor Cyan
  $D1Out = (& npx wrangler d1 create aqaar-riyadh-db 2>&1 | Out-String)
  Write-Host $D1Out
  $Match = [regex]::Match($D1Out, 'database_id\s*=\s*"([a-fA-F0-9-]+)"')
  if (-not $Match.Success) { throw 'لم أتمكن من قراءة database_id. أنشئ D1 من لوحة Cloudflare ثم ضع رقمه في wrangler.toml وأعد تشغيل الإعداد.' }
  $DbId = $Match.Groups[1].Value
  $Toml = [regex]::Replace($Toml, 'database_id\s*=\s*"REPLACE_WITH_YOUR_D1_DATABASE_ID"', "database_id = `"$DbId`"")
  Set-Content -Path $TomlPath -Value $Toml -Encoding utf8
} else {
  Write-Host 'تم العثور على database_id موجود، سيتم استخدامه.' -ForegroundColor DarkGreen
}

Write-Host '[4/7] إنشاء مساحة صور العقارات...' -ForegroundColor Cyan
$R2Out = (& npx wrangler r2 bucket create aqaar-riyadh-photos 2>&1 | Out-String)
Write-Host $R2Out
if ($LASTEXITCODE -ne 0 -and $R2Out -notmatch 'already exists|already been taken|اسم الدلو مستخدم') {
  throw 'تعذر إنشاء مساحة R2. تحقق من لوحة Cloudflare ثم أعد تشغيل الإعداد.'
}

Write-Host '[5/7] إنشاء جداول الموقع...' -ForegroundColor Cyan
npx wrangler d1 execute aqaar-riyadh-db --remote --file=schema.sql

$AdminId = Read-Host 'أدخل Roblox User ID الخاص بك ليصبح حسابك مديراً'
if ($AdminId -notmatch '^\d+$') { throw 'يجب أن يكون Roblox User ID أرقاماً فقط.' }
$Toml = Get-Content $TomlPath -Raw
$Toml = [regex]::Replace($Toml, 'ADMIN_USER_IDS\s*=\s*"[^"]*"', "ADMIN_USER_IDS = `"$AdminId`"")
Set-Content -Path $TomlPath -Value $Toml -Encoding utf8

Write-Host '[6/7] نشر النسخة الأولى...' -ForegroundColor Cyan
$DeployOut = (& npx wrangler deploy 2>&1 | Out-String)
Write-Host $DeployOut
if ($LASTEXITCODE -ne 0) { throw 'فشل النشر الأول. راجع الخطأ أعلاه.' }

Write-Host ''
Write-Host 'الآن افتح لوحة Roblox Creator Dashboard وأنشئ OAuth 2.0 App.' -ForegroundColor Yellow
Write-Host 'أضف Redirect URL بالصيغة التالية باستخدام رابط Worker الذي ظهر في النشر:' -ForegroundColor Yellow
Write-Host 'https://YOUR-WORKER.YOUR-SUBDOMAIN.workers.dev/auth/callback' -ForegroundColor Green
Write-Host 'أضف صلاحيتَي openid و profile فقط، ثم انسخ Client ID.' -ForegroundColor Yellow
Write-Host 'صفحة التطبيقات: https://create.roblox.com/dashboard/credentials' -ForegroundColor Cyan
$ClientId = Read-Host 'الصق Roblox OAuth Client ID (اتركه فارغاً إذا ستضيفه لاحقاً)'
if (-not [string]::IsNullOrWhiteSpace($ClientId)) {
  Write-Host '[7/7] حفظ Client ID كسِرّ آمن وإعادة النشر...' -ForegroundColor Cyan
  $ClientId | npx wrangler secret put ROBLOX_CLIENT_ID
  if ($LASTEXITCODE -ne 0) { throw 'تعذر حفظ Client ID. نفّذ يدوياً: npx wrangler secret put ROBLOX_CLIENT_ID' }
  npx wrangler deploy
} else {
  Write-Host 'لم تضف Client ID بعد. عندما تنشئ تطبيق Roblox نفّذ:' -ForegroundColor Yellow
  Write-Host 'npx wrangler secret put ROBLOX_CLIENT_ID' -ForegroundColor Green
  Write-Host 'ثم:' -ForegroundColor Yellow
  Write-Host 'npx wrangler deploy' -ForegroundColor Green
}

Write-Host ''
Write-Host 'انتهى الإعداد. افتح رابط Worker الذي ظهر أثناء النشر.' -ForegroundColor Green
Write-Host 'إذا كان تطبيق Roblox في Private Mode فسيقتصر الاختبار على 10 مستخدمين فريدين حتى إكمال مراجعة Roblox.' -ForegroundColor Yellow
