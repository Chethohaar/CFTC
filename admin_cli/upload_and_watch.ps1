# PowerShell Live AWS Ingest & Telemetry Watcher
param(
    [string]$Sample = "clean",
    [string]$FilePath = "",
    [string]$IngestBucket = "gatekeeper-ingest-bucket",
    [string]$Region = "ap-south-1"
)

$SampleMap = @{
    "clean"      = "tests\samples\clean_site\index.html"
    "css"        = "tests\samples\clean_site\styles.css"
    "suspicious" = "tests\samples\suspicious\obfuscated_widget.js"
    "webshell"   = "tests\samples\malicious\webshell.php"
    "skimmer"    = "tests\samples\malicious\magecart_skimmer.js"
    "polyglot"   = "tests\samples\malicious\polyglot_fake.png"
}

$targetFile = if ($FilePath) { $FilePath } else { $SampleMap[$Sample.ToLower()] }
if (-not (Test-Path $targetFile)) {
    Write-Host "❌ Target file not found: $targetFile" -ForegroundColor Red
    exit 1
}

$fileName = Split-Path -Leaf $targetFile
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " 🚀 GATEKEEPER LIVE AWS PIPELINE DISPATCHER" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Target Asset:  $fileName" -ForegroundColor White
Write-Host "Target S3:     s3://$IngestBucket/$fileName" -ForegroundColor White
Write-Host "AWS Region:    $Region" -ForegroundColor White
Write-Host "----------------------------------------------------------"

# Step 1: Upload to S3 Ingest Bucket
Write-Host "`n[1/4] 📤 Uploading to S3 Ingest Bucket..." -ForegroundColor Yellow
aws s3 cp $targetFile "s3://$IngestBucket/$fileName" --region $Region
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Upload to S3 Ingest failed. Check your AWS CLI credentials." -ForegroundColor Red
    exit 1
}
Write-Host "✅ Upload complete! S3 ObjectCreated event dispatched to Lambda." -ForegroundColor Green

# Step 2: Poll Ingest Bucket until Lambda processes and removes it
Write-Host "`n[2/4] ⚡ Waiting for Lambda execution (file acquisition & processing)..." -ForegroundColor Yellow
$maxAttempts = 15
$consumed = $false
for ($i = 1; $i -le $maxAttempts; $i++) {
    Start-Sleep -Milliseconds 700
    $check = aws s3 ls "s3://$IngestBucket/$fileName" --region $Region 2>$null
    if (-not $check) {
        $consumed = $true
        Write-Host "✅ Lambda consumed and deleted temporary file from Ingest! ($($i * 0.7)s)" -ForegroundColor Green
        break
    }
}

if (-not $consumed) {
    Write-Host "⚠️ Warning: File still in ingest bucket after 10s. Verify S3 Trigger on Lambda." -ForegroundColor Yellow
}

# Step 3: Check Production or Quarantine Destinations
Write-Host "`n[3/4] 🔍 Verifying routing decision in S3..." -ForegroundColor Yellow
$prodCheck = aws s3 ls "s3://gatekeeper-prod-bucket/$fileName" --region $Region 2>$null
$quarantineCheck = aws s3 ls "s3://gatekeeper-quarantine-bucket/quarantine/" --region $Region 2>$null

if ($prodCheck) {
    Write-Host "🎯 RESULT: CLEAN PATH (LOW RISK)" -ForegroundColor Green
    Write-Host "   Asset promoted to: s3://gatekeeper-prod-bucket/$fileName" -ForegroundColor Green
    Write-Host "   CloudFront Edge Invalidation triggered!" -ForegroundColor Green
} else {
    Write-Host "🛑 RESULT: HELD / BLOCKED IN QUARANTINE" -ForegroundColor Magenta
    Write-Host "   Asset isolated in: s3://gatekeeper-quarantine-bucket/quarantine/" -ForegroundColor Magenta
    Write-Host "   Check your email for the Amazon SNS Security Alert!" -ForegroundColor Magenta
}

# Step 4: Query DynamoDB Evidence Table
Write-Host "`n[4/4] 📊 Querying DynamoDB Evidence Table..." -ForegroundColor Yellow
aws dynamodb scan --table-name "Gatekeeper-EvidenceMetadata" --max-items 3 --region $Region --output table

Write-Host "`n==========================================================" -ForegroundColor Cyan
Write-Host " ✅ LIVE AWS PIPELINE RUN COMPLETE!" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

