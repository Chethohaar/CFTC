# PowerShell Automation Script for Gatekeeper AWS Resources
param(
    [string]$Region = "ap-south-1",
    [string]$AccountSuffix = "bucket"
)

$IngestBucket = "gatekeeper-ingest-$AccountSuffix"
$ProdBucket = "gatekeeper-prod-$AccountSuffix"
$QuarantineBucket = "gatekeeper-quarantine-$AccountSuffix"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Gatekeeper Resource Provisioning Helper (Region: $Region)" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Verify S3 Buckets
Write-Host "`n[1/4] Checking S3 Buckets..." -ForegroundColor Yellow
$buckets = @($IngestBucket, $ProdBucket, $QuarantineBucket)
foreach ($b in $buckets) {
    Write-Host "Verifying s3://$b..."
    aws s3 mb "s3://$b" --region $Region 2>$null
}

# 2. Verify DynamoDB Tables
Write-Host "`n[2/4] Checking DynamoDB Tables..." -ForegroundColor Yellow
aws dynamodb create-table `
    --table-name "Gatekeeper-EvidenceMetadata" `
    --attribute-definitions AttributeName=file_hash,AttributeType=S AttributeName=timestamp,AttributeType=N `
    --key-schema AttributeName=file_hash,KeyType=HASH AttributeName=timestamp,KeyType=RANGE `
    --billing-mode PAY_PER_REQUEST `
    --region $Region 2>$null

aws dynamodb create-table `
    --table-name "Gatekeeper-ThreatIntel-IOCs" `
    --attribute-definitions AttributeName=ioc_type,AttributeType=S AttributeName=ioc_value,AttributeType=S `
    --key-schema AttributeName=ioc_type,KeyType=HASH AttributeName=ioc_value,KeyType=RANGE `
    --billing-mode PAY_PER_REQUEST `
    --region $Region 2>$null

aws dynamodb create-table `
    --table-name "Gatekeeper-QuarantineCases" `
    --attribute-definitions AttributeName=case_id,AttributeType=S `
    --key-schema AttributeName=case_id,KeyType=HASH `
    --billing-mode PAY_PER_REQUEST `
    --region $Region 2>$null

# 3. Verify SNS Topic
Write-Host "`n[3/4] Checking SNS Topic..." -ForegroundColor Yellow
aws sns create-topic --name "gatekeeper-security-alerts" --region $Region 2>$null

Write-Host "`n[4/4] Provisioning Check Complete!" -ForegroundColor Green

