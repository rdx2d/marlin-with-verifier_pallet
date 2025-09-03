# PowerShell script to test the Marlin Verifier Pallet compilation

Write-Host "Testing Marlin Verifier Pallet compilation..." -ForegroundColor Cyan

Write-Host "1. Checking no_std compilation..." -ForegroundColor Yellow
cargo check --no-default-features
if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ no_std compilation successful" -ForegroundColor Green
} else {
    Write-Host "❌ no_std compilation failed" -ForegroundColor Red
    exit 1
}

Write-Host "2. Checking std compilation..." -ForegroundColor Yellow
cargo check --features std
if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ std compilation successful" -ForegroundColor Green
} else {
    Write-Host "❌ std compilation failed" -ForegroundColor Red
    exit 1
}

Write-Host "3. Running tests..." -ForegroundColor Yellow
cargo test --features std
if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ Tests passed" -ForegroundColor Green
} else {
    Write-Host "❌ Tests failed" -ForegroundColor Red
    exit 1
}

Write-Host "4. Checking WASM compilation (if available)..." -ForegroundColor Yellow
cargo check --target wasm32-unknown-unknown --no-default-features
if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ WASM compilation successful" -ForegroundColor Green
} else {
    Write-Host "⚠️  WASM compilation failed (may require wasm32 target)" -ForegroundColor Yellow
}

Write-Host "All checks completed successfully! 🎉" -ForegroundColor Green
