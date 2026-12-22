# Cai dat IPA Signer tren Windows: pip packages + tai zsign (co xac minh SHA256).
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "==> Python packages..."
python -m pip install -r requirements.txt

$zsignExe = Join-Path $PSScriptRoot "tools\zsign\zsign.exe"
if (-not (Test-Path $zsignExe)) {
    Write-Host "==> Tai zsign v1.1.3 (Windows x64)..."
    $url = "https://github.com/zhlynn/zsign/releases/download/v1.1.3/zsign-windows-x64.zip"
    $expect = "6fb5e12a5b7179cfe7e729aa471b35ccf86474eba33d8203df119bf62bad77f7"
    $zip = Join-Path $PSScriptRoot "tools\zsign.zip"
    New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot "tools") | Out-Null
    Invoke-WebRequest -Uri $url -OutFile $zip
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $expect) { throw "SHA256 khong khop! Dung tai. expect=$expect got=$hash" }
    Expand-Archive -Force -Path $zip -DestinationPath (Join-Path $PSScriptRoot "tools\zsign")
    Write-Host "    zsign OK: $zsignExe"
} else {
    Write-Host "==> zsign da co: $zsignExe"
}

foreach ($d in "data\apps","data\certs","data\signed","data\work","input") {
    New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot $d) | Out-Null
}
Write-Host ""
Write-Host "Xong. Chay:  .\run.bat   roi mo http://127.0.0.1:8787"
Write-Host "Neu chua co file trong thu muc input\, server se tu nhap IPA + zip chung chi khi khoi dong lan dau."
