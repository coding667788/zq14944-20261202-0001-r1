# 离线核对脚本：运行全部单元/场景测试，并重新生成全部回放报告。
# 用法：在仓库根目录执行  powershell -ExecutionPolicy Bypass -File .\run_checks.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "== [1/2] 运行测试套件 ==" -ForegroundColor Cyan
python -B run_tests.py
if ($LASTEXITCODE -ne 0) { throw "测试失败" }

Write-Host "== [2/2] 批量回放 cases/ -> reports/ ==" -ForegroundColor Cyan
python -B run_replay.py all --cases-dir cases --out-dir reports
if ($LASTEXITCODE -ne 0) { throw "批量回放存在失败用例" }

Write-Host "全部核对完成。报告见 reports\SUMMARY.md" -ForegroundColor Green
