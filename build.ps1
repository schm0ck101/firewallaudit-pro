# Compilation complète de FirewallAudit Pro :
#   1. environnement virtuel + dépendances
#   2. tests unitaires
#   3. icône
#   4. exécutable (PyInstaller) -> build\app\FirewallAuditPro\FirewallAuditPro.exe (interne, utilisé par l'installateur)
#   5. version portable en un seul fichier -> dist\FirewallAuditPro-Portable.exe
#   7. publication GitHub (release vX.Y.Z : portable + installateur), sauf -NoRelease
#   6. installateur (Inno Setup, si présent) -> dist\FirewallAuditPro-Setup-x.y.z.exe
# Utilisation : clic droit > Exécuter avec PowerShell, ou  .\build.ps1 [-SkipTests] [-SkipPortable]
param([switch]$SkipTests, [switch]$SkipPortable, [switch]$NoRelease, [switch]$SkipInstaller, [switch]$InstallerOnly)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# Python 3.13 + Qt 6.9 : Qt 6.10 et suivants exigent icuuc.dll (Windows 10 1703+),
# absent de Windows Server 2016 ; PySide6 6.9 n'existe pas pour Python 3.14+.
$py = ".\.venv\Scripts\python.exe"
if ((Test-Path $py) -and -not ((& $py -c "import sys; print(sys.version_info[:2] == (3, 13))") -eq "True")) {
    Write-Host "Environnement virtuel avec une autre version de Python : recréation..." -ForegroundColor Yellow
    Remove-Item -Recurse -Force .venv
}
if (-not (Test-Path $py)) {
    Write-Host "Création de l'environnement virtuel (Python 3.13)..." -ForegroundColor Cyan
    if ($env:FWAUDIT_PYTHON) { & $env:FWAUDIT_PYTHON -m venv .venv } else { py -3.13 -m venv .venv }   # CI : Python fourni
    if ($LASTEXITCODE -ne 0) { throw "Python 3.13 introuvable : installer avec « py install 3.13 »" }
}
if ($InstallerOnly) { $SkipTests = $true }
if (-not $InstallerOnly) {
& $py -m pip install --quiet --upgrade pip
& $py -m pip install --quiet -r requirements-dev.txt

if (-not $SkipTests) {
    Write-Host "Tests unitaires..." -ForegroundColor Cyan
    $env:FWAUDIT_DATA_DIR = Join-Path $env:TEMP "fwaudit-build-tests"
    & $py -m pytest -q tests\test_imports.py tests\test_readers.py tests\test_rules.py tests\test_followup.py tests\test_updater.py tests\test_remedy.py
    if ($LASTEXITCODE -ne 0) { throw "Les tests ont échoué" }
    Remove-Item Env:\FWAUDIT_DATA_DIR
}

# Toujours (même avec -SkipTests) : PyInstaller écarte en silence un module
# qui ne compile pas, et l'exe plante alors au démarrage.
Write-Host "Compilation des sources..." -ForegroundColor Cyan
& $py -m compileall -q fwaudit
if ($LASTEXITCODE -ne 0) { throw "Erreur de syntaxe dans les sources" }

Write-Host "Icône..." -ForegroundColor Cyan
& $py tools\make_icon.py

Write-Host "Exécutable (PyInstaller)..." -ForegroundColor Cyan
& $py -m PyInstaller --noconfirm --clean --distpath build\app FirewallAuditPro.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller a échoué" }
if (Test-Path dist\FirewallAuditPro) { Remove-Item -Recurse -Force dist\FirewallAuditPro }
Write-Host "Compatibilité Windows Server 2016..." -ForegroundColor Cyan
& $py tools\check_deps.py build\app\FirewallAuditPro\_internal
if ($LASTEXITCODE -ne 0) { throw "L'exécutable ne démarrerait pas sur Windows Server 2016 (voir ci-dessus)" }

if (-not $SkipPortable) {
    Write-Host "Version portable (un seul fichier)..." -ForegroundColor Cyan
    $env:FWAUDIT_ONEFILE = "1"
    & $py -m PyInstaller --noconfirm --workpath build\portable FirewallAuditPro.spec
    Remove-Item Env:\FWAUDIT_ONEFILE
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller (portable) a échoué" }
}

}   # fin des étapes « exécutables » (sautées avec -InstallerOnly)

if ($SkipInstaller) { Write-Host "Installateur non demandé (-SkipInstaller)." -ForegroundColor Yellow; return }
$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
          "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
          "$env:ProgramFiles\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($iscc) {
    Write-Host "Installateur (Inno Setup)..." -ForegroundColor Cyan
    & $iscc /Q installer\FirewallAuditPro.iss
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup a échoué" }
} else {
    Write-Host "Inno Setup 6 introuvable : installateur non généré." -ForegroundColor Yellow
    Write-Host "  Installation : winget install JRSoftware.InnoSetup" -ForegroundColor Yellow
}

Copy-Item README.md dist\ -Force
Write-Host "`nTerminé. Résultats dans le dossier dist\ :" -ForegroundColor Green
Get-ChildItem dist | Format-Table Name, @{n="Taille (Mo)";e={ if ($_.PSIsContainer) { "{0:N1}" -f ((Get-ChildItem $_.FullName -Recurse | Measure-Object Length -Sum).Sum/1MB) } else { "{0:N1}" -f ($_.Length/1MB) } }}

if (-not $NoRelease -and -not $SkipPortable -and -not $InstallerOnly) { & "$PSScriptRoot\tools\release.ps1" }
