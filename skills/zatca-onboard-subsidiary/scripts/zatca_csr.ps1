<#
  zatca_csr.ps1 - make a ZATCA e-invoicing private key + CSR for one NetSuite subsidiary.

  Writes into -OutDir (keep it outside any git repository):
    <Prefix>_privateKey.pem      secp256k1 signing key (keep private; never send it anywhere)
    <Prefix>_csr_config.cnf      the OpenSSL settings used
    <Prefix>_taxpayer.csr        the CSR
    <Prefix>_taxpayer_base64.txt the CSR as one line of Base64 - this is what NetSuite / Fatoora want

  Example:
    powershell -ExecutionPolicy Bypass -File zatca_csr.ps1 -OutDir $env:USERPROFILE\zatca-keys\example -Prefix example `
      -OrgName "Example Trading Company" -OrgUnit "Example Head Office" -VatNumber 300000000000003 `
      -SerialSuffix 00001 -Address "Riyadh" -Category Retail
#>
param(
  [Parameter(Mandatory)] [string]$OutDir,
  [Parameter(Mandatory)] [string]$Prefix,
  [Parameter(Mandatory)] [string]$OrgName,          # legal name exactly as on the VAT certificate
  [Parameter(Mandatory)] [string]$OrgUnit,          # branch name; a VAT-group member puts its 10-digit TIN here
  [Parameter(Mandatory)] [ValidatePattern('^3\d{13}3$')] [string]$VatNumber,
  [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9-]+$')] [string]$SerialSuffix,   # unique per subsidiary / unit
  [Parameter(Mandatory)] [string]$Address,
  [Parameter(Mandatory)] [string]$Category,
  [string]$CommonName = 'Oracle NetSuite',
  [ValidatePattern('^[01]{4}$')] [string]$InvoiceType = '1100',   # 1100 = standard (B2B) + simplified (B2C)
  [ValidateSet('production', 'simulation')] [string]$Environment = 'production',
  [string]$Email = '',
  [string]$OpenSsl = ''   # default: openssl on PATH, else the copy that ships with Git for Windows
)
$ErrorActionPreference = 'Continue'   # OpenSSL writes status lines to stderr; failures are thrown explicitly
if (-not $OpenSsl) { $c = Get-Command openssl -ErrorAction SilentlyContinue; $OpenSsl = if ($c) { $c.Source } else { 'C:\Program Files\Git\usr\bin\openssl.exe' } }
if (-not (Test-Path $OpenSsl)) { throw "OpenSSL not found at $OpenSsl - install Git for Windows or OpenSSL, or pass -OpenSsl" }
# Refuse to write a signing key inside a git working tree (it could be committed by accident).
$probe = [IO.Path]::GetFullPath($OutDir)
while ($probe) { if (Test-Path (Join-Path $probe '.git')) { throw "$OutDir is inside the git repository $probe - keep keys out of repositories." }; $probe = Split-Path $probe -Parent }
New-Item -ItemType Directory -Force $OutDir | Out-Null

$key = Join-Path $OutDir "$($Prefix)_privateKey.pem"
$cnf = Join-Path $OutDir "$($Prefix)_csr_config.cnf"
$csr = Join-Path $OutDir "$($Prefix)_taxpayer.csr"
$b64 = Join-Path $OutDir "$($Prefix)_taxpayer_base64.txt"
if (Test-Path $key) { throw "$key already exists - refusing to overwrite a signing key. Use another -Prefix or remove it yourself." }

$template = if ($Environment -eq 'simulation') { 'PREZATCA-Code-Signing' } else { 'ZATCA-Code-Signing' }
$emailLine = if ($Email) { "emailAddress = $Email`r`n" } else { '' }
$config = @"
oid_section = OIDs
[OIDs]
certificateTemplateName = 1.3.6.1.4.1.311.20.2
[req]
$($emailLine)prompt = no
default_md = sha256
utf8 = yes
string_mask = utf8only
req_extensions = req_ext
distinguished_name = dn
[dn]
C = SA
OU = $OrgUnit
O = $OrgName
CN = $CommonName
[req_ext]
certificateTemplateName = ASN1:PRINTABLESTRING:$template
subjectAltName = dirName:alt_names
[alt_names]
SN = 1-Oracle|2-NetSuite|3-$SerialSuffix
UID = $VatNumber
title = $InvoiceType
registeredAddress = $Address
businessCategory = $Category
"@
Set-Content -Path $cnf -Value $config -Encoding ascii

# ZATCA needs secp256k1. Never add "-extensions v3_req" to the req command: it replaces req_ext and drops the
# template + subjectAltName, and ZATCA then rejects the CSR.
& $OpenSsl ecparam -name secp256k1 -genkey -noout -out $key
if ($LASTEXITCODE) { throw 'key generation failed' }
& $OpenSsl req -new -sha256 -key $key -config $cnf -out $csr
if ($LASTEXITCODE) { throw 'CSR generation failed' }
Set-Content -Path $b64 -Value ([Convert]::ToBase64String([IO.File]::ReadAllBytes($csr))) -Encoding ascii -NoNewline

# Self-check: signature, curve, template and the ZATCA fields must all be inside.
$text = (& $OpenSsl req -in $csr -noout -verify -text 2>&1) -join "`n"
$checks = [ordered]@{
  'signature verifies'       = $text -match 'verify OK'
  'curve secp256k1'          = $text -match 'ASN1 OID: secp256k1'
  "template $template"       = $text -match [regex]::Escape($template)
  'VAT number in SAN'        = $text -match "UID=$VatNumber"
  "serial 3-$SerialSuffix"   = $text -match [regex]::Escape("3-$SerialSuffix")
}
$checks.GetEnumerator() | ForEach-Object { '{0,-28} {1}' -f $_.Key, $(if ($_.Value) { 'OK' } else { 'FAILED' }) }
if ($checks.Values -contains $false) { throw 'CSR self-check failed - do not submit it.' }
(($text -split "`n" | Where-Object { $_ -match 'Subject:' } | Select-Object -First 1).Trim())
"Base64 CSR for NetSuite: $b64"
