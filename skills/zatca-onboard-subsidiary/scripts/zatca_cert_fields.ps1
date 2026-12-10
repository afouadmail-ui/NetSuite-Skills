<#
  zatca_cert_fields.ps1 - the four values NetSuite's "Saudi Arabia E-Invoicing Configuration" form asks for,
  taken from a certificate ZATCA issued (compliance CSID first, production PCSID second).

  Formats are the ones NetSuite's Saudi e-invoicing bundle stores for live subsidiaries:
    Serial Number  -> uppercase hex             e.g. 01A25F0000AB (compliance) / 5B0002...  (production, ~38 hex chars)
    Issuer Name    -> OpenSSL "oneline" form     e.g. CN = eInvoicing / DC = local, DC = gov, DC = extgazt, CN = PRZEINVOICESCA<n>-CA
    Public key     -> PEM with BEGIN/END lines
    ECDSA signature-> the certificate's signature value as hex pairs with colons

  Example:
    powershell -ExecutionPolicy Bypass -File zatca_cert_fields.ps1 -CertFile $env:USERPROFILE\zatca-keys\example\example_compliance_cert.pem `
      -KeyFile $env:USERPROFILE\zatca-keys\example\example_privateKey.pem -Label Compliance -OutFile $env:USERPROFILE\zatca-keys\example\example_compliance_fields.txt
#>
param(
  [Parameter(Mandatory)] [string]$CertFile,
  [string]$KeyFile = '',
  [ValidateSet('Compliance', 'Production')] [string]$Label = 'Compliance',
  [string]$OutFile = '',
  [string]$OpenSsl = ''   # default: openssl on PATH, else the copy that ships with Git for Windows
)
$ErrorActionPreference = 'Continue'   # OpenSSL writes status lines to stderr; failures are thrown explicitly
if (-not $OpenSsl) { $c = Get-Command openssl -ErrorAction SilentlyContinue; $OpenSsl = if ($c) { $c.Source } else { 'C:\Program Files\Git\usr\bin\openssl.exe' } }
if (-not (Test-Path $OpenSsl)) { throw "OpenSSL not found at $OpenSsl - install Git for Windows or OpenSSL, or pass -OpenSsl" }
if (-not (Test-Path $CertFile) -or (Get-Item $CertFile).Length -lt 100) { throw "$CertFile is missing or empty" }

# Accept the certificate however it was copied: a PEM, a PEM whose line breaks were lost or escaped (\r\n),
# bare base64 of the certificate, or ZATCA's binarySecurityToken (base64 of the base64 certificate).
# It is rebuilt as a clean PEM next to the input (<file>.normalized.pem) and read from there.
$raw = (Get-Content $CertFile -Raw) -replace '\\r|\\n', ' ' -replace '-----(BEGIN|END) CERTIFICATE-----', '' -replace '\s', ''
$der = $null
try {
  $b = [Convert]::FromBase64String($raw)
  if ($b[0] -eq 0x30) { $der = $b }
  else {
    $inner = ([Text.Encoding]::ASCII.GetString($b)) -replace '-----(BEGIN|END) CERTIFICATE-----', '' -replace '\s', ''
    $b2 = [Convert]::FromBase64String($inner); if ($b2[0] -eq 0x30) { $der = $b2 }
  }
} catch { }
if (-not $der) { throw "$CertFile does not hold a certificate (expected PEM or base64 text) - copy the whole field again" }
$b64 = [Convert]::ToBase64String($der)
$CertFile = "$CertFile.normalized.pem"
Set-Content -Path $CertFile -Encoding ascii -Value ("-----BEGIN CERTIFICATE-----`r`n" + (($b64 -split '(.{64})' | Where-Object { $_ }) -join "`r`n") + "`r`n-----END CERTIFICATE-----")

$serial = ((& $OpenSsl x509 -in $CertFile -noout -serial) -replace '^serial=', '').Trim().ToUpper()
if ($LASTEXITCODE) { throw 'not a readable certificate' }
$issuer = ((& $OpenSsl x509 -in $CertFile -noout -issuer -nameopt oneline) -replace '^issuer=', '').Trim()
$subject = ((& $OpenSsl x509 -in $CertFile -noout -subject) -replace '^subject=', '').Trim()
$dates = (& $OpenSsl x509 -in $CertFile -noout -enddate) -replace '^notAfter=', ''
$pubkey = (& $OpenSsl x509 -in $CertFile -noout -pubkey) -join "`r`n"
$txt = & $OpenSsl x509 -in $CertFile -noout -text
$at = ($txt | Select-String 'Signature Value' | Select-Object -Last 1).LineNumber
$sig = ($txt[$at..($txt.Count - 1)] | ForEach-Object { $_.Trim() }) -join ''
if ($sig -notmatch '^([0-9a-f]{2}:)+[0-9a-f]{2}$') { throw "could not read the signature value: $sig" }

$match = 'not checked (no -KeyFile)'
if ($KeyFile) {
  $local = (& $OpenSsl ec -in $KeyFile -pubout 2>$null) -join "`r`n"
  $match = if ($local -eq $pubkey) { 'YES - the certificate belongs to this key' } else { 'NO - this certificate is NOT for this key; stop' }
}

$out = @"
$Label certificate for: $subject
Valid until: $dates
Matches private key: $match

$Label Serial Number:
$serial

$Label Issuer Name:
$issuer

$Label Public key:
$pubkey

ECDSA signature of the $Label Binary Security Token:
$sig
"@
if ($OutFile) { Set-Content -Path $OutFile -Value $out -Encoding ascii }
$out
