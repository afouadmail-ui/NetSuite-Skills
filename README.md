# NetSuite Skills

[Claude Code](https://claude.com/claude-code) skills for Oracle NetSuite work.

| Skill | What it does |
|---|---|
| [zatca-onboard-subsidiary](skills/zatca-onboard-subsidiary) | Onboard a NetSuite subsidiary to Saudi ZATCA e-invoicing |

## zatca-onboard-subsidiary

A [Claude Code](https://claude.com/claude-code) skill plus two PowerShell scripts that take a NetSuite subsidiary through Saudi ZATCA (Fatoora) e-invoicing onboarding with NetSuite's Saudi e-invoicing bundle:

1. read the subsidiary (legal name, VAT number) and check it is not already onboarded;
2. make a **secp256k1** private key and a ZATCA-compliant **CSR**, with self-checks;
3. after NetSuite receives the **compliance** certificate, produce the four values the "Saudi Arabia E-Invoicing Configuration" form asks for - Serial Number, Issuer Name, Public key, ECDSA signature - after checking the certificate belongs to your key;
4. the same for the **production** certificate;
5. confirm the record reached stage `PCSID`.

The scripts work on their own too, without Claude.

## Requirements

- Windows PowerShell 5.1+
- OpenSSL 3.x - on PATH, or the one that ships with Git for Windows
- the **NetSuite AI connector (MCP server)** connected to Claude, with a role that can run SuiteQL on subsidiaries and on the e-invoicing configuration record. The skill reads NetSuite only through it, and only reads.
- the NetSuite Saudi e-invoicing bundle installed, and access to the Fatoora portal for the OTP

## Install

Copy `skills/zatca-onboard-subsidiary` (or any skill folder) into `.claude/skills/` of your project (or `~/.claude/skills/` for all projects). Then ask Claude: *"onboard subsidiary 12 to ZATCA"*.

## Scripts

```powershell
# 1. key + CSR (refuses to overwrite a key or to write inside a git repository)
powershell -ExecutionPolicy Bypass -File skills\zatca-onboard-subsidiary\scripts\zatca_csr.ps1 `
  -OutDir $env:USERPROFILE\zatca-keys\example -Prefix example -OrgName "Example Trading Company" `
  -OrgUnit "Example Head Office" -VatNumber 300000000000003 -SerialSuffix 00001 -Address "Riyadh" -Category Retail

# 2. certificate -> the four NetSuite form values (+ check it matches your key)
powershell -ExecutionPolicy Bypass -File skills\zatca-onboard-subsidiary\scripts\zatca_cert_fields.ps1 `
  -CertFile $env:USERPROFILE\zatca-keys\example\example_compliance_cert.pem -KeyFile $env:USERPROFILE\zatca-keys\example\example_privateKey.pem -Label Compliance
```

## Pitfalls this avoids

- **`-extensions v3_req` on `openssl req`** replaces the request extensions: the ZATCA template and the subjectAltName (VAT number, serial, address) disappear and ZATCA rejects the CSR.
- Wrong curve: ZATCA needs **secp256k1**, not prime256v1.
- SuiteQL cannot read the configuration record's long fields (certificates, public keys, signatures). The skill gets each certificate through the connector's record-read tool when it can limit the fields returned, otherwise the user copies the Binary Security Token field; the script accepts it in any pasted form (PEM, broken line breaks, base64, ZATCA token) and the private-key check proves it is complete.
- The config record stores the private key: every query names its columns and leaves that field out.
- The production issuer CA number (`PRZEINVOICESCA<n>-CA`) differs between certificates - take it from the certificate.

## Security

Never commit `*.pem`, `*.csr` or key folders - the included `.gitignore` blocks them. The private key is the subsidiary's e-invoice signing key.

Not affiliated with ZATCA or Oracle NetSuite. Check results against official ZATCA and NetSuite documentation; use at your own risk.

## Licence

MIT - see [LICENSE](LICENSE).
