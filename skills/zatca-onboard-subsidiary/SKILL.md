---
name: zatca-onboard-subsidiary
description: Onboard a NetSuite subsidiary to ZATCA (Saudi Fatoora) e-invoicing end to end - read the subsidiary from NetSuite, make a secp256k1 key + CSR, then after NetSuite gets each certificate (compliance CSID, then production PCSID) extract the Serial Number, Issuer Name, Public key and ECDSA signature the "Saudi Arabia E-Invoicing Configuration" form asks for, and confirm the record reached PCSID. Use when the user says "onboard <subsidiary> to ZATCA", "new subsidiary e-invoicing", "generate the CSR for sub N", "fill the one time configuration", "compliance serial number / issuer / public key / ECDSA signature", or shares that NetSuite form.
---

# Onboard a subsidiary to ZATCA e-invoicing (NetSuite)

NetSuite's Saudi e-invoicing bundle makes the ZATCA calls. Your part is the key + CSR, and - twice - the four certificate values its one-time configuration form asks for. This skill does both and checks every step.

## Ground rules

- **NetSuite AI connector (MCP) only, read-only.** Every NetSuite read goes through the connector's `ns_runCustomSuiteQL` (see below). Never create or update anything, the config record included. The user pastes values and presses Save.
- **Never touch the OTP or the Fatoora portal** for the user - they enter it.
- **Never read or print a private key.** The config record stores one (`custrecord_ksa_private_key`): always query that record with a column list that leaves it out (see below). Local `*_privateKey.pem` files are only ever passed to `openssl ec -pubout`.
- **Keys stay out of git repositories.** The CSR script refuses an output folder inside one. Use a private, local folder the user agrees to - by default `$env:USERPROFILE\zatca-keys\<name>` (the script creates it). Avoid folders synced to OneDrive / SharePoint / Dropbox and shared drives. Below, `<OutDir>` means that folder.
- **Curve = secp256k1.** **Never** `-extensions v3_req` on `openssl req` - it replaces the request extensions, drops the ZATCA template and the subjectAltName (VAT number, serial, address), and ZATCA rejects the CSR. The script does this right.
- OpenSSL: `openssl` on PATH, else the copy that ships with Git for Windows (`C:\Program Files\Git\usr\bin\openssl.exe`). A downloaded OpenSSL *source* folder is not a program.
- One subsidiary at a time; confirm the CSR fields with the user before generating.

## Reading NetSuite (read-only)

This skill reads NetSuite **only through the NetSuite AI connector (MCP server)**, and only with its SuiteQL tool `ns_runCustomSuiteQL`.

- **Find it first.** Before step 1, look for the connector's tools (e.g. search your tools for `netsuite` / `suiteql`). The full tool name usually carries a server prefix that differs between setups (e.g. `mcp__<server>__ns_runCustomSuiteQL`); match on `ns_runCustomSuiteQL`. If it is not available, **stop** - this applies to every question in this skill, including "what state is subsidiary N in". Tell the user which case it is, if you can tell:
  - **not installed** - they need to add the NetSuite AI connector to their Claude setup first;
  - **installed but not connected / not enabled for this session** - they need to connect or enable it (in Claude Code: the connectors list, e.g. the `+` menu or `/mcp`) and sign in;
  - in both cases with a NetSuite role that can run SuiteQL on subsidiaries and on `customrecord_ksa_einvoicing_config`; then start again.
  Do not read NetSuite any other way - no automation tools, scripts, REST calls, Postman/curl, or values copied from the NetSuite UI.
- **Read fresh, every run.** Base every decision on queries you ran through the connector in this run. Never reuse NetSuite values from earlier runs, notes, files or other sessions - they may be stale or may have been read another way.
- **Every query names its columns.** Use the queries in this skill. Never `SELECT *` on the config record, and never the connector's record-get tool on it: both can return the private key.
- **Only read.** Never call the connector's create / update / delete tools.

Config record type: `customrecord_ksa_einvoicing_config` ("Saudi Arabia E-Invoicing Configuration"), one active record per subsidiary. Stage `ComplianceCheck` -> `PCSID`.

Certificate query for steps 4-6 (no private key, no secrets):
```sql
SELECT id, custrecord_ksa_stage, custrecord_ksa_subsidiary, custrecord_ksa_simulation_checkbox, isinactive,
       custrecord_ksa_compliance_bst, custrecord_ksa_compliance_serial_number, custrecord_ksa_compliance_issuer_name,
       custrecord_ksa_compliance_pub_key, custrecord_ksa_signature_cbst,
       custrecord_ksa_production_bst, custrecord_ksa_production_serial_number, custrecord_ksa_production_issuer_name,
       custrecord_ksa_prod_pub_key, custrecord_ksa_signature_pbst
FROM customrecord_ksa_einvoicing_config WHERE id = <record id>
```
If a certificate comes back cut short (no `-----END CERTIFICATE-----`, or the script's `openssl x509` fails on it), stop and tell the user - do not try another way to read it.

(Field ids are the bundle's; if the connector reports an unknown field, look up the record's fields with the connector and adjust the column list - still never the private key.)

## Steps

### 1. Identify the subsidiary and check it isn't already live
```sql
SELECT s.id, s.name, s.legalname, s.federalidnumber, s.country, s.isinactive,
       BUILTIN.DF(s.parent) AS parent, BUILTIN.DF(s.mainaddress) AS addr
FROM subsidiary s WHERE s.id = <N>
```
```sql
SELECT id, custrecord_ksa_subsidiary, custrecord_ksa_stage, isinactive,
       custrecord_ksa_compliance_serial_number, custrecord_ksa_production_serial_number
FROM customrecord_ksa_einvoicing_config ORDER BY id DESC
```
(Some accounts reject extra columns such as `created` or a subquery on this record - keep the query simple. The two serial numbers are not secret; they show how far the one-time configuration form got.)

Check the subsidiary: `country` = `SA`, not inactive, and `federalidnumber` is 15 digits starting and ending with 3. If `name` and `legalname` differ, show both to the user in step 2 - the CSR must carry the name on the VAT registration, which may be either.

For the CSR address use `addr` (the address text from the query above): Saudi addresses usually keep the building number and the district only in that text, not in the structured address fields, so a separate `subsidiarymainaddress` query is not needed.

Then decide from the config records for that subsidiary:
| What you find | What to do |
|---|---|
| none, or only inactive ones | new onboarding - go on to step 2 |
| an active record at `PCSID` **with** a production serial number | already onboarded - stop and tell the user (renewal is a different job) |
| an active record at `PCSID` **without** a production serial number | half-way: the compliance values were saved and NetSuite received the production certificate, but its four values were never pasted. Ask whether the user still has that run's `*_privateKey.pem`; if yes, resume at **step 5** with it; if not, the user must deactivate that record in NetSuite before you start again at step 2 |
| an active record at `ComplianceCheck` | onboarding was started (CSR + OTP done, compliance values not saved yet): ask whether the user still has that run's `*_privateKey.pem`. If yes, resume at **step 4** with it; if not, the user must deactivate that record in NetSuite before you start again at step 2 |
| more than one active record | stop and ask the user which one is current - the bundle expects one |

### 2. Agree the CSR fields with the user (one short table, then wait for a yes)
| Field | Default / source |
|---|---|
| `-OrgName` | `legalname` from NetSuite - must match the name on the VAT registration certificate exactly. If `name` and `legalname` differ, show both and ask which one the certificate carries |
| `-OrgUnit` | branch or unit name; with a single branch, the city or "Head Office". NetSuite does not record whether a VAT number belongs to a **VAT group**, so always ask the user. If it does, every member - the group's representative member too - puts its own 10-digit TIN (CR / unified number) here |
| `-VatNumber` | `federalidnumber` (15 digits, starts and ends with 3) |
| `-SerialSuffix` | letters, digits and `-` only; goes into the CSR serial as `3-<suffix>`. Must be unique per subsidiary/unit and not reused for a renewal - e.g. a short name plus the subsidiary id (`ACME12`), or add a date (`ACME12-202701`) |
| `-Address` | short and plain: building number + street, district, city (e.g. `1234 King Fahd Rd, Al Olaya, Riyadh`); the national short address (e.g. `RRRD2929`) also works. Take it from the subsidiary's main address |
| `-Category` | free text, the business activity in one or two words (e.g. `Restaurants`, `Retail`, `Food Manufacturing`, `Trading`) - ZATCA does not check it against a list |
| `-InvoiceType` | `1100` = standard (B2B) + simplified (B2C) (default) |
| `-Environment` | `production` (template ZATCA-Code-Signing) unless testing on the simulation portal |

### 3. Make the key and CSR
```powershell
powershell -ExecutionPolicy Bypass -File <skill folder>\scripts\zatca_csr.ps1 -OutDir <OutDir> -Prefix <name> -OrgName "<legal name>" -OrgUnit "<branch>" -VatNumber <15 digits> -SerialSuffix <code> -Address "<address>" -Category <category>
```
The script refuses to overwrite an existing key or to write inside a git repository, self-checks the CSR (signature, secp256k1, template, VAT number, serial) and writes `<name>_taxpayer_base64.txt`. Give the user that file's path; they paste it into NetSuite's ZATCA setup for the subsidiary with an **OTP from the Fatoora portal** generated under the same VAT number.

### 4. Compliance certificate -> four values
When the user says the CSR/OTP step is done, find the subsidiary's record id (step 1 query) and run the certificate query on it. `custrecord_ksa_compliance_bst` holds the certificate (stage `ComplianceCheck`). Write the PEM text to `<OutDir>\<name>_compliance_cert.pem` (turn `\r\n` escapes into real line breaks), then:
```powershell
powershell -ExecutionPolicy Bypass -File <skill folder>\scripts\zatca_cert_fields.ps1 -CertFile <OutDir>\<name>_compliance_cert.pem -KeyFile <OutDir>\<name>_privateKey.pem -Label Compliance -OutFile <OutDir>\<name>_compliance_fields.txt
```
"Matches private key" must say YES, else stop. Give the user the four values (each in its own code block) for **Compliance Serial Number, Compliance Issuer Name (`CN = eInvoicing`), Compliance Public key, ECDSA signature of the Compliance Binary Security Token**, and remind them: pick the subsidiary, leave **Connect to Simulation Portal** unticked for production, then Save.

### 5. Production certificate -> four values
After Save the stage becomes `PCSID` and `custrecord_ksa_production_bst` fills. Same as step 4 with `-Label Production` and `<name>_production_cert.pem`. The production issuer looks like `DC = local, DC = gov, DC = extgazt, CN = PRZEINVOICESCA<n>-CA` - the CA number varies between certificates, always take it from the certificate. The serial is ~38 hex characters.

### 6. Confirm
Run the certificate query again: stage `PCSID`, the four production fields equal what you gave, simulation unticked, active. Then tell the user what is still unproven: **one real invoice** for that subsidiary should be sent and accepted by ZATCA. Remind them the local `*_privateKey.pem` is the signing key (NetSuite keeps its own copy) - store it privately or delete it per policy.
