<#
.SYNOPSIS
    Audits a specific certificate or certificate files in bulk, auto-detecting format and reporting trust, chain, and metadata.

.DESCRIPTION
    This script scans a certificate file or folder (recursively) for certificate files of various formats and produces a unified report.
    It automatically detects and processes: (Script does not depend on file name to clasify)
        - DER/PEM single certificates (.cer/.crt/.der/.pem)
        - PKCS#7 bundles (P7B) in DER or PEM form (.p7b/.p7c/.pem)
        - PFX/PKCS#12 files (.pfx/.p12) with optional interactive password prompt

    For each certificate found, the script extracts:
        - Subject, Issuer, Thumbprint
        - Validity window (NotBefore / NotAfter) and Expired flag
        - Type classification (Root (Self-signed) / Intermediate CA / End-entity)
        - SelfSigned boolean (Subject equals Issuer)
        - Trusted (chain build result using local machine policy; revocation disabled)
        - CAChain (Subject chain order as resolved by X509Chain)
        - Flag (e.g., “OK”, “Expired”, “Untrusted Chain” or “Self-signed Untrusted”)

    Results are exported to CSV and a quick summary is printed at the end.
    PFX detection optionally prompts:
        1) Whether to try a password.
        2) For the password (securely handled and cleared from memory).
    If no password is provided, the script records a placeholder row for that PFX with FileFormat=PFX and Reason="Failed to load with provided password \ No password provided".

.AUTHOR
    Albert Steenkamp

.VERSION
    1.0

.PARAMETER FolderPath
    This will either be a single file or the root folder to scan. The script searches recursively for files.

.PARAMETER CsvOutput
    Destination path for the Certificate CSV report. Defaults to ".\CertificateReport.csv".

.PARAMETER $SkippedOutput
    Destination path for the Failed CSV report. Defaults to ".\SkippedCertificates.csv".

.REQUIREMENTS
    - PowerShell 5.1+ (Windows) or PowerShell 7+ (cross-platform)
    - .NET Framework 4.7+ (Windows PowerShell) or .NET (Core) for PowerShell 7+
    - Read access to the target files/folders
    - Local machine certificate trust store to evaluate chain trust (uses X509Chain with RevocationMode=NoCheck)

.OUTPUT
    - CSV reports with one row/object per certificate
    - Console summary:
        * FilePath
        * FileFormat

.EXAMPLE
    .\Audit-Certificates.ps1 -FolderPath "C:\Certs\CertFile.Cer"

    Scan file C:\Certs\CertFile.Cer and exports CertificateReport.csv and SkippedCertificates.csv to the current folder,
    and prints a summary.

.EXAMPLE
    .\Audit-Certificates.ps1 -FolderPath "C:\Certs" -CsvOutput "D:\Out\Certs.csv" -JsonOutput "D:\Out\Failed.csv"

    Scans C:\Certs recursively, exports Certs.csv andFailed.csv to "D:\Out" folder,
    and prints a summary.

.SECURITY
    - When opening PFX files interactively, the password is collected as a SecureString, converted only in-memory
      to import, then zeroed and disposed immediately after use.
    - The script does not export private keys and does not alter local trust stores.

.LIMITATIONS
    - Trust evaluation is based on the local machine/user trust store and environment at runtime.
    - Revocation checks are disabled (RevocationMode=NoCheck) for speed/offline scenarios; adjust if needed.
    - PKCS#7/P7B import relies on included chain elements; availability may vary by source.
    - Some non-standard encodings/containers may not be parsed by the .NET X509 APIs.

.NOTES
    This script is read-only with respect to certificates and trust stores.
    Always validate results before acting on them in production.
    As always, dont blindly Trust. Test in Lab.

.LINK
    N/A
#>


param (
    [string]$FolderPath,

    [string]$CsvOutput = ".\CertificateReport.csv",

    [string]$SkippedOutput = ".\SkippedCertificates.csv"
)

if (-not $FolderPath) {
    $FolderPath = Read-Host "Folder or File Path"
}



if (-not (Test-Path $FolderPath)) {
    Write-Error "Folder does not exist: $FolderPath"
    return
}

function Get-CertificateType {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$cert)

    $selfSigned = $false
    $type = "End-entity"

    if ($cert.Subject -eq $cert.Issuer) {
        $selfSigned = $true
        $type = "Root (Self-signed)"
    }
    else {
        $bc = $cert.Extensions | Where-Object { $_.Oid.FriendlyName -eq "Basic Constraints" }
        if ($bc -and $bc.CertificateAuthority) {
            $type = "Intermediate CA"
        }
    }

    return @{ Type = $type; SelfSigned = $selfSigned }
}

function Process-CertificateFile {
    param([string]$FilePath)
    $certCollection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    $certs = @()

    try {
        $text = Get-Content -Path $FilePath -Raw -ErrorAction Stop

        # Refined format detection
        $pemCertCount = ($text -split "-----END CERTIFICATE-----") | Where-Object { $_ -match "-----BEGIN CERTIFICATE-----" } | Measure-Object | Select-Object -ExpandProperty Count

        if ($text -match "-----BEGIN PKCS7-----") {
            $fileFormat = "PEM-PKCS7"
        }
        elseif ($pemCertCount -gt 1) {
            $fileFormat = "PEM-Bundle"
        }
        elseif ($text -match "-----BEGIN CERTIFICATE-----") {
            $fileFormat = "PEM"
        }
        elseif ($FilePath -match "\.pfx$") {
            $fileFormat = "PFX"
        }
        else {
            # Default to DER, but check if it's DER-PKCS7
            $tempCollection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $tempCollection.Import($FilePath)

            if ($tempCollection.Count -gt 1) {
                $fileFormat = "DER-PKCS7"
            }
            else {
                $fileFormat = "DER"
            }

            $certCollection = $tempCollection
        }

        # Import logic
        switch ($fileFormat) {
            "PEM" {
                $certCollection.Add((New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($FilePath)))
            }
            "PEM-Bundle" {
                $pemBlocks = ($text -split "-----END CERTIFICATE-----") | Where-Object { $_ -match "-----BEGIN CERTIFICATE-----" }
                foreach ($block in $pemBlocks) {
                    $pem = "$block`n-----END CERTIFICATE-----"
                    $bytes = [System.Text.Encoding]::ASCII.GetBytes($pem)
                    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
                    $cert.Import($bytes)
                    $certCollection.Add($cert)
                }
            }
            "PEM-PKCS7" {
                $certCollection.Import($FilePath)
            }
            "DER" {
                $certCollection.Import($FilePath)
            }
            "PFX" {
                try {
                    $certCollection.Import($FilePath)
                }
                catch {
                    if ($_.Exception.Message -match "network password") {
                        $response = Read-Host "PFX file detected: $FilePath. Enter password to attempt opening? (Y/N)"
                        if ($response -match '^[Yy]') {
                            $securePwd = Read-Host "Enter PFX password" -AsSecureString
                            $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePwd)
                            $plainPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
                            try {
                                $certCollection.Import($FilePath, $plainPwd, 'Exportable,PersistKeySet')
                            }
                            catch {
                                Write-Warning "Failed to load PFX with provided password: $FilePath"
                                $global:skippedCerts += [PSCustomObject]@{
                                    FilePath   = $FilePath
                                    FileFormat = "PFX"
                                    Reason     = "Failed to load with provided password \ No password provided"
                                }
                                return @()
                            }
                            finally {
                                $plainPwd = $null
                                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
                                $securePwd.Dispose()
                            }
                        }
                        else {
                            Write-Warning "Skipping PFX file due to missing password: $FilePath"
                            $global:skippedCerts += [PSCustomObject]@{
                                FilePath   = $FilePath
                                FileFormat = "PFX"
                                Reason     = "No password entered"
                            }
                            return @()
                        }
                    }
                }
            }
        }

        foreach ($cert in $certCollection) {
            if (-not $cert -or -not ($cert -is [System.Security.Cryptography.X509Certificates.X509Certificate2])) {
                Write-Warning "Skipped invalid certificate object in file: $FilePath"
                continue
            }

            $classification = Get-CertificateType -cert $cert

            $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
            $trusted = $chain.Build($cert)
            $caChain = ($chain.ChainElements | ForEach-Object { $_.Certificate.Subject }) -join " -> "

            $flags = @()
            if ($cert.NotAfter -lt (Get-Date)) { $flags += "Expired" }
            if ($classification.SelfSigned -and -not $trusted) { $flags += "Self-signed Untrusted" }
            if (-not $trusted) { $flags += "Untrusted Chain" }
            $flagString = if ($flags.Count -gt 0) { $flags -join "; " } else { "OK" }

            $certs += [PSCustomObject]@{
                FilePath     = $FilePath
                FileFormat   = $fileFormat
                Subject      = $cert.Subject
                Issuer       = $cert.Issuer
                Thumbprint   = $cert.Thumbprint
                NotBefore    = $cert.NotBefore
                NotAfter     = $cert.NotAfter
                Expired      = ($cert.NotAfter -lt (Get-Date))
                Type         = $classification.Type
                SelfSigned   = $classification.SelfSigned
                Trusted      = $trusted
                CAChain      = $caChain
                Flag         = $flagString
            }
        }
    }
    catch {
        Write-Warning "Failed to process file: $FilePath. $_"
        $global:skippedCerts += [PSCustomObject]@{
            FilePath   = $FilePath
            FileFormat = "Unknown"
            Reason     = "General processing error"
        }
    }

    return $certs | Where-Object { $_ -is [PSCustomObject] }
}

# -------------------------------
# Main: scan folder recursively
# -------------------------------
$allCerts = @()
$global:skippedCerts = @()

$files = Get-ChildItem -Path $FolderPath -Recurse -File

foreach ($file in $files) {
    $result = Process-CertificateFile -FilePath $file.FullName
    if ($result) {
        foreach ($r in $result) {
            if ($r -is [PSCustomObject]) {
                $allCerts += $r
            }
            else {
                Write-Warning "non-PSCustomObject result from file: $($file.FullName)"
            }
        }
    }
}

# Export results
if ($allCerts.Count -gt 0) {
    $allCerts | Export-Csv -Path $CsvOutput -NoTypeInformation
    Write-Host "Certificate report saved to $CsvOutput and $JsonOutput"
}

if ($skippedCerts.Count -gt 0) {
    $skippedCerts | Export-Csv -Path $SkippedOutput -NoTypeInformation
    Write-Host "Skipped certificate log saved to $SkippedOutput"
}

# Quick Display
$QD = @()
$QD = $allCerts | Select-Object FilePath,FileFormat
$QD = $QD + ($skippedCerts | Select-Object FilePath,FileFormat)
Write-Host `n
Write-Host "Quick File Info"
$QD | Group-Object FilePath | ForEach-Object { $_.Group | Select-Object -First 1} | Sort-Object FilePath