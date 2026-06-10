#requires -RunAsAdministrator

<#
.SYNOPSIS
    Repairs or reinstalls Microsoft Print to PDF on Windows 10/11.

.DESCRIPTION
    - Checks and enables the Windows Print to PDF optional feature
    - Restarts and repairs the Print Spooler
    - Removes broken Microsoft Print to PDF printer objects
    - Ensures the Microsoft Print To PDF driver is registered
    - Ensures the PORTPROMPT: port exists
    - Recreates the Microsoft Print to PDF printer
#>

$ErrorActionPreference = "Stop"

$PrinterName = "Microsoft Print to PDF"
$DriverName  = "Microsoft Print To PDF"
$PortName    = "PORTPROMPT:"
$FeatureName = "Printing-PrintToPDFServices-Features"
$LogPath     = Join-Path $env:TEMP "Repair-MicrosoftPrintToPDF.log"

function Write-Log {
    param(
        [Parameter(Mandatory)]
        [string]$Message,

        [ValidateSet("INFO", "SUCCESS", "WARNING", "ERROR")]
        [string]$Level = "INFO"
    )

    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $Line = "[$Timestamp] [$Level] $Message"

    Write-Host $Line -ForegroundColor $(
        switch ($Level) {
            "SUCCESS" { "Green" }
            "WARNING" { "Yellow" }
            "ERROR"   { "Red" }
            default   { "Cyan" }
        }
    )

    Add-Content -Path $LogPath -Value $Line
}

function Restart-PrintSpooler {
    Write-Log "Restarting the Print Spooler."

    Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    # Clear stuck print jobs.
    $SpoolFolder = Join-Path $env:SystemRoot "System32\spool\PRINTERS"

    if (Test-Path $SpoolFolder) {
        Get-ChildItem -Path $SpoolFolder -Force -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }

    Start-Service -Name Spooler
    Set-Service -Name Spooler -StartupType Automatic

    Write-Log "Print Spooler restarted." "SUCCESS"
}

try {
    Set-Content -Path $LogPath -Value "Microsoft Print to PDF repair started."

    Write-Log "Checking Windows optional feature: $FeatureName"

    $Feature = Get-WindowsOptionalFeature `
        -Online `
        -FeatureName $FeatureName `
        -ErrorAction Stop

    Write-Log "Current feature state: $($Feature.State)"

    if ($Feature.State -ne "Enabled") {
        Write-Log "Enabling Microsoft Print to PDF Windows feature."

        $EnableResult = Enable-WindowsOptionalFeature `
            -Online `
            -FeatureName $FeatureName `
            -All `
            -NoRestart `
            -ErrorAction Stop

        Write-Log "Feature enable operation completed." "SUCCESS"

        if ($EnableResult.RestartNeeded) {
            Write-Log "Windows reports that a restart may be required." "WARNING"
        }
    }
    else {
        Write-Log "Microsoft Print to PDF feature is already enabled." "SUCCESS"
    }

    Import-Module PrintManagement -ErrorAction Stop

    Restart-PrintSpooler

    Write-Log "Checking existing Microsoft Print to PDF printer."

    $ExistingPrinter = Get-Printer -Name $PrinterName -ErrorAction SilentlyContinue

    if ($ExistingPrinter) {
        $PrinterIsCorrect =
            $ExistingPrinter.DriverName -eq $DriverName -and
            $ExistingPrinter.PortName -eq $PortName

        if ($PrinterIsCorrect) {
            Write-Log "Existing printer is configured correctly." "SUCCESS"
        }
        else {
            Write-Log "Existing printer is incorrectly configured and will be recreated." "WARNING"

            Remove-Printer -Name $PrinterName -ErrorAction Stop
            Start-Sleep -Seconds 2

            $ExistingPrinter = $null
        }
    }

    Write-Log "Checking for Microsoft Print To PDF driver."

    $Driver = Get-PrinterDriver -Name $DriverName -ErrorAction SilentlyContinue

    if (-not $Driver) {
        Write-Log "Driver is not currently registered. Attempting to register it." "WARNING"

        try {
            Add-PrinterDriver -Name $DriverName -ErrorAction Stop
        }
        catch {
            Write-Log "Add-PrinterDriver failed. Attempting driver registration using PrintUIEntry." "WARNING"

            $PrintUIArguments = @(
                "printui.dll,PrintUIEntry"
                "/ia"
                "/m"
                "`"$DriverName`""
                "/h"
                "`"x64`""
                "/v"
                "`"Type 4 - User Mode`""
            )

            $Process = Start-Process `
                -FilePath "$env:SystemRoot\System32\rundll32.exe" `
                -ArgumentList $PrintUIArguments `
                -Wait `
                -PassThru `
                -WindowStyle Hidden

            Write-Log "PrintUIEntry returned exit code $($Process.ExitCode)."
        }

        Start-Sleep -Seconds 3
        Restart-PrintSpooler

        $Driver = Get-PrinterDriver -Name $DriverName -ErrorAction SilentlyContinue

        if (-not $Driver) {
            throw "The Microsoft Print To PDF driver could not be registered."
        }

        Write-Log "Microsoft Print To PDF driver registered." "SUCCESS"
    }
    else {
        Write-Log "Microsoft Print To PDF driver is registered." "SUCCESS"
    }

    Write-Log "Checking printer port: $PortName"

    $Port = Get-PrinterPort -Name $PortName -ErrorAction SilentlyContinue

    if (-not $Port) {
        Write-Log "Creating the $PortName printer port."

        try {
            Add-PrinterPort -Name $PortName -ErrorAction Stop
        }
        catch {
            # PORTPROMPT: is normally created by Windows automatically.
            # Re-enabling the feature may restore it after a spooler restart.
            Write-Log "Could not create $PortName directly: $($_.Exception.Message)" "WARNING"
        }

        Restart-PrintSpooler
    }
    else {
        Write-Log "$PortName port already exists." "SUCCESS"
    }

    $ExistingPrinter = Get-Printer -Name $PrinterName -ErrorAction SilentlyContinue

    if (-not $ExistingPrinter) {
        Write-Log "Creating the Microsoft Print to PDF printer."

        Add-Printer `
            -Name $PrinterName `
            -DriverName $DriverName `
            -PortName $PortName `
            -ErrorAction Stop

        Write-Log "Microsoft Print to PDF printer created." "SUCCESS"
    }

    Restart-PrintSpooler

    $FinalPrinter = Get-Printer -Name $PrinterName -ErrorAction SilentlyContinue

    if ($FinalPrinter) {
        Write-Log "Repair completed successfully." "SUCCESS"
        Write-Log "Printer: $($FinalPrinter.Name)"
        Write-Log "Driver:  $($FinalPrinter.DriverName)"
        Write-Log "Port:    $($FinalPrinter.PortName)"

        Write-Host ""
        Write-Host "Microsoft Print to PDF is now installed and available." -ForegroundColor Green
        Write-Host "Log file: $LogPath" -ForegroundColor Gray
    }
    else {
        throw "Repair completed, but the Microsoft Print to PDF printer is still missing."
    }
}
catch {
    Write-Log $_.Exception.Message "ERROR"

    Write-Host ""
    Write-Host "The automated repair did not complete successfully." -ForegroundColor Red
    Write-Host "Log file: $LogPath" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Try restarting Windows, then run the script again." -ForegroundColor Yellow

    exit 1
}
