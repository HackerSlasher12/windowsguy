$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Run charliekirk.ps1 in PowerShell as Administrator." -ForegroundColor Red
    exit
}

$OutDir = "$env:USERPROFILE\Desktop\CP_Audit"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

function Show-Banner {
    Clear-Host
    Write-Host " +======================================================+" -ForegroundColor DarkGray
    Write-Host " |%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%|" -ForegroundColor Red
    Write-Host " |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|" -ForegroundColor DarkYellow
    Write-Host " |==================  charliekirk.ps1  =================|" -ForegroundColor White
    Write-Host " |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|" -ForegroundColor Magenta
    Write-Host " |%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%|" -ForegroundColor DarkMagenta
    Write-Host " +======================================================+" -ForegroundColor DarkGray
    Write-Host "   Audit Output Folder: $OutDir" -ForegroundColor Gray
    Write-Host ""
}

function Wait-Key {
    Write-Host ""
    Read-Host "Press Enter to continue" | Out-Null
}

function Set-RegValue {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [string]$Type = "DWord"
    )
    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force
}

function Apply-AccountPolicies {
    Write-Host "Applying Account, Password & Lockout Policies..." -ForegroundColor Cyan
    net accounts /minpwlen:12 /maxpwage:60 /minpwage:1 /uniquepw:24 | Out-Null
    net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30 | Out-Null

    $InfPath = "$OutDir\secpol_baseline.inf"
    $DbPath  = "$OutDir\secpol_baseline.sdb"
@"
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 60
MinimumPasswordLength = 12
PasswordComplexity = 1
PasswordHistorySize = 24
LockoutBadCount = 5
ResetLockoutCount = 30
LockoutDuration = 30
ClearTextPassword = 0
EnableGuestAccount = 0
LSAAnonymousNameLookup = 0
[Version]
signature="`$CHICAGO`$"
Revision=1
"@ | Out-File -FilePath $InfPath -Encoding Unicode

    secedit /configure /db $DbPath /cfg $InfPath /areas SECURITYPOLICY | Out-Null

    Disable-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
    if ($env:USERNAME -ne "Administrator") {
        Disable-LocalUser -Name "Administrator" -ErrorAction SilentlyContinue
    }
    Get-LocalUser | Where-Object { $_.Enabled -eq $true } | ForEach-Object {
        Set-LocalUser -Name $_.Name -PasswordNeverExpires $false -ErrorAction SilentlyContinue
    }
    Write-Host "Account policies applied." -ForegroundColor Green
}

function Apply-AuditPolicies {
    Write-Host "Enabling Audit Policies..." -ForegroundColor Cyan
    $AuditCategories = @(
        "Account Logon",
        "Account Management",
        "DS Access",
        "Logon/Logoff",
        "Object Access",
        "Policy Change",
        "Privilege Use",
        "Detailed Tracking",
        "System"
    )
    foreach ($cat in $AuditCategories) {
        auditpol /set /category:"$cat" /success:enable /failure:enable | Out-Null
    }
    Write-Host "Audit policies enabled." -ForegroundColor Green
}

function Apply-Firewall {
    Write-Host "Hardening Windows Firewall..." -ForegroundColor Cyan
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True `
        -DefaultInboundAction Block `
        -DefaultOutboundAction Allow `
        -NotifyOnListen True `
        -LogAllowed True `
        -LogBlocked True `
        -LogMaxSizeKilobytes 16384
    Write-Host "Firewall hardened." -ForegroundColor Green
}

function Apply-RegistryHardening {
    param([bool]$DisableRDP = $true)
    Write-Host "Applying UAC, LSA, SMB & Registry Hardening..." -ForegroundColor Cyan

    $PolSys = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    Set-RegValue $PolSys "EnableLUA" 1
    Set-RegValue $PolSys "ConsentPromptBehaviorAdmin" 2
    Set-RegValue $PolSys "ConsentPromptBehaviorUser" 0
    Set-RegValue $PolSys "PromptOnSecureDesktop" 1
    Set-RegValue $PolSys "EnableInstallerDetection" 1
    Set-RegValue $PolSys "EnableSecureUIAPaths" 1
    Set-RegValue $PolSys "FilterAdministratorToken" 1
    Set-RegValue $PolSys "DontDisplayLastUserName" 1
    Set-RegValue $PolSys "DisableCAD" 0
    Set-RegValue $PolSys "InactivityTimeoutSecs" 900

    $Lsa = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    Set-RegValue $Lsa "LimitBlankPasswordUse" 1
    Set-RegValue $Lsa "RestrictAnonymous" 1
    Set-RegValue $Lsa "RestrictAnonymousSAM" 1
    Set-RegValue $Lsa "EveryoneIncludesAnonymous" 0
    Set-RegValue $Lsa "DisableDomainCreds" 1
    Set-RegValue $Lsa "LmCompatibilityLevel" 5
    Set-RegValue $Lsa "NoLMHash" 1
    Set-RegValue $Lsa "RunAsPPL" 1
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" "UseLogonCredential" 0

    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" "ClearPageFileAtShutdown" 1
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers" "AddPrinterDrivers" 1

    $LanmanSrv = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"
    $LanmanWks = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManWorkstation\Parameters"
    Set-RegValue $LanmanSrv "RequireSecuritySignature" 1
    Set-RegValue $LanmanSrv "EnableSecuritySignature" 1
    Set-RegValue $LanmanSrv "RestrictNullSessAccess" 1
    Set-RegValue $LanmanSrv "AutoDisconnect" 15
    Set-RegValue $LanmanWks "RequireSecuritySignature" 1
    Set-RegValue $LanmanWks "EnableSecuritySignature" 1
    Set-RegValue $LanmanWks "EnablePlainTextPassword" 0

    $Netlogon = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
    Set-RegValue $Netlogon "RequireSignOrSeal" 1
    Set-RegValue $Netlogon "SealSecureChannel" 1
    Set-RegValue $Netlogon "SignSecureChannel" 1
    Set-RegValue $Netlogon "RequireStrongKey" 1

    Set-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoDriveTypeAutoRun" 255
    Set-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoAutorun" 1
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" "fAllowToGetHelp" 0

    $Adv = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
    Set-RegValue $Adv "Hidden" 1
    Set-RegValue $Adv "ShowSuperHidden" 1
    Set-RegValue $Adv "HideFileExt" 0

    if ($DisableRDP) {
        Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections" 1
        Disable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
    } else {
        Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication" 1
    }

    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue
    Write-Host "Registry hardening applied." -ForegroundColor Green
}

function Apply-DefenderAndUpdates {
    Write-Host "Enabling Defender, SmartScreen, Auto-Updates & Core Services..." -ForegroundColor Cyan
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" "DisableAntiSpyware" 0
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" "DisableRealtimeMonitoring" 0
    Set-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\System" "EnableSmartScreen" 1
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" "NoAutoUpdate" 0
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" "AUOptions" 4

    try {
        Set-MpPreference -DisableRealtimeMonitoring $false `
                         -DisableBehaviorMonitoring $false `
                         -DisableScriptScanning $false `
                         -DisableIOAVProtection $false `
                         -PUAProtection Enabled `
                         -MAPSReporting Advanced `
                         -ErrorAction SilentlyContinue
    } catch {}

    $CoreServices = @("wuauserv", "EventLog", "MpsSvc", "WinDefend", "SecurityHealthService")
    foreach ($svc in $CoreServices) {
        Set-Service -Name $svc -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name $svc -ErrorAction SilentlyContinue
    }
    Write-Host "Defender, updates, and core services configured." -ForegroundColor Green
}

function Apply-RiskyServicesAndFeatures {
    Write-Host "Disabling Risky Services & Legacy Features..." -ForegroundColor Cyan
    $RiskyServices = @(
        "Telnet", "TlntSvr", "RemoteRegistry", "RemoteAccess",
        "SSDPSRV", "upnphost", "Fax", "SharedAccess",
        "SNMP", "SNMPTRAP", "WinRM", "lfsvc", "MapsBroker",
        "XblAuthManager", "XblGameSave", "XboxNetApiSvc", "XboxGipSvc"
    )
    foreach ($svc in $RiskyServices) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if ($s) {
            Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
            Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
        }
    }

    $RiskyFeatures = @("TelnetClient", "TFTP", "SMB1Protocol", "SimpleTCP")
    foreach ($feat in $RiskyFeatures) {
        $f = Get-WindowsOptionalFeature -Online -FeatureName $feat -ErrorAction SilentlyContinue
        if ($f -and $f.State -eq "Enabled") {
            Disable-WindowsOptionalFeature -Online -FeatureName $feat -NoRestart -ErrorAction SilentlyContinue | Out-Null
        }
    }
    ipconfig /flushdns | Out-Null
    Write-Host "Risky services and features disabled." -ForegroundColor Green
}

function Show-HardenMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== SYSTEM HARDENING MENU ===" -ForegroundColor Yellow
        Write-Host " [1] Run ALL Baseline Hardening (Recommended)"
        Write-Host " [2] Apply Account, Password & Lockout Policies"
        Write-Host " [3] Enable All Audit Policies"
        Write-Host " [4] Harden Windows Firewall"
        Write-Host " [5] Apply Registry, UAC, LSA & SMB Hardening"
        Write-Host " [6] Enable Defender, SmartScreen & Core Services"
        Write-Host " [7] Disable Risky Services & Legacy Features"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                $rdpAns = Read-Host "Does the README require Remote Desktop (RDP)? (y/n)"
                $disableRdp = ($rdpAns -ne "y" -and $rdpAns -ne "Y")
                Start-Transcript -Path "$OutDir\hardening_log.txt" -Append | Out-Null
                Apply-AccountPolicies
                Apply-AuditPolicies
                Apply-Firewall
                Apply-RegistryHardening -DisableRDP $disableRdp
                Apply-DefenderAndUpdates
                Apply-RiskyServicesAndFeatures
                Stop-Transcript | Out-Null
                Write-Host "Full baseline hardening complete." -ForegroundColor Green
                Wait-Key
            }
            "2" { Apply-AccountPolicies; Wait-Key }
            "3" { Apply-AuditPolicies; Wait-Key }
            "4" { Apply-Firewall; Wait-Key }
            "5" {
                $rdpAns = Read-Host "Does the README require Remote Desktop (RDP)? (y/n)"
                Apply-RegistryHardening -DisableRDP ($rdpAns -ne "y" -and $rdpAns -ne "Y")
                Wait-Key
            }
            "6" { Apply-DefenderAndUpdates; Wait-Key }
            "7" { Apply-RiskyServicesAndFeatures; Wait-Key }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

function Show-UsersMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== INTERACTIVE USERS & GROUPS HELPER ===" -ForegroundColor Yellow
        Write-Host " [1] List All Local Users"
        Write-Host " [2] List All Local Groups & Members"
        Write-Host " [3] Create a New Local User"
        Write-Host " [4] Delete an Unauthorized User"
        Write-Host " [5] Enable or Disable a User"
        Write-Host " [6] Promote / Demote Administrator"
        Write-Host " [7] Change Password (Single User or All Other Users)"
        Write-Host " [8] Manage Custom Groups (Create / Add / Remove Member)"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, Description | Format-Table -AutoSize
                Wait-Key
            }
            "2" {
                Get-LocalGroup | ForEach-Object {
                    $g = $_.Name
                    $members = (Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ", "
                    if ($members) {
                        Write-Host "[$g]: " -ForegroundColor Cyan -NoNewline
                        Write-Host $members
                    }
                }
                Wait-Key
            }
            "3" {
                $u = Read-Host "Enter new username"
                $p = Read-Host "Enter password" -AsSecureString
                try {
                    New-LocalUser -Name $u -Password $p -FullName $u -ErrorAction Stop | Out-Null
                    Add-LocalGroupMember -Group "Users" -Member $u -ErrorAction SilentlyContinue
                    Write-Host "User '$u' created." -ForegroundColor Green
                } catch {
                    Write-Host "Failed: $_" -ForegroundColor Red
                }
                Wait-Key
            }
            "4" {
                Get-LocalUser | Select-Object Name, Enabled | Format-Table -AutoSize
                $u = Read-Host "Enter username to DELETE"
                if ($u -eq $env:USERNAME) {
                    Write-Host "Cannot delete the currently logged-in user." -ForegroundColor Red
                } else {
                    $confirm = Read-Host "Are you sure you want to delete '$u'? (y/n)"
                    if ($confirm -eq "y" -or $confirm -eq "Y") {
                        try {
                            Remove-LocalUser -Name $u -ErrorAction Stop
                            Write-Host "User '$u' deleted." -ForegroundColor Green
                        } catch {
                            Write-Host "Failed: $_" -ForegroundColor Red
                        }
                    }
                }
                Wait-Key
            }
            "5" {
                Get-LocalUser | Select-Object Name, Enabled | Format-Table -AutoSize
                $u = Read-Host "Enter username"
                $act = Read-Host "Type [E] to Enable or [D] to Disable"
                try {
                    if ($act -eq "E" -or $act -eq "e") {
                        Enable-LocalUser -Name $u -ErrorAction Stop
                        Write-Host "User '$u' enabled." -ForegroundColor Green
                    } elseif ($act -eq "D" -or $act -eq "d") {
                        Disable-LocalUser -Name $u -ErrorAction Stop
                        Write-Host "User '$u' disabled." -ForegroundColor Green
                    }
                } catch {
                    Write-Host "Failed: $_" -ForegroundColor Red
                }
                Wait-Key
            }
            "6" {
                Write-Host "Current Administrators:" -ForegroundColor Cyan
                Get-LocalGroupMember -Group "Administrators" | Format-Table Name, ObjectClass -AutoSize
                $u = Read-Host "Enter username"
                $act = Read-Host "Type [A] to Make Admin or [R] to Remove from Admins"
                try {
                    if ($act -eq "A" -or $act -eq "a") {
                        Add-LocalGroupMember -Group "Administrators" -Member $u -ErrorAction Stop
                        Write-Host "'$u' added to Administrators." -ForegroundColor Green
                    } elseif ($act -eq "R" -or $act -eq "r") {
                        Remove-LocalGroupMember -Group "Administrators" -Member $u -ErrorAction Stop
                        Write-Host "'$u' removed from Administrators." -ForegroundColor Green
                    }
                } catch {
                    Write-Host "Failed: $_" -ForegroundColor Red
                }
                Wait-Key
            }
            "7" {
                Write-Host " [1] Change ONE user's password"
                Write-Host " [2] Bulk-set a strong password for ALL enabled users except current user"
                $sub = Read-Host "Choose"
                if ($sub -eq "1") {
                    $u = Read-Host "Enter username"
                    $p = Read-Host "Enter new strong password" -AsSecureString
                    try {
                        Set-LocalUser -Name $u -Password $p -PasswordNeverExpires $false -ErrorAction Stop
                        Write-Host "Password updated for '$u'." -ForegroundColor Green
                    } catch {
                        Write-Host "Failed: $_" -ForegroundColor Red
                    }
                } elseif ($sub -eq "2") {
                    $p = Read-Host "Enter strong password to apply to all other enabled users" -AsSecureString
                    Get-LocalUser | Where-Object { $_.Enabled -eq $true -and $_.Name -ne $env:USERNAME -and $_.Name -ne "Administrator" -and $_.Name -ne "Guest" -and $_.Name -ne "DefaultAccount" -and $_.Name -ne "WDAGUtilityAccount" } | ForEach-Object {
                        try {
                            Set-LocalUser -Name $_.Name -Password $p -PasswordNeverExpires $false -ErrorAction Stop
                            Write-Host "Updated: $($_.Name)" -ForegroundColor Green
                        } catch {
                            Write-Host "Skipped $($_.Name): $_" -ForegroundColor Yellow
                        }
                    }
                }
                Wait-Key
            }
            "8" {
                Write-Host " [1] Create a new group"
                Write-Host " [2] Add user to a group"
                Write-Host " [3] Remove user from a group"
                $sub = Read-Host "Choose"
                if ($sub -eq "1") {
                    $g = Read-Host "New group name"
                    New-LocalGroup -Name $g -ErrorAction SilentlyContinue | Out-Null
                    Write-Host "Group '$g' created." -ForegroundColor Green
                } elseif ($sub -eq "2") {
                    $g = Read-Host "Group name"
                    $u = Read-Host "Username"
                    Add-LocalGroupMember -Group $g -Member $u -ErrorAction SilentlyContinue
                    Write-Host "Added '$u' to '$g'." -ForegroundColor Green
                } elseif ($sub -eq "3") {
                    $g = Read-Host "Group name"
                    $u = Read-Host "Username"
                    Remove-LocalGroupMember -Group $g -Member $u -ErrorAction SilentlyContinue
                    Write-Host "Removed '$u' from '$g'." -ForegroundColor Green
                }
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

function Get-InstalledSoftware {
    $paths = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    Get-ItemProperty $paths -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object DisplayName, DisplayVersion, Publisher, UninstallString |
        Sort-Object DisplayName -Unique
}

function Show-MediaGamesMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== PROHIBITED FILES, IMAGES & GAMES SCANNER ===" -ForegroundColor Yellow
        Write-Host " [1] Scan for Images in C:\Users (jpg, png, gif, bmp, webp, etc.)"
        Write-Host " [2] Scan for Audio & Video in C:\Users (mp3, mp4, avi, mkv, wav, etc.)"
        Write-Host " [3] Scan for Games (Installed Apps, Store Games, Launchers & Files)"
        Write-Host " [4] Scan for Hacking Tools, Scripts & Torrents"
        Write-Host " [5] Remove a Microsoft Store Game Package (Appx)"
        Write-Host " [6] Delete a Specific File by Full Path"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                Write-Host "Scanning C:\Users for images..." -ForegroundColor Cyan
                $ext = @("*.jpg", "*.jpeg", "*.png", "*.gif", "*.bmp", "*.webp", "*.tiff", "*.ico", "*.svg")
                $res = Get-ChildItem -Path "C:\Users" -Include $ext -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notlike "*AppData*" } |
                    Select-Object FullName, Length, LastWriteTime
                $res | Export-Csv "$OutDir\scan_images.csv" -NoTypeInformation
                $res | Format-Table -AutoSize
                Write-Host "Found $($res.Count) image(s). Saved to $OutDir\scan_images.csv" -ForegroundColor Green
                Wait-Key
            }
            "2" {
                Write-Host "Scanning C:\Users for audio & video..." -ForegroundColor Cyan
                $ext = @("*.mp3", "*.mp4", "*.avi", "*.mkv", "*.wav", "*.flac", "*.mov", "*.wmv", "*.ogg", "*.m4a")
                $res = Get-ChildItem -Path "C:\Users" -Include $ext -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notlike "*AppData*" } |
                    Select-Object FullName, Length, LastWriteTime
                $res | Export-Csv "$OutDir\scan_media.csv" -NoTypeInformation
                $res | Format-Table -AutoSize
                Write-Host "Found $($res.Count) media file(s). Saved to $OutDir\scan_media.csv" -ForegroundColor Green
                Wait-Key
            }
            "3" {
                Write-Host "Scanning for installed games, launchers & Store apps..." -ForegroundColor Cyan
                $gameRegex = "Steam|Epic Games|Roblox|Minecraft|Riot|Valorant|League of Legends|Origin|EA App|Ubisoft|Battle\.net|GOG|Freeciv|Solitaire|Mahjong|Minesweeper|Chess|SuperTux|Doom|Quake|Poker|Tetris|Candy|Xbox|Game|Sudoku|Pinball"

                Write-Host "`n--- Installed Win32 Game Matches ---" -ForegroundColor Yellow
                $win32Games = Get-InstalledSoftware | Where-Object { $_.DisplayName -match $gameRegex }
                $win32Games | Format-Table DisplayName, Publisher -AutoSize
                $win32Games | Export-Csv "$OutDir\scan_games_win32.csv" -NoTypeInformation

                Write-Host "--- Installed Store (Appx) Game Matches ---" -ForegroundColor Yellow
                $appxGames = Get-AppxPackage -AllUsers | Where-Object { $_.Name -match $gameRegex } | Select-Object Name, PackageFullName
                $appxGames | Format-Table Name -AutoSize
                $appxGames | Export-Csv "$OutDir\scan_games_appx.csv" -NoTypeInformation

                Write-Host "--- Game Folders / Shortcuts in C:\Users & Program Files ---" -ForegroundColor Yellow
                $searchRoots = @("C:\Users", "C:\Program Files", "C:\Program Files (x86)")
                $gameFiles = foreach ($root in $searchRoots) {
                    Get-ChildItem -Path $root -Depth 3 -ErrorAction SilentlyContinue |
                        Where-Object { $_.Name -match $gameRegex -and $_.FullName -notlike "*AppData*" } |
                        Select-Object FullName
                }
                $gameFiles | Format-Table -AutoSize
                $gameFiles | Export-Csv "$OutDir\scan_games_paths.csv" -NoTypeInformation

                Write-Host "Game scan reports saved in $OutDir." -ForegroundColor Green
                Wait-Key
            }
            "4" {
                Write-Host "Scanning for hacking tools, scripts & P2P software..." -ForegroundColor Cyan
                $toolRegex = "Wireshark|Nmap|Zenmap|Ophcrack|Cain|John|Hashcat|Metasploit|Netcat|Hydra|Aircrack|BitTorrent|uTorrent|qBittorrent|Tor Browser|TeamViewer|AnyDesk|PuTTY|FileZilla|Angry IP|Burp|Fiddler|CCleaner"
                Write-Host "`n--- Suspicious Installed Software ---" -ForegroundColor Yellow
                $badSoft = Get-InstalledSoftware | Where-Object { $_.DisplayName -match $toolRegex }
                $badSoft | Format-Table DisplayName, Publisher -AutoSize
                $badSoft | Export-Csv "$OutDir\scan_tools_software.csv" -NoTypeInformation

                Write-Host "--- Executables, Scripts & Captures in C:\Users ---" -ForegroundColor Yellow
                $ext = @("*.pcap", "*.pcapng", "*.exe", "*.bat", "*.ps1", "*.vbs", "*.py", "*.msi", "*.zip", "*.rar", "*.7z")
                $badFiles = Get-ChildItem -Path "C:\Users" -Include $ext -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notlike "*AppData*" } |
                    Select-Object FullName, Length, LastWriteTime
                $badFiles | Format-Table -AutoSize
                $badFiles | Export-Csv "$OutDir\scan_tools_files.csv" -NoTypeInformation
                Write-Host "Tool scan reports saved in $OutDir." -ForegroundColor Green
                Wait-Key
            }
            "5" {
                $pkg = Read-Host "Enter Appx Name or wildcard to remove (example: *Solitaire*)"
                if ($pkg) {
                    Get-AppxPackage -AllUsers $pkg | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue
                    Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -like $pkg } | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Out-Null
                    Write-Host "Removal attempted for '$pkg'." -ForegroundColor Green
                }
                Wait-Key
            }
            "6" {
                $fp = Read-Host "Paste full path of file to delete"
                if (Test-Path $fp) {
                    $c = Read-Host "Confirm permanent delete of '$fp'? (y/n)"
                    if ($c -eq "y" -or $c -eq "Y") {
                        Remove-Item -Path $fp -Force -ErrorAction SilentlyContinue
                        Write-Host "Deleted." -ForegroundColor Green
                    }
                } else {
                    Write-Host "File not found." -ForegroundColor Red
                }
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

function Show-ForensicsMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== FORENSICS HELPER MENU ===" -ForegroundColor Yellow
        Write-Host " [1] Search for a Keyword/Flag Inside Files in C:\Users"
        Write-Host " [2] Find Hidden Files & Recently Modified Files in C:\Users"
        Write-Host " [3] View Recent Security Events (Logons, Failed Logons, User Changes)"
        Write-Host " [4] Inspect Listening Ports, Processes & Hosts File"
        Write-Host " [5] Inspect Non-Microsoft Scheduled Tasks & Startup Programs"
        Write-Host " [6] File Hash Calculator (MD5 / SHA256) & Base64 Decoder"
        Write-Host " [7] View PowerShell History & User Folders"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                $kw = Read-Host "Enter text or keyword to search for"
                if ($kw) {
                    Write-Host "Searching C:\Users for '$kw'..." -ForegroundColor Cyan
                    $ext = @("*.txt", "*.log", "*.csv", "*.xml", "*.json", "*.ini", "*.cfg", "*.html", "*.ps1", "*.bat", "*.py", "*.md")
                    Get-ChildItem -Path "C:\Users" -Include $ext -Recurse -Force -ErrorAction SilentlyContinue |
                        Where-Object { $_.FullName -notlike "*AppData*" } |
                        Select-String -Pattern $kw -SimpleMatch -ErrorAction SilentlyContinue |
                        Select-Object Path, LineNumber, Line |
                        Format-Table -Wrap
                }
                Wait-Key
            }
            "2" {
                Write-Host "--- Hidden Files in C:\Users ---" -ForegroundColor Yellow
                Get-ChildItem -Path "C:\Users" -Attributes Hidden -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notlike "*AppData*" } |
                    Select-Object FullName, LastWriteTime |
                    Format-Table -AutoSize

                Write-Host "--- Files Modified in Last 7 Days in C:\Users ---" -ForegroundColor Yellow
                $cutoff = (Get-Date).AddDays(-7)
                Get-ChildItem -Path "C:\Users" -File -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -gt $cutoff -and $_.FullName -notlike "*AppData*" } |
                    Sort-Object LastWriteTime -Descending |
                    Select-Object -First 30 FullName, LastWriteTime |
                    Format-Table -AutoSize
                Wait-Key
            }
            "3" {
                Write-Host "Recent Security Events (4624=Logon, 4625=Failed, 4720=UserCreated, 4732=GroupAdd):" -ForegroundColor Cyan
                Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4720,4732} -MaxEvents 25 -ErrorAction SilentlyContinue |
                    Select-Object TimeCreated, Id, @{n="Summary";e={($_.Message -split "`r?`n")[0]}} |
                    Format-Table -AutoSize -Wrap
                Wait-Key
            }
            "4" {
                Write-Host "--- Listening TCP Ports ---" -ForegroundColor Yellow
                Get-NetTCPConnection -State Listen |
                    Select-Object LocalAddress, LocalPort, OwningProcess, @{n="Process";e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} |
                    Sort-Object LocalPort |
                    Format-Table -AutoSize

                Write-Host "--- Hosts File Contents ---" -ForegroundColor Yellow
                Get-Content "$env:SystemRoot\System32\drivers\etc\hosts"
                Wait-Key
            }
            "5" {
                Write-Host "--- Non-Microsoft Scheduled Tasks ---" -ForegroundColor Yellow
                Get-ScheduledTask | Where-Object { $_.TaskPath -notlike "\Microsoft\*" } |
                    Select-Object TaskName, TaskPath, State |
                    Format-Table -AutoSize

                Write-Host "--- Startup Items ---" -ForegroundColor Yellow
                Get-CimInstance Win32_StartupCommand |
                    Select-Object Name, Command, User |
                    Format-Table -Wrap
                Wait-Key
            }
            "6" {
                Write-Host " [1] Get File Hash (MD5 + SHA256)"
                Write-Host " [2] Decode Base64 String"
                Write-Host " [3] Encode Base64 String"
                $sub = Read-Host "Choose"
                if ($sub -eq "1") {
                    $fp = Read-Host "Enter full file path"
                    if (Test-Path $fp) {
                        Get-FileHash -Path $fp -Algorithm MD5 | Format-Table Algorithm, Hash -AutoSize
                        Get-FileHash -Path $fp -Algorithm SHA256 | Format-Table Algorithm, Hash -AutoSize
                    } else {
                        Write-Host "File not found." -ForegroundColor Red
                    }
                } elseif ($sub -eq "2") {
                    $b64 = Read-Host "Paste Base64 string"
                    try {
                        $decoded = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($b64))
                        Write-Host "Decoded: $decoded" -ForegroundColor Green
                    } catch {
                        Write-Host "Invalid Base64 input." -ForegroundColor Red
                    }
                } elseif ($sub -eq "3") {
                    $txt = Read-Host "Enter plain text"
                    $encoded = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($txt))
                    Write-Host "Encoded: $encoded" -ForegroundColor Green
                }
                Wait-Key
            }
            "7" {
                Write-Host "--- User Directories ---" -ForegroundColor Yellow
                Get-ChildItem "C:\Users" | Select-Object Name, LastWriteTime | Format-Table -AutoSize

                Write-Host "--- PowerShell Console History Files ---" -ForegroundColor Yellow
                Get-ChildItem -Path "C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -ErrorAction SilentlyContinue | ForEach-Object {
                    Write-Host "File: $($_.FullName)" -ForegroundColor Cyan
                    Get-Content $_.FullName | Select-Object -Last 25
                }
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

function Show-SystemMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== SERVICES, SHARES & SOFTWARE MENU ===" -ForegroundColor Yellow
        Write-Host " [1] View & Remove SMB File Shares"
        Write-Host " [2] View Running Services & Stop/Disable a Service"
        Write-Host " [3] List All Installed Programs (and Open Control Panel Uninstaller)"
        Write-Host " [4] View Firewall Profile Status"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                Get-SmbShare | Format-Table Name, Path, Description -AutoSize
                $rem = Read-Host "Enter share name to remove (or press Enter to skip)"
                if ($rem) {
                    Remove-SmbShare -Name $rem -Force -ErrorAction SilentlyContinue
                    Write-Host "Share '$rem' removed." -ForegroundColor Green
                }
                Wait-Key
            }
            "2" {
                Get-Service | Where-Object { $_.Status -eq "Running" } | Select-Object Name, DisplayName, StartType | Format-Table -AutoSize
                $svc = Read-Host "Enter service Name to stop & disable (or press Enter to skip)"
                if ($svc) {
                    Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
                    Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
                    Write-Host "Service '$svc' stopped and disabled." -ForegroundColor Green
                }
                Wait-Key
            }
            "3" {
                $soft = Get-InstalledSoftware
                $soft | Export-Csv "$OutDir\installed_software.csv" -NoTypeInformation
                $soft | Format-Table DisplayName, DisplayVersion, Publisher -AutoSize
                Write-Host "Saved to $OutDir\installed_software.csv" -ForegroundColor Green
                $open = Read-Host "Open Add/Remove Programs window? (y/n)"
                if ($open -eq "y" -or $open -eq "Y") {
                    Start-Process "appwiz.cpl"
                }
                Wait-Key
            }
            "4" {
                Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

while ($true) {
    Show-Banner
    Write-Host "=== MAIN MENU ===" -ForegroundColor Yellow
    Write-Host " [1] System Hardening (Policies, Firewall, Defender, Registry, Services)"
    Write-Host " [2] Interactive Users & Groups Helper"
    Write-Host " [3] Prohibited Files, Images & Games Scanner"
    Write-Host " [4] Forensics Helper (Keyword Search, Events, Ports, Hashes, Base64)"
    Write-Host " [5] Services, Shares & Software Manager"
    Write-Host " [0] Exit"
    Write-Host ""
    $mainChoice = Read-Host "Select a menu number"

    switch ($mainChoice) {
        "1" { Show-HardenMenu }
        "2" { Show-UsersMenu }
        "3" { Show-MediaGamesMenu }
        "4" { Show-ForensicsMenu }
        "5" { Show-SystemMenu }
        "0" {
            Write-Host "Exiting charliekirk.ps1." -ForegroundColor Cyan
            break
        }
        default {
            Write-Host "Invalid selection." -ForegroundColor Red
            Start-Sleep -Seconds 1
        }
    }
}
