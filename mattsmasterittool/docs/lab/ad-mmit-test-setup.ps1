# MMIT directory test fixture: ONE organizational unit with test groups and users in a lab Active Directory domain.
# Run on a domain controller as a domain admin. Idempotent. Touches nothing outside the MMIT-Test OU.
# Passwords are generated here and written to a file readable only by Administrators and SYSTEM (never printed, never committed).
param([string]$PwFile = "C:\ProgramData\mmit-test-users.txt")
Import-Module ActiveDirectory
$dn = (Get-ADDomain).DistinguishedName
$ou = "OU=MMIT-Test,$dn"
if (-not (Get-ADOrganizationalUnit -Filter "distinguishedName -eq '$ou'" -ErrorAction SilentlyContinue)) {
  New-ADOrganizationalUnit -Name "MMIT-Test" -Path $dn -ProtectedFromAccidentalDeletion $false }
$groups = "MMIT-SuperAdmins","MMIT-MSP-Engineers","MMIT-Finance","MMIT-CustA-Admins","MMIT-CustA-Users","MMIT-CustA-Auditors","MMIT-CustB-Users","MMIT-Nested-CustA"
foreach ($g in $groups) { if (-not (Get-ADGroup -Filter "name -eq '$g'" -SearchBase $ou -ErrorAction SilentlyContinue)) { New-ADGroup -Name $g -GroupScope Global -Path $ou } }
# Nested group: MMIT-Nested-CustA is a member of MMIT-CustA-Users, so its members are customer-A users only through nesting.
Add-ADGroupMember -Identity "MMIT-CustA-Users" -Members "MMIT-Nested-CustA" -ErrorAction SilentlyContinue
function NewPw { -join ((48..57)+(65..90)+(97..122) | Get-Random -Count 20 | % {[char]$_}) }
$users = @{ "mmit.superadmin"="MMIT-SuperAdmins"; "mmit.engineer"="MMIT-MSP-Engineers"; "mmit.finance"="MMIT-Finance"; "mmit.custa-admin"="MMIT-CustA-Admins";
            "mmit.custa-user"="MMIT-CustA-Users"; "mmit.custa-auditor"="MMIT-CustA-Auditors"; "mmit.custb-user"="MMIT-CustB-Users";
            "mmit.multi"="MMIT-CustA-Users,MMIT-MSP-Engineers"; "mmit.nested"="MMIT-Nested-CustA"; "mmit.nogroup"="" }
$out = @()
foreach ($u in $users.Keys) {
  $pw = NewPw
  if (-not (Get-ADUser -Filter "samAccountName -eq '$u'" -SearchBase $ou -ErrorAction SilentlyContinue)) {
    New-ADUser -Name $u -SamAccountName $u -UserPrincipalName "$u@$((Get-ADDomain).DNSRoot)" -Path $ou -EmailAddress "$u@lab.example" -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true
    $out += "$u $pw" }
  foreach ($g in ($users[$u] -split ",") | ? { $_ }) { Add-ADGroupMember -Identity $g -Members $u -ErrorAction SilentlyContinue }
}
if ($out) { $out | Out-File -FilePath $PwFile -Append -Encoding ascii
  icacls $PwFile /inheritance:r /grant:r "Administrators:(R,W)" "SYSTEM:(R,W)" | Out-Null }
"OU, $($groups.Count) groups and the test users are in place under $ou"
