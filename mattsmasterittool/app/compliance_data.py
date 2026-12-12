# (framework, control_id, title, device_type, severity, check, ansible_hook)
# Sample items only — paraphrased titles, not full benchmark text. Load full CIS/STIG content via CSV import.
H="ansible/playbooks/{}.yml"
CONTROLS=[
("CIS L1","1.1.1","Disable unused filesystems (cramfs, squashfs)","Server","Medium","modprobe -n -v cramfs shows 'install /bin/true'",H.format("cis_l1_linux")),
("CIS L1","5.2.8","SSH root login disabled","Server","High","PermitRootLogin no in sshd_config",H.format("cis_l1_linux")),
("CIS L1","5.4.1","Password expiration 365 days or less","Server","Medium","PASS_MAX_DAYS <= 365",H.format("cis_l1_linux")),
("CIS L2","3.5.1","Host firewall enabled (ufw/firewalld)","Server","Medium","ufw status active",H.format("cis_l2_linux")),
("CIS L2","4.1.1","auditd installed and enabled","Server","Medium","systemctl is-enabled auditd",H.format("cis_l2_linux")),
("DISA STIG","V-220518","Cisco switch: SSH v2 only for management","Switch","CAT II","ip ssh version 2",H.format("stig_cisco_ios")),
("DISA STIG","V-220524","Cisco switch: login banner (DoD notice) configured","Switch","CAT II","banner login present",H.format("stig_cisco_ios")),
("DISA STIG","V-220532","Cisco switch: unused ports disabled","Switch","CAT III","shutdown on unused interfaces",H.format("stig_cisco_ios")),
("DISA STIG","V-207680","Palo Alto: deny-by-default policy at end of rulebase","Firewall","CAT I","last rule deny any",H.format("stig_panos")),
("DISA STIG","V-207688","Palo Alto: logging to central syslog/SIEM","Firewall","CAT II","syslog server profile assigned",H.format("stig_panos")),
("DISA STIG","V-256376","ESXi: lockdown mode enabled","Hypervisor","CAT II","Lockdown mode = normal",H.format("stig_esxi")),
("DISA STIG","V-253266","Windows Server: SMBv1 disabled","Server","CAT I","Get-WindowsFeature FS-SMB1 not installed",H.format("stig_windows")),
("FIPS 140-3","FIPS-1","FIPS mode enabled for crypto modules","Any","High","fips-mode enabled / /proc/sys/crypto/fips_enabled=1",H.format("fips_enable")),
("NIST 800-53","AC-2","Accounts reviewed and inactive ones disabled","Any","Moderate","Account review in last 90 days",None),
("NIST 800-53","AU-6","Audit logs reviewed / forwarded to SIEM","Any","Moderate","Logs reach Splunk",None),
("NIST 800-53","SI-2","Flaw remediation: fixes made by their due date (BOD 26-04 or the system remediation rule)","Any","High","No open CVEs past their due date",None),
("CIS L1","LB-1","Load balancer: management UI restricted to admin VLAN","Load Balancer","High","self-IP port lockdown",H.format("cis_f5")),
("CIS L1","RT-1","Router: NTP authentication configured","Router","Medium","ntp authenticate",H.format("cis_junos")),
]
