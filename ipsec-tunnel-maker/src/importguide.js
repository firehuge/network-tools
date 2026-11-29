/* IPSEC Tunnel Maker: per-vendor guidance for the optional backup upload (what file, how to export it, whether the tool
 * parses it). Shown under each side's upload box. Pure data. */
(function (root, install) {
  if (typeof module === "object" && module.exports) module.exports = install;
  else install(root.ITM);
})(typeof self !== "undefined" ? self : this, function install(ITM) {
  "use strict";
  if (ITM.BACKUP_GUIDE) return ITM;
  const NOT = "Not parsed by this tool yet: type the interface, zone and routing names by hand.";
  const BACKUP_GUIDE = {
    fortigate: { parsed: true, file: "Full configuration backup (.conf), unencrypted", how: "GUI: admin menu (top right) > Configuration > Backup > Local PC, Encryption off (an encrypted backup cannot be read). CLI: execute backup config tftp <file> <server>. With VDOMs, back up from the Global scope so every VDOM is in the file.", fills: "interfaces, zones, VDOMs" },
    panos: { parsed: true, file: "Running configuration XML (running-config.xml)", how: "GUI: Device > Setup > Operations > Export named configuration snapshot > running-config.xml. CLI: scp export configuration from running-config.xml to <user>@<host>:<path>.", fills: "interfaces, zones, virtual routers, vsys" },
    panorama: { parsed: true, file: "Panorama configuration XML", how: "GUI: Panorama > Setup > Operations > Export named Panorama configuration snapshot > running-config.xml. A managed firewall's own export does not contain the template values; use Panorama's.", fills: "templates, template stacks, device groups, zones, interfaces" },
    scm: { parsed: false, file: "None", how: "Strata Cloud Manager has no configuration file this tool reads. " + NOT },
    ftd: { parsed: false, file: "FDM configuration export (.zip of JSON)", how: "FDM: Device > Device Administration > Configuration Import/Export. FMC-managed devices: use the FMC UI. " + NOT },
    iosxe: { parsed: false, file: "Running configuration (text)", how: "show running-config, or copy running-config scp:. Remove keys before sharing it. " + NOT },
    asa: { parsed: false, file: "Running configuration (text)", how: "show running-config (not more system:running-config, which prints keys). " + NOT },
    routeros: { parsed: false, file: "Export script (.rsc)", how: "/export file=<name> (without show-sensitive). " + NOT },
    vyos: { parsed: false, file: "Configuration commands (text)", how: "show configuration commands | no-more. " + NOT },
    pfsense: { parsed: false, file: "config.xml", how: "Diagnostics > Backup & Restore > Download configuration as XML (encryption off, skip RRD data). " + NOT },
    junos: { parsed: false, file: "Configuration in set format (text)", how: "show configuration | display set | no-more. " + NOT },
    checkpoint: { parsed: false, file: "Gaia clish configuration (text)", how: "clish: show configuration. Policy and VPN community objects live on the management server. " + NOT },
    sophos: { parsed: false, file: "Backup file (encrypted)", how: "Backup & firmware > Backup & restore. The backup is encrypted. " + NOT },
    sonicwall: { parsed: false, file: "Settings export (.exp)", how: "Device > Settings > Firmware and Settings > Import/Export Configuration. " + NOT },
    forcepoint: { parsed: false, file: "SMC element export", how: "SMC: export the engine and VPN elements. " + NOT },
    barracuda: { parsed: false, file: "Box configuration (.par)", how: "Firewall Admin: export the box configuration. " + NOT },
    unifi: { parsed: false, file: "UniFi Network backup (.unf) — encrypted, not readable by this tool", how: "Settings > System > Backups (or Settings > Control Plane > Backups) > Download backup produces an encrypted .unf file. Do not upload it here: this tool cannot decrypt it. Record the Site-to-Site VPN, Routing / Policy Table and Firewall values from the UniFi Network UI by hand. " + NOT },
    edgerouter: { parsed: false, file: "EdgeOS configuration commands (text)", how: "CLI: show configuration commands | no-more (or show configuration). Remove pre-shared-secrets before sharing it. " + NOT },
    bigip: { parsed: false, file: "UCS archive (.ucs) or SCF (single configuration file)", how: "GUI: System > Archives > Create (tick Encrypt and set a passphrase; Private Keys excluded unless needed). CLI: tmsh save sys ucs <name> (or tmsh save sys config file <name>.scf no-passphrase). The UCS holds keys and secrets, so keep it off shared drives. " + NOT },
    cloud: { parsed: "aws", file: "AWS Site-to-Site VPN configuration download (Generic, Fortinet, Palo Alto Networks or Cisco IOS format)", how: "AWS console: VPC > Site-to-Site VPN connections > select the connection > Download configuration (or aws ec2 get-vpn-connection-device-sample-configuration). Fills the tunnels, inside addresses, ASNs and connection ID; its PSKs stay in memory, masked. Azure, Google Cloud, Oracle, IBM, Zscaler and Prisma Access downloads are not parsed (docs/CLOUD.md)." },
  };
  ITM.BACKUP_GUIDE = BACKUP_GUIDE;
  return ITM;
});
