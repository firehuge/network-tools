# SRX Config Studio

**v0.2.0-beta.1 · Public Beta · built 2026-12-29** · [Get the latest version](https://github.com/firehuge/network-tools/tree/main/srx-config-studio)

Read and edit a Juniper SRX configuration offline in a single HTML file. Firewall and NAT rules are shown as tables, similar to a
Palo Alto policy view, with addresses and applications resolved to their values. You can also see interfaces, zones, routes,
groups and system settings, then export your changes back to Junos.

Nothing is uploaded or stored in the browser. The page makes no network requests; **Get the latest version** opens GitHub only when you click it.

> **Public Beta:** tested with sample configs, not yet loaded on a real SRX. The Excel export was checked with openpyxl and LibreOffice, not Microsoft Excel.
> VPN and DHCP are view-only pages; change those settings with the raw-text editor.

![Security policies](docs/screenshots/03-security-rules.png)

## Load a configuration

1. Download [srx-config-studio.html](srx-config-studio.html) and open it in your browser. No install is needed.
2. Drop the file onto the page, click **Choose file…**, or paste the text.

Supported input: `show configuration | display set` and curly-brace configuration, including `.gz` files. XML and JSON are not supported.
Click **Load sample** to try a made-up SRX300 configuration ([samples](samples/), using documentation addresses and fake secrets).
Save the complete configuration from the device; a partial configuration will not show the whole firewall.

## Edit

- **Security** and **NAT**: add, edit, clone, delete, disable/enable and reorder rules.
- **Addresses**, **Address Sets**, **Applications**, **Application Sets**: add, edit, rename or delete objects. Renaming updates references.
- **Static Routes**, **Interfaces**, **Zones**, **System**: edit routes and basic settings.
- For anything else, use **Edit raw** or **Raw Config > Edit whole configuration**. The raw editor shows secrets so you can edit them.

Review **Changes** and **Validation** before exporting. Undo and redo are available in the top bar.

## Export

| Export | Use it for |
|---|---|
| **Download change commands** | Only your changes, as `set`, `delete`, `rename`, `insert`, `activate`, `deactivate` and `annotate` commands. Use this for a live firewall. The tool applies these commands to the loaded configuration first and blocks the export if the result differs. |
| **Download full config** | The complete edited configuration, as `set` commands or curly braces. |
| **Download redacted copy** | Sharing the configuration. Recognized secrets are replaced with `<REDACTED>`. This copy cannot be loaded. |
| **Export rules to Excel** | A readable `.xlsx` workbook with summary, security rules, NAT rules, address objects and applications, including nested groups and disabled rules. See the [example workbook](examples/srx300-sample-rules.xlsx). A CSV rule table is also available. |

**The full configuration and the change commands can contain real password hashes, VPN keys and other secrets.** Junos `$9$` values are
obfuscated and can be reversed. The Excel workbook, CSV rule table and redacted copy remove recognized secrets. They still contain
hostnames, addresses and other network details, so review any file before sharing it.

![Export page](docs/screenshots/05-export.png)

## Load changes onto the SRX

Start with the changes-only export. In operational mode, save a rescue configuration:

```text
request system configuration rescue save
configure exclusive
```

This replaces any existing rescue configuration. In configuration mode, check that the candidate has no unexpected changes, then load:

```text
load set terminal
<paste the commands copied with the Copy button>
<press Ctrl+D>
show | compare
commit check
commit confirmed 5
```

Review `show | compare` carefully before committing. After `commit confirmed 5`, check management access and traffic, then run `commit`
within 5 minutes to keep the change. Otherwise Junos rolls it back. To cancel a loaded change before committing, run `rollback 0`.

**`load override /var/tmp/new.conf` replaces the entire candidate configuration** with the contents of a curly-brace file. Anything on the
device that is not in that file is removed. Use it only when you intend to replace everything. `load set /var/tmp/new.set` merges a
full set-format file into the candidate; it does not remove settings missing from the file.

## Known limits

- Not tested on a real SRX or in Microsoft Excel. Browser testing used Chrome.
- VPN and DHCP pages are view-only (raw-text edit only). Other settings without a form can also be changed as raw text.
- Settings inherited from configuration groups are shown read-only and stay in their groups. Logical systems and tenants are preserved but not shown in the views.
- Only a subset of predefined `junos-*` applications has protocol and port details. Other predefined applications are listed without details.
- Redaction recognizes common Junos secret fields. Check a redacted file before sharing.
- Renaming an address object is exported as deleting and re-creating the definition, not as a `rename` command.
- Changes to standalone comments are kept in full exports only.
- The tool does not connect to a device and does not show live state.

## More

![Dashboard](docs/screenshots/02-dashboard.png)

- [Changelog](CHANGELOG.md)
- [Testing](docs/TESTING.md)
- [Build and run tests](docs/DEVELOPMENT.md)

## License and disclaimer

[Apache License 2.0](https://github.com/firehuge/network-tools/blob/main/LICENSE). Provided AS IS, without warranty. See [LEGAL.md](https://github.com/firehuge/network-tools/blob/main/LEGAL.md).
This is an independent tool, not affiliated with or endorsed by Juniper Networks. Juniper Networks and Junos are trademarks of Juniper Networks, Inc.
