# AWS Account Mapper

**Version:** v0.3.4-beta (Public Beta). See [CHANGELOG.md](CHANGELOG.md) for changes.

AWS Account Mapper is a strictly read-only tool that maps the network layout of one or more AWS accounts and draws it as architecture diagrams. It supports **AWS GovCloud (US)** (`aws-us-gov`) and **AWS Commercial** (`aws`).

It collects VPCs, subnets, route tables, Transit Gateways and their attachments and route tables, VPC peering, VPN and Direct Connect, VPC endpoints and Gateway Load Balancer endpoints, NAT and internet gateways, load balancers (ALB, NLB, GWLB and Classic), EC2 instances, security groups, network ACLs, Route 53 Resolver and account names. It then draws High Level, All Assets and Per VPC diagrams, and exports them to draw.io, SVG, PNG, Visio, Terraform and CloudFormation.

Nothing is uploaded anywhere. The viewer is one offline HTML file with no CDN calls and no external requests.

![High Level view of the built-in demo](docs/screenshots/01-high-level.png)

## Beta status

This is a **beta**. Diagrams and exports are meant to be reviewed by an engineer before they are used for design decisions or change work. Please report problems through the repository's issue tracker.

## Read-only guarantee

The tool only reads from AWS. It never creates, changes or deletes anything.

- **Operation allowlist.** Every collector (`collector/collect-aws.sh`, `collector/Collect-Aws.ps1`, `collector/AwsCollectorCore.psm1`) checks each AWS CLI call against a hard-coded allowlist of read-only operations (`describe-*`, `get-*`, `list-*`, `search-transit-gateway-routes`, `sts:get-caller-identity`). Any other operation is refused before the AWS CLI runs. `tests/test_readonly_scan.py` checks the scripts for write operations.
- **IAM policy.** `collector/iam-readonly-policy.json` grants only the read actions the collectors use. Attach it to a dedicated read-only role or permission set. The AWS managed `ReadOnlyAccess`, or `SecurityAudit` plus `ViewOnlyAccess`, also works.
- **Secrets removed.** VPN pre-shared keys (`PreSharedKey`, `CustomerGatewayConfiguration`) are stripped during collection, before anything is written to a bundle.
- **Partial access is fine.** `AccessDenied` results, and services that do not exist in GovCloud (`not_available_in_partition`), are recorded in the Manifest tab and skipped.

## Quick start: Windows

Requirements: Windows PowerShell 5.1 or PowerShell 7+, a current browser, and **AWS CLI v2**. No extra PowerShell modules and no administrator rights are needed.

1. Install [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) if it is not installed.
2. Download this folder and keep its files together. Double-click `Start-AwsAccountMapper.cmd`. It starts `Start-AwsAccountMapper.ps1`, and your browser opens the **Collect** screen on `http://127.0.0.1:<random-port>`.
3. In the **AWS access portal** (IAM Identity Center), choose **Access keys** for the account and role you want to map, and copy the temporary credentials. The bash `export`, PowerShell `$Env:`, cmd `set`, INI and plain-line formats all work. You can also use an existing AWS CLI profile or `aws sso login`.
4. Paste the credentials into the masked **Temporary credentials** box. Choose **GovCloud (US)** or **Commercial**. Leave the defaults on to collect everything, or uncheck regions or data types to go faster.
5. Click **Collect Account Data**. Repeat for more accounts to build one multi-account diagram. Save the collected bundle if you want to reload it later.
6. Click **Stop Launcher** in the top bar, or press `Ctrl+C`, when you are done. The launcher also stops after an idle timeout.

## Quick start: Linux, macOS or AWS CloudShell

1. Use credentials the same way as above (environment variables, a profile, or CloudShell's own session).
2. Run the bash collector:
   ```bash
   # GovCloud
   ./collector/collect-aws.sh --partition aws-us-gov --output ./bundles
   # Commercial
   ./collector/collect-aws.sh --partition aws --output ./bundles
   ```
   The PowerShell collector also runs on Linux and macOS with PowerShell 7:
   ```powershell
   ./collector/Collect-Aws.ps1 -Partition aws-us-gov -OutputDir ./bundles
   ```
3. Open `aws-account-mapper.html` directly in a browser (`file://`) and drop one or more collected `.zip` or `.json` bundles onto the page. The Collect tab is hidden in this standalone mode.

To try the tool without AWS access, open `aws-account-mapper.html` and click **Load MSP + GovCloud Demo**, or load the four bundles in `samples/msp-demo/`. All sample data is synthetic.

### What is collected by default

- **Regions:** both GovCloud regions, or every enabled Commercial region. Regions that are not enabled are recorded and skipped.
- **Security groups**, **EC2 instances** with the AMIs they use (needed to detect firewall appliances), **Route 53 Resolver**, **load balancers** (ALB, NLB, GWLB, Classic) with target groups, listeners and target health, and **account names** (IAM alias and AWS Organizations, when readable).

| To collect less | PowerShell | Bash |
|---|---|---|
| Only selected regions | `-Regions us-gov-west-1` | `--regions us-gov-west-1` |
| Skip security groups | `-NoSecurityGroups` | `--no-security-groups` |
| Skip instances and AMI lookups | `-NoInstances` | `--no-instances` |
| Skip Route 53 Resolver | `-NoResolver` | `--no-resolver` |

## Views

| View | What it shows |
|---|---|
| **High Level** | The enterprise view: accounts side by side, the hub account with its Transit Gateway, on-premises connections, TGW peering to peer Transit Gateways, and referenced accounts that were not loaded. Each account gets an editable talking-point note. |
| **All Assets** | Account > Region > VPC > Availability Zone > subnet, with gateways, endpoints, load balancers, firewall appliances and every EC2 instance. |
| **Per VPC** | One VPC in detail, its connected neighbors (one box per neighbor, one line per relationship type), and a route table panel with readable route targets. |
| **Route Tables** | VPC and Transit Gateway route tables, associations and propagations, with blackhole and more-specific override flags, plus network ACL rules. |
| **Security Groups** | Rules, attached resources, a security-group reference graph, and flags for open inbound rules and unused groups. |

![All Assets view of the built-in demo](docs/screenshots/02-all-assets.png)

![Per VPC view with the route table panel](docs/screenshots/03-per-vpc-route-tables.png)

Other features:

- **Account names.** Accounts appear as **Name (number)** in diagrams, filters, tables, the CSV and exports. Search matches either. You can label accounts in the page or import an `account_id,name` CSV.
- **Firewall detection.** Network appliances on EC2 (for example Palo Alto VM-Series, FortiGate, Check Point, Cisco and Juniper virtual firewalls) are detected from AMI metadata and network signals such as disabled source/destination checks, multiple interfaces, route next hops and GWLB targets.
- **Path tracing.** Traces a path across VPCs, Transit Gateways, peering, VPN and Direct Connect, and appliance next hops.
- **Light and dark mode.** The toggle is in the top header.

## Exports

- **draw.io** (`.drawio`): the current view, or **Export everything** with High Level, All Assets, one page per VPC, TGW Routing and a Legend. Shapes use draw.io's built-in AWS (`mxgraph.aws4`) shapes, and every shape carries full details under **Edit Data**.
- **SVG** and **PNG**: PNG uses a white, presentation-ready background by default.
- **Visio** (`.vsdx`): the same pages and layout as the draw.io export.
- **Terraform** (`.zip`): HCL rebuilt from the collected data, with `import` blocks for existing resources. **CloudFormation** (`.zip`): one YAML template per account and Region, plus an import mapping. Both are starting points for review. The tool never applies them.
- **CSV** inventory and **JSON** bundle.
- **Redacted export:** an option replaces account numbers and account names in exports, including file names.

![draw.io export of the demo, opened in draw.io](docs/screenshots/04-drawio-export.png)

## Official AWS icon pack (optional)

The page draws its own simple AWS-style icons by default. To use the official AWS Architecture Icons, download the Asset Package zip from [AWS Architecture Icons](https://aws.amazon.com/architecture/icons/), click **Load official AWS icon pack**, and select the zip. It is read in your browser only and remembered in this browser. **Use built-in icons** switches back. No AWS icon artwork is included in this tool, because the AWS icon terms allow using the icons in diagrams but do not clearly allow redistributing them inside a tool.

## Security notes

- The Windows launcher listens on **127.0.0.1 only**, on a random port.
- Each session gets a random token, passed once in the launch URL, removed from the address bar right away, and required on every API call. The launcher checks the `Host` header, rejects cross-origin requests, and sends `no-store` and a strict Content Security Policy.
- Credentials stay **in memory only** for the collection run. They are cleared after collection and on exit, and are never written to disk or printed.
- Collected bundles describe your network. Store and share them with the same care as other configuration data, or use the redacted export option.

## Known limitations (beta)

- Path tracing cannot see inside a firewall appliance (its policies, virtual routers or NAT rules).
- Routing is evaluated statically. Dynamic BGP path selection and live packet state are not evaluated.
- Terraform and CloudFormation exports are reconstructions from collected data. Some values that were not collected become TODO variables.
- The Visio export uses the diagram layout and AWS group colors, but not the AWS icon artwork.
- Services that do not exist in GovCloud are marked `not_available_in_partition`.

## Source and tests

- `src/` holds the viewer source. Rebuild the single file with `python3 src/assemble.py`.
- `samples/` holds synthetic demo and regression bundles.
- `tests/` holds the test suite. Run each file with Python 3 and Playwright, for example `python3 tests/test_layout_geometry.py`. Some tests also use `pwsh`, `shellcheck`, `terraform`, `cfn-lint`, `moto` and `botocore`, and skip or report when an optional tool is missing.

## License

Apache License 2.0, the same as the rest of this repository. See [LICENSE](../LICENSE).
