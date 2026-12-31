# Changelog

All notable changes to AWS Account Mapper. This tool is in beta.

## 0.3.4-beta (2026-12-31)

- Per VPC: a neighbor VPC linked by more than one relationship, such as VPC peering plus a GWLB endpoint, is drawn once, with one connector per relationship type. Each connector keeps its own line style, and each label sits on its own line.
- Added the `neighbor-multi-relationship` regression fixture and geometry checks for merged neighbors.
- First public beta release in network-tools.

## 0.3.3-beta (2026-12-31)

- Route targets are shown as a name plus type, such as "Hub-Gateway (TGW)" or "inspection-endpoint (GWLB endpoint)", with the raw ID in smaller text. Routes through inspection points are tagged **inspected**, and blackhole routes are tagged **blackhole**.
- All Assets and Per VPC open at a readable zoom on the first VPC. Fit keeps text readable unless you zoom out yourself.
- GWLB endpoint connectors between VPCs in the same Region stay inside the Region.

## 0.3.2-beta (2026-12-31)

- More than 8 referenced accounts start collapsed into one summary node, and the expanded grid uses compact tiles.
- TGW peering is drawn to a separate "Peer TGW" node that shows the peer gateway, its owner account and its Region.
- Account titles and VPC summaries fit their boxes instead of being cut off.
- Loaded accounts without a name show an "Add name" link.
- draw.io pages use a white background, and on-premises uses the draw.io corporate data center shape.

## 0.3.1-beta (2026-12-31)

- High Level follows an enterprise layout: accounts side by side, the hub centered with the Transit Gateway below it, on-premises on the left, and editable talking-point notes under each account.
- Referenced accounts show their account number or name, reached by one trunk line.
- Gateway Load Balancers are drawn once per VPC, and long interface endpoint lists collapse into one expandable card.
- Light-background PNG export.

## 0.3.0-beta (2026-12-31)

- Every EC2 instance is drawn individually.
- Load balancers: ALB, NLB, GWLB and Classic, with targets.
- Separate icons for Transit Gateways and Transit Gateway attachments. A shared Transit Gateway is drawn once, in its owner account.
- Account names from the IAM alias and AWS Organizations, with manual labels and CSV import.
- Optional official AWS icon pack loader.
- draw.io export with full content, Edit Data details, TGW Routing and Legend pages.

## 0.2.0-beta (2026-12-31)

- Cleaner High Level and All Assets layouts with nested account, Region and VPC containers.
- Visio, Terraform and CloudFormation exports.
- Redaction also applies to export file names.

## 0.1.1-beta (2026-12-31)

- Fixed a loading error with bundles written by Windows PowerShell 5.1.
- Everything is collected by default.
- Light/dark mode toggle in the header.

## 0.1.0-beta (2026-12-31)

- First beta: read-only collectors for GovCloud and Commercial, IAM read-only policy, Windows launcher, offline single-file viewer, diagram views, path tracing, firewall detection, and draw.io, SVG, PNG and CSV exports.
