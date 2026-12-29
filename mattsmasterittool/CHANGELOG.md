# Changelog

All notable changes to Matt's Master IT Tool (MMIT) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [40.4.0-beta.1] - 2026-12-29

### Security
- **Client certificate sign-in:** On affected sites, this problem could let someone sign in as another user. Only sites with client certificate sign-in turned on and a trusted proxy list set are affected. First, make sure an administrator can sign in with a password. Then upgrade right away, and replace the web server configuration. Certificate sign-in stays off until that is done. See the Upgrades chapter of the user guide (https://github.com/firehuge/network-tools/blob/main/mattsmasterittool/docs/user-guide/20-upgrades.md#security-fix-for-client-certificate-sign-in).
- Protect against forged requests whenever a request through the web server changes data. Custom scripts that change data through the web server without their own credential now receive a 403 error and need an API token.
- Trust forwarded client addresses only from the bundled container proxy.
- Keep HR case details inside a signed-in HR session. HR case numbers, categories such as "termination", and whether a case had an HR owner were visible to compliance:read tokens, administrators, ISSOs and auditors from 11.5.0-beta.1 through 40.3.0-beta.1, not note contents or staff names. The four checks now need a signed-in HR group member, API tokens cannot call them, and scores may shift. Review those tokens and any reports already shared. The audit log still shows HR case numbers and actions to administrators, auditors and audit:read tokens.
- Refuse tokens from disabled API clients.
- Separate overwritten scorecard and audit functions. Individual scorecard checks were dropped, and saved scorecards could be seen by or moved to another organization. Look again at earlier scorecards.

### Fixed
- Restore the supported devices and agent tables on the About page, which were empty.
- Stop duplicate default teams on single-organization installs.
- Stop the availability report failing when rendered as Markdown.
- Match proxy upload limits to the application.
- Correct the FAQ lockout wording. A lockout is not a fixed 15 minutes.
- 40.4 fixes the Podman and SELinux problem in 40.3, where the bundled web server could not read its configuration.

### Added
- Local command to reset a lost administrator password.
- User guide screenshots for the sign-in page and the other pages that previously had placeholders.
- NIST SP 800-107 and NIST SP 800-38F auditors.

### Known issues
- The Executive posture tab under Business > Finance shows an error.
- API tokens get an error on the privacy report's Markdown export. JSON works.

### Notes
- SAML sign-in is untested with a real identity provider and may still fail.
- Docker itself and replacing the web server config on a regular Linux install were not tested.
- Some guide screenshots still show 40.0 layouts.

### Tests
The full suite of 1,513 test files was run on the combined 40.4 build before the last small fixes. 1,333 files passed, 177 failed, and 3 files contained no tests.

Some old failures were left as they are for a later release: 91 files with outdated test expectations and 14 files related to existing defects, including existing page and report errors. Of those 14 files, 3 concern the empty tables on the About page, which the last small fixes restored.

Of the other failures, 39 files are due to the intended HR privacy change: four HR checks were removed from the general posture report, and older tests still expect 1,700 checks. 19 files use incomplete test data that does not include the API client records needed for sign-in checks. Another 3 files had new failures corrected by the last small fixes, and one of those also had an older failure. One more file fails because a new change uses an ordinary word that an older test incorrectly flags. Test environment issues affected 10 files: 8 files needed an AWS simulator that was not installed at first and passed after it was installed; one needed a different test mode; and one used a temporary location whose name was too long, then passed with a shorter one.

The small fixes after that full run restored the About page tables and corrected a few API, guide and FAQ checks. Targeted tests passed after those fixes. The full suite was not rerun after those fixes.

## [40.3.0-beta.1] - 2026-12-28

### Highlights
- **Fixed monitoring thresholds after a restart:**
  - Custom alert limits no longer revert to defaults after a restart. MMIT now keeps one set of default monitoring thresholds, removes duplicate rules left by earlier restarts, keeps the most recent rule a user edited, and records the cleanup in the audit log.
- **GovCon key establishment auditor:**
  - Added the NIST SP 800-56C auditor for key-derivation methods in key-establishment schemes, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v92:**
  - Added Enterprise Certification Pack v92, rolling up the NIST SP 800-135 protocol-specific key derivation, ISO/IEC 27010 inter-organizational information sharing, and NIST SP 800-56C key establishment programs.
- **User guide:**
  - Added vendor-specific device instructions and expanded the FAQ.

## [40.2.0-beta.1] - 2026-12-28

### Highlights
- **GovCon protocol-specific key derivation auditor:**
  - Added the NIST SP 800-135 protocol-specific key derivation auditor for TLS, IKEv2, SSH and SNMPv3, and registered its table in the combined landmark GovCon rollup.
- **GovCon inter-organizational information sharing auditor:**
  - Added the ISO/IEC 27010 inter-sector and inter-organizational information sharing security auditor, and registered its table in the combined landmark GovCon rollup.
- **Server etcd lifecycle and AWS public Kinesis stream policies, public SES identity policies and EFS access point isolation posture auditing:**
  - Added live, keyless etcd release lifecycle auditing, with coordination fleet end-of-life and patch drift scoring.
  - Added a Moto AWS public Kinesis stream policies, public SES identity policies, and EFS access point isolation posture auditor.
- **Firewall auditors:**
  - Added FWV282A-FWV282D: live Cloudflare DNS-over-HTTPS A6 record checks, and AWS Route 53 Resolver DNSSEC, EventBridge Pipes logging, and EMR Serverless VPC sandbox firewall auditors.

## [40.1.0-beta.1] - 2026-12-28

### Highlights
- **GovCon cryptographic key generation auditor:**
  - Added the NIST SP 800-133 cryptographic key generation and seed-entropy assurance auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v91:**
  - Added Enterprise Certification Pack v91, rolling up the NIST SP 800-132 password-based key derivation, ISO/IEC 27009 sector-specific ISMS profile, and NIST SP 800-133 cryptographic key generation programs.
- **Server BIND 9 lifecycle and AWS public S3 Vectors policies, public DSQL policies and VPC Lattice IAM authentication posture auditing:**
  - Added live, keyless BIND 9 release lifecycle auditing, with DNS fleet end-of-life and patch drift scoring.
  - Added a Moto AWS public S3 Vectors policies, public DSQL policies, and VPC Lattice IAM authentication posture auditor.
- **Firewall auditors:**
  - Added FWV281A-FWV281D: live Cloudflare DNS-over-HTTPS ATMA record checks, and AWS CloudFront origin protocol, Backup vault KMS, and DataSync verification sandbox firewall auditors.

## [40.0.0-beta.1] - 2026-12-28

### Highlights
- **GovCon password-based key derivation auditor:**
  - Added the NIST SP 800-132 password-based key derivation and key-stretching governance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon sector-specific ISMS profile auditor:**
  - Added the ISO/IEC 27009 sector-specific ISMS controls and domain profile governance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server ZooKeeper lifecycle and AWS public S3 access points, VPC endpoint services and ECR registry policies posture auditing:**
  - Added live, keyless ZooKeeper release lifecycle auditing, with coordination fleet end-of-life and patch drift scoring.
  - Added a Moto AWS public S3 access points, VPC endpoint services, and ECR registry policies posture auditor.
- **Firewall auditors:**
  - Added FWV280A-FWV280D: live Cloudflare DNS-over-HTTPS NIMLOC record checks, and AWS App Mesh egress, Cloud Map public namespaces, and SSM document sharing sandbox firewall auditors.

## [39.9.0-beta.1] - 2026-12-28

### Highlights
- **GovCon LTE cellular core security auditor:**
  - Added the NIST SP 800-187 LTE cellular core and eNodeB radio-access security auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v90:**
  - Added Enterprise Certification Pack v90, rolling up the NIST SP 800-146 cloud computing architecture, ISO/IEC 27011 telecommunications infrastructure security, and NIST SP 800-187 LTE cellular core security programs.
- **Server Squid lifecycle and AWS public Lambda layers, RDS Proxy TLS and Redshift audit logging posture auditing:**
  - Added live, keyless Squid release lifecycle auditing, with proxy fleet end-of-life and patch drift scoring.
  - Added a Moto AWS public Lambda layers, RDS Proxy TLS, and Redshift audit logging posture auditor.
- **Firewall auditors:**
  - Added FWV279A-FWV279D: live Cloudflare DNS-over-HTTPS EID record checks, and AWS ELBv2 deletion protection, ELBv2 WAF fail-open, and Backup vault lock sandbox firewall auditors.

## [39.8.0-beta.1] - 2026-12-28

### Highlights
- **GovCon cloud computing architecture auditor:**
  - Added the NIST SP 800-146 cloud computing synopsis and service-model architecture governance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon telecommunications infrastructure security auditor:**
  - Added the ISO/IEC 27011 telecommunications infrastructure security management auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Keycloak lifecycle and AWS S3 account Block Public Access, ECS service public IP and RDS cluster snapshot posture auditing:**
  - Added live, keyless Keycloak release lifecycle auditing, with identity fleet end-of-life and patch drift scoring.
  - Added a Moto AWS S3 account Block Public Access, ECS service public IP, and RDS cluster snapshot posture auditor.
- **Firewall auditors:**
  - Added FWV278A-FWV278D: live Cloudflare DNS-over-HTTPS NSAP-PTR record checks, and AWS CloudFront origin shield, ELBv2 forwarded-for header, and SWF retention sandbox firewall auditors.

## [39.7.0-beta.1] - 2026-12-28

### Highlights
- **GovCon BIOS integrity measurement auditor:**
  - Added the NIST SP 800-155 BIOS integrity measurement and measured-boot attestation auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v89:**
  - Added Enterprise Certification Pack v89, rolling up the NIST SP 800-175A cryptographic standards and security-strength governance, ISO/IEC 29151 PII protection controls, and NIST SP 800-155 BIOS integrity measurement programs.
- **Server Elasticsearch lifecycle and AWS Cognito guest identity, KMS cross-account grants and DynamoDB public resource policy posture auditing:**
  - Added live, keyless Elasticsearch release lifecycle auditing, with search fleet end-of-life and patch drift scoring.
  - Added a Moto AWS Cognito guest identity, KMS cross-account grants, and DynamoDB public resource policy posture auditor.
- **Firewall auditors:**
  - Added FWV277A-FWV277D: live Cloudflare DNS-over-HTTPS MR record checks, and AWS Service Catalog sharing, Budgets notifications, and ELBv2 desync mitigation sandbox firewall auditors.

## [39.6.0-beta.1] - 2026-12-28

### Highlights
- **GovCon cryptographic standards and security-strength auditor:**
  - Added the NIST SP 800-175A cryptographic standards and security-strength governance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon PII protection controls auditor:**
  - Added the ISO/IEC 29151 PII protection controls and data-processor safeguards auditor, and registered its table in the combined landmark GovCon rollup.
- **Server CouchDB lifecycle and AWS S3 replication, IAM role permissions boundary and Lambda reserved concurrency posture auditing:**
  - Added live, keyless CouchDB release lifecycle auditing, with database fleet end-of-life and patch drift scoring.
  - Added a Moto AWS S3 replication, IAM role permissions boundary, and Lambda reserved concurrency posture auditor.
- **Firewall auditors:**
  - Added FWV276A-FWV276D: live Cloudflare DNS-over-HTTPS MG record checks, and AWS Synthetics canary, MediaPackage DRM encryption, and CloudHSM FIPS mode sandbox firewall auditors.

## [39.5.0-beta.1] - 2026-12-28

### Highlights
- **GovCon hybrid satellite network security auditor:**
  - Added the NIST IR 8441 hybrid satellite network and space ground-segment cybersecurity auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v88:**
  - Added Enterprise Certification Pack v88, rolling up the NIST SP 800-204C DevSecOps CI/CD attestation, ISO/IEC 29134 privacy impact assessment, and NIST IR 8441 hybrid satellite network security programs.
- **Server Memcached lifecycle and AWS S3 bucket ownership, IAM role session duration and EC2 detailed monitoring posture auditing:**
  - Added live, keyless Memcached release lifecycle auditing, with cache fleet end-of-life and patch drift scoring.
  - Added a Moto AWS S3 bucket ownership, IAM role session duration, and EC2 detailed monitoring posture auditor.
- **Firewall auditors:**
  - Added FWV275A-FWV275D: live Cloudflare DNS-over-HTTPS MB record checks, and AWS QuickSight sharing, MediaStore container policy, and Kinesis Video Streams customer-managed KMS encryption sandbox firewall auditors.

## [39.4.0-beta.1] - 2026-12-28

### Highlights
- **GovCon DevSecOps and microservice CI/CD attestation auditor:**
  - Added the NIST SP 800-204C DevSecOps primitives and microservice CI/CD attestation auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon privacy impact assessment auditor:**
  - Added the ISO/IEC 29134 privacy impact assessment methodology and governance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Varnish lifecycle and AWS RDS storage autoscaling, EC2 shutdown behavior and EC2 instance metadata tags posture auditing:**
  - Added live, keyless Varnish release lifecycle auditing, with cache fleet end-of-life and patch drift scoring.
  - Added a Moto AWS RDS storage autoscaling, EC2 shutdown behavior, and EC2 instance metadata tags posture auditor.
- **Firewall auditors:**
  - Added FWV274A-FWV274D: live Cloudflare DNS-over-HTTPS WKS record checks, and AWS Macie status, MediaConnect source whitelist, and IVS channel authorization sandbox firewall auditors.

## [39.3.0-beta.1] - 2026-12-28

### Highlights
- **GovCon privacy framework and PII consent auditor:**
  - Added the ISO/IEC 29100 privacy framework and PII principal consent lifecycle auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v87:**
  - Added Enterprise Certification Pack v87, rolling up the NIST SP 800-228 cloud-native API protection, ISO/IEC 27070 virtualized root-of-trust, and ISO/IEC 29100 privacy framework and PII consent programs.
- **Server RabbitMQ lifecycle and AWS RDS log export, EC2 EBS optimization and EC2 stop protection posture auditing:**
  - Added live, keyless RabbitMQ release lifecycle auditing, with message-broker fleet end-of-life and patch drift scoring.
  - Added a Moto AWS RDS log export, EC2 EBS optimization, and EC2 stop protection posture auditor.
- **Firewall auditors:**
  - Added FWV273A-FWV273D: live Cloudflare DNS-over-HTTPS RFC 1035 MINFO record checks, and AWS AMP logging, OpenSearch Serverless policy, and Bedrock invocation logging sandbox firewall auditors.

## [39.2.0-beta.1] - 2026-12-28

### Highlights
- **GovCon cloud-native API protection auditor:**
  - Added the NIST SP 800-228 cloud-native API protection and mesh-gateway security auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon virtualized root-of-trust auditor:**
  - Added the ISO/IEC 27070 virtualized root-of-trust and confidential VM attestation auditor, and registered its table in the combined landmark GovCon rollup.
- **Server MySQL lifecycle and AWS RDS IAM authentication, Performance Insights and EC2 termination protection posture auditing:**
  - Added live, keyless MySQL release lifecycle auditing, with database fleet end-of-life and patch drift scoring.
  - Added a Moto AWS RDS IAM database authentication, RDS Performance Insights, and EC2 termination protection posture auditor.
- **Firewall auditors:**
  - Added FWV272A-FWV272D: live Cloudflare DNS-over-HTTPS NULL record checks, and AWS MemoryDB TLS and snapshot retention, Timestream customer-managed KMS encryption, and Lake Formation default permission sandbox firewall auditors.

## [39.1.0-beta.1] - 2026-12-28

### Highlights
- **GovCon enterprise 5G private network security auditor:**
  - Added the NIST SP 800-217 enterprise 5G private network and network-slicing security auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v86:**
  - Added Enterprise Certification Pack v86, rolling up the NIST SP 800-154 data-centric system threat modeling, ISO/IEC 27044 SIEM operations and detection engineering, and NIST SP 800-217 enterprise 5G private network security programs.
- **Server OpenSSL lifecycle and AWS SQS, SNS and Kinesis encryption posture auditing:**
  - Added live, keyless OpenSSL release lifecycle auditing, with cryptographic-library fleet end-of-life and patch drift scoring.
  - Added a Moto AWS SQS server-side encryption, SNS customer-managed KMS key, and Kinesis stream encryption posture auditor.
- **Firewall auditors:**
  - Added FWV271A-FWV271D: live Cloudflare DNS-over-HTTPS PX record checks, and AWS IoT Core policy wildcard, Directory Service MFA and SSO, and CodeDeploy rollback sandbox firewall auditors.

## [39.0.0-beta.1] - 2026-12-28

### Highlights
- **GovCon data-centric system threat modeling auditor:**
  - Added the NIST SP 800-154 data-centric system threat modeling and attack-vector governance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon SIEM operations and detection engineering auditor:**
  - Added the ISO/IEC 27044 SIEM operations and detection engineering governance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Apache HTTP Server lifecycle and AWS default security group, EC2 public IP and IAM user policy posture auditing:**
  - Added live, keyless Apache HTTP Server release lifecycle auditing, with web-server fleet end-of-life and patch drift scoring.
  - Added a Moto AWS auditor for default security groups that still have rules, EC2 instances with public IP addresses, and IAM policies attached directly to users.
- **Firewall auditors:**
  - Added FWV270A-FWV270D: live Cloudflare DNS-over-HTTPS RFC 1706 NSAP legacy OSI record checks, and AWS Transfer Family server protocol and endpoint policy, AppSync GraphQL authentication and tracing, and EventBridge Scheduler customer-managed KMS key and dead-letter queue sandbox firewall auditors.

## [38.9.0-beta.1] - 2026-12-28

### Highlights
- **GovCon access control policy verification auditor:**
  - Added the NIST SP 800-192 verification and test methods for access control policies auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v85:**
  - Added Enterprise Certification Pack v85, rolling up the NIST SP 800-98 RFID supply chain security, ISO/IEC 27050 electronic evidence preservation and ESI legal hold, and NIST SP 800-192 access control policy verification programs.
- **Server Apache Tomcat lifecycle and AWS EBS volume, snapshot and IAM console MFA posture auditing:**
  - Added live, keyless Apache Tomcat release lifecycle auditing, with application-server fleet end-of-life and patch drift scoring.
  - Added a Moto AWS EBS volume encryption, publicly shared EBS snapshot, and IAM console user MFA posture auditor.
- **Firewall auditors:**
  - Added FWV269A-FWV269D: live Cloudflare DNS-over-HTTPS RFC 1183 ISDN legacy record checks, and AWS Amazon MQ broker public access and audit logging, Amazon MSK cluster in-transit TLS and enhanced monitoring, and AWS Batch job definition privileged container and root filesystem sandbox firewall auditors.

## [38.8.0-beta.1] - 2026-12-28

### Highlights
- **GovCon RFID supply chain security auditor:**
  - Added the NIST SP 800-98 guidelines for securing radio frequency identification (RFID) systems and defense asset-tracking auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon ESI legal hold auditor:**
  - Added the ISO/IEC 27050 electronic evidence preservation and ESI legal hold governance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server HAProxy lifecycle and AWS KMS rotation, Secrets Manager rotation and EC2 IMDSv2 posture auditing:**
  - Added live, keyless HAProxy release lifecycle auditing, with load-balancer fleet end-of-life, patch drift and non-LTS branch scoring.
  - Added a Moto AWS KMS customer-managed key rotation, Secrets Manager rotation, and EC2 IMDSv2 enforcement posture auditor.
- **Firewall auditors:**
  - Added FWV268A-FWV268D: live Cloudflare DNS-over-HTTPS RFC 1183 X25 legacy PSDN record checks, and AWS DocumentDB cluster storage encryption and deletion protection, Neptune graph database cluster storage encryption and deletion protection, and FSx file system customer-managed KMS encryption and VPC subnet placement sandbox firewall auditors.

## [38.7.0-beta.1] - 2026-12-28

### Highlights
- **GovCon Apple macOS enterprise endpoint security auditor:**
  - Added the NIST SP 800-179 Rev 1 guide to securing Apple macOS enterprise endpoints auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v84:**
  - Added Enterprise Certification Pack v84, rolling up the ISO/IEC 27039 intrusion detection and prevention system selection and tuning, NIST SP 800-215 secure enterprise network landscape, and NIST SP 800-179 Rev 1 Apple macOS enterprise endpoint security programs.
- **Server Redis lifecycle and AWS security group, S3 versioning and IAM password policy posture auditing:**
  - Added live, keyless Redis release lifecycle auditing, with server fleet Redis end-of-life and patch drift scoring.
  - Added a Moto AWS EC2 security group unrestricted administrative and database ingress, S3 bucket versioning and access logging, and IAM account password policy strength posture auditor.
- **Firewall auditors:**
  - Added FWV267A-FWV267D: live Cloudflare DNS-over-HTTPS RFC 1183 RT legacy route-through record checks, and AWS SQS dead-letter queue redrive and message retention, DynamoDB point-in-time restore and deletion protection, and CloudWatch alarm actions enabled and missing alarm action sandbox firewall auditors.
- **Testing matrix:**
  - Recorded the verified 2026-12-28 live lab pass for 38.5.0-beta.1 in the testing matrix.

## [38.6.0-beta.1] - 2026-12-28

### Highlights
- **GovCon intrusion detection and prevention tuning auditor:**
  - Added the ISO/IEC 27039 intrusion detection and prevention system selection and tuning auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon secure enterprise network landscape auditor:**
  - Added the NIST SP 800-215 guide to a secure enterprise network landscape auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Nginx lifecycle and AWS subnet, Lambda and RDS monitoring posture auditing:**
  - Added live, keyless Nginx release lifecycle auditing, with server fleet Nginx end-of-life and patch drift scoring.
  - Added a Moto AWS EC2 subnet auto-assign public IP, Lambda sensitive environment variable KMS encryption, and RDS automatic minor version upgrade, snapshot tag copy and enhanced monitoring posture auditor.
- **Firewall auditors:**
  - Added FWV266A-FWV266D: live Cloudflare DNS-over-HTTPS RFC 1712 GPOS physical-coordinate exposure checks, and AWS RDS DB parameter group forced TLS and connection audit logging, EC2 EBS customer-managed KMS key ownership, and Route 53 public hosted zone CAA and DMARC record sandbox firewall auditors.

## [38.5.0-beta.1] - 2026-12-28

### Highlights
- **GovCon incident investigation readiness and forensic method assurance auditor:**
  - Added the ISO/IEC 27041 and ISO/IEC 27043 incident investigation readiness and forensic method assurance auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v83:**
  - Added Enterprise Certification Pack v83, rolling up the NIST SP 800-223 high-performance computing security and research enclave, NIST FIPS 203, 204 and 205 post-quantum migration and hybrid TLS, and ISO/IEC 27041 and ISO/IEC 27043 incident investigation readiness and forensic method assurance auditors.
- **Server RHEL lifecycle and AWS AMI, RDS snapshot and SNS policy posture auditing:**
  - Added live, keyless RHEL release lifecycle auditing, with server fleet RHEL end-of-life and minor-release drift scoring, plus GA Gate G1 upgrade migration safety verification.
  - Added a Moto AWS owned AMI public exposure, RDS manual snapshot encryption and public restore sharing, and SNS topic unconditioned wildcard policy posture auditor.
- **Firewall auditors:**
  - Added FWV265A-FWV265D: live Cloudflare DNS-over-HTTPS RFC 8749 historic DLV retirement checks, and AWS EC2 VPC Interface Endpoint private DNS and multi-AZ HA, IAM OIDC provider audience and HTTPS hygiene, and CloudWatch Logs CIS 4.x metric filter posture sandbox firewall auditors.

## [38.4.0-beta.1] - 2026-12-28

### Highlights
- **GovCon HPC enclave security auditor:**
  - Added the NIST SP 800-223 high-performance computing security and research enclave auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon post-quantum migration auditor:**
  - Added the NIST FIPS 203, 204 and 205 (ML-KEM, ML-DSA, SLH-DSA) enterprise post-quantum migration and hybrid TLS auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Rocky Linux lifecycle and AWS MQ, CodePipeline and EMR posture auditing:**
  - Added live, keyless Rocky Linux release lifecycle auditing, with server fleet Rocky Linux end-of-life and minor-release drift scoring.
  - Added a Moto AWS MQ broker public access, automatic minor version upgrade and audit and general logs, CodePipeline KMS artifact store encryption, and EMR cluster security configuration and S3 log URI posture auditor.
- **Firewall auditors:**
  - Added FWV264A-FWV264D: live Cloudflare DNS-over-HTTPS RFC 6742 LP checks, and AWS SNS subscription cleartext webhook and pending subscription exposure, IAM group wildcard inline admin and empty group sprawl, and S3 lifecycle and incomplete multipart upload abort governance sandbox firewall auditors.

## [38.3.0-beta.1] - 2026-12-28

### Highlights
- **GovCon differential privacy guarantees auditor:**
  - Added the NIST SP 800-226 guidelines for evaluating differential privacy guarantees auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v82:**
  - Added Enterprise Certification Pack v82, rolling up the NIST SP 800-162 attribute-based access control policy engine, NIST SP 800-221 ICT enterprise risk management and NIST SP 800-226 differential privacy guarantees auditors.
- **Server Debian lifecycle and AWS DMS, SSM document and FSx posture auditing:**
  - Added live, keyless Debian release lifecycle auditing, with server fleet Debian end-of-life and point-release drift scoring.
  - Added a Moto AWS DMS replication-instance public access, automatic minor version upgrade and Multi-AZ, SSM document public sharing, and FSx KMS encryption, backup retention and tag-copy posture auditor.
- **Firewall auditors:**
  - Added FWV263A-FWV263D: live Cloudflare DNS-over-HTTPS RFC 6742 L64 checks, and AWS EC2 EBS volume encryption-at-rest and orphan hygiene, S3 wildcard CORS and cleartext static website drift, and ELBv2 target group backend transport and health check sandbox firewall auditors.

## [38.2.0-beta.1] - 2026-12-28

### Highlights
- **GovCon attribute-based access control policy engine auditor:**
  - Added the NIST SP 800-162 enterprise attribute-based access control (ABAC) policy engine and XACML/OPA governance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon ICT enterprise risk management auditor:**
  - Added the NIST SP 800-221 enterprise impact of ICT risk management (ERM) governance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Ubuntu lifecycle and AWS ECS, ECR and OpenSearch posture auditing:**
  - Added live, keyless Ubuntu LTS and interim release lifecycle auditing, with server fleet Ubuntu end-of-life, non-LTS and point-release drift scoring.
  - Added a Moto AWS ECS task-definition hardening, ECR tag immutability and scan-on-push, and OpenSearch encryption-at-rest, node-to-node, HTTPS and TLS policy posture auditor.
- **Firewall auditors:**
  - Added FWV262A-FWV262D: live Cloudflare DNS-over-HTTPS RFC 6742 L32 checks, and AWS EC2 route table blackhole and private-subnet internet gateway drift, IAM role trust policy wildcard and missing external ID, and ECS cluster Container Insights sandbox firewall auditors.

## [38.1.0-beta.1] - 2026-12-28

### Highlights
- **GovCon digital evidence analysis and forensic lab validation auditor:**
  - Added the ISO/IEC 27042 and SWGDE digital evidence analysis and forensic lab validation auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v81:**
  - Added Certification Pack v81 rollups for trustworthy email security, stateful hash-based signatures and post-quantum firmware code-signing, and digital evidence analysis and forensic lab validation.
- **Server .NET lifecycle and AWS DynamoDB, CloudFront and SageMaker posture auditing:**
  - Added live, keyless official Microsoft .NET releases index auditing, with server fleet .NET end-of-life, preview and patch-drift scoring.
  - Added a Moto AWS DynamoDB point-in-time restore and deletion protection, CloudFront HTTPS-only and access logging, and SageMaker notebook direct internet access, root access and KMS encryption posture auditor.
- **Firewall auditors:**
  - Added FWV261A-FWV261D: live Cloudflare DNS-over-HTTPS RFC 6742 NID checks, and AWS Lambda end-of-life runtime, X-Ray tracing and wildcard resource policy, S3 Object Lock retention, and EC2 network ACL stateless inbound exposure sandbox firewall auditors.

## [38.0.0-beta.1] - 2026-12-28

### Highlights
- **Ed25519-signed landmark beta release:**
  - Published a fresh Ed25519-signed GitHub prerelease with signed checksums and a signed CycloneDX software bill of materials, and re-ran the upgrade and migration safety gate.
- **GovCon trustworthy email security auditor:**
  - Added the NIST SP 800-177 Rev 1 and CISA BOD 18-01 trustworthy email security auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon stateful hash-based signatures and PQC firmware code-signing auditor:**
  - Added the NIST SP 800-208 stateful hash-based signatures (LMS/XMSS) and post-quantum firmware code-signing auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Python lifecycle and AWS EBS default encryption, EKS and Aurora posture auditing:**
  - Added live, keyless official Python PEPs release-cycle auditing, with server fleet Python end-of-life, prerelease and patch-drift scoring.
  - Added a Moto AWS EBS default encryption, EKS control-plane logging and public endpoint, and Aurora encryption, backup retention and deletion protection posture auditor.
- **Firewall auditors:**
  - Added FWV260A-FWV260D: live Cloudflare DNS-over-HTTPS RFC 7043 EUI64 checks, and AWS ELBv2 ALB/NLB listener redirect and TLS policy, CloudWatch CIS 4.x network and IAM alarm checks, and EC2 Transit Gateway VPC attachment ApplianceMode and multi-AZ high-availability sandbox firewall auditors.

## [37.9.0-beta.1] - 2026-12-28

### Highlights
- **GovCon energy utility and smart-grid security auditor:**
  - Added the ISO/IEC 27019:2024 energy utility process-control and smart-grid AMI/DER security auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v80:**
  - Added Certification Pack v80 rollups for cryptographic key management lifecycle, IPv6 dual-stack and neighbor security, and energy utility process-control and smart-grid AMI/DER security.
- **Server Ruby lifecycle and AWS data warehouse, stream delivery and load balancer posture auditing:**
  - Added live, keyless official Ruby releases auditing, with server fleet Ruby end-of-life, prerelease and patch-drift scoring.
  - Added a Moto AWS Redshift encryption, public access and snapshot retention, Kinesis Firehose encryption, and load balancer deletion protection, access logs and invalid header dropping posture auditor.
- **Firewall auditors:**
  - Added FWV259A-FWV259D: live Cloudflare DNS-over-HTTPS RFC 7043 EUI48 checks, and AWS security group unrestricted admin-port ingress, IAM user MFA, access key and inline policy hygiene, and Route 53 hosted zone private address leak and wildcard record sandbox firewall auditors.

## [37.8.0-beta.1] - 2026-12-28

### Highlights
- **GovCon cryptographic key management lifecycle auditor:**
  - Added the NIST SP 800-152 and KMIP enterprise cryptographic key management system (CKMS) lifecycle auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon IPv6 dual-stack and neighbor security auditor:**
  - Added the NIST SP 800-119 and RFC 9099 enterprise IPv6 dual-stack and neighbor security auditor, and registered its table in the combined landmark GovCon rollup.
- **Server OpenJDK lifecycle and AWS cache, log retention and flow log posture auditing:**
  - Added live, keyless Eclipse Adoptium Temurin OpenJDK release auditing, with server fleet JVM LTS, end-of-life and early-access lifecycle scoring.
  - Added a Moto AWS ElastiCache at-rest and transit encryption and auto-failover, CloudWatch Logs retention and KMS encryption, and EC2 VPC Flow Logs all-traffic posture auditor.
- **Firewall auditors:**
  - Added FWV258A-FWV258D: live Cloudflare DNS-over-HTTPS RFC 3123 APL checks, and AWS Route 53 health check TLS, SNI and failover, S3 default SSE-KMS encryption and server access logging, and IAM account credential policy sandbox firewall auditors.

## [37.7.0-beta.1] - 2026-12-28

### Highlights
- **GovCon Windows workstation and Active Directory GPO hardening auditor:**
  - Added the NIST SP 800-68 and DISA STIG Windows enterprise workstation and AD GPO hardening auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v79:**
  - Refreshed the Enterprise Certification Pack to v79, rolling up the NIST SP 800-175B and FIPS 140-3 cryptographic module and digital signature assurance, NIST SP 800-144 and OMB Cloud Smart public cloud shared-responsibility governance, and NIST SP 800-68 and DISA STIG Windows enterprise workstation and AD GPO hardening auditors.
- **Server Kubernetes lifecycle and AWS logging, object storage and IAM role posture auditing:**
  - Added live, keyless official Kubernetes release schedule auditing, with cluster fleet lifecycle and patch-drift scoring.
  - Added a Moto AWS CloudTrail logging and KMS encryption, S3 bucket lifecycle hygiene, and IAM role inline wildcard admin policy server posture auditor.
- **Firewall auditors:**
  - Added FWV257A-FWV257D: live Cloudflare DNS-over-HTTPS RFC 1183 AFSDB checks, and AWS S3 Public Access Block and versioning, RDS Multi-AZ, deletion protection, backup and storage encryption, and SQS KMS encryption and wildcard policy sandbox firewall auditors.

## [37.6.0-beta.1] - 2026-12-28

### Highlights
- **GovCon cryptographic module and digital signature assurance auditor:**
  - Added the NIST SP 800-175B and FIPS 140-3 cryptographic module and digital signature assurance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon public cloud shared-responsibility governance auditor:**
  - Added the NIST SP 800-144 and OMB Cloud Smart public cloud shared-responsibility governance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server MariaDB lifecycle and AWS threat detection, configuration and container registry posture auditing:**
  - Added live, keyless official MariaDB Foundation release auditing, with database-server end-of-life, prerelease and rolling-versus-LTS lifecycle scoring.
  - Added a Moto AWS GuardDuty detector and publishing frequency, AWS Config configuration recorder status, and ECR repository lifecycle-policy server posture auditor.
- **Firewall auditors:**
  - Added FWV256A-FWV256D: live Cloudflare DNS-over-HTTPS RFC 2230 KX legacy key-exchanger DNS exposure checks, and AWS EC2 EBS snapshot public share and encryption, VPC DNS support and PrivateLink hostnames, and EC2 instance IAM profile, IMDSv2 and direct public IPv4 sandbox firewall auditors.

## [37.5.0-beta.1] - 2026-12-28

### Highlights
- **GovCon HIPAA Security Rule safeguards auditor:**
  - Added the NIST SP 800-66 Rev 2 and OCR HIPAA Security Rule safeguards auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v78:**
  - Refreshed the Enterprise Certification Pack to v78, rolling up the NIST SP 800-18 and OMB A-130 system security plan and boundary governance, NIST SP 800-84 and CISA tabletop exercise and cyber drill readiness, and NIST SP 800-66 Rev 2 and OCR HIPAA Security Rule safeguards auditors.
- **Server Alpine Linux lifecycle and AWS parameter, scaling and analytics posture auditing:**
  - Added live, keyless official Alpine Linux release and end-of-life schedule auditing, with server and container base-OS end-of-life and point-release drift scoring.
  - Added a Moto AWS SSM Parameter Store plaintext sensitive-parameter, Auto Scaling Group Multi-AZ high availability, and Athena WorkGroup encryption and enforcement server posture auditor.
- **Firewall auditors:**
  - Added FWV255A-FWV255D: live Cloudflare DNS-over-HTTPS RFC 7477 CSYNC delegation sync and DNSSEC checks, and AWS EC2 Launch Template IMDSv2 and public network interface, Transit Gateway route table default propagation and blackhole segmentation, and Security Group unrestricted all-protocol IPv4/IPv6 egress sandbox firewall auditors.

## [37.4.0-beta.1] - 2026-12-28

### Highlights
- **GovCon system security plan and boundary governance auditor:**
  - Added the NIST SP 800-18 and OMB A-130 system security plan and boundary governance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon tabletop exercise and cyber drill readiness auditor:**
  - Added the NIST SP 800-84 and CISA tabletop exercise and cyber drill readiness auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Grafana release and AWS backup, build and event posture auditing:**
  - Added live, keyless official Grafana server release auditing, with observability server end-of-life and major, minor and patch drift scoring.
  - Added a Moto AWS Backup vault encryption and WORM lock, CodeBuild privileged mode and CloudWatch logging, and EventBridge wildcard event-bus policy server posture auditor.
- **Firewall auditors:**
  - Added FWV254A-FWV254D: live Cloudflare DNS-over-HTTPS DNAME subtree redirection and DNSSEC checks, and AWS EC2 SSH key pair algorithm and governance tag, self-owned AMI public launch permission and unencrypted block device, and VPC CIDR RFC 1918 hygiene and cross-VPC overlap sandbox firewall auditors.

## [37.3.0-beta.1] - 2026-12-28

### Highlights
- **GovCon OIDC/SAML federation and FAL2/FAL3 assertion assurance auditor:**
  - Added the NIST SP 800-63C and OIDC/SAML federation and FAL2/FAL3 assertion assurance auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v77:**
  - Refreshed the Enterprise Certification Pack to v77, rolling up the NIST SP 800-100 and ISO/IEC 27004 information security governance, metrics and measurement, NIST SP 800-63A and ISO/IEC 29115 identity proofing, enrollment and IAL2/IAL3 assurance, and NIST SP 800-63C and OIDC/SAML federation and FAL2/FAL3 assertion assurance auditors.
- **Server Node.js release and AWS container, workflow and stream posture auditing:**
  - Added live, keyless official Node.js release and LTS schedule auditing, with fleet Active LTS, Maintenance LTS and end-of-life lifecycle scoring.
  - Added a Moto AWS ECS cluster Container Insights, Step Functions logging and X-Ray tracing, and Kinesis Data Stream KMS encryption server posture auditor.
- **Firewall auditors:**
  - Added FWV253A-FWV253D: live Cloudflare DNS-over-HTTPS NSEC zone-walking exposure checks, and AWS EC2 customer gateway BGP ASN and certificate authentication, EBS default encryption and unencrypted volume, and subnet auto-assign public IPv4/IPv6 exposure sandbox firewall auditors.

## [37.2.0-beta.1] - 2026-12-28

### Highlights
- **GovCon information security governance, metrics and measurement auditor:**
  - Added the NIST SP 800-100 and ISO/IEC 27004 information security governance, metrics and measurement program auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon identity proofing, enrollment and IAL2/IAL3 assurance auditor:**
  - Added the NIST SP 800-63A and ISO/IEC 29115 identity proofing, enrollment and IAL2/IAL3 assurance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server PHP release and AWS key, alarm and file system posture auditing:**
  - Added live, keyless official PHP active release auditing, with web and application server end-of-life and security-patch drift scoring.
  - Added a Moto AWS KMS customer managed key rotation, CloudWatch alarm and EFS encryption at rest server posture auditor.
- **Firewall auditors:**
  - Added FWV252A-FWV252D: live Cloudflare DNS-over-HTTPS IPSECKEY record checks, and AWS EC2 egress-only internet gateway, network interface source/destination check and unassociated Elastic IP sandbox firewall auditors.

## [37.1.0-beta.1] - 2026-12-28

### Highlights
- **GovCon printer, multifunction device, IP camera and edge peripheral hardening auditor:**
  - Added the NIST SP 800-183 and CIS enterprise printer, multifunction device, IP camera and edge peripheral hardening auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v76:**
  - Refreshed the Enterprise Certification Pack to v76, rolling up the NIST SP 800-79-2 PIV card issuer and PKI registration authority reliability, NIST SP 800-202 building control, BACnet/HVAC and smart facility OT security, and NIST SP 800-183 printer, multifunction device, IP camera and edge peripheral hardening auditors.
- **Server Go release and AWS database, secrets and snapshot posture auditing:**
  - Added live, keyless official Go release auditing, with fleet end-of-life, patch and checksum drift scoring.
  - Added a Moto AWS DynamoDB KMS encryption, Secrets Manager scheduled rotation, and EBS snapshot encryption server posture auditor.
- **Firewall auditors:**
  - Added FWV251A-FWV251D: live Cloudflare DNS-over-HTTPS ZONEMD digest checks, and AWS EC2 NAT gateway multi-AZ high availability, internet gateway orphan route and Site-to-Site VPN tunnel redundancy sandbox firewall auditors.

## [37.0.0-beta.1] - 2026-12-28

### Highlights
- **Ed25519-signed landmark prerelease:**
  - Published the `mmit-v37.0.0-beta.1` Ed25519-signed GitHub prerelease bundle with signed `SHA256SUMS` and CycloneDX SBOM files.
- **GovCon PIV card issuer and PKI registration authority reliability auditor:**
  - Added the NIST SP 800-79-2 and FIPS 201-3 PIV card issuer and PKI registration authority reliability auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon building control, BACnet/HVAC and smart facility OT security auditor:**
  - Added the NIST SP 800-202, ANSI/ISA-62443 and ASHRAE 135 BACnet/SC building control, HVAC and smart facility OT security auditor, and registered its table in the combined landmark GovCon rollup.
- **Server database lifecycle and AWS serverless, queue and bucket versioning posture auditing:**
  - Added live, keyless official PostgreSQL release and EOL lifecycle auditing, with fleet EOL and minor-patch drift scoring.
  - Added a Moto AWS Lambda deprecated runtime and wildcard policy, SQS queue encryption, and S3 bucket versioning server posture auditor.
- **Firewall auditors:**
  - Added FWV250A-FWV250D: live Cloudflare DNS-over-HTTPS OPENPGPKEY record checks, and AWS EC2 VPC peering cross-account, IPv6 security group unrestricted ingress and VPC endpoint wildcard policy sandbox firewall auditors.

## [36.9.0-beta.1] - 2026-12-28

### Highlights
- **GovCon mobile device forensics and extraction evidence assurance auditor:**
  - Added the NIST SP 800-101 Rev 1 and SWGDE mobile device forensics and extraction evidence assurance auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v75:**
  - Refreshed the Enterprise Certification Pack to v75, rolling up the NIST SP 800-58 VoIP, SIP trunk and unified communications security, NIST SP 800-116 PIV physical access control and badge assurance, and NIST SP 800-101 mobile device forensics and extraction evidence assurance auditors.
- **Server infrastructure release and AWS storage, identity and database posture auditing:**
  - Added live, keyless official HashiCorp release auditing, with infrastructure binary fleet drift scoring.
  - Added a Moto AWS EBS volume encryption, IAM account password policy strength, and RDS public accessibility and storage encryption server posture auditor.
- **Firewall auditors:**
  - Added FWV249A-FWV249D: live Cloudflare DNS-over-HTTPS SMIMEA record checks, and AWS SES identity DKIM, EC2 Transit Gateway auto-accept and Organizations service control policy guardrail sandbox firewall auditors.

## [36.8.0-beta.1] - 2026-12-28

### Highlights
- **GovCon enterprise VoIP, SIP trunk and unified communications security auditor:**
  - Added the NIST SP 800-58 and RFC 3261/3711 enterprise VoIP, SIP trunk and unified communications security auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon PIV physical access control and badge assurance auditor:**
  - Added the NIST SP 800-116 and FIPS 201-3 PIV physical access control systems and FICAM badge assurance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server database and AWS storage, database and notification posture auditing:**
  - Added live, keyless official MongoDB Server release auditing, with database release drift scoring.
  - Added a Moto AWS S3 KMS encryption, RDS Multi-AZ, and SNS KMS server posture auditor.
- **Firewall auditors:**
  - Added FWV248A-FWV248D: live Cloudflare DNS-over-HTTPS NSEC3PARAM record checks, and AWS CodePipeline artifact store, Security Hub and Private CA perimeter sandbox firewall auditors.

## [36.7.0-beta.1] - 2026-12-28

### Highlights
- **GovCon digital redaction, FOIA release and controlled-data sanitization auditor:**
  - Added the ISO/IEC 27038 and NIST SP 800-53 enterprise digital redaction, FOIA release and controlled-data sanitization auditor, and registered its table in the combined landmark GovCon rollup.
- **Enterprise Certification Pack v74:**
  - Refreshed the Enterprise Certification Pack to v74, rolling up the NIST SP 800-113 SSL/TLS VPN and zero-trust remote access gateway, NIST SP 800-44 public web server and WAF hardening, and ISO/IEC 27038 digital redaction and FOIA release auditors.
- **Server container-host and AWS logging, network and key posture auditing:**
  - Added live, keyless official Flatcar Container Linux release channel auditing, with container-host release drift scoring.
  - Added a Moto AWS CloudWatch log group retention, EC2 security group world-open SSH/RDP, and KMS customer managed key policy server posture auditor.
- **Firewall auditors:**
  - Added FWV247A-FWV247D: live Cloudflare DNS-over-HTTPS CDNSKEY record checks, and AWS RAM external share, GuardDuty detector and Config recorder perimeter sandbox firewall auditors.

## [36.6.0-beta.1] - 2026-12-28

### Highlights
- **GovCon SSL/TLS VPN and zero-trust remote access gateway auditor:**
  - Added the NIST SP 800-113 and CISA Zero Trust Maturity Model enterprise SSL/TLS VPN and zero-trust remote access gateway auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon public web server, reverse-proxy and WAF hardening auditor:**
  - Added the NIST SP 800-44 and OWASP enterprise public web server, reverse-proxy and web application firewall hardening auditor, and registered its table in the combined landmark GovCon rollup.
- **Server container-host and AWS database, function and registry posture auditing:**
  - Added live, keyless official Fedora CoreOS stream and SHA-256 digest auditing, with container-host release drift and digest mismatch scoring.
  - Added a Moto AWS DynamoDB point-in-time restore, Lambda active tracing, and ECR repository tag immutability and scan-on-push server posture auditor.
- **Firewall auditors:**
  - Added FWV246A-FWV246D: live Cloudflare DNS-over-HTTPS CDS record checks, and AWS Athena workgroup, EventBridge event bus and Auto Scaling launch configuration perimeter sandbox firewall auditors.

## [36.5.0-beta.1] - 2026-12-28

### Highlights
- **Signed landmark release:**
  - Published the 36.5.0-beta.1 landmark as an Ed25519-signed GitHub prerelease with signed checksums and a signed CycloneDX software bill of materials, and re-ran the upgrade and migration safety gate.
- **GovCon Bluetooth, IoT and short-range RF wireless auditor:**
  - Added the NIST SP 800-121 and CIS enterprise Bluetooth, IoT and short-range RF wireless security auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v73:**
  - Refreshed the executive certification pack with application allowlisting and code-signing, derived PIV and FIDO2 token, and Bluetooth and short-range RF wireless rollups.
- **Server runtime and AWS queue, topic and object-lock posture auditing:**
  - Added live, keyless official Julia runtime release and SHA-256 digest auditing, with enterprise HPC and compute-server drift and digest mismatch scoring.
  - Added a Moto AWS SQS queue policy wildcard principal, SNS topic policy wildcard principal, and S3 Object Lock immutability server posture auditor.
- **Firewall auditors:**
  - Added FWV245A-FWV245D: live Cloudflare DNS-over-HTTPS SVCB record checks, and AWS SageMaker notebook, DAX cluster and DMS replication perimeter sandbox firewall auditors.

## [36.4.0-beta.1] - 2026-12-28

### Highlights
- **GovCon application allowlisting and code-signing auditor:**
  - Added the NIST SP 800-167 and CIS enterprise application allowlisting and code-signing integrity auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon derived PIV and FIDO2 token auditor:**
  - Added the NIST SP 800-157 and FIPS 201-3 derived PIV, smartcard and hardware FIDO2 token lifecycle auditor, and registered its table in the combined landmark GovCon rollup.
- **Server runtime and AWS logging, storage and trust posture auditing:**
  - Added live, keyless official Deno runtime release auditing, with enterprise JavaScript and TypeScript edge-server drift scoring.
  - Added a Moto AWS CloudWatch log group KMS encryption, unattached EBS volume, and IAM role wildcard trust server posture auditor.
- **Firewall auditors:**
  - Added FWV244A-FWV244D: live Cloudflare DNS-over-HTTPS CERT record checks, and AWS Glacier vault lock, EMR cluster and CodeBuild perimeter sandbox firewall auditors.

## [36.3.0-beta.1] - 2026-12-28

### Highlights
- **GovCon architecture review board waiver auditor:**
  - Added the NIST SP 800-53 Rev 5 and ISO/IEC 27002 enterprise security architecture review board (ARB), exception-waiver and compensating-control auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v72:**
  - Refreshed the executive certification pack with network segmentation, privileged workstation and jump-host, and architecture review board waiver rollups.
- **Server toolchain and AWS backup, logging and key posture auditing:**
  - Added live, keyless official Zig compiler release and SHA-256 digest auditing, with enterprise Linux build-server drift and digest mismatch scoring.
  - Added a Moto AWS RDS backup retention and deletion protection, S3 server access logging, and KMS key state server posture auditor.
- **Firewall auditors:**
  - Added FWV243A-FWV243D: live Cloudflare DNS-over-HTTPS URI record checks, and AWS ECS task, SSM parameter and Backup vault perimeter sandbox firewall auditors.

## [36.2.0-beta.1] - 2026-12-28

### Highlights
- **GovCon network segmentation auditor:**
  - Added the ISO/IEC 27033 and NIST SP 800-53 SC-7 enterprise network segmentation, micro-segmentation and east-west traffic isolation auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon privileged workstation and jump-host auditor:**
  - Added the NIST SP 800-53 Rev 5 and CIS enterprise privileged access workstation, jump-host and out-of-band management enclave auditor, and registered its table in the combined landmark GovCon rollup.
- **Server toolchain and AWS certificate and DNS posture auditing:**
  - Added live, keyless official Rust toolchain release channel manifest auditing, with enterprise build-server toolchain drift scoring.
  - Added a Moto AWS ACM certificate issuance status, load balancer cleartext HTTP listener, and Route 53 public hosted zone query logging server posture auditor.
- **Firewall auditors:**
  - Added FWV242A-FWV242D: live Cloudflare DNS-over-HTTPS LOC geographic exposure checks, and AWS Step Functions, Kinesis stream and Firehose delivery stream perimeter sandbox firewall auditors.

## [36.1.0-beta.1] - 2026-12-28

### Highlights
- **GovCon board-level cyber governance auditor:**
  - Added the ISO/IEC 27014 and NIST CSF 2.0 GV enterprise board-level cyber governance, CISO charter and risk-appetite oversight auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v71:**
  - Added Certification Pack v71 rollups for cloud exit and vendor offboarding, IPv6 transition, and board-level cyber governance, and refreshed the buyer go-to-market docs.
- **Server release and AWS network posture auditing:**
  - Added live, keyless official GitHub Releases latest server binary auditing, with enterprise CNCF and Linux binary drift scoring.
  - Added a Moto AWS VPC Flow Logs, default security group lockdown, and unassociated Elastic IP server posture auditor.
- **Firewall auditors:**
  - Added FWV241A-FWV241D: live Cloudflare DNS-over-HTTPS RP contact exposure checks, and AWS IAM policy, EBS snapshot and VPC flow logs and network ACL perimeter sandbox firewall auditors.

## [36.0.0-beta.1] - 2026-12-28

### Highlights
- **GovCon cloud exit and vendor offboarding auditor:**
  - Added the NIST SP 800-53 Rev 5 and ISO/IEC 27036 enterprise cloud and SaaS exit strategy, data portability and vendor offboarding auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon IPv6 transition auditor:**
  - Added the OMB M-21-07 and NIST SP 800-119 enterprise IPv6-only transition, dual-stack parity and federal network addressing compliance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server release and AWS identity posture auditing:**
  - Added live, keyless official Microsoft VS Code Server release and SHA-256 auditing, with jump host drift and digest mismatch scoring.
  - Added a Moto AWS IAM console user MFA, multiple active access keys, and directly attached user policy server posture auditor.
- **Firewall auditors:**
  - Added FWV240A-FWV240D: live Cloudflare DNS-over-HTTPS HINFO exposure checks, and AWS Secrets Manager, CloudWatch Logs and DynamoDB perimeter sandbox firewall auditors.

## [35.9.0-beta.1] - 2026-12-28

### Highlights
- **GovCon system interconnection auditor:**
  - Added the NIST SP 800-47 Rev 1 and OMB M-22-09 enterprise system interconnection security agreement (ISA), MOU and cross-domain data-exchange auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v70:**
  - Added Certification Pack v70, which rolls up the GovCon RMF lifecycle, security control assessment and system interconnection auditors, and refreshed the backlog and buyer go-to-market docs.
- **Server container and AWS posture auditing:**
  - Added live, keyless official Red Hat Ecosystem Catalog container freshness and security grade auditing, with grade scoring for deployed RHEL and UBI containers.
  - Added a Moto AWS S3 Public Access Block, S3 TLS-only bucket policy, and CloudTrail multi-region and log file validation server posture auditor.
- **Firewall auditors:**
  - Added FWV239A-FWV239D: live Cloudflare DNS-over-HTTPS TXT SaaS verification and shadow IT checks, and AWS OpenSearch VPC, HTTPS and TLS, CloudTrail network audit and KMS, and KMS key policy and rotation sandbox firewall auditors.

## [35.8.0-beta.1] - 2026-12-28

### Highlights
- **GovCon RMF lifecycle auditor:**
  - Added the NIST SP 800-37 Rev 2 and OMB A-130 enterprise RMF lifecycle, ongoing authorization and POA&M governance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon control assessment auditor:**
  - Added the NIST SP 800-53A Rev 5 and ISO/IEC 19011 enterprise security control assessment, independent testing and evidence-sampling auditor, and registered its table in the combined landmark GovCon rollup.
- **Server plugin auditing:**
  - Added live, keyless official JetBrains Marketplace IDE and Gateway plugin update auditing, flagging outdated, unapproved or drifted plugins.
  - Added a Moto AWS EC2 EBS encryption-by-default, instance IMDSv2 and public EBS snapshot sharing server posture auditor.
- **Firewall auditors:**
  - Added FWV238A-FWV238D: live Cloudflare DNS-over-HTTPS NAPTR SIP and VoIP edge checks, and AWS SNS topic policy, TLS and KMS, ECR repository policy and tag immutability, and Lambda function URL and VPC perimeter sandbox firewall auditors.

## [35.7.0-beta.1] - 2026-12-28

### Highlights
- **GovCon secure SDLC auditor:**
  - Added the NIST SP 800-64 Rev 2 and OWASP SAMM enterprise secure SDLC gate, threat-design review and release-security sign-off auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v69:**
  - Added Certification Pack v69 rollups for the NIST SP 800-30 Rev 1 and ISO/IEC 27005 enterprise threat-modeling, risk-register scoring and residual-risk acceptance auditor, the NIST SP 800-60 Vol 1 and FIPS 199 enterprise information-type mapping, CIA impact categorization and High-Value Asset (HVA) boundary auditor, and the NIST SP 800-64 Rev 2 and OWASP SAMM enterprise secure SDLC gate, threat-design review and release-security sign-off auditor, with refreshed backlog and buyer docs.
- **Server package auditing:**
  - Added live, keyless official Chocolatey Community Repository v2 Windows server package auditing, flagging prerelease builds, missing metadata, and major, minor or patch version drift.
  - Added a Moto AWS S3 versioning, IAM account password policy and KMS key rotation server hardening auditor that checks IAM password policy length and age, S3 bucket versioning, and annual rotation of customer-managed KMS keys.
- **Firewall auditors:**
  - Added FWV237A-FWV237D: live Cloudflare DNS-over-HTTPS SSHFP DNSSEC host-key checks, and AWS EFS mount policy and TLS, Redshift public access, VPC and SSL, and ElastiCache TLS and authentication sandbox firewall auditors.

## [35.6.0-beta.1] - 2026-12-28

### Highlights
- **GovCon risk assessment auditor:**
  - Added the NIST SP 800-30 Rev 1 and ISO/IEC 27005 enterprise threat-modeling, risk-register scoring and residual-risk acceptance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon information categorization auditor:**
  - Added the NIST SP 800-60 Vol 1 and FIPS 199 enterprise information-type mapping, CIA impact categorization and High-Value Asset (HVA) boundary auditor, and registered its table in the combined landmark GovCon rollup.
- **Server package auditing:**
  - Added live, keyless official Microsoft PowerShell Gallery v2 Windows server module auditing, flagging prerelease installs, missing metadata, and major, minor or patch version drift.
  - Added a Moto AWS Config, EventBridge and CloudWatch alarms server compliance and observability posture auditor that checks AWS Config recorder presence and running state, disabled EventBridge rules, and CloudWatch metric alarms missing alarm actions.
- **Firewall auditors:**
  - Added FWV236A-FWV236D: live Cloudflare DNS-over-HTTPS CNAME dangling takeover checks, and AWS RDS subnet public access and SSL, S3 bucket public policy and TLS, and SQS VPC endpoint policy sandbox firewall auditors.

## [35.5.0-beta.1] - 2026-12-28

### Highlights
- **Signed Landmark Release:**
  - Published as an Ed25519-signed GitHub prerelease with signed checksums and a signed CycloneDX software bill of materials, and re-ran the upgrade and migration safety gate.
- **GovCon security checklist and SCAP/OVAL auditor:**
  - Added the NIST SP 800-70 Rev 4 and DISA STIG enterprise security checklist, SCAP/OVAL baseline compliance and waiver governance auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v68:**
  - Added Certification Pack v68 rollups for the NIST SP 800-131A Rev 2 and FIPS 140-3 cryptographic transition auditor, the NIST SP 800-122 and OMB M-17-12 enterprise PII privacy auditor, and the NIST SP 800-70 Rev 4 and DISA STIG security checklist and SCAP/OVAL baseline auditor, with refreshed backlog and buyer docs.
- **Server IaC module and cloud posture auditing:**
  - Added live, keyless official Terraform Registry Modules v1 server IaC module auditing, flagging unpinned or open-range module versions, missing metadata, and major, minor or patch version drift.
  - Added a Moto AWS Auto Scaling, Athena and GuardDuty server compute, analytics and threat-detection posture auditor that checks launch configuration public IP assignment, Athena workgroup configuration enforcement and result encryption, and GuardDuty detector enablement.
- **Firewall auditors:**
  - Added FWV235A-FWV235D: live Cloudflare DNS-over-HTTPS PTR and FCrDNS mail reputation checks, and AWS EKS cluster endpoint CIDR, EC2 DHCP options DNS and NTP, and dangling Elastic IP hijack sandbox firewall auditors.

## [35.4.0-beta.1] - 2026-12-28

### Highlights
- **GovCon cryptographic transition auditor:**
  - Added the NIST SP 800-131A Rev 2 and FIPS 140-3 cryptographic algorithm transition, legacy cipher sunset and post-quantum readiness auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon PII privacy auditor:**
  - Added the NIST SP 800-122 and OMB M-17-12 enterprise PII protection, minimization, breach response and privacy-impact hygiene auditor, and registered its table in the combined landmark GovCon rollup.
- **Server package auditing:**
  - Added live, keyless official Hackage Haskell server package auditing, flagging deprecated versions in use, missing metadata, and major, minor or patch version drift.
  - Added a Moto AWS Step Functions and CodeBuild server workflow and CI/CD posture auditor that checks Step Functions execution logging and X-Ray tracing, and CodeBuild privileged mode and KMS encryption key settings.
- **Firewall auditors:**
  - Added FWV234A-FWV234D: live Cloudflare DNS-over-HTTPS SRV service record checks, and AWS NAT gateway and internet gateway egress, managed prefix list and ACM TLS certificate sandbox firewall auditors.

## [35.3.0-beta.1] - 2026-12-28

### Highlights
- **GovCon cyber resilience auditor:**
  - Added the NIST SP 800-160 Vol 2 Rev 1 and CISA enterprise cyber-resilient architecture, adaptive segmentation and mission-essential failover auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v67:**
  - Added Certification Pack v67 rollups for the NIST SP 800-95 and OWASP API Security Top 10 enterprise API gateway security auditor, the NIST SP 800-210 and CISA multi-tenant cloud IAM boundaries and ABAC policy-as-code auditor, and the NIST SP 800-160 Vol 2 Rev 1 and CISA enterprise cyber-resilient architecture auditor, with refreshed backlog and buyer docs.
- **Server dependency auditing:**
  - Added live, keyless official CocoaPods Trunk v1 macOS and iOS build-server dependency auditing, flagging prerelease pins, missing metadata, and major, minor or patch version drift.
  - Added a Moto AWS ECS, Kinesis and AWS Backup server orchestration, streaming and vault posture auditor that checks ECS Container Insights, Kinesis stream KMS encryption, and AWS Backup vault lock immutability.
- **Firewall auditors:**
  - Added FWV233A-FWV233D: live Cloudflare DNS-over-HTTPS BIMI and VMC mail trust checks, and AWS route table internet and NAT egress, EC2 IMDSv2 public IP ENI and Classic Load Balancer TLS cipher sandbox firewall auditors.


## [35.2.0-beta.1] - 2026-12-28

### Highlights
- **GovCon API gateway auditor:**
  - Added the NIST SP 800-95 and OWASP API Security Top 10 enterprise API gateway security, BOLA/BFLA enforcement, schema checking and rate-limit hygiene auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon cloud IAM auditor:**
  - Added the NIST SP 800-210 and CISA multi-tenant cloud IAM boundaries, cross-account trust policy and ABAC policy-as-code auditor, and registered its table in the combined landmark GovCon rollup.
- **Server lifecycle auditing:**
  - Added live, keyless official endoflife.date OS and runtime lifecycle auditing, flagging cycles that have reached end of life, cycles approaching end of life, unknown cycles, and missing product metadata.
  - Added a Moto AWS CloudWatch Logs, SNS and EFS server telemetry, messaging and storage posture auditor that checks log retention and KMS encryption, SNS topic KMS encryption, and EFS encryption at rest.
- **Firewall auditors:**
  - Added FWV232A-FWV232D: live Cloudflare DNS-over-HTTPS TLSA DANE checks, and AWS VPC endpoint PrivateLink, network ACL stateless egress and Site-to-Site VPN IPsec sandbox firewall auditors.

## [35.1.0-beta.1] - 2026-12-28

### Highlights
- **GovCon database hardening auditor:**
  - Added the NIST SP 800-53 Rev 5 and CIS enterprise database hardening, transparent data encryption, row-level isolation and audit-log hygiene auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v66:**
  - Added Certification Pack v66 rollups for the NIST SP 800-53 Rev 5 and ISO/IEC 27001 enterprise third-party vendor risk management (TPRM), subprocessor and SaaS supply-chain hygiene auditor, the NIST SP 800-184 and CISA enterprise cyber event restoration, immutable cold-vault and bare-metal failover readiness auditor, and the NIST SP 800-53 Rev 5 and CIS enterprise database hardening auditor.
- **Server Jenkins plugin auditing:**
  - Added live, keyless official Jenkins Plugins Registry auditing, flagging active Jenkins security advisories, vulnerable installed plugin versions, missing metadata, and major, minor or patch version drift.
  - Added a Moto AWS Lambda, ECR and SQS server compute, container and queue posture auditor that checks deprecated Lambda runtimes and tracing, ECR scan-on-push and tag immutability, and SQS queue encryption.
- **Firewall auditors:**
  - Added FWV231A-FWV231D: live Cloudflare DNS-over-HTTPS AAAA IPv6 dual-stack checks, and AWS Application Load Balancer TLS, CloudFront edge WAF TLS and Transit Gateway peering segmentation sandbox firewall auditors.

## [35.0.0-beta.1] - 2026-12-27

### Highlights
- **Signed landmark release:**
  - Published the 35.0.0-beta.1 landmark as an Ed25519-signed GitHub prerelease, with signed checksums and a signed CycloneDX software bill of materials, and re-ran the upgrade and migration safety gate.
- **GovCon third-party vendor risk auditor:**
  - Added the NIST SP 800-53 Rev 5 and ISO/IEC 27001 enterprise third-party vendor risk management (TPRM), subprocessor and SaaS supply-chain hygiene auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon cyber event restoration auditor:**
  - Added the NIST SP 800-184 and CISA enterprise cyber event restoration, immutable cold-vault and bare-metal failover readiness auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Clojars library auditing:**
  - Added live, keyless official Clojars JVM and Clojure server library auditing, flagging snapshot or prerelease deployments, missing metadata, and major, minor or patch version drift.
  - Added a Moto AWS Secrets Manager, SSM Parameter Store and DynamoDB server application-tier posture auditor that checks secret rotation, plaintext sensitive SSM String parameters, and DynamoDB KMS encryption and point-in-time restore.
- **Firewall auditors:**
  - Added FWV230A-FWV230D: live RIPE Stat historical WHOIS ASN lineage, and AWS WAFv2 web ACL, Route 53 hosted zone DNSSEC and VPC Flow Logs default security group sandbox firewall auditors.

## [34.9.0-beta.1] - 2026-12-27

### Highlights
- **GovCon telework, BYOD and home-router endpoint security auditor:**
  - Added the NIST SP 800-114 Rev 1 and CISA enterprise telework, BYOD and home-router endpoint security hygiene auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v65:**
  - Added Certification Pack v65 rollups for the NIST SP 800-50 Rev 1 and FISMA enterprise cybersecurity awareness, role-based training and phishing-simulation hygiene auditor, the NIST SP 800-188 and ISO/IEC 20889 enterprise data de-identification, pseudonymization and sensitive-data loss prevention (DLP) auditor, and the NIST SP 800-114 Rev 1 and CISA enterprise telework, BYOD and home-router endpoint security hygiene auditor, and refreshed the backlog and buyer go-to-market documents.
- **Server Snapcraft snap auditing:**
  - Added live, keyless official Canonical Snapcraft Store v2 Ubuntu and Linux server snap auditing, flagging devmode confinement, non-stable edge or beta channels, unverified publishers, missing metadata, and revision or version drift.
  - Added a Moto AWS EBS and RDS server storage and database posture auditor that checks EBS volume encryption and RDS public accessibility, storage encryption, and backup retention.
- **Firewall auditors:**
  - Added FWV229A-FWV229D: live Cloudflare DoH CAA (RFC 8659) certificate authority authorization and iodef reporting, UiPath / Automation Anywhere / Blue Prism RPA orchestration and bot-enclave, SWIFT Alliance Access / FedNow / Fedwire ISO 20022 CSP treasury, and AWS VPC security group, network ACL and Network Firewall sandbox firewall auditors.

## [34.8.0-beta.1] - 2026-12-27

### Highlights
- **GovCon security training and data de-identification auditors:**
  - Added the NIST SP 800-50 Rev 1 and FISMA enterprise cybersecurity awareness, role-based training and phishing-simulation hygiene auditor, and the NIST SP 800-188 and ISO/IEC 20889 enterprise data de-identification, pseudonymization and sensitive-data loss prevention (DLP) auditor, and registered both tables in the combined landmark GovCon rollup.
- **Server Chef Supermarket cookbook auditing:**
  - Added live, keyless official Chef Supermarket v1 enterprise server cookbook auditing, flagging deprecated cookbooks, missing Supermarket metadata, and major, minor or patch version drift.
  - Added a Moto AWS posture simulator test gate that exercises the AWS IAM, S3, EC2 security group, CloudTrail and KMS posture checks against emulated AWS resources.
- **Firewall auditors:**
  - Added FWV228A-FWV228D: live RIPE Stat bgp-updates prefix flap and route-stability, Locus Robotics / MiR / AutoStore AGV-AMR warehouse robotics, Siemens Teamcenter / Dassault ENOVIA / PTC Windchill PLM-PDM IP-vault, and Itron OpenWay / Landis+Gyr Gridstream / Sensus FlexNet AMI head-end and DERMS firewall auditors.

## [34.7.0-beta.1] - 2026-12-27

### Highlights
- **GovCon malware prevention, EDR/XDR and ransomware containment auditor:**
  - Added the NIST SP 800-83 Rev 1 and CISA enterprise malware prevention, EDR/XDR tamper-protection and ransomware containment auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v64:**
  - Added Certification Pack v64 rollups for the NIST SP 800-61 Rev 3 and CISA cyber incident response playbook, tabletop exercise and 72-hour CIRCIA reporting auditor, the NIST SP 800-125 and CIS enterprise hypervisor and virtualization isolation, vSwitch segmentation and VM snapshot hardening auditor, and the NIST SP 800-83 Rev 1 and CISA enterprise malware prevention, EDR/XDR tamper-protection and ransomware containment auditor, and refreshed the backlog and buyer go-to-market documents.
- **Server Quay.io OCI container tag auditing:**
  - Added live, keyless Red Hat Quay.io v1 OCI container tag auditing for Kubernetes and OpenShift server images, flagging missing or expired tags, mutable tags without pinned digests, and manifest digest drift.
- **Firewall auditors:**
  - Added FWV227A-FWV227D: live Cloudflare DoH DNSKEY (RFC 4034 / RFC 8624) DNSSEC cryptographic hygiene, ChargePoint / ABB Terra / Kempower OCPP 2.0.1 EV charging CSMS mutual-TLS, NICE CXone / Verint / Calabrio contact-center SIPREC (RFC 7866) session-recording, and Thales payShield 10K / Futurex Excrypt / Atalla PCI-PIN payment HSM firewall auditors.

## [34.6.0-beta.1] - 2026-12-27

### Highlights
- **GovCon incident response and hypervisor virtualization auditors:**
  - Added the NIST SP 800-61 Rev 3 and CISA cyber incident response playbook, tabletop exercise and 72-hour CIRCIA reporting auditor, and the NIST SP 800-125 and CIS enterprise hypervisor and virtualization isolation, vSwitch segmentation and VM snapshot hardening auditor, and registered both tables in the combined landmark GovCon rollup.
- **Server Puppet Forge module auditing:**
  - Added live, keyless Puppet Forge v3 enterprise config-management server module auditing, flagging missing module metadata, deprecated or superseded modules, and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV226A-FWV226D: live Cloudflare DoH HTTPS/SVCB (RFC 9460) ALPN and hint hygiene, FortiAnalyzer / Cortex Data Lake log-collector, Cloudflare Magic Transit / Akamai Prolexic / Radware DefensePro DDoS scrubbing, and Cisco UCS / HPE OneView / Dell OpenManage chassis-management firewall auditors.

## [34.5.0-beta.1] - 2026-12-27

### Highlights
- **GovCon server BIOS/UEFI and BMC out-of-band hardening auditor:**
  - Added the NIST SP 800-147B and UEFI Secure Boot enterprise server BIOS/UEFI protection and BMC/Redfish out-of-band hardening auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v63:**
  - Added Certification Pack v63 rollups for the NIST SP 800-123 and CIS enterprise general server hardening, minimal-package and SSH/kernel baseline auditor, the NIST SP 800-163 Rev 1 and OWASP MASVS enterprise mobile application vetting, code-signing and SDK privacy auditor, and the NIST SP 800-147B and UEFI Secure Boot enterprise server BIOS/UEFI protection and BMC/Redfish out-of-band hardening auditor, and refreshed the backlog and buyer go-to-market documents.
- **Server Flathub Flatpak app auditing:**
  - Added live, keyless Flathub v2 (flathub.org AppStream) Linux endpoint Flatpak app auditing, flagging missing upstream metadata, major, minor or patch version drift, and proprietary licenses.
- **Firewall auditors:**
  - Added FWV225A-FWV225D: live Cloudflare DoH TLS-RPT (RFC 8460) and DNSSEC hygiene, FortiClient EMS / Cisco Secure Client / GlobalProtect HIP VPN, Infoblox BloxOne / Cisco Umbrella / Akamai ETP protective-DNS, and Oracle Exadata / SAP HANA / IBM Db2 tier-0 database firewall auditors.

## [34.4.0-beta.1] - 2026-12-27

### Highlights
- **GovCon server hardening and mobile application vetting auditors:**
  - Added the NIST SP 800-123 and CIS enterprise general server hardening, minimal-package and SSH/kernel baseline auditor and the NIST SP 800-163 Rev 1 and OWASP MASVS enterprise mobile application vetting, code-signing and SDK privacy auditor, and registered both tables in the combined landmark GovCon rollup.
- **Server JSR package drift auditing:**
  - Added live, keyless JSR (Deno and TypeScript) server package drift auditing, flagging missing upstream metadata, yanked installed versions, and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV224A-FWV224D: live Cloudflare DoH MTA-STS and DNSSEC hygiene, Catalyst Center / Apstra / NetEdit fabric-controller, BIG-IP DNS / NS1 / Akamai GSLB, and Arista CloudVision / ExtremeCloud IQ campus-controller firewall auditors.

## [34.3.0-beta.1] - 2026-12-27

### Highlights
- **GovCon federal IoT edge device baseline auditor:**
  - Added the NIST SP 800-213 and EO 14028 federal IoT edge device cybersecurity baseline, SBOM and signed OTA firmware auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v62:**
  - Added Certification Pack v62 rollups for the NIST SP 800-153 and IEEE 802.1X enterprise wireless (WPA3-Enterprise / EAP-TLS), rogue-AP and wired NAC port-security auditor, the NIST SP 800-41 Rev 1 and DISA STIG enterprise firewall rulebase hygiene, shadow-rule and egress filtering auditor, and the NIST SP 800-213 and EO 14028 federal IoT edge device cybersecurity baseline, SBOM and signed OTA firmware auditor, and refreshed the backlog and buyer go-to-market documents.
- **Server WordPress plugin drift auditing:**
  - Added live, keyless WordPress.org Plugins (api.wordpress.org) web-server plugin auditing, flagging missing upstream metadata, major, minor or patch version drift, and missing license metadata.
- **Firewall auditors:**
  - Added FWV223A-FWV223D: live AFRINIC RDAP ASN allocation and egress, Netskope / Cato / ZPA connector, ThousandEyes / Catchpoint / Kentik telemetry, and Cloudflare Tunnel / Akamai EAA connector firewall auditors.

## [34.2.0-beta.1] - 2026-12-27

### Highlights
- **GovCon enterprise wireless, 802.1X and wired NAC auditor:**
  - Added the NIST SP 800-153 and IEEE 802.1X enterprise wireless (WPA3-Enterprise / EAP-TLS), rogue-AP and wired NAC port-security auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon firewall rulebase hygiene auditor:**
  - Added the NIST SP 800-41 Rev 1 and DISA STIG enterprise firewall rulebase hygiene, shadow-rule and egress filtering auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Conda-Forge package drift auditing:**
  - Added live, keyless Conda-Forge (api.anaconda.org) AI/ML server package auditing, flagging missing upstream metadata, major, minor or patch version drift, and missing license metadata.
- **Firewall auditors:**
  - Added FWV222A-FWV222D: live Verisign RDAP .net domain registry-lock and DNSSEC, Duo Auth Proxy / RSA SecurID / PingID MFA relay, Cradlepoint / Peplink / Digi 5G-LTE branch failover, and Varonis / Forcepoint / Symantec DLP-DSPM collector firewall auditors.

## [34.1.0-beta.1] - 2026-12-27

### Highlights
- **GovCon hardware entropy, DRBG and digital-signature hygiene auditor:**
  - Added the NIST SP 800-90A/B/C and FIPS 186-5 enterprise hardware entropy, DRBG/TRNG and digital-signature algorithm hygiene auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v61:**
  - Added Certification Pack v61 rollups for the NIST SP 800-46 Rev 2 and CISA enterprise remote access, zero-trust VPN/VDI and split-tunneling enforcement auditor, the NIST SP 800-77 Rev 1 and RFC 9370 post-quantum hybrid IPsec IKEv2 and site-to-site tunnel cryptography auditor, and the NIST SP 800-90A/B/C and FIPS 186-5 enterprise hardware entropy, DRBG/TRNG and digital-signature algorithm hygiene auditor, and refreshed the backlog and buyer go-to-market documents.
- **Server OpenVSX extension drift auditing:**
  - Added live, keyless OpenVSX (open-vsx.org) enterprise dev-server extension auditing, flagging deprecated extensions, unverified publishers, missing registry metadata, and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV221A-FWV221D: live PIR RDAP .org domain registry-lock and DNSSEC hygiene, Citrix NetScaler / HAProxy / Traefik L7 proxy, Palo Alto Cortex XDR / Microsoft Defender / Sentinel AMA telemetry, and Progress MOVEit / Fortra GoAnywhere / SolarWinds Serv-U MFT DMZ-relay firewall auditors.

## [34.0.0-beta.1] - 2026-12-27

### Highlights
- **GovCon remote access and zero-trust VPN/VDI auditor:**
  - Added the NIST SP 800-46 Rev 2 and CISA enterprise remote access, zero-trust VPN/VDI and split-tunneling enforcement auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon post-quantum hybrid IPsec IKEv2 auditor:**
  - Added the NIST SP 800-77 Rev 1 and RFC 9370 post-quantum hybrid IPsec IKEv2 and site-to-site tunnel cryptography auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Debian Sources suite-currency auditing:**
  - Added live, keyless Debian Sources (sources.debian.org) suite-currency auditing for Debian server packages, flagging missing or EOL suites, major drift, and security or point-release lag.
- **Firewall auditors:**
  - Added FWV220A-FWV220D: live Verisign RDAP .com domain registry-lock and DNSSEC hygiene, Check Point Quantum / SonicWall NSa / WatchGuard Firebox branch NGFW, Cisco Meraki / HPE Aruba Central / Juniper Mist cloud SD-Branch, and Palo Alto Prisma Cloud / Wiz / Orca Security CNAPP firewall auditors.
- **Ed25519-Signed Landmark Prerelease:**
  - Published the signed `mmit-v34.0.0-beta.1` GitHub prerelease bundle with CycloneDX SBOM, SHA256SUMS, and detached Ed25519 signatures.

## [33.9.0-beta.1] - 2026-12-27

### Highlights
- **GovCon open-source software provenance auditor:**
  - Added the NIST SP 800-161 Rev 1 and EO 14028 open-source software dependency provenance, SLSA Level 3 and Sigstore attestation auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v60:**
  - Added Certification Pack v60 rollups for the NIST SP 800-94 and CISA intrusion detection and prevention and network detection and response sensor telemetry auditor, the NIST SP 800-118 and CIS enterprise privileged access management, just-in-time break-glass and session recording auditor, and the NIST SP 800-161 Rev 1 and EO 14028 open-source software provenance, SLSA Level 3 and Sigstore attestation auditor, and refreshed the backlog and buyer go-to-market documents.
- **Server Maven Central dependency drift auditing:**
  - Added live, keyless Maven Central (search.maven.org) JVM server dependency auditing flagging missing upstream metadata and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV219A-FWV219D: live Cloudflare DoH SOA zone-timer and DNSSEC hygiene, Dynatrace / AppDynamics / New Relic APM gateway egress, Kemp LoadMaster / A10 Thunder / Radware Alteon ADC offload, and Trellix ePO / Sophos Central / ESET Protect endpoint-relay firewall auditors.

## [33.8.0-beta.1] - 2026-12-27

### Highlights
- **GovCon intrusion detection and prevention auditor:**
  - Added the NIST SP 800-94 and CISA intrusion detection/prevention (IDS/IPS) and network detection and response (NDR) sensor telemetry auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon privileged access management auditor:**
  - Added the NIST SP 800-118 and CIS enterprise privileged access management (PAM), just-in-time break-glass and session recording auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Grafana plugin drift auditing:**
  - Added live, keyless Grafana Plugins Registry (grafana.com) observability-server plugin auditing flagging inactive or deprecated plugins, unsigned or unverified plugin signatures, missing registry metadata, and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV218A-FWV218D: live Cloudflare DoH NS delegation and diversity hygiene, Aviatrix / Alkira / Prosimo multi-cloud transit, NetApp ONTAP / Pure Storage / PowerStore SAN and NAS, and HPE iLO / Dell iDRAC / Supermicro BMC out-of-band firewall auditors.

## [33.7.0-beta.1] - 2026-12-27

### Highlights
- **GovCon security-focused configuration management auditor:**
  - Added the NIST SP 800-128 and CIS Benchmark security-focused configuration management and baseline change-control auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v59 and buyer docs refresh:**
  - Added Certification Pack v59 rollups for the NIST SP 800-88 Rev 1 / NSA/CSS media sanitization, NIST SP 800-111 / FIPS 140-3 endpoint and volume encryption, and NIST SP 800-128 / CIS Benchmark configuration management auditors, and refreshed the backlog and buyer go-to-market docs.
- **Server CRANDB R package drift auditing:**
  - Added live, keyless CRANDB (crandb.r-pkg.org) R server package auditing flagging archived or removed packages and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV217A-FWV217D: live Cloudflare DoH SPF and lookup-budget hygiene, Imperva / Akamai Kona / F5 Distributed Cloud WAF origin-shield, Recorded Future / Anomali / ThreatConnect threat-intelligence platform, and Riverbed / Silver Peak / Exinda WAN-optimizer firewall auditors.

## [33.6.0-beta.1] - 2026-12-27

### Highlights
- **GovCon media sanitization and IT asset disposal auditor:**
  - Added the NIST SP 800-88 Rev 1 and NSA/CSS media sanitization, cryptographic erasure and ITAD asset-disposal auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon endpoint and volume encryption auditor:**
  - Added the NIST SP 800-111 and FIPS 140-3 endpoint/volume data-at-rest encryption and BitLocker/LUKS key-escrow auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Homebrew Cask endpoint app auditing:**
  - Added live, keyless Homebrew Cask (formulae.brew.sh/api/cask) macOS enterprise endpoint app auditing flagging disabled or deprecated casks and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV216A-FWV216D: live Cloudflare DoH DS and DNSSEC algorithm and digest hygiene, Palo Alto XSOAR / Splunk SOAR / Tines / Swimlane automation engine, SailPoint IdentityIQ / Saviynt / CyberArk IGA connector-vault, and Thales Luna / Entrust nShield / Utimaco network HSM KMIP-PKCS11 enclave firewall auditors.

## [33.5.0-beta.1] - 2026-12-27

### Highlights
- **GovCon BGP RPKI/ROA and peering security auditor:**
  - Added the NIST SP 800-189 and MANRS BGP route-origin validation (RPKI/ROA) and AS peering security auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v58 and buyer docs refresh:**
  - Added Certification Pack v58 DNSSEC, PIV/CAC and BGP RPKI/ROA rollups and refreshed executive, capture-to-delivery, battlecard and backlog docs.
- **Server Canonical Ubuntu LTS lifecycle auditing:**
  - Added live, keyless Canonical Ubuntu `meta-release-lts` server fleet lifecycle auditing flagging non-LTS interim releases, EOL LTS series, point-release lag and older LTS series.
- **Firewall auditors:**
  - Added FWV215A-FWV215D: live Cloudflare DoH MX and DNSSEC hygiene, Tanium / Jamf Pro / Kandji MDM relay, Forescout / Armis / Claroty / Nozomi OT-IoT NAC and passive-sensor, and Vectra AI / Darktrace / ExtraHop NDR sensor firewall auditors.

## [33.4.0-beta.1] - 2026-12-27

### Highlights
- **GovCon DNSSEC, RPZ and authoritative DNS resilience auditor:**
  - Added the NIST SP 800-81-2 and CISA BOD 18-01 DNSSEC, RPZ and authoritative DNS resilience auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon PIV/CAC smart-card credential lifecycle auditor:**
  - Added the FIPS 201-3 and NIST SP 800-73 PIV/CAC smart-card hardware credential lifecycle and PKI-bridge auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Arch Linux package drift auditing:**
  - Added live, keyless official Arch Linux Package Search v2 auditing of Arch Linux servers and containers, flagging upstream out-of-date packages and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV214A-FWV214D: live PeeringDB organization entity, CrowdStrike Falcon / SentinelOne / Carbon Black EDR-XDR agent egress, Proofpoint / Mimecast / Barracuda secure email gateway, and Gigamon / Keysight Ixia / NetScout network packet broker TAP-fabric firewall auditors.

## [33.3.0-beta.1] - 2026-12-27

### Highlights
- **GovCon microservices and service-mesh mTLS auditor:**
  - Added the NIST SP 800-204 microservices, service-mesh mTLS and east-west workload authorization auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v57:**
  - Added Certification Pack v57 rollups for NIST SP 800-150 / OASIS STIX/TAXII 2.1 cyber threat intelligence sharing, NIST SP 800-172 enhanced CUI and APT-resilient enclaves, and NIST SP 800-204 microservices and service-mesh mTLS, with refreshed backlog and buyer docs.
- **Server Linux kernel lifecycle auditing:**
  - Added live, keyless official kernel.org auditing of Linux server kernel versions against the active long-term and stable branches, flagging end-of-life branches, release-candidate kernels and outdated point releases.
- **Firewall auditors:**
  - Added FWV213A-FWV213D: live IANA RDAP object-tag bootstrap, CyberArk / Delinea / BeyondTrust PAM vault, ServiceNow MID Server / BMC Helix / Ivanti ITSM, and Splunk / IBM QRadar / ArcSight / LogRhythm SIEM-ingest firewall auditors.

## [33.2.0-beta.1] - 2026-12-27

### Highlights
- **GovCon cyber threat intelligence sharing auditor:**
  - Added the NIST SP 800-150 and OASIS STIX/TAXII 2.1 cyber threat intelligence sharing, ISAC exchange and IOC ingestion readiness auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon enhanced CUI and APT-resilient enclave auditor:**
  - Added the NIST SP 800-172 enhanced security requirements for protecting high-value CUI and APT-resilient enclaves auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Fedora and EPEL release-lifecycle auditing:**
  - Added live, keyless official Fedora Bodhi auditing of Fedora and EPEL server release lifecycles, flagging end-of-life and non-latest Fedora releases and end-of-life EPEL releases.
- **Firewall auditors:**
  - Added FWV212A-FWV212D: live IANA RDAP DNS TLD bootstrap, SEL RTAC / SCADAPack / ABB substation RTU, SolarWinds Orion / WhatsUp Gold / OpManager network-management, and Tenable Nessus / Qualys / Rapid7 vulnerability-scanner firewall auditors.

## [33.1.0-beta.1] - 2026-12-27

### Highlights
- **GovCon cryptographic key-management and HSM quorum auditor:**
  - Added the NIST SP 800-57 and KMIP 2.1 enterprise cryptographic key-management, HSM quorum and dual-control escrow auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v56:**
  - Added Certification Pack v56 rollups for NIST SP 800-52 Rev 2 / CISA BOD 18-01 TLS and email DMARC / STARTTLS compliance, NIST SP 800-86 / ISO/IEC 27037 digital forensics and chain-of-custody, and NIST SP 800-57 / KMIP 2.1 cryptographic key-management and HSM quorum, with refreshed backlog and buyer docs.
- **Server Dart and Flutter package auditing:**
  - Added live, keyless official pub.dev auditing of Dart and Flutter server package dependencies, flagging outdated, discontinued and retracted packages.
- **Firewall auditors:**
  - Added FWV211A-FWV211D: live IANA RDAP IPv6 bootstrap RIR allocation, PaperCut / Printix / CUPS / IPP print-server, Niagara / Tridium / BACnet SC / Metasys building-management, and OpenPLC / CODESYS / Beckhoff TwinCAT PLC operational-technology firewall auditors.

## [33.0.0-beta.1] - 2026-12-27

### Highlights
- **GovCon enterprise TLS 1.3 and email DMARC / STARTTLS auditor:**
  - Added the NIST SP 800-52 Rev 2 and CISA BOD 18-01 enterprise TLS 1.3, email DMARC / STARTTLS and cipher-suite compliance auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon digital forensics and chain-of-custody auditor:**
  - Added the NIST SP 800-86 and ISO/IEC 27037 digital forensics, chain-of-custody and e-evidence preservation readiness auditor, and registered its table in the combined landmark GovCon rollup.
- **Server WordPress Core currency auditing:**
  - Added live, keyless official WordPress.org Core version-check v1.7 auditing of WordPress web-server fleets, flagging unsupported core branches, branch patch lag and PHP or MySQL minimum-floor violations.
- **Firewall auditors:**
  - Added FWV210A-FWV210D: live IANA RDAP ASN bootstrap RIR allocation and HTTPS enforcement, OpenFGA / Cerbos / SpiceDB / Ory Keto ReBAC authorization-PDP, OpenMetadata / DataHub / Amundsen / Marquez enterprise data-catalog and lineage, and Akeneo / Pimcore / Ergonode enterprise PIM and DAM firewall auditors.

## 32.9.0-beta.1 (2026-12-27)

### Highlights
- **GovCon platform firmware resiliency and hardware root-of-trust auditor:**
  - Added the NIST SP 800-193 and TCG / TPM 2.0 platform firmware resiliency, secure boot and hardware root-of-trust auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v55 and buyer documentation:**
  - Refreshed the executive Certification Pack to v55 with physical data-center and environmental security, mobile device MDM and endpoint compliance, and platform firmware resiliency and root-of-trust rollups, and updated the buyer overview, competitive battlecard, capture-to-delivery and backlog documents.
- **Server MetaCPAN Perl dependency auditing:**
  - Added live, keyless official MetaCPAN v1 auditing of Linux and Unix server Perl CPAN distributions, flagging unauthorized releases, deprecated distributions, developer or trial releases and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV209A-FWV209D: live IANA RDAP IPv4 bootstrap RIR delegation, OpenBGPD / BIRD 2 / GoBGP / ExaBGP route-daemon and RPKI-RTR, OpenCTI / MISP / TheHive threat-intelligence and DFIR SOC, and K3s / RKE2 / MicroK8s / k0s edge Kubernetes control-plane firewall auditors.

## 32.8.0-beta.1 (2026-12-27)

### Highlights
- **GovCon physical data-center and environmental security auditor:**
  - Added the NIST SP 800-53 Rev 5 (PE) and TIA-942 physical data-center and environmental security auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon mobile device MDM and BYOD endpoint compliance auditor:**
  - Added the NIST SP 800-124 Rev 2 and CISA mobile device MDM / BYOD endpoint compliance auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Homebrew formula drift auditing:**
  - Added live, keyless official Homebrew Formulae auditing of macOS and Linux server and operations-workstation packages, flagging disabled or deprecated formulae and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV208A-FWV208D: live PeeringDB IXP exchange posture, Metasfresh / iDempiere / Apache OFBiz ERP and EDI supply-chain, OpenEMS / EVCC / EMHASS microgrid, battery storage and EV-charger DER OT, and OpenWISP / Ubiquiti UISP / LibreQoS WISP CPE-controller and traffic-shaper firewall auditors.

## 32.7.0-beta.1 (2026-12-27)

### Highlights
- **GovCon patch management and remediation SLA auditor:**
  - Added the NIST SP 800-40 Rev 4 and CISA BOD 19-02 enterprise patch management and vulnerability remediation SLA auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v54 and buyer documentation:**
  - Refreshed the executive Certification Pack to v54 with continuous monitoring and configuration drift, ICT contingency and continuity, and patch management and remediation SLA rollups, and updated the buyer overview, competitive battlecard, capture-to-delivery and backlog documents.
- **Server Hex.pm package retirement and drift auditing:**
  - Added live, keyless official Hex.pm auditing of Elixir, Erlang and OTP server packages, flagging retired releases, prerelease deployments and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV207A-FWV207D: live PeeringDB network ASN policy, Sympa / Mailman 3 / OpenEMM / Sendy mailing list, FUXA open SCADA web HMI and Modbus OT, and Kanidm / LLDAP / GLAuth lightweight LDAP firewall auditors.

## 32.6.0-beta.1 (2026-12-27)

### Highlights
- **GovCon continuous monitoring and configuration drift auditor:**
  - Added the NIST SP 800-137 and DISA SRG / STIG information security continuous monitoring (ISCM) and configuration drift auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon ICT contingency planning and continuity auditor:**
  - Added the NIST SP 800-34 and ISO/IEC 27031 ICT contingency planning, failover exercise and cyber-resilience continuity auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Terraform provider drift auditing:**
  - Added live, keyless official Terraform Registry v1 auditing of server provisioning Terraform provider pins, flagging registry warnings, prerelease pins and major, minor or patch version drift.
- **Firewall auditors:**
  - Added FWV206A-FWV206D: live Cloudflare DNS-over-HTTPS DMARC enforcement and DNSSEC AD-flag validation, OpenNebula / CloudStack / oVirt / KVM hypervisor, Shibboleth / SimpleSAMLphp / Apereo CAS SAML federation, and TrueNAS / OpenMediaVault / Unraid NAS and iSCSI firewall auditors.

## 32.5.0-beta.1 (2026-12-27)

### Highlights
- **GovCon penetration testing and red-team auditor:**
  - Added the NIST SP 800-115 and CREST / PTES enterprise penetration testing, red-team and attack-surface validation auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v53 and executive documentation refresh:**
  - Added Certification Pack v53 rollups spanning enterprise AI and model security, cyber workforce readiness, and penetration testing and red-team validation, plus refreshed buyer and executive overview guides.
- **Server Packagist Composer dependency auditing:**
  - Added live, keyless official Packagist Composer v2 auditing of PHP server dependencies (Laravel, Symfony, Drupal and Magento), flagging abandoned packages with replacements, prerelease builds and version drift.
- **Firewall auditors:**
  - Added FWV205A-FWV205D: live Google DNS-over-HTTPS CAA and DNSSEC AD-flag validation, OpenCart / Sylius / Shopware / Bagisto e-commerce and PCI-checkout WAF, Wiki.js / DokuWiki / MediaWiki / XWiki enterprise knowledge-base and SSO, and Ntfy / Gotify / Apprise / Pushbits self-hosted alert-broker and push-relay firewall auditors.

## 32.4.0-beta.1 (2026-12-27)

### Highlights
- **GovCon AI and model security auditor:**
  - Added the NIST SP 800-218A (SSDF for GenAI) and OWASP Top 10 for LLM Applications AI and model security auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon cyber workforce readiness auditor:**
  - Added the DoD 8140 and NIST SP 800-181 (NICE) cyber workforce qualification and privileged-access readiness auditor, and registered its table in the combined landmark GovCon rollup.
- **Server RubyGems dependency auditing:**
  - Added live, keyless official RubyGems v1 auditing of deployed Ruby, Rails, Chef and Puppet server gems, flagging yanked, prerelease and version-drifted gems.
- **Firewall auditors:**
  - Added FWV204A-FWV204D: live PeeringDB colocation facility and cross-connect interconnect, Wekan / Planka / Kanboard / Focalboard self-hosted kanban board, Drupal / Joomla / TYPO3 / ConcreteCMS enterprise CMS and admin path, and Baikal / Radicale CalDAV-CardDAV and cgit / Kallithea Git web firewall auditors.

## 32.3.0-beta.1 (2026-12-27)

### Highlights
- **GovCon Zero Trust pillar maturity auditor:**
  - Added the NIST SP 800-207 and DoD Zero Trust Reference Architecture v2.0 enterprise pillar maturity auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v52:**
  - Added the Certification Pack v52 rollups for OMB M-21-31 / NIST SP 800-92 federal enterprise logging and EL3 SIEM, NIST SP 800-82 Rev 3 / CISA ICS/OT Purdue-model control-system segmentation, and NIST SP 800-207 / DoD Zero Trust v2.0 pillar maturity, and refreshed the buyer and go-to-market docs.
- **Server NuGet dependency auditing:**
  - Added live, keyless official Microsoft NuGet v3 auditing of deployed Windows and Linux .NET server dependencies, flagging prerelease packages and version drift.
- **Firewall auditors:**
  - Added FWV203A-FWV203D: live RIPE geolocation prefix jurisdiction and geo-fence, OJS / Dataverse / InvenioRDM academic publishing and research-data repository, OpenKM / SeedDMS / LogicalDOC document archive and OCR, and MantisBT / Bugzilla / Redmine / Phorge issue tracker and code review firewall auditors.

## 32.2.0-beta.1 (2026-12-27)

### Highlights
- **GovCon federal enterprise logging and SIEM auditor:**
  - Added the OMB M-21-31 and NIST SP 800-92 federal enterprise logging, SIEM retention and EL3 event telemetry maturity auditor, and registered its table in the combined landmark GovCon rollup.
- **GovCon ICS/OT control-system segmentation auditor:**
  - Added the NIST SP 800-82 Rev 3 and CISA ICS/OT Purdue-model control-system segmentation auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Go module dependency auditing:**
  - Added live, keyless official Go module proxy auditing of deployed server Go modules, flagging version drift against the latest published release.
- **Firewall auditors:**
  - Added FWV202A-FWV202D: live RIPE address space usage, Roundcube / SOGo / SnappyMail webmail, BigBlueButton / Jitsi Meet WebRTC classroom, and Mahara / Piwigo / Coppermine portfolio gallery firewall auditors.

## 32.1.0-beta.1 (2026-12-27)

### Highlights
- **GovCon container supply-chain runtime assurance auditor:**
  - Added the NIST SP 800-190 and CIS Kubernetes / container supply-chain runtime assurance auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v51:**
  - Added the Certification Pack v51 rollups for ISO/IEC 27040 / NIST SP 800-209 enterprise storage and immutable backup, CISA SCuBA / NIST SP 800-63B identity and SaaS tenant baseline, and NIST SP 800-190 / CIS Kubernetes container supply-chain runtime assurance, and refreshed the buyer and go-to-market docs.
- **Server Rust crates.io dependency auditing:**
  - Added live, keyless official Rust crates.io auditing of deployed server Rust dependencies, flagging yanked releases and version drift.
- **Firewall auditors:**
  - Added FWV201A-FWV201D: live RIPE RIS peers collector, ejabberd / Prosody / Openfire XMPP, Bacula / Bareos / UrBackup backup agent, and ChirpStack / ThingsBoard / ZoneMinder IoT and video management firewall auditors.

## 32.0.0-beta.1 (2026-12-27)

### Highlights
- **GovCon storage vault and identity/SaaS baseline auditors:**
  - Added the ISO/IEC 27040 and NIST SP 800-209 enterprise storage, immutable backup and ransomware-vault security auditor, and registered its table in the combined landmark GovCon rollup.
  - Added the CISA SCuBA and NIST SP 800-63B enterprise identity, phishing-resistant MFA and SaaS tenant baseline auditor, and registered its table in the combined landmark GovCon rollup.
- **Server npm dependency deprecation and drift auditing:**
  - Added live, keyless official npm registry auditing for deployed Node.js server dependencies, flagging deprecated releases and major or minor version drift.
- **Firewall auditors:**
  - Added FWV200A-FWV200D: live RIPE NCC RDAP IP and prefix allocation, Nominatim / Pelias / OSRM / Valhalla geocoding and routing, OpenEMR / OpenMRS / Bahmni / GNU Health clinical EHR and SMART-on-FHIR, and OpenGrok / Zoekt code-search and Pterodactyl / Pelican Wings panel firewall auditors.

## 31.9.0-beta.1 (2026-12-27)

### Highlights
- **GovCon secure application SDLC auditor:**
  - Added the ISO/IEC 27034 and OWASP SAMM v2.1 secure application SDLC and threat-modeling maturity auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v50 Landmark:**
  - Added the Certification Pack v50 Landmark rollups for PCI SSF / PCI P2PE / PCI 3DS payment assurance, ISO/SAE 21434 / UNECE WP.29 R155 CSMS automotive and connected-fleet cyber, and ISO/IEC 27034 / OWASP SAMM v2.1 secure application SDLC, and refreshed the buyer and go-to-market docs.
- **Server PyPI dependency auditing:**
  - Added live, keyless official PyPI JSON auditing of deployed server Python dependencies, flagging yanked releases and major or minor version drift.
- **Firewall auditors:**
  - Added FWV199A-FWV199D: live APNIC RDAP IP delegation and abuse-entity, Slurm / Open OnDemand / JupyterHub HPC, Koha / FOLIO / VuFind / Evergreen ILS, and Kill Bill / Akaunting / osTicket / FreeScout billing and inbox firewall auditors.

## 31.8.0-beta.1 (2026-12-27)

### Highlights
- **GovCon payment and automotive cyber auditors:**
  - Added the PCI SSF, PCI P2PE and PCI 3DS payment software and hardware cryptographic assurance auditor, and registered its table in the combined landmark GovCon rollup.
  - Added the ISO/SAE 21434 and UNECE WP.29 R155 automotive and connected-fleet CSMS cyber auditor, and registered its table in the combined landmark GovCon rollup.
- **Server Apache middleware currency auditing:**
  - Added live, keyless Apache Software Foundation release auditing for Apache httpd, Tomcat, Kafka, ZooKeeper, ActiveMQ, Solr, Cassandra and Guacamole servers, flagging end-of-life or retired branches and outdated middleware patches.
- **Firewall auditors:**
  - Added FWV198A-FWV198D: live RIPE Stat Atlas probe visibility and probe-reach, TAK Server / FreeTAKServer / Meshtastic CoT tactical gateway, CiviCRM / GiveWP / OpenCollective donor CRM and payment webhook, and Archivematica / Omeka S / DSpace digital-preservation OAIS firewall auditors.

## 31.7.0-beta.1 (2026-12-27)

### Highlights
- **GovCon global cross-border privacy auditor:**
  - Added the PIPEDA (Canada), LGPD (Brazil) and APEC CBPR global cross-border privacy and data-transfer auditor, and registered its table in the combined landmark GovCon rollup.
- **Certification Pack v49:**
  - Added Certification Pack v49 rollups for NIST SP 800-88 Rev 1 / DoD 5220.22-M IT asset disposition media sanitization, ISO/IEC 27035 / CISA CIRCIA 72-hour critical-infrastructure incident reporting and CSIRT readiness, and PIPEDA / LGPD / APEC CBPR global cross-border privacy, and refreshed the backlog and buyer go-to-market documents.
- **Server container base-image currency auditing:**
  - Added live, keyless Docker Hub official OCI base-image tag and SHA-256 digest currency auditing for container workloads, flagging mutable latest tags, missing digest pins, and stale base-image digest drift.
- **Firewall auditors:**
  - Added FWV197A-FWV197D: live RIPE Stat WHOIS and IRR autonomous-system authority, Xibo / Anthias / Screenly / Yodeck digital-signage and kiosk, Weblate / Tolgee / Mozilla Pontoon translation and localization, and Traccar / Fleetbase / OpenBoxes fleet-telemetry and logistics firewall auditors.

## 31.6.0-beta.1 (2026-12-27)

### Highlights
- **GovCon media sanitization and incident reporting auditors:**
  - Added the NIST SP 800-88 Rev 1 and DoD 5220.22-M Media Sanitization and IT Asset Disposition auditor, and registered its table in the combined landmark GovCon rollup.
  - Added the ISO/IEC 27035 and CISA CIRCIA 72-hour critical-infrastructure incident reporting and CSIRT readiness auditor, and registered its table in the combined landmark GovCon rollup.
- **Server PHP runtime lifecycle auditing:**
  - Added live, keyless official PHP.net active-release auditing for web and application server fleets, flagging end-of-life PHP branches and outdated security patches.
- **Firewall auditors:**
  - Added FWV196A-FWV196D: live RIPE Stat prefix-size distribution and BGP deaggregation, Unleash / Flagsmith / GrowthBook / Flipt feature-flag, Appsmith / Budibase / ToolJet low-code app-builder, and LimeSurvey / Formbricks / Typebot / HeyForm survey and form-builder firewall auditors.

## 31.5.0-beta.1 (2026-12-27)

### Highlights
- **GovCon operational resilience and Executive Certification Pack v48:**
  - Added the UK FCA PS21/3 and PRA SS1/21 Operational Resilience and Important Business Services auditor, and registered its table in the combined landmark GovCon rollup.
  - Added Executive Certification Pack v48 rolling up OWASP ASVS v5.0 / OWASP API Security Top 10 application and API assurance, IEC 62443-4-2 / ISA/IEC 62443-2-1 industrial ICS component security, and UK FCA PS21/3 / PRA SS1/21 operational resilience records alongside refreshed buyer and backlog docs.
- **Server .NET runtime lifecycle auditing:**
  - Added live, keyless official Microsoft .NET release-metadata auditing for Windows and Linux server fleets, flagging end-of-life channels, outdated security patches, non-LTS STS channels, and prerelease runtimes.
- **Firewall auditors:**
  - Added FWV195A-FWV195D: live RIPE Stat IANA registry-info and bogon/special-use, GeoServer / QGIS Server / Martin / TileServer GL geospatial GIS, Aleph / DocAssemble / OpenSemanticSearch e-discovery legal-hold, and Senaite LIMS / eLabFTW / REDCap / OpenSpecimen clinical and lab research firewall auditors.
- **Signed Public Beta Landmark:**
  - Published Ed25519-signed release archives, SHA-256 checksums, and CycloneDX SBOM artifacts.

## 31.4.0-beta.1 (2026-12-27)

### Highlights
- **GovCon application, API and industrial security:**
  - Added the OWASP ASVS v5.0 and OWASP API Security Top 10 Application and API Assurance auditor, and registered its table in the combined landmark GovCon rollup.
  - Added the IEC 62443-4-2 and ISA/IEC 62443-2-1 Industrial Automation and ICS Component Security auditor, and registered its table in the combined landmark GovCon rollup.
- **Server package vulnerability scanning:**
  - Added live, keyless Google OSV.dev v1 batch auditing of server operating-system and application packages, flagging packages with known advisories.
- **Firewall auditors:**
  - Added FWV194A-FWV194D: live RIPE Stat address-space-hierarchy and RIR sub-allocation, Moodle / Canvas / Open edX / Chamilo e-learning LMS, MedusaJS / Saleor / PrestaShop / Magento e-commerce, and Snipe-IT / InvenTree / OpenMAINT / Atlas CMMS asset and maintenance firewall auditors.

## 31.3.0-beta.1 (2026-12-27)

### Highlights
- **GovCon ITSM and SLA governance:**
  - Added the ISO/IEC 20000-1 ITSM and ITIL 4 Enterprise Service-Management and SLA Governance auditor, and registered its table in the combined landmark GovCon rollup.
  - Added Executive Certification Pack v47 rolling up ISO/IEC 42001 AIMS / EU AI Act high-risk AI governance, MAS TRM / APRA CPS 234 / OSFI B-13 global banking cyber resilience, and ISO/IEC 20000-1 ITSM / ITIL 4 enterprise service-management and SLA governance records alongside refreshed buyer and backlog docs.
- **Server MariaDB release currency:**
  - Added live, keyless official MariaDB Foundation LTS and release-status currency auditing, flagging end-of-life or unsupported series, prerelease builds, and non-LTS rolling series across database server fleets.
- **Firewall auditors:**
  - Added FWV193A-FWV193D: live RIPE Stat BGP-state RIB origin and community, Open WebUI / LibreChat / AnythingLLM AI-chat, Semaphore / Rundeck / StackStorm runbook, and EspoCRM / Twenty / Vtiger / OrangeHRM ERP firewall auditors.

## 31.2.0-beta.1 (2026-12-27)

### Highlights
- **GovCon AI governance and global banking cyber resilience:**
  - Added the ISO/IEC 42001 AI Management System (AIMS) and EU AI Act High-Risk AI Governance auditor, and registered its table in the combined landmark GovCon rollup.
  - Added the MAS TRM (Singapore) / APRA CPS 234 (Australia) / OSFI B-13 (Canada) Global Banking Cyber Resilience auditor, and registered its table in the combined landmark GovCon rollup.
- **Server ACME and certificate renewal readiness:**
  - Added live, keyless RFC 8555 ACME v2 and RFC 9773 ACME Renewal Information (ARI) server PKI readiness auditing, checking directory availability, ARI support, and automated certificate lifecycle readiness.
- **Firewall auditors:**
  - Added FWV192A-FWV192D: live RIPE Stat Country-Resource-Stats sovereign footprint, Kimai / Solidtime / Wakapi time-tracking, HedgeDoc / Joplin / SilverBullet / Trilium notes, and changedetection.io / urlwatch / Visualping web-monitor firewall auditors.

## 31.1.0-beta.1 (2026-12-27)

### Highlights
- **GovCon cryptographic module and PKI lifecycle compliance:**
  - Added the FIPS 140-3 / CMVP Cryptographic-Module and PKI / X.509 Short-Lived Certificate Lifecycle Governance auditor, and registered its table in the combined landmark GovCon rollup.
  - Added Executive Certification Pack v46 rolling up CSA CCM v4.0 / CAIQ v4, CIS Controls v8.1 / NIST CSF 2.0, and FIPS 140-3 CMVP / PKI short-lived certificate lifecycle records alongside refreshed buyer and backlog docs.
- **Server PostgreSQL release and minor-patch currency:**
  - Added live, keyless official PostgreSQL support-window and minor security-patch currency auditing against postgresql.org, flagging end-of-life major releases and outdated minor patches across database server fleets.
- **Firewall auditors:**
  - Added FWV191A-FWV191D: live RIPE Stat RIS-Prefixes origination and stub-AS transit-leak, DocuSeal / OpenSign / SignWell / Bento-PDF eSignature, Shlink / YOURLS / Kutt / Dub URL-shortener, and Pretix / Alf.io / Mobilizon / Hi.Events event-ticketing firewall auditors.

## 31.0.0-beta.1 (2026-12-27)

### Highlights
- **GovCon cloud vendor assurance and enterprise controls compliance:**
  - Added the CSA CCM v4.0 / CAIQ v4 Multi-Cloud Vendor Assurance and Shared-Responsibility Matrix auditor and the CIS Critical Security Controls v8.1 (IG1/IG2/IG3) and NIST CSF 2.0 Enterprise Implementation auditor, and registered both tables in the combined landmark GovCon rollup.
- **Server Kubernetes support-window and kubelet skew currency:**
  - Added live, keyless CNCF Kubernetes support-window and kubelet-to-apiserver version skew auditing against dl.k8s.io, flagging end-of-life control planes beyond the n-3 support window and unsupported kubelet skew.
- **Firewall auditors:**
  - Added FWV190A-FWV190D: live RIPE Stat BGP AS-Path Length and prepend/route-leak, Wallabag / Miniflux / FreshRSS / Linkding reader-archiver, Zammad / Chatwoot / Cal.com / Rallly helpdesk and scheduling, and Owncast / PeerTube / AzuraCast / Icecast broadcast-streaming firewall auditors.

## 30.9.0-beta.1 (2026-12-27)

### Highlights
- **GovCon cloud security and Certification Pack v45:**
  - Added the ISO/IEC 27017 / 27018 Cloud Security and Public-Cloud PII Protection and UK Cyber Essentials Plus auditor and registered its table in the combined landmark GovCon rollup.
  - Added Certification Pack v45 rolling up BSI C5:2020 / ACSC ISM-IRAP sovereign cloud, CISA BOD 22-01 KEV / BOD 23-01 asset visibility and vulnerability enumeration, and ISO/IEC 27017 / 27018 / UK Cyber Essentials Plus cloud compliance, plus refreshed the backlog and buyer overview docs.
- **Server Python release-cycle currency:**
  - Added live, keyless PSF Python release-cycle server runtime currency auditing, flagging end-of-life runtimes, pre-release Python builds in server fleets, and security-only branches.
- **Firewall auditors:**
  - Added FWV189A-FWV189D: live RIPE Stat RIR Allocation-History and bogon-space, Metabase / Redash / Superset / Lightdash BI-analytics, Listmonk / Mautic / Postal / Keila email-campaign and MTA, and Umami / Plausible / Matomo / PostHog web-analytics firewall auditors.

## 30.8.0-beta.1 (2026-12-27)

### Highlights
- **GovCon sovereign cloud and CISA federal directive compliance:**
  - Added the BSI C5:2020 (German Federal Cloud) and Australian ISM / IRAP Protected sovereign cloud compliance auditor and the CISA BOD 22-01 (KEV remediation) and BOD 23-01 asset visibility and vulnerability enumeration federal directive auditor, and registered both tables in the combined landmark GovCon rollup.
- **Server OpenJDK LTS currency:**
  - Added live, keyless Eclipse Adoptium OpenJDK v3 server JVM LTS currency auditing, flagging end-of-life non-LTS JDK majors and legacy LTS branches below policy floor.
- **Firewall auditors:**
  - Added FWV188A-FWV188D: live RIPE Stat AS-Routing-Consistency (BGP vs IRR/WHOIS), Discourse / Flarum / NodeBB / Zulip forum and chat, n8n / Activepieces / Huginn workflow-automation, and NocoDB / Baserow / Grist / Teable low-code spreadsheet-DB firewall auditors.

## 30.7.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v44:**
  - Added Certification Pack v44, which rolls up the SEC Regulation S-P and FINRA Rule 4370 / 4511 broker-dealer and wealth-management cyber auditor, the NAIC Insurance Data Security Model Law (MDL-668) cyber auditor, and the ISO/IEC 27701 Privacy Information Management (PIMS) and ISO 22301 Business Continuity (BCMS) enterprise resilience auditor, and refreshed the backlog and buyer overview docs.
- **Server Go and Node.js runtime currency:**
  - Added live, keyless Go and Node.js official vendor runtime LTS and security currency auditing, flagging end-of-life Go and Node.js branches, non-LTS Node.js majors in production, and outdated security patches.
- **Firewall auditors:**
  - Added FWV187A-FWV187D: live RIPE Stat Country-ASNs national routing footprint and peer-ASN, Nebula-Lighthouse / ZTNet / ZeroTier-Controller overlay-mesh, Calibre-Web / Kavita / Komga technical-library, and Homebox / Grocy / Mealie / Tandoor facility-ops inventory firewall auditors.

## 30.6.0-beta.1 (2026-12-27)

### Highlights
- **GovCon financial, insurance, and privacy/resilience compliance:**
  - Added the SEC Regulation S-P (2024 Amendments) and FINRA Rule 4370 / 4511 broker-dealer and wealth-management cyber auditor, the NAIC Insurance Data Security Model Law (MDL-668) cyber auditor, and the ISO/IEC 27701 Privacy Information Management (PIMS) and ISO 22301 Business Continuity (BCMS) enterprise resilience auditor, and registered all three tables in the combined landmark GovCon rollup.
- **Server CNCF & Linux daemon release drift:**
  - Added live, keyless CNCF and Linux core server daemon release drift auditing across 10 allowlisted daemons (Prometheus, etcd, containerd, Envoy, Traefik, Caddy, Grafana, ArgoCD, Cilium, CoreDNS), flagging major, minor, and patch version lag.
- **Firewall auditors:**
  - Added FWV186A-FWV186D: live RIPE Stat RIR-Geo jurisdiction and sovereign-routing geo-fence, Immich / PhotoPrism / Ente-Museum / Lychee media-DAM, Jellyfin / Emby / Navidrome / Audiobookshelf media-server, and Penpot / Excalidraw / Drawio / Mermaid-Live design-collaboration firewall auditors.

## 30.5.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v43 & buyer docs refresh:**
  - Rolled the SOC 1 Type II (SSAE 18 / AT-C 320) ICFR and CSA STAR Level 2 cloud assurance, NRC 10 CFR 73.54 nuclear cyber security and DOE O 205.1D national-lab security, and FCC 47 CFR Part 64 CPNI and CALEA telecom carrier security auditors into Certification Pack v43, and refreshed the backlog and buyer overview docs.
- **GovCon telecom carrier compliance:**
  - Added the FCC 47 CFR Part 64 CPNI telecom carrier and CALEA (47 U.S.C. 1001) lawful-intercept security auditor, and registered its table in the combined landmark GovCon rollup.
- **Server container & Helm chart compliance:**
  - Added live, keyless CNCF Artifact Hub v1 Kubernetes Helm chart security and drift auditing, flagging deprecated charts, container CVEs, unsigned releases, and version lag.
- **Firewall auditors:**
  - Added FWV185A-FWV185D: live RIPE Stat BGP routing-history and origin-ASN hijack, Passbolt / KeePassXC / Padloc team credential-vault, Dockge / Komodo / Yacht container-UI, and Actual-Budget / Firefly-III / Invoice-Ninja / Maybe finance firewall auditors.

## 30.4.0-beta.1 (2026-12-27)

### Highlights
- **GovCon assurance & nuclear/energy security compliance:**
  - Added the SOC 1 Type II (SSAE 18 / AT-C 320) ICFR and CSA STAR Level 2 cloud assurance auditor, and registered its table in the combined landmark GovCon rollup.
  - Added the NRC 10 CFR 73.54 nuclear cyber security and DOE O 205.1D national-lab / critical-energy security auditor, and registered its table in the combined landmark GovCon rollup.
- **Server release drift compliance:**
  - Added live, keyless HashiCorp Releases v1 fleet drift auditing for Vault, Terraform, Consul, Nomad, Packer, Boundary, and Vagrant server binaries, flagging prerelease builds, major-version drift, and minor/patch lag.
- **Firewall auditors:**
  - Added FWV184A-FWV184D: live RIPE Stat global RIS RRC visibility and BGP blackhole, Paperless-ngx / BookStack / Outline / Karakeep wiki-DMS, Home-Assistant / OpenHAB / Zigbee2MQTT / Frigate IoT-NVR, and OpenProject / Plane / Taiga / Vikunja project-tracker firewall auditors.

## 30.3.0-beta.1 (2026-12-27)

### Highlights
- **GovCon certification rollup & domestic-sourcing compliance:**
  - Added the FAR 52.225 Buy American Act (BAA) / Trade Agreements Act (TAA) and DFARS 252.225 domestic-sourcing compliance auditor, and registered its table in the combined landmark GovCon rollup.
  - Added Certification Pack v42 rolling up NIST SP 800-172 / CMMC Level 3 (DIBCAC) APT-defense, CMS MARS-E v2.2 / ARS v5.1 federal health exchange and Medicaid security, and FAR 52.225 BAA/TAA / DFARS 252.225 domestic-sourcing compliance plus refreshed executive and GTM docs.
- **Server TLS compliance:**
  - Added live, keyless Mozilla Server-Side TLS Guidelines v6.0 compliance auditing for server endpoints, flagging legacy TLS protocols, non-compliant cipher suites, and weak HSTS max-age settings.
- **Firewall auditors:**
  - Added FWV183A-FWV183D: live RIPE Stat DNS-chain resolution and NS perimeter, MediaMTX / Ant-Media / OvenMediaEngine / Wowza live-streaming, Stalwart / Mailcow / Mailu / Poste-io mail-stack, and Uptime-Kuma / Gatus / Statping / Kener synthetic-prober firewall auditors.

## 30.2.0-beta.1 (2026-12-27)

### Highlights
- **GovCon certification rollup & compliance auditors:**
  - Added Certification Pack v41 rolling up HITRUST CSF v11 / 42 CFR Part 2 healthcare, DoD Cloud Computing SRG IL4/IL5/IL6 / CNSSI 1253 national-security cloud, and FFIEC CAT / OCC 12 CFR Part 30 / SWIFT CSCF v2025 banking compliance plus refreshed executive and GTM docs.
  - Added the NIST SP 800-172 enhanced CUI protection (CMMC Level 3 / DIBCAC) APT-defense auditor and the CMS MARS-E v2.2 / ARS v5.1 federal health exchange and Medicaid contractor security auditor, and registered both tables in the combined landmark GovCon rollup.
- **Server vulnerability enrichment:**
  - Added live, keyless MITRE CVE Services 5.0 CNA and CISA ADP SSVC enrichment for server CVEs, extracting CVSS v3/v4 scores, CWEs, and exploitation status while flagging rejected false positives.
- **Firewall auditors:**
  - Added FWV182A-FWV182D: live ARIN RDAP IP-block allocation and org-handle ownership, Kamailio / OpenSIPS / FreeSWITCH / Asterisk SIP-trunk and VoIP-SBC, Velociraptor 8000 / Osquery-Fleet / LimaCharlie / GRR DFIR-triage, and LibreNMS / Observium / Cacti / PRTG-Probe SNMP-poller firewall auditors.

## 30.1.0-beta.1 (2026-12-27)

### Highlights
- **GovCon banking and critical-payments compliance:**
  - Added the FFIEC Cybersecurity Assessment Tool (CAT), OCC 12 CFR Part 30 and SWIFT Customer Security Controls Framework (CSCF) v2025 banking and critical-payments cyber auditor.
  - Registered the new banking compliance audit table in the combined landmark GovCon rollup.
- **Server software bill of materials:**
  - Added a live, keyless Google deps.dev v3 audit that checks server SBOM packages for license, deprecation and published security advisory status.
- **Firewall auditors:**
  - Added FWV181A-FWV181D: live RIPE Stat BGP update-activity and route-flap, Alfresco / Mayan EDMS / Documenso / Stirling-PDF document management, Odoo / ERPNext / Dolibarr / SuiteCRM ERP, and Pi-hole / AdGuard Home / Technitium DNS / Blocky DNS-filter firewall auditors.

## 30.0.0-beta.1 (2026-12-27)

### Highlights
- **Ed25519-signed landmark release:**
  - Published this landmark as a signed public beta prerelease, with checksums and a CycloneDX software bill of materials signed with Ed25519.
- **Certification Pack v40:**
  - Rolled the EU GDPR (Regulation 2016/679) and US CCPA/CPRA privacy, SOC 2 Type II (AICPA Trust Services Criteria) and ISO/IEC 27001:2022 ISMS, and StateRAMP (GovRAMP) and Texas TX-RAMP state/local government cloud auditors into Certification Pack v40, and refreshed the backlog and buyer overview docs.
- **GovCon healthcare and national-security cloud compliance:**
  - Added the HITRUST CSF v11 and 42 CFR Part 2 healthcare and payer assurance auditor.
  - Added the DoD IL4/IL5/IL6 (Cloud Computing SRG) and CNSSI 1253 national-security cloud impact-level auditor.
  - Registered both new compliance audit tables in the combined landmark GovCon rollup.
- **Server patch currency:**
  - Added a live, keyless Microsoft MSRC CVRF v3.0 audit that flags Windows Server hosts behind the current Patch Tuesday cycle.
- **Firewall auditors:**
  - Added FWV180A-FWV180D: live RIPE Stat prefix BGP versus WHOIS/IRR routing consistency, RustDesk / MeshCentral / TacticalRMM / Apache Guacamole remote monitoring and management, Gitea / Forgejo / Woodpecker CI / Drone CI self-hosted Git and runner, and Nextcloud / ownCloud OCIS / Seafile / Syncthing file-sync firewall auditors.

## 29.9.0-beta.1 (2026-12-27)

### Highlights
- **GovCon state and local government cloud compliance:**
  - Added the StateRAMP (GovRAMP) and Texas TX-RAMP state/local government (SLED) cloud authorization and continuous monitoring auditor.
  - Registered the new SLED compliance audit table in the combined landmark GovCon rollup.
- **Server container base-image vulnerabilities:**
  - Added a live, keyless Alpine Linux SecDB audit that matches container base-image package inventories to published security fixes and fixed versions.
- **Firewall auditors:**
  - Added FWV179A-FWV179D: live RIPE Stat AS-neighbours transit peer and route-leak, Kopia / Restic REST / BorgBackup / Proxmox Backup Server backup-vault, Cloudflared / Ngrok / Bore / FRP reverse-tunnel shadow-ingress, and Authelia / Authentik / Zitadel / Ory identity-proxy firewall auditors.

## 29.8.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v39:**
  - Rolled the SEC cyber disclosure, EU NIS2 Directive / DORA ICT resilience and NIST SP 800-161 Rev. 1 / EO 14028 SBOM attestation auditors into Certification Pack v39, and refreshed the backlog and buyer overview docs.
- **GovCon privacy and assurance compliance:**
  - Added the EU GDPR (Regulation 2016/679) and US CCPA/CPRA enterprise privacy auditor for data-subject rights, cross-border transfers and breach notification.
  - Added the SOC 2 Type II (AICPA Trust Services Criteria) and ISO/IEC 27001:2022 ISMS enterprise assurance auditor.
  - Registered both new compliance audit tables in the combined landmark GovCon rollup.
- **Server package advisories:**
  - Added a live, keyless GitHub Global Security Advisory (GHSA) audit that matches installed server runtime packages to published advisories and first-patched versions.
- **Firewall auditors:**
  - Added FWV178A-FWV178D: live RIPE Stat BGP routing-status and global RIS peer visibility, Coolify / CapRover / Dokploy / Dokku self-hosted platform-as-a-service, Apache Iceberg REST / Nessie / LakeFS / Gravitino data-lakehouse catalog, and OpenBao / Infisical / Akeyless gateway / Doppler secrets-engine firewall auditors.

## 29.7.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v38:**
  - Rolled the FBI CJIS Security Policy v5.9.5 justice, IRS Publication 1075 federal tax information safeguards and NYDFS 23 NYCRR Part 500 financial-services auditors into Certification Pack v38, and refreshed the backlog and buyer overview docs.
- **GovCon financial-services, disclosure, resilience and supply-chain compliance:**
  - Added the NYDFS 23 NYCRR Part 500 (Second Amendment) financial-services and insurer cybersecurity auditor.
  - Added the SEC cyber disclosure auditor for 17 CFR 229.106 Form 8-K Item 1.05 incident disclosure and Form 10-K Item 1C governance.
  - Added the EU NIS2 Directive (2022/2555) and DORA (2022/2554) multinational enterprise and ICT-provider resilience auditor.
  - Added the NIST SP 800-161 Rev. 1 cyber supply chain risk management and EO 14028 / OMB M-22-18 federal software supply-chain and SBOM attestation auditor.
  - Registered the four new compliance audit tables in the combined landmark GovCon rollup.
- **Server dependency supply chain:**
  - Added a live, keyless OpenSSF Scorecard v2 audit of server dependencies that flags low-scoring projects, unmaintained upstream repositories and unfixed vulnerabilities.
- **Firewall auditors:**
  - Added FWV177A-FWV177D: live RIPE Stat MaxMind GeoIP country lookup and perimeter geo-fence policy, Inngest / Hatchet / BullMQ Board / Trigger.dev background-job queue, Supabase Studio / Hasura / PostgREST / Appwrite backend-as-a-service gateway, and KubeVirt / Harvester / Talos machine API / Omni bare-metal Kubernetes API firewall auditors.

## 29.6.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v37:**
  - Rolled the PCI-DSS v4.0.1 / NACHA ACH payment cardholder data environment, FERPA / GLBA Safeguards privacy and NIST AI RMF 1.0 / OMB M-24-10 AI governance auditors into Certification Pack v37, and refreshed the backlog and buyer overview docs.
- **GovCon justice and tax-data safeguards compliance:**
  - Added the FBI CJIS Security Policy v5.9.5 law-enforcement and state/local justice contractor compliance auditor.
  - Added the IRS Publication 1075 federal tax information (FTI) safeguards and state revenue/benefits contractor auditor.
  - Registered both new compliance audit tables in the combined landmark GovCon rollup.
- **Server certificate transparency posture:**
  - Added a live, keyless Cert Spotter CT-log audit that flags shadow certificates, unauthorized certificate authorities, wildcard sprawl and uninventoried TLS subdomains.
- **Firewall auditors:**
  - Added FWV176A-FWV176D: live RIPE Stat reverse-DNS (PTR) consistency and egress-IP hygiene, Dapr sidecar / SpinKube / Krustlet / Radius Wasm-edge, Directus / Strapi / PayloadCMS / PocketBase headless-CMS, and SigNoz / Uptrace / HyperDX / VictoriaLogs OpenTelemetry-backend firewall auditors.

## 29.5.0-beta.1 (2026-12-27)

### Highlights
- **Ed25519-Signed Landmark Release:**
  - Published the signed `mmit-v29.5.0-beta.1` Public Beta prerelease with Ed25519-verified `SHA256SUMS` and CycloneDX SBOM signatures.
- **GovCon higher-ed, financial-services, and AI governance compliance:**
  - Added the FERPA (34 CFR Part 99) and GLBA Safeguards Rule (16 CFR Part 314) data-protection compliance auditor.
  - Added the NIST AI RMF 1.0 (AI 100-1) and OMB M-24-10 federal and enterprise AI governance and high-impact system auditor.
  - Registered both new compliance audit tables in the combined landmark GovCon rollup.
- **Linux fleet vendor advisories:**
  - Added live, keyless Ubuntu Security Notices (USN) and Red Hat CSAF/RHSA advisory sync and CVE correlation for Ubuntu and RHEL/Rocky/AlmaLinux servers.
- **Firewall auditors:**
  - Added FWV175A-FWV175D: live RIPE Stat network-info egress-IP and transit-ASN verification, Zot / Spegel P2P / Trow / CNCF Distribution OCI image-mirror, Matrix Synapse / Mattermost / RocketChat / Element-Call federation, and Backstage / OpsLevel / Port-Ocean / Cortex IDP plugin-proxy firewall auditors.

## 29.4.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v36:**
  - Rolled the NERC CIP Bulk Electric System energy, FDA 21 CFR Part 11 / IEC 62304 medical-device and TSA pipeline and rail OT cyber auditors into Certification Pack v36, and refreshed the backlog and buyer overview docs.
- **GovCon payment card compliance:**
  - Added the PCI-DSS v4.0.1 and NACHA/ACH payment cardholder data environment and merchant-contract compliance auditor.
  - Registered the new payment card audit table in the combined landmark GovCon rollup.
- **Server CVE exposure:**
  - Added live, keyless CISA Known Exploited Vulnerabilities catalog sync and BOD 22-01 correlation for server CVE exposure, flagging overdue remediation deadlines and known ransomware use.
- **Firewall auditors:**
  - Added FWV174A-FWV174D: live RIPE Stat prefix-overview and origin-ASN MOAS consistency, BentoML / Ray Serve / KServe / Seldon Core ML serving, OpenTofu / Spacelift / Env0 / Pulumi IaC runner, and Nautobot / Infrahub / phpIPAM / Device42 IPAM firewall auditors.

## 29.3.0-beta.1 (2026-12-27)

### Highlights
- **GovCon energy, medical-device and surface-transport cyber auditors:**
  - Added the NERC CIP (CIP-002 through CIP-014) Bulk Electric System and energy utility contract cyber compliance auditor.
  - Added the FDA 21 CFR Part 11, IEC 62304 and FD&C Section 524B medical-device and life-sciences cyber compliance auditor.
  - Added the TSA Pipeline Security Directive and freight and passenger rail Security Directive surface-transport OT cyber compliance auditor.
  - Registered all three new audit tables in the combined landmark GovCon rollup.
- **Server patch prioritization:**
  - Added live, keyless FIRST EPSS and CISA KEV prioritization that ranks Linux and Windows server patch queues into emergency, high, medium and routine SLA tiers.
- **Security hardening:**
  - Aligned the public IPsec generator with the safe XML parser already used in the private build.

## 29.2.0-beta.1 (2026-12-27)

### Highlights
- **Firewall auditors (FWV173A-D):**
  - Added the live RIPE Stat abuse-contact perimeter auditor, the Centrifugo, Soketi, Mercure and Leafnode pub/sub firewall auditor, the libSQL, Vitess VTGate, Neon and Litestream SQL firewall auditor, and the Calico Typha, Antrea and OVN central 6641 CNI firewall auditor.
- **GA Gate G6 compliance currency:**
  - Added a live NIST OSCAL release check and a currency audit of the CMMC rules, the NIST 800-53 to 800-171 crosswalk, and the FedRAMP Rev 5 and DoD SRG overlays.
- **GA Gate G2 static analysis hardening:**
  - Cleared the last Bandit Medium findings in the capture, demo certificate seed and main application files, reaching zero High and zero Medium findings across the application with no suppressions added.

## 29.1.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v35:**
  - Added Certification Pack v35, rolling up the GSA MAS and GWAC Industrial Funding Fee, Price Reductions Clause, Transactional Data Reporting and basis-of-award commercial-pricing auditor, the FAA/EASA AS9100D, RTCA DO-178C and DO-326A aerospace and avionics cyber assurance auditor, and the USCG MTSA and IMO MSC.428(98) maritime cyber-risk management auditor, with refreshed backlog, buyer and testing-matrix docs.
- **Firewall auditors (FWV172A-D):**
  - Added the live RIPE Stat AS-Overview and RIR allocation bogon-ASN consistency auditor, the Crossplane, Kargo, Rancher Fleet and Keptn multi-cluster control-plane firewall auditor, the ClickHouse Keeper, Patroni, PgBouncer and Odyssey HA-consensus firewall auditor, and the Envoy Gateway, kgateway, Higress and Emissary-Ingress xDS firewall auditor.
- **GA Gate G2 static analysis hardening:**
  - Cleared the remaining Bandit Medium findings in the server, compliance, DCIM and scanner files through a shared validated SSH session helper, with no suppressions added.

## 29.0.0-beta.1 (2026-12-27)

### Highlights
- **GovCon aerospace and maritime cyber auditors:**
  - Added the FAA/EASA AS9100D, RTCA DO-178C (DAL A-E), DO-326A/ED-202A and SAE AS5553 aerospace and avionics cyber assurance auditor.
  - Added the USCG MTSA (33 CFR Part 101 Subpart F and Part 105) and IMO MSC.428(98) maritime and port facility cyber-risk management auditor.
- **Server and container SBOM drift across 11 ecosystems:**
  - Extended live, keyless registry drift checks with RubyGems, NuGet, Packagist/Composer, Maven Central and Docker Hub, completing all 11 supported ecosystems.
- **GA Gate G2 static analysis hardening:**
  - Cleared the remaining Bandit Medium findings in the CertAuto and network files through a shared validated SSH channel helper, with no suppressions added.

## 28.9.0-beta.1 (2026-12-27)

### Highlights
- **GovCon GSA MAS commercial-pricing auditor and Certification Pack v34:**
  - Added the GSA MAS and GWAC Industrial Funding Fee (0.75% IFF), Price Reductions Clause (GSAR 552.238-81), Transactional Data Reporting (GSAR 552.238-80) and basis-of-award commercial-pricing auditor.
  - Added Certification Pack v34, rolling up the HIPAA/HITECH business associate agreement and PHI controls, Section 889/FASCSA prohibited-technology and SCA/Davis-Bacon/OFCCP labor-compliance auditors, with refreshed backlog, buyer and testing-matrix docs.
- **GA Gate G2 static analysis hardening:**
  - Cleared the remaining Bandit Medium findings in eight core server and platform files and ten network and firewall files, with no suppressions added.

## 28.8.0-beta.1 (2026-12-27)

### Highlights
- **GovCon HIPAA, prohibited-technology and labor-compliance auditors:**
  - Added the HIPAA Security Rule (45 CFR 164.308 to 164.316), HITECH breach notification and business associate agreement and PHI controls auditor.
  - Added the FAR 52.204-25 (Section 889), 52.204-27 (TikTok), 52.204-30 (FASCSA) and 52.204-23 (Kaspersky) prohibited-technology representation and flowdown auditor.
  - Added the Service Contract Act (FAR Subpart 22.10), Davis-Bacon (FAR Subpart 22.4, WH-347 certified payroll) and OFCCP/VEVRAA labor-compliance auditor.
- **Server SBOM drift checks for four more ecosystems:**
  - Extended the live zero-key SBOM registry drift check to the Go module proxy, crates.io, HashiCorp Checkpoint and the Kubernetes stable release feed.
- **Firewall suites FWV171A-D:**
  - Added the live zero-key RIPE Stat BGP looking glass and multi-vantage route consistency auditor, plus Apollo Router, ConnectRPC and gRPC-Web GraphQL federation gateway, StarRocks, Apache Doris and DuckDB-Flight lakehouse query engine, and Firezone, Netmaker and wg-easy WireGuard mesh controller firewall auditors.
  - Registered 1,036 modules.

## 28.7.0-beta.1 (2026-12-27)

### Highlights
- **Live Linux kernel LTS tracker and server runtime end-of-life checks:**
  - Added a live zero-key Linux kernel.org long-term support tracker to the asset lifecycle end-of-support audit, plus end-of-life lookups for 12 enterprise server runtimes, databases and middleware, including Kubernetes, Docker Engine, PostgreSQL, MySQL, MariaDB, Redis, NGINX, Apache, OpenSSL, Node.js, Python and OpenJDK.
- **Firewall suites FWV170A-D:**
  - Added the live zero-key RIPE Stat announced prefixes and BGP route-leak and hijack visibility auditor, plus FoundationDB, Garage S3 and RustFS storage quorum, Velero, Longhorn, Rook-Ceph and OpenEBS Kubernetes CSI storage and backup, and Wazuh, Falco, Tetragon and Tracee runtime eBPF and SIEM collector firewall auditors.
- **Static analysis hardening for admin and Linux compliance modules:**
  - Removed the remaining medium-severity findings in the knowledge base, tenancy, customer directory, site information and self-backup modules, and in two Linux compliance check modules, by using fixed queries, bound parameters and safe temporary paths.
  - Registered 1,032 modules.

## 28.6.0-beta.1 (2026-12-27)

### Highlights
- **GovCon sanctions and foreign-ownership screening auditor:**
  - Added the OFAC sanctions (31 CFR Part 501), FCPA anti-bribery (15 U.S.C. 78dd-1) and CFIUS/FOCI (32 CFR 117.11) screening auditor, with a live zero-key check against the US Treasury OFAC SDN list.
- **Certification Pack v33:**
  - Added rollups for the Section 508, WCAG 2.1 Level AA and VPAT 2.5 accessibility, SOX 404 IT general controls and ASC 606 revenue controls, and OFAC, FCPA and CFIUS/FOCI screening auditors, and refreshed the backlog and buyer overview documents.
- **Firewall suites FWV169A-D:**
  - Added the live zero-key Google Public DNS CAA and DANE-TLSA perimeter auditor, plus Redpanda, Apache Pulsar and BookKeeper streaming broker, LiveKit, Mediasoup and coturn WebRTC, and Pomerium, OAuth2-Proxy and Authelia identity-aware proxy firewall auditors.
- **Static analysis hardening for server, compliance and platform modules:**
  - Removed the remaining medium-severity findings in 27 server, compliance and platform tail modules by replacing dynamically built SQL with fixed queries and bound parameters.
  - Registered 1,028 modules.

## 28.5.0-beta.1 (2026-12-27)

### Highlights
- **GovCon accessibility and financial controls auditors:**
  - Added the Section 508 (FAR Subpart 39.2 / 36 CFR Part 1194), WCAG 2.1 Level AA and VPAT 2.5 accessibility conformance report auditor for ICT products.
  - Added the SOX 404 IT general controls and ASC 606 revenue recognition and contract backlog controls auditor.
- **Firewall suites FWV168A-D:**
  - Added the live zero-key ARIN RDAP ASN ownership and egress allowlist firewall auditor, plus MetalLB, Cilium Hubble and kube-vip Kubernetes speaker, Coraza, ModSecurity, open-appsec and BunkerWeb web application firewall control plane, and StrongSwan, Libreswan and Tailscale DERP IPsec firewall auditors.
- **Static analysis hardening for server, compliance and platform modules:**
  - Removed the remaining medium-severity findings in the AWS posture, certificates, status page, supply chain, trap receiver, Linux scans, forms, change control, CVE posture, Linux evidence, syslog, remediation and SNMPv3 modules by replacing dynamically built SQL with fixed queries and bound parameters.
  - Registered 1,024 modules.

## 28.4.0-beta.1 (2026-12-27)

### Highlights
- **Zero high-severity static-analysis findings across the application:**
  - Replaced the plain FTP client in the configuration export module with an explicit-TLS-only FTPS client (RFC 4217) built on the standard library socket and TLS modules, and replaced its dynamically built SQL with fixed queries.
  - Removed the remaining medium-severity findings in the path trace and topology parser modules.
- **Static analysis hardening for server, compliance, DCIM, audit and business modules:**
  - Removed the remaining medium-severity findings in the server catalog fulfillment, audit view, device compliance, CIS checks, alert deduplication, audit log, CMDB sync, DCIM, profiles, OCR, procure-to-pay and people modules by replacing dynamically built SQL with fixed queries, bound parameters and JSON list membership checks.
  - Registered 1,020 modules.

## 28.3.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v32:**
  - Added the Certification Pack v32 rollup for the capture gate and color-team reviews, bid protest, organizational conflict of interest and key personnel checks, and earned value management, with refreshed backlog, buyer and testing documentation.
- **Static analysis hardening for six core server modules:**
  - Removed the remaining medium-severity findings in the content, patching, agent telemetry, API write, monitoring and problem management modules by replacing dynamically built SQL with fixed queries and bound parameters.
- **Enterprise Firewall Suite FWV167A-FWV167D:**
  - Added the live zero-key Cloudflare DNS-over-HTTPS DNSSEC and resolver perimeter firewall checker.
  - Added the Zitadel, Ory Hydra and Casdoor OIDC firewall checker; the Dragonfly, Valkey, Garnet and KeyDB cache firewall checker; and the Arkime (8005) and Malcolm packet-capture sensor management firewall checker.
  - Registered 1,020 modules.

## 28.2.0-beta.1 (2026-12-27)

### Highlights
- **Static analysis hardening for project management, milestones, compliance workspace, opportunity radar and evidence packages:**
  - Removed the remaining medium-severity findings in the project management, milestones, compliance workspace, opportunity radar and evidence package modules by replacing dynamically built SQL with fixed queries and bound parameters, and by using verified HTTPS connections for outbound opportunity radar lookups.
- **Static analysis hardening for the main application and secondary application routes:**
  - Removed the remaining medium-severity findings in the main application and secondary application route modules by replacing dynamically built SQL with fixed queries and bound parameters, using a fixed address for the default sort key, and sending vendor webhooks only over HTTP or HTTPS.
- **Enterprise Firewall Suite FWV166A-FWV166D:**
  - Added the live zero-key PeeringDB eBGP maximum-prefix, IRR and IXP perimeter firewall auditor.
  - Added the Camunda Zeebe (26500), Windmill and Kestra workflow-orchestration firewall auditor; the EMQX (1883-8883), HiveMQ, VerneMQ and Mosquitto industrial MQTT firewall auditor; and the Meilisearch (7700), Typesense (8108) and Vespa search-engine firewall auditor.
  - Registered 1,016 modules.

## 28.1.0-beta.1 (2026-12-27)

### Highlights
- **Static analysis hardening for the API query and API read modules:**
  - Removed the remaining medium-severity findings in the API query and API read modules by replacing dynamically built SQL with fixed queries, static schema statements and bound parameters, keeping existing behavior and access controls unchanged.
- **Static analysis hardening for Meraki, certificate monitoring, Juniper Mist, network configuration and certificate file staging:**
  - Removed the remaining medium-severity findings in the Meraki, certificate monitoring, Juniper Mist and network configuration modules by replacing dynamically built SQL with fixed queries and bound parameters.
  - Certificate automation now stages remote files in a uniquely named temporary directory created on the target host, and removes that directory when staging finishes.
- **Module count:** 1,012 modules.

## 28.0.0-beta.1 (2026-12-27)

### Highlights
- **Static analysis hardening for scan, findings and ticket workflows:**
  - Removed the remaining medium-severity findings in the scan, findings, ticket and change-item workflows by replacing dynamically built SQL with fixed queries and bound parameters, keeping existing behavior unchanged.
- **Static analysis hardening for core network and firewall modules:**
  - Removed the remaining medium-severity findings in the network intelligence, NetBox, network patching, network catalog, Cisco DNA Center, PAN-OS upgrade and FortiGate upgrade modules by replacing dynamically built SQL with fixed queries, allowlists and bound parameters, and by using verified HTTPS connections for outbound network intelligence lookups.
  - Fixed a December-to-January year-boundary case in the Cisco DNA Center and SD-WAN tests.
- **Module count:** 1,012 modules.

## 27.9.0-beta.1 (2026-12-27)

### Highlights
- **Static analysis hardening for compliance, onboarding, HR, ITSM and knowledge base:**
  - Removed the remaining medium-severity findings in the compliance pack, customer onboarding and HR modules, and in the ITSM and knowledge base modules, by replacing dynamically built SQL with fixed queries, table allowlists and bound parameters, keeping existing behavior and tenant isolation unchanged.
- **Enterprise Firewall Suite FWV165A-FWV165D (Milestone 165):**
  - Added the live zero-key RIPE Stat RPKI ROA BGP origin-validation perimeter firewall auditor.
  - Added the CockroachDB (26257), YugabyteDB (5433) and TiDB distributed-SQL FW auditor; the Pritunl, OpenVPN Access Server (943) and SoftEther VPN admin FW auditor; and the QuestDB (8812), Apache Pinot and Apache Druid (8888) real-time OLAP FW auditor.
  - Registered 1,012 modules.

## 27.8.0-beta.1 (2026-12-27)

### Highlights
- **GovCon earned value management auditor:**
  - Added the EIA-748 / DFARS 252.234-7002 / FAR 52.234-4 earned value management auditor (GET /api/v1/contracts/govcon-eia748-evm-audit): CPI / SPI below threshold, EAC overrun against BAC, missing DCMA EVMS verification on programs at or above 100M USD, incomplete integrated baseline review, missed monthly IPMDAR submission, management reserve below 5 percent, and over-target baselines without written Contracting Officer approval.
- **Static analysis hardening for software licensing and on-call:**
  - Removed the remaining medium-severity findings in the software licensing and on-call modules by replacing dynamically built SQL with fixed queries and bound parameters, keeping tenant isolation unchanged.
- **Module count:** 1,008 modules.

## 27.7.0-beta.1 (2026-12-27)

### Highlights
- **GovCon bid protest, debriefing, OCI and Key Personnel governance auditor:**
  - Added the GAO / Court of Federal Claims bid protest (FAR Subpart 33.1), FAR 15.506 post-award debriefing and 31 U.S.C. 3553 CICA stay, FAR Subpart 9.5 organizational conflict of interest mitigation, and H-Clause Key Personnel substitution auditor (GET /api/v1/contracts/govcon-protest-oci-key-personnel-audit), and wired its table into the 1,700-server / 1,800-combined posture landmark rollup.
  - Replaced the remaining inline URL-opening suppressions in the contracts module with an https-only opener check.
- **Static analysis hardening for server core and certificate adapters:**
  - Removed three high-severity findings: the SSH CLI adapter now checks the pinned host key during the handshake before authentication, the F5 adapter standalone fallback verifies against system known hosts and rejects unknown keys, and PAN-OS key generation accepts a TLS verification setting.
  - Replaced dynamically built SQL in the ServiceNow integration and scanner with fixed queries and bound parameters.
- **Enterprise Firewall Suite FWV164A-FWV164D (Milestone 164):**
  - Added the live zero-key FIRST EPSS v1 perimeter firewall CVE prioritization and virtual-patch auditor.
  - Added the FreeIPA, Samba AD DC, MIT Kerberos KDC and OpenLDAP directory FW auditor; the Traefik (8080), Caddy Admin (2019) and Kong Admin (8001) API-gateway control-plane FW auditor; and the Nebula (4242), Headscale, NetBird and OpenZiti zero-trust overlay FW auditor.
  - Registered 1,008 modules.

## 27.6.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v31 and GovCon capture readiness auditor:**
  - Added Certification Pack v31, rolling up the SAM.gov UEI and subcontractor exclusion screening, EO 14028 SBOM / SSDF, SCA / DBA wage determination and ITAR / EAR export control auditors, and refreshed the backlog, buyer overview and testing matrix docs.
  - Added the Shipley capture gate review (Gate 0 - Gate 4), Black-Hat / Price-to-Win, teaming agreement and mutual NDA, and Pink / Red / Gold color-team proposal readiness auditor (GET /api/v1/contracts/govcon-capture-gate-color-team-audit), and wired its table into the 1,700-server / 1,800-combined posture landmark rollup.
- **SBOM static analysis hardening and OSV.dev ecosystems:**
  - Removed the remaining medium-severity static analysis findings in the SBOM module by replacing dynamically built SQL fragments with fixed queries and bound parameters.
  - Expanded OSV.dev ecosystem mapping for Ubuntu 26.04 LTS, Debian 11 and 12, Maven, NuGet, RubyGems and Packagist.
- **Enterprise Firewall Suite FWV163A-FWV163D (Milestone 163):**
  - Added the live zero-key endoflife.date firewall OS firmware end-of-life and exposure auditor for PAN-OS, FortiOS, Cisco IOS-XE and OPNsense.
  - Added the Nutanix Prism (9440), XCP-ng and OpenStack HCI FW auditor; the PingFederate (9031), ForgeRock and Authentik enterprise IAM FW auditor; and the Rancher (8443), Portainer and KubeSphere multi-cluster Kubernetes management FW auditor.
  - Registered 1,004 modules.

## 27.5.0-beta.1 (2026-12-27)

### Highlights
- **1,000-module landmark:**
  - Reached 1,000 registered modules with the Enterprise Firewall Suite FWV162A-FWV162F: GlusterFS (24007), Lustre (988) and GPFS (1191) parallel-filesystem FW; Apache Airflow (8793), Dagster and Prefect data-orchestration FW; Pyroscope (4040), Sentry and Datadog (8126) APM FW; SonarQube (9000), Checkmarx, Snyk and Dependency-Track AppSec FW; Zabbix (10050), NRPE (5666), Icinga (5665) and Checkmk (6556) monitoring-agent FW; and the milestone 1,000th module zero-trust and federal perimeter master rollup.
- **GovCon software supply chain, wage determination and export control auditors:**
  - Added the EO 14028 Section 4 / OMB M-22-18 and M-23-16 / NIST SP 800-218 SSDF secure software attestation, SBOM minimum elements and NVD 2.0 software supply-chain auditor (GET /api/v1/contracts/govcon-eo14028-sbom-ssdf-audit).
  - Added the Service Contract Act (FAR 52.222-41) and Davis-Bacon Act (FAR 52.222-6) wage determination, health and welfare fringe, SF 1444 conformance, WH-347 certified payroll and FAR 52.222-43 price-adjustment auditor (GET /api/v1/contracts/govcon-sca-dba-wage-determination-audit).
  - Added the ITAR (22 CFR Parts 120-130) and EAR (15 CFR Parts 730-774) DDTC registration, technology control plan, deemed export, TAA/MLA and BIS license, Part 130 disclosure and voluntary self-disclosure auditor (GET /api/v1/contracts/govcon-itar-ear-export-control-audit).
  - Wired all three new GovCon tables into the 1,700-server / 1,800-combined posture landmark rollup.
- **Server and hypervisor OS lifecycle:**
  - Added endoflife.date lifecycle mapping for Rocky Linux, AlmaLinux, RHEL, Ubuntu, Debian, Fedora, Oracle Linux, SLES, Windows Server, VMware ESXi and Proxmox VE, with release-cycle parsing for major-only Linux and Proxmox cycles and Windows Server release years.

## 27.4.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v30 and GovCon SAM.gov screening auditor:**
  - Added Certification Pack v30, rolling up the live zero-key federal data feed sync, DFARS 252.242-7004 MMAS, CMMC 2.0 SPRS/POA&M and FedRAMP 20x auditors, and refreshed the backlog, buyer overview and testing matrix docs.
  - Added the SAM.gov UEI registration currency (FAR 52.204-7 / 52.204-13) and subcontractor exclusion and debarment screening auditor (FAR 9.405 / FAR 52.209-6 / 2 CFR Part 180) (GET /api/v1/contracts/govcon-samgov-exclusion-screening-audit), and wired its table into the 1,700-server / 1,800-combined landmark rollup so every operational table stays covered.
- **Static analysis hardening:**
  - Removed the remaining medium-severity static analysis findings in the GRC module by replacing dynamically built SQL fragments with fixed queries and bound parameters.
- **Enterprise Firewall Suite FWV161A-FWV161D (Milestone 161):**
  - Added Cloudflared (7844), ZeroTier (9993) and Ngrok shadow-tunnel egress FW; MinIO (9000-9001), Ceph RGW (7480) and SeaweedFS (8333) on-premises S3 FW; Hazelcast (5701), Apache Ignite (10800) and Oracle Coherence (7574) data-grid FW; and Quay, OCI Registry v2 (5000), Cosign and Sigstore Rekor supply-chain FW. Enterprise modules: 994.

## 27.3.0-beta.1 (2026-12-27)

### Highlights
- **GovCon DFARS business systems, CMMC 2.0 and FedRAMP 20x auditors:**
  - Added the DFARS 252.242-7004 / 252.242-7005 Material Management and Accounting System (MMAS) 10-standards auditor (GET /api/v1/contracts/govcon-dfars242-mmas-material-audit), completing coverage of all six DoD DFARS business systems.
  - Added the CMMC 2.0 (32 CFR Part 170) SPRS score, 180-day POA&M closeout eligibility, annual affirmation and NIST SP 800-171 Rev 3 organization-defined parameter auditor (GET /api/v1/contracts/govcon-cmmc2-sprs-poam-audit).
  - Added the FedRAMP 20x key security indicators, monthly continuous monitoring, vulnerability remediation SLAs, significant change requests, annual assessment and machine-readable OSCAL readiness auditor (GET /api/v1/contracts/govcon-fedramp20x-conmon-audit).
  - Wired the three new GovCon tables into the 1,700-server / 1,800-combined landmark rollup so every operational table stays covered.
- **Enterprise scale and backup/restore gate:**
  - Added a regression gate that seeds 1,000 assets and 10,000 findings in SQLite WAL mode, runs the full 1,700-pillar enterprise server posture audit within its time budget, and verifies an online backup, simulated database loss and restore with full row recovery and integrity checks.
- **Enterprise Firewall Suite FWV160A-FWV160D (Milestone 160):**
  - Added live zero-key External Dynamic List sync and blocklist hygiene FW (Spamhaus DROP, Feodo Tracker and CISA KEV feeds); Panorama (3978), FortiManager (541), Cisco FMC (8305) and SmartCenter firewall-management plane FW; Grafana Loki (3100), Tempo (3200), Mimir (9009) and Jaeger tracing FW; and Ollama (11434), vLLM (8000) and LiteLLM (4000) enterprise LLM-inference FW. Enterprise modules: 990.

## 27.2.0-beta.1 (2026-12-27)

### Highlights
- **Certification Pack v29 and buyer docs:**
  - Added Certification Pack v29 for the 27.5.0-beta.1 milestone, rolling up limitations on subcontracting, purchasing-system review, cost estimating, GSA MAS price reduction and industrial funding fee, and Section 889 / FASCSA supply-chain records. Refreshed the buyer overview, battlecard, GovCon capture-to-delivery guide and testing matrix, and added docs/BACKLOG.md with the v1.0 GA exit checklist.
- **Live zero-key federal data feed sync:**
  - Added the GovCon live zero-key federal data feed sync and currency auditor for eCFR Title 48 and Title 32, Federal Register CMMC rulemaking, USAspending award intel, the CISA KEV catalog and FIRST EPSS scores, with GET /api/v1/contracts/govcon-federal-feed-sync-audit.
- **Upgrade and schema migration safety gate:**
  - Added a regression gate that upgrades a legacy 1.6.0-beta.1 database to the current schema and checks table, column and index parity, integrity, idempotent re-boot and zero data loss.
- **Enterprise Firewall Suite FWV159A-FWV159D:**
  - Added Logstash (5044), Fluentd (24224) and Cribl Stream log-pipeline FW; Terraform Enterprise (8800), Ansible AWX (8043) and SaltStack (4505) configuration-management FW; Siemens S7comm (102), Profinet, EtherNet/IP CIP (44818) and CoAP PLC/OT FW; and NetApp ONTAP (11104), FlashArray, PowerScale OneFS (8080) and Ceph storage-management FW. Enterprise modules: 986.

## 27.1.0-beta.1 (2026-12-27)

### Highlights
- **1,700 Server / 1,800 Combined Posture Landmark:**
  - Added Server posture pillars `1676`-`1700`, including GovCon ethics and PIA, CTIP, WAWF prompt-pay, bid protest, limitation-of-funds, ISO 27001/SOC 2 surveillance, FedRAMP ConMon, privacy, CJIS/IRS 1075/StateRAMP, CISA ZTMM, ESG, SAM, ITSM connector, evidence sign-off, config export, policy diff, agent script, risk waiver, container workload and external perimeter checks, plus the `server_ops_1700p_1800_combined_landmark_rollup` meta-audit. All 738 non-FTS5 operational tables are now covered.
- **GovCon Section 889 and FASCSA Supply-Chain Auditor:**
  - Added the Section 889 (FAR 52.204-24 / 52.204-25 / 52.204-26) and FASCSA (FAR 52.204-30) prohibited telecom and supply-chain exclusion order auditor, with seeded demo records `S89-01`..`S89-06` and `GET /api/v1/contracts/govcon-sec889-fascsa-supply-chain-audit`.
- **Enterprise Firewall Suite `FWV158A`-`FWV158D`:**
  - Added SAP HANA (`30015`/`30013`), IBM Db2 (`50000`) and Teradata (`1025`) RDBMS FW; Ivanti, GlobalProtect and edge-VPN management FW; Amazon Redshift (`5439`), Snowflake, BigQuery and Databricks data-warehouse egress FW; and BIND 9 RNDC (`953`), PowerDNS (`8081`) and Unbound control (`8953`) DNS control-plane FW. Enterprise modules: `982`.

## 27.0.0-beta.1 (2026-12-27)

### Highlights
- **Ed25519-Signed Landmark Release:**
  - Release archives are signed with Ed25519 (`SHA256SUMS.sig` and SBOM `.cdx.json.sig`), and the in-app update check verifies the signature and hashes before install.
- **Enterprise Firewall Suite `FWV157A`-`FWV157D` (`v2670-fw-apicontract-fix-spamhaus-fluxcd-activemq61616-weblogic7001`):**
  - Added Spamhaus DROP/EDROP, Feodo Tracker and CISA KEV external dynamic list blocklist sync FW; FluxCD, GitHub Actions OIDC and GitOps egress FW; Apache ActiveMQ OpenWire (`61616`) and IBM MQ (`1414`) FW; and Oracle WebLogic T3 (`7001`), WildFly (`9990`) and Tomcat Manager application-server FW. Enterprise modules: `978`.
- **API Contract Fix:**
  - Documented the required `Idempotency-Key` header and `422` response on non-token `POST` routes, corrected the `/api/v1/sbom/registry-drift` response schema to `packages`, and disambiguated a duplicate `operationId`, so the locked API v1 contract test passes across all routes.
- **GovCon Cost Estimating System Auditor (`v2540-govcon-dfars215-estimating-system-audit`):**
  - Added the DFARS 252.215-7002 / FAR 15.407-5 / DFARS 252.242-7005 cost estimating system and proposal basis-of-estimate readiness auditor, with seeded demo records `EST-01`..`EST-06` and `GET /api/v1/contracts/govcon-dfars215-estimating-system-audit`.
- **GovCon GSA MAS Price Reductions Clause Auditor (`v2550-govcon-gsa-mas-prc-iff-audit`):**
  - Added the GSA MAS Price Reductions Clause (GSAR 552.238-81), Industrial Funding Fee and Transactional Data Reporting (GSAR 552.238-80) auditor, with seeded demo records `GSA-01`..`GSA-06` and `GET /api/v1/contracts/govcon-gsa-mas-prc-iff-audit`.

## 26.9.0-beta.1 (2026-12-27)

### Highlights
- **Enterprise Firewall Suite `FWV156A`-`FWV156D` (`v2660-fw-solr8983-influx8086-guac4822-cyberark1858-suite`):**
  - Added Apache Solr (`8983`), Qdrant (`6333`/`6334`), Milvus (`19530`) and Meilisearch (`7700`) vector and search-engine FW; InfluxDB (`8086`), VictoriaMetrics (`8428`) and Graphite (`2003`) time-series telemetry FW; Apache Guacamole (`4822`/`8080`) and VMware Horizon Unified Access Gateway (`8443`) jump-gateway FW; and CyberArk Digital Vault (`1858`), Delinea and Vaultwarden Tier-0 PAM vault FW. Enterprise modules: `974`.
- **GovCon Contractor Purchasing System Review Auditor (`v2530-govcon-dfars244-cpsr-purchasing-audit`):**
  - Added the DFARS 252.244-7001 / FAR Subpart 44.3 / FAR 52.244-2 contractor purchasing system review subcontract file and consent-to-subcontract auditor, with seeded demo records `CPR-01`..`CPR-06` and `GET /api/v1/contracts/govcon-dfars244-cpsr-purchasing-audit`.

## 26.8.0-beta.1 (2026-12-27)

### Highlights
- **1,675 Server / 1,775 Combined Posture (`v2580-server-posture-1675p-deep-cloud-infra-secops-govcon`):**
  - Added `+25` live operational Server Posture pillars (`1651`-`1675`) covering IPsec VPN IKE, PFS and DPD health, BD capture pipeline and federal award intelligence, privacy impact assessment authority and disposal, connector health for Meraki, ChatOps, Jira, PagerDuty and NetBox, procurement export control and networked supply-chain origin, interface error and utilization saturation, OSCAL assessment-result regressions, FortiGate patch TLS, external domain DNSSEC, DMARC, SPF and MTA-STS, config backup integrity, SIEM log rules, evidence OCR and PII leakage, security training, crosswalk attestation digests, crypto key rotation and DFARS 252.204-7012 CUI handling, plus a Pillar `1675` meta-rollup.
- **Milestone 155th Enterprise Firewall Suite `FWV155A`-`FWV155D` (`v2650-fw-m155-trino8443-nomad4646-harbor-zk2181-suite`):**
  - Added Trino / Presto (`8443`), Hive Metastore (`9083`) and Thrift (`10000`) lakehouse FW; HashiCorp Nomad (`4646`/`4647`), Boundary (`9200`/`9202`) and Teleport (`3025`) PAM and orchestrator FW; Harbor, JFrog Artifactory (`8081`/`8082`) and Sonatype Nexus artifact-registry FW; and Apache ZooKeeper (`2181`/`2888`/`3888`) and Nacos (`8848`/`9848`) service-coordination FW. Enterprise modules: `970`.
- **GovCon Limitations on Subcontracting Auditor (`v2520-govcon-far1914-subcontract-limits-audit`):**
  - Added the FAR 52.219-14 / 13 CFR 125.6 limitations on subcontracting and 13 CFR 121.103(h) ostensible subcontractor affiliation auditor, with seeded demo records `LOS-01`..`LOS-06` and `GET /api/v1/contracts/govcon-far1914-subcontract-limits-audit`.

## 26.7.0-beta.1 (2026-12-26)

### Highlights
- **1,650 Server / 1,750 Combined Posture (`v2570-server-posture-1650p-deep-govcon-ethics-ctip-secops`):**
  - Added `+25` live operational Server Posture pillars (`1626`-`1650`) covering HIPAA ePHI safeguards, AI governance and OMB AI use, FinOps cloud budgets and FOCUS chargeback, GovCon past performance and CPARS, contract modification integrity, FAR/DFARS flowdowns, eCFR and Federal Register currency, DCAA rate variance, CISA KEV ransomware actions, SCA/DBA wage determinations, subcontracting reports, TINA, full CAS coverage, quick closeout, M&A escrow risk, SSDF/SLSA artifacts and high-value GFP inventory, plus a Pillar `1650` meta-rollup.
- **GovCon Auditor Bundle (`v2510-govcon-bundle-v2460-to-v2500-cert-pack-v28`):**
  - Added FAR Subpart 9.4 suspension, debarment and SAM.gov exclusions (`v2460`), FAR Part 31 cost allowability and DCAA penalty exposure (`v2470`), FAR 32.905 Prompt Payment Act and WAWF / iRAPT invoicing (`v2480`), FAR Subpart 33.1 bid protests, debriefings and CICA stays (`v2490`), and FAR 52.232-20 / 52.232-22 limitation of cost and funds burn-rate (`v2500`) auditors.
- **Enterprise Certification Pack v28 (`v2510`):**
  - Added `v28_milestone` and live `v28_sam_far31_wawf_protest_lof_rollups` to the certification pack, keeping every earlier milestone key, and refreshed the buyer overview, battlecard, GovCon capture and testing matrix docs.

## 26.6.0-beta.1 (2026-12-26)

### Highlights
- **1,625 Server / 1,725 Combined Posture (`v2560-server-posture-1625p-deep-govcon-privacy-cloud-secops`):**
  - Added `+25` live operational Server Posture pillars (`1601`-`1625`) covering NISPOM/DCSA facility clearance, FAR 9.5 OCI mitigation, BAA/TAA/Berry domestic sourcing, NIST CSF 2.0 maturity, CPARS, SCA/DBA prevailing wage, FinOps FOCUS v1.1, GFP, EVMS, PQC and CISA KEV checks.
- **Enterprise Firewall Suite `FWV153A`-`FWV153D` (`v2630-fw-adws9389-temporal7233-splunk8089-keycloak-suite`):**
  - Added AD Tier-0 DC (ADWS `9389`, GC `3268`/`3269`, DFSR `5722`) FW; Temporal (`7233`), Celery Flower (`5555`) & Apache NiFi (`8080`/`8443`) Workflow FW; Splunk (`8089`/`9997`), OpenSearch (`9200`/`9600`) & Graylog (`9000`) SIEM-Ingest FW; and Keycloak, ADFS WAP & Dex (`5556`/`5557`) IdP Admin-Console FW.
- **Enterprise Firewall Suite `FWV154A`-`FWV154D` (`v2640-fw-kube6443-veeam9392-sap3200-flink6123-suite`):**
  - Added Kubernetes API (`6443`), Webhook (`9443`) & Tiller (`44134`) FW; Veeam (`9392`-`9419`), Rubrik & Commvault Immutable Backup-Vault FW; SAP NetWeaver (`3200`), RFC (`3300`) & SAProuter (`3299`) ERP-Core FW; and Apache Flink (`6123`/`8081`), Debezium (`8083`) & Schema Registry Stream-Processing FW - reaching **966 Enterprise Modules**.
- **Enterprise Certification Pack v27 (`v2450-cert-pack-v27-landmark-265-gtm-refresh`):**
  - Rolled DFARS Part 227 IP data rights, FAR 52.203 ethics / Procurement Integrity, and FAR 52.222-50 CTIP into the certification pack (`v27_milestone = "26.5.0-beta.1"`), and refreshed the buyer overview, battlecard, GovCon capture and testing matrix docs.

## 26.5.0-beta.1 (2026-12-25)

### Highlights (Ed25519-Signed Landmark Release)
- **HISTORIC 1,600 Server + 100 Network = 1,700 Combined Posture Landmark (`v2550-server-posture-1600p-1700-combined-landmark`):**
  - Added `+25` live operational Server Posture pillars (`1576`–`1600`), crossing the historic **1,600 Server / 1,700 Combined Posture** milestone.
- **Enterprise Firewall Suite `FWV152A`–`FWV152D` (`v2620-fw-cassandra9042-cicd-aiml8265-hypervisor902-suite`):**
  - Added Apache Cassandra (`9042`/`7000`) & ClickHouse (`8123`/`9000`) Analytics FW; CI/CD Runner Egress, Jenkins (`8080`/`50000`) & ArgoCD FW; AI/ML Ray (`8265` ShadowRay), Jupyter (`8888`), Spark (`7077`) & MLflow (`5000`) Pipeline FW; and vCenter (`443`/`5480`), ESXi (`902`/`22`) & Proxmox (`8006`) Hypervisor Management FW — reaching **958 Enterprise Modules**.

## 26.4.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise GovCon Combating Trafficking in Persons (`FAR 52.222-50` / `52.222-56`) Auditor (`v2440-govcon-far52222-ctip-audit`):**
  - Added CTIP Compliance Plan, Annual Certification, and subcontractor flow-down audit coverage (`k_govcon_ctip_compliance_plans`).
- **Enterprise Firewall Suite `FWV151A`–`FWV151D` (`v2610-fw-kafka9092-prom9090-pg5432-vault8200-suite`):**
  - Added Apache Kafka (`9092`/`9093`), RabbitMQ (`5672`/`15672`) & NATS (`4222`) Message-Broker FW; Prometheus (`9090`), Grafana (`3000`) & OTLP (`4317`/`4318`) Observability FW; PostgreSQL (`5432`) & MySQL (`3306`) RDBMS TLS FW; and HashiCorp Vault (`8200`/`8201`) & Consul (`8500`/`8300`) Secrets-Plane FW guards.

## 26.3.0-beta.1 (2026-12-25)

### Highlights
- **1,575 Server + 100 Network = 1,675 Combined Posture (`v2540-server-posture-1575p-deep-secops-cloud-infra-govcon-ops`):**
  - Added `+25` live operational Server Posture pillars (`1551`–`1575`) covering deep SecOps, cloud, infrastructure, and GovCon operations.
- **HISTORIC Milestone 150th Firewall Suite `FWV150A`–`FWV150D` (`v2600-fw-m150-redis6379-docker2375-rfc9207-webhookhmac-suite`):**
  - Added Redis (`6379`) / MongoDB (`27017`) / Elasticsearch (`9200`) NoSQL FW, Docker (`2375`) / Kubelet (`10250`–`10255`) / etcd (`2379`–`2380`) Container-Runtime FW, OAuth 2.0 `RFC 9207` `iss` Mix-Up & OIDC `state`/`nonce` Gateway, and Webhook HMAC-SHA256 Constant-Time Signature & `<=300s` Replay-Window Gateway — reaching **950 Enterprise Modules**.

## 26.2.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise GovCon FAR 52.203 Ethics, Mandatory Disclosure & Procurement Integrity Act Auditor (`v2430-govcon-far52203-ethics-pia-audit`):**
  - Added FAR 52.203-13 Mandatory Disclosure, Ethics Program, Anti-Kickback, and Procurement Integrity Act (PIA) compliance audit coverage.
- **Enterprise Firewall Suite `FWV149A`–`FWV149D` (`v2590-fw-tns1521-multirange-cookie384-errleak209-suite`):**
  - Added Oracle TNS (`TCP 1521`) Listener Poisoning & MS-SQL Browser (`UDP 1434`) DB-Perimeter FW, HTTP Overlapping Multi-Range DoS (`CVE-2011-3192`) WAF, Cookie Prefix (`__Host-`/`__Secure-`) & Session-Fixation (`CWE-384`) WAF, and Server-Banner & Stack-Trace Error-Leak (`CWE-209`) WAF guards.

## 26.1.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Firewall Suite `FWV148A`–`FWV148D` (`v2580-fw-memcache11211-sriperm-coopcoep-clearsitedata-suite`):**
  - Added Memcached (`UDP/TCP 11211`, 51,000x Amp) & CLDAP (`UDP 389`) FW, SRI SHA-384 & Permissions-Policy Browser WAF, COOP/COEP/Origin-Agent-Cluster XS-Leaks Isolation WAF, and Referrer-Policy / URL-Token Leak & Clear-Site-Data Logout-Wipe WAF guards.

## 26.0.0-beta.1 (2026-12-25)

### Highlights (Ed25519-Signed Landmark Release)
- **1,550 Server + 100 Network = 1,650 Combined Posture (`v2530-server-posture-1550p-deep-compliance-cloud-govcon-ops`):**
  - Added `+25` live operational Server Posture pillars (`1526`–`1550`) covering deep compliance, cloud, and GovCon operations (building on the **HISTORIC 1,500 Server / 1,600 Combined Posture Landmark** in `25.7.0-beta.1`).
- **Enterprise GovCon DFARS Part 227 IP & Technical Data Rights Auditor (`v2420-govcon-dfars227-ip-data-rights-audit`):**
  - Added DFARS 252.227-7013 / 7014 / 7017 assertions, legend markings, background IP disclosures, and data-rights audit coverage.
- **Enterprise Firewall Suite `FWV147A`–`FWV147D` (`v2570-fw-slp427-ssiesi97-upload434-csptrusted-suite`):**
  - Added Legacy SLP (`UDP/TCP 427`, `CVE-2023-29552` 2200x Amp) & RIPv1 (`UDP 520`) FW, SSI/ESI Template (`CWE-97`) WAF, Polyglot Magic-Byte & Double-Extension Upload (`CWE-434`) WAF, and Strict Nonce `strict-dynamic` CSP & Trusted-Types DOM-XSS WAF guards.

## 25.9.0-beta.1 (2026-12-25)

### Highlights
- **1,525 Server + 100 Network = 1,625 Combined Posture (`v2520-server-posture-1525p-deep-govcon-privacy-soc-infra-ops`):**
  - Added `+25` live operational Server Posture pillars (`1501`–`1525`) covering deep GovCon, privacy, SOC, and infrastructure operations.
- **Enterprise Certification Pack v26 & Buyer GTM Refresh (`v2410-cert-pack-v26-landmark-255-gtm-refresh`):**
  - Added `v26_milestone` (`25.5.0-beta.1`) and OCI/CAS/TINA/Closeout rollups to `GET /api/v1/exec/enterprise-certification-pack` and refreshed all 4 Buyer GTM & Testing Matrix docs.
- **Enterprise Firewall Suite `FWV146A`–`FWV146D` (`v2560-fw-daytime13-verbtamper650-csv1236-redos1333-suite`):**
  - Added Legacy Daytime (`13`) / Time (`37`) / Sysstat (`11`) / Netstat (`15`) FW, HTTP Verb Tampering (`CWE-650`) & Method-Override WAF, CSV Formula Injection (`CWE-1236`) & DDE Export WAF, and ReDoS (`CWE-1333`) & JSON/XML Nesting-Depth DoS WAF guards.

## 25.8.0-beta.1 (2026-12-25)

### Highlights
- **Milestone 145th Enterprise Firewall Suite `FWV145A`–`FWV145D` (`v2550-fw-pop3telnet-race362-xssi829-decomp409-suite`):**
  - Added Cleartext POP3 (`TCP 110`) / IMAP (`143`) / Telnet (`23`, `RFC 8314`) FW, HTTP Race/TOCTOU (`CWE-362`) & HTTP/2 Single-Packet Attack WAF, XSSI & JSONP Callback (`CWE-829`) WAF, and GZIP/Brotli/Zstd Decompression Bomb (`CWE-409`) WAF guards.

## 25.7.0-beta.1 (2026-12-25)

### Highlights
- **HISTORIC 1,500 Server + 100 Network = 1,600 Combined Posture Landmark (`v2510-server-posture-1500p-1600-combined-landmark`):**
  - Reached **1,500 Server Posture pillars** and **1,600 Combined Enterprise Posture pillars** (`1476`–`1500`) capped by the 1,500P/1,600C Landmark Meta-Audit.
- **Enterprise GovCon Contract Closeout Auditor (`FAR 4.804`, `v2400-govcon-far4804-contract-closeout-audit`):**
  - Added GovCon contract closeout tracking, final indirect rate settlements, release of claims, DD 1594/1597, and unliquidated obligation audit coverage.
- **Enterprise Firewall Suite `FWV144A`–`FWV144D` (`v2540-fw-uucp540-ldapi90-xpath643-unkeyedcache-suite`):**
  - Added Legacy UUCP (`TCP 540`) / NNTP (`119`) / IRC (`6660–6669`) C2 Egress FW, LDAP Injection (`CWE-90`) WAF, XPath Injection (`CWE-643`) WAF, and Unkeyed-Header Web Cache Poisoning WAF guards.

## 25.6.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise GovCon TINA (`FAR 15.403-4` / `FAR 52.215-10` / `52.215-12`) Defective-Pricing Auditor (`v2390-govcon-tina-far15-defective-pricing-audit`):**
  - Added `k_govcon_tina_pricing_submissions` and `GET /api/v1/contracts/govcon-tina-far15-pricing-audit` auditing Certified Cost & Pricing Data, sweep-to-handshake timelines, and defective-pricing risk.
- **Enterprise Firewall Suite `FWV143A`–`FWV143D` (`v2530-fw-gopher70-csrf352-ssrf918-hpp235-suite`):**
  - Added Legacy Gopher (`TCP 70`) / WHOIS (`TCP 43`) / Dict (`TCP 2628`) SSRF-Pivot Egress FW, CSRF (`CWE-352`) Origin & Token WAF, SSRF / Cloud IMDS (`CWE-918`) WAF, and HTTP Parameter Pollution (`HPP` `CWE-235`) WAF guards.

## 25.5.0-beta.1 (2026-12-25)

### Highlights (Ed25519-Signed Landmark Release)
- **1,475 Server + 100 Network = 1,575 Combined Posture (`v2500-server-posture-1475p-deep-govcon-legal-hr-cyber-ops`):**
  - Added `+25` live operational Server Posture pillars (`1451`–`1475`) covering deep GovCon, legal, HR, and cyber operations.
- **Enterprise GovCon CAS (`FAR Part 30` / `48 CFR 9903`) DS-1 Disclosure & Cost-Impact Auditor (`v2380-govcon-cas-far30-ds1-cost-impact-audit`):**
  - Added `k_govcon_cas_disclosure_units` and `GET /api/v1/contracts/govcon-cas-far30-ds1-audit` auditing DS-1 Disclosure Statements, 60-day GDM practice changes, CAS 401/402/403/418 consistency, and DCAA cost-impact compliance.
- **Enterprise Firewall Suite `FWV142A`–`FWV142D` (`v2520-fw-afp548-sqli89-xss79-lfirfi98-suite`):**
  - Added Legacy AFP (`TCP 548`) / NetBIOS (`137–139`) / WINS (`42`) Lateral-Movement FW, SQL Injection (`CWE-89`) Union/Blind WAF, XSS (`CWE-79`) Reflected/Stored/DOM WAF, and LFI/RFI (`CWE-98`) & PHP Stream-Wrapper WAF guards.

## 25.4.0-beta.1 (2026-12-25)

### Highlights
- **1,450 Server + 100 Network = 1,550 Combined Posture (`v2490-server-posture-1450p-deep-govcon-finops-esg-insider-ops`):**
  - Added `+25` live operational Server Posture pillars (`1426`–`1450`) covering deep GovCon, FinOps, ESG, and insider-threat operations.
- **Enterprise GovCon OCI (`FAR Subpart 9.5`) Firewall Mitigation Auditor (`v2370-govcon-oci-far95-firewall-mitigation-audit`):**
  - Added `k_govcon_oci_mitigation_plans` and `GET /api/v1/contracts/govcon-oci-far95-mitigation-audit` auditing CO disclosures, firewall enclaves, NDA attestations, and recusal compliance.
- **Enterprise Firewall Suite `FWV141A`–`FWV141D` (`v2510-fw-finger79-deserial502-cmdi78-massassign915-suite`):**
  - Added Legacy Finger (`TCP 79`) / Ident (`TCP 113`) Recon FW, Insecure Deserialization (`CWE-502`) WAF, OS Command Injection (`CWE-78`) Shell WAF, and API Mass Assignment (`CWE-915`) & BOPLA API WAF guards.

## 25.3.0-beta.1 (2026-12-25)

### Highlights
- **1,425 Server + 100 Network = 1,525 Combined Posture (`v2480-server-posture-1425p-deep-compliance-govcon-privacy-ops`):**
  - Added `+25` live operational Server Posture pillars (`1401`–`1425`) covering deep compliance, GovCon, and privacy operations.
- **Enterprise Certification Pack v25 & Buyer GTM Refresh (`v2360-cert-pack-v25-landmark-245-gtm-refresh`):**
  - Added `v25_milestone` and `v25_export_wage_gfp_sourcing_rollups` to `GET /api/v1/exec/enterprise-certification-pack` and refreshed `GOVCON-CAPTURE-TO-DELIVERY.md`, `EXECUTIVE-OVERVIEW.md`, `COMPETITIVE-BATTLECARD.md`, and `TESTING-MATRIX.md`.
- **Milestone 140th Enterprise Firewall Suite `FWV140A`–`FWV140D` (`v2500-fw-xdmcp177-ippcups631-proto1321-pathtrav22-suite`):**
  - Added Unencrypted XDMCP (`UDP 177`) / X11 (`TCP 6000–6063`) / VNC (`5900`) FW, IPP/CUPS (`631`, `CVE-2024-47176`) / LPD (`515`) / JetDirect (`9100`) Print-Spool FW, JavaScript Prototype Pollution (`CWE-1321`) API WAF, and HTTP Path Traversal (`CWE-22`) & Zip-Slip WAF guards.

## 25.2.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Firewall Suite `FWV139A`–`FWV139D` (`v2490-fw-chargen19-rsync873-crlf113-nosql943-suite`):**
  - Added Legacy Chargen/Echo/Discard/QOTD (`UDP 7–19`) Amplification FW, Unauthenticated `rsync` (`TCP 873`) Storage FW, HTTP CRLF Response Splitting (`CWE-113`) WAF, and NoSQL Operator Injection (`CWE-943`) API WAF guards.

## 25.1.0-beta.1 (2026-12-25)

### Highlights (HISTORIC 1,400 Server / 1,500 Combined Posture Landmark)
- **HISTORIC 1,400 Server + 100 Network = 1,500 Combined Posture Landmark (`v2470-server-posture-1400p-1500-combined-landmark`):**
  - Added Server Posture pillars `1376`–`1400` covering Endpoint EDR/MDM fleets, Kubernetes NSA/CISA clusters, NHI Secret-Vault rotation, SaaS SSPM, OMB M-21-31 SIEM/SOC SLAs, FedRAMP ConMon, ITGC CAB SoD, BCP/COOP RTO/RPO, DIBNet 72h cyber incident reporting, TPRM 4th-party risk, SAM entitlements, FIM silent agents, high-risk script-job approvals, API/MCP inbound token least-privilege, and the `1,400P`/`1,500C` Landmark meta-audit.

## 25.0.0-beta.1 (2026-12-25)

### Highlights (Ed25519-Signed Landmark Release — 1,475 Combined Posture & 902 Modules)
- **GovCon Buy American Act (FAR 52.225-1), Trade Agreements Act (FAR 52.225-5) & Berry Amendment (DFARS 252.225-7012) Domestic Sourcing Auditor (`v2350-govcon-baa-taa-berry-domestic-sourcing-audit`):**
  - Added `k_govcon_domestic_sourcing_items` and `GET /api/v1/contracts/govcon-baa-taa-berry-sourcing-audit` auditing country-of-origin, TAA designated-country compliance, and Berry Amendment domestic specialty-metals/textiles requirements.
- **Enterprise Firewall Suite `FWV138A`–`FWV138D` (`v2480-fw-rsh514-soapxxe-ssti1336-clickjack1021-suite`):**
  - Added Legacy Berkeley `rsh`/`rlogin`/`rexec` (TCP 512–514) Cleartext FW, SOAP 1.1/1.2 XML XXE (`CWE-611`) & Billion Laughs WAF, Server-Side Template Injection (`SSTI` / `CWE-1336`) WAF, and HTTP Clickjacking (`CWE-1021` `XFO`/`CSP`/`COOP`/`CORP`) WAF guards.

## 24.9.0-beta.1 (2026-12-25)

### Highlights
- **Server Posture 1,375P / 1,475 Combined (`v2460-server-posture-1375p-deep-ai-siem-soar-secops`):**
  - Added Server Posture pillars `1351`–`1375` covering deep AI governance, SIEM, SOAR & SecOps operations (`1,375 Server + 100 Network = 1,475 Combined Posture`).
- **GovCon GFP (FAR 52.245-1), IUID Registry & DCMA PMSA Auditor (`v2340-govcon-gfp-far52245-iuid-dcma-pmsa-audit`):**
  - Added Government-Furnished Property (`FAR 52.245-1`), IUID Registry, and DCMA Property Management System Analysis (`PMSA`) compliance auditor.
- **Enterprise Firewall Suite `FWV137A`–`FWV137D` (`v2470-fw-saml2xsw-nfs48881-webdav4918-redirect601-suite`):**
  - Added SAML 2.0 XML Signature Wrapping (`XSW`/`XXE`) WAF, NFSv4.1/4.2 (`RFC 8881` `RPCSEC_GSS` `krb5p` / `RFC 9289` RPC-with-TLS) Storage FW, WebDAV (`RFC 4918` `PROPFIND`/`PUT`/`XXE`) WAF, and HTTP Open Redirect (`CWE-601`) & OAuth `redirect_uri` WAF guards.

## 24.8.0-beta.1 (2026-12-25)

### Highlights
- **Server Posture 1,350P / 1,450 Combined (`v2450-server-posture-1350p-deep-iam-pki-container-ops`):**
  - Added Server Posture pillars `1326`–`1350` covering deep IAM, PKI, and container operations (`1,350 Server + 100 Network = 1,450 Combined Posture`).
- **GovCon SCA (FAR 52.222-41) & DBA (FAR 52.222-6) Prevailing-Wage & WH-347 Certified-Payroll Auditor (`v2330-govcon-sca-dba-prevailing-wage-payroll-audit`):**
  - Added `k_govcon_prevailing_wage_contracts` and `GET /api/v1/contracts/govcon-sca-dba-prevailing-wage-audit` auditing Service Contract Act & Davis-Bacon Act prevailing wages, H&W fringe benefits, and WH-347 certified payrolls.
- **Enterprise Firewall Suite `FWV136A`–`FWV136D` (`v2460-fw-netconf6242-coap7252-pkce7636-host9110-suite`):**
  - Added NETCONF/SSH (`RFC 6242`) & NACM (`RFC 8341`), CoAP (`RFC 7252`/`7959`) UDP-5683 Amplification & DTLS-5684, OAuth 2.0 PKCE S256 (`RFC 7636`) & Bearer-in-Query (`RFC 6750`), and HTTP Host Header Injection (`RFC 9110`) WAF guards.

## 24.7.0-beta.1 (2026-12-25)

### Highlights
- **GovCon Export-Control (ITAR 22 CFR 120–130 / EAR 15 CFR 730–774), DDTC, TAA/MLA & TCP Auditor (`v2320-govcon-export-control-itar-ear-tcp-audit`):**
  - Added `k_govcon_export_control_programs` and `GET /api/v1/kcontracts/export-control-itar-ear-audit` auditing DDTC registration, TAA/MLA licenses, deemed-export controls, and Technology Control Plans.
- **Enterprise Firewall Suites `FWV134A`–`FWV135D` (Milestone 135th Suite):**
  - `FWV134A`–`FWV134D`: IPv6 NDP Fragmentation (`RFC 6980`), OAuth 2.0 mTLS Cert-Bound Tokens (`RFC 8705`), HTTP CSP Level 3 Nonce/`frame-ancestors`, and OAuth 2.0 DPoP (`RFC 9449`) JKT/Nonce Anti-Replay WAF.
  - `FWV135A`–`FWV135D`: mDNS (`RFC 6762`) & LLMNR (`RFC 4795`) poisoning/leak, STUN/TURN (`RFC 8489`/`8656`) SSRF relay, HTTP Cookie (`RFC 6265bis`) `Secure`/`HttpOnly`/`SameSite`/`__Host-`, and JWT (`RFC 7519`/`8725`) `alg=none`/JWKS-pinning WAF.

## 24.6.0-beta.1 (2026-12-25)

### Highlights
- **Server Posture 1,325P / 1,425 Combined (`v2440-server-posture-1325p-deep-zero-trust-compliance-audit`):**
  - Added Server Posture pillars `1301`–`1325` covering deep Zero Trust & compliance audits (`1,325 Server + 100 Network = 1,425 Combined Posture`).
- **Certification Pack v24 & 4 Buyer GTM / Testing Matrix Docs Refresh (`v2310-cert-pack-v24-landmark-240-gtm-refresh`):**
  - Added `v24_milestone` and `v24_subcontracting_cpars_evms_nispom_rollups` to `GET /api/v1/exec/enterprise-certification-pack`.
  - Refreshed `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, `docs/EXECUTIVE-OVERVIEW.md`, `docs/COMPETITIVE-BATTLECARD.md`, and `docs/TESTING-MATRIX.md`.

## 24.5.0-beta.1 (2026-12-25)

### Highlights (Ed25519-Signed Landmark Release — 1,400 Combined Posture)
- **HISTORIC 1,300 Server / 1,400 Combined Posture Landmark (`v2430-server-posture-1300p-1400-combined-landmark`):**
  - Added Server Posture pillars `1276`–`1300`, reaching **1,400 combined posture domains & pillars (`1,300 Server + 100 Network`)**.
- **GovCon NISPOM (32 CFR Part 117), FCL/DCSA SVA & SCIF Safeguarding Auditor (`v2300-govcon-nispom-fcl-dcsa-clearance-scif-audit`):**
  - Added FCL/DCSA security vulnerability assessment, Continuous Vetting, and SCIF safeguarding auditor (`k_govcon_nispom_facilities`, `GET /api/v1/contracts/govcon-nispom-fcl-dcsa-clearance-scif-audit`).
- **Enterprise Firewall Suite `FWV133A`–`FWV133D` (`v2430-fw-copp6192-isn6528-frag8900-cors6454-suite`):**
  - Added CoPP Receive-Path ACL & Punt-Policing (`RFC 6192`), TCP ISN Randomization (`RFC 6528`) & Blind-Reset (`RFC 5961`), IP Fragmentation Tiny/Overlap Evasion (`RFC 8900`), and HTTP CORS Preflight/Null-Origin (`RFC 6454`) WAF guards.

## 24.4.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 1,275P (`v2420-server-posture-1275p-deep-cmdb-netops-storage`):**
  - Added 25 CMDB, NetOps & Storage posture pillars (`1251`–`1275`), reaching **1,375 combined posture domains & pillars (`1,275 Server + 100 Network`)**.
- **GovCon EVMS (EIA-748 / DFARS 252.234-7002) & IBR Auditor (`v2290-govcon-evms-eia748-cpi-spi-ibr-audit`):**
  - Added Earned Value Management System, Integrated Baseline Review (IBR), CPI/SPI variance, and Over-Target Baseline auditor (`k_govcon_evms_programs`, `GET /api/v1/contracts/govcon-evms-eia748-cpi-spi-ibr-audit`).
- **Enterprise Firewall Suite `FWV132A`–`FWV132D` (`v2420-fw-ipopt7126-icmpmask-dhcp2131-wcd9111-suite`):**
  - Added IPv4 IP Options LSRR/SSRR (`RFC 7126`), ICMPv4 Timestamp & Address-Mask (`RFC 950` / `RFC 6918`), DHCPv4 Lease-Starvation Snooping (`RFC 2131`), and HTTP Web Cache Deception / `Vary` (`RFC 9111`) WAF guards.

## 24.3.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 1,250P (`v2410-server-posture-1250p-deep-compliance-frameworks-secops`):**
  - Added 25 Compliance-Frameworks & SecOps posture pillars (`1226`–`1250`), reaching **1,350 combined posture domains & pillars (`1,250 Server + 100 Network`)**.
- **Enterprise Firewall Suite `FWV131A`–`FWV131D` (`v2410-fw-ocsp7633-sipalg-ftpbounce-wscswsh-suite`):**
  - Added TLS OCSP Must-Staple (`RFC 7633` / `RFC 6066`), SIP ALG Pinholing & SIPS/SRTP (`RFC 3261` / `RFC 3711`), FTP Bounce (`RFC 2577` `PORT`/`EPRT`), and WebSocket CSWSH Origin & `RFC 7692` `permessage-deflate` Zip-Bomb WAF guards.

## 24.2.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 1,225P (`v2400-server-posture-1225p-deep-servicedesk-contracts-finops`):**
  - Added 25 Service-Desk, Contracts & FinOps posture pillars (`1201`–`1225`), reaching **1,325 combined posture domains & pillars (`1,225 Server + 100 Network`)**.
- **GovCon Small-Business Subcontracting Plan & eSRS Goals Auditor (`v2270-govcon-far52219-subcontracting-esrs-goals-audit`):**
  - Added FAR 52.219-9 / FAR 52.219-16 / eSRS ISR & SSR socioeconomic goal attainment and flow-down auditor (`k_govcon_subcontracting_plans`, `GET /api/v1/contracts/govcon-far52219-subcontracting-esrs-goals-audit`).
- **GovCon CPARS / FAPIIS Past Performance & Cure-Notice Auditor (`v2280-govcon-cpars-fapiis-past-performance-cure-audit`):**
  - Added CPARS / FAPIIS past-performance rating, cure-notice, and show-cause response auditor (`GET /api/v1/contracts/govcon-cpars-fapiis-past-performance-cure-audit`).
- **Milestone 130th Enterprise Firewall Suite `FWV130A`–`FWV130D` (`v2400-fw-pimsm-sctp9260-expect100-dscp4594-suite`):**
  - Added PIM-SM RP-Spoof / Register-Storm Guard (`RFC 7761`), SCTP Multi-Homing & INIT-Flood Guard (`RFC 9260`), HTTP `Expect: 100-continue` Smuggling / Slow-POST Guard (`RFC 9110`), and DiffServ DSCP / CS6 QoS Queue-Starvation Guard (`RFC 4594`).

## 24.1.0-beta.1 (2026-12-25)

### Highlights
- **Certification Pack v23 & Buyer GTM Docs Refresh (`v2260-cert-pack-v23-landmark-235-gtm-refresh`):**
  - Added `v23_shipley_dcaa_ma_ai_rollups` to the executive certification pack covering Shipley Color-Team Proposal Readiness, DCAA ICS/Indirect-Rate Pools, M&A Cyber Due-Diligence & TSA Exit, and NIST AI RMF 1.0 / EU AI Act / OMB M-24-10 Governance; refreshed `EXECUTIVE-OVERVIEW.md`, `COMPETITIVE-BATTLECARD.md`, `GOVCON-CAPTURE-TO-DELIVERY.md`, and `TESTING-MATRIX.md`.
- **Enterprise Firewall Suite `FWV129A`–`FWV129D` (`v2390-fw-dnsglue-ospfv3ipsec-httprange-raguard7113-suite`):**
  - Added DNS NS Glue & Bailiwick Poisoning Guard (`RFC 8499` / `RFC 9471`), OSPFv3 IPsec Authentication Guard (`RFC 4552` / `RFC 7166`), HTTP `Range` Amplification & `206` Cache Isolation Guard (`RFC 9110`), and IPv6 RA-Guard Fragmentation-Bypass Guard (`RFC 6105` / `RFC 7113`).

## 24.0.0-beta.1 (2026-12-25)

### Highlights (Ed25519-Signed Landmark Release — 1,300 Combined Posture)
- **HISTORIC 1,200 Server / 1,300 Combined Posture Landmark (`v2390-server-posture-1200p-1300-combined-landmark`):**
  - Added 25 Certificate Transparency, 21 CFR Part 11 e-sign, policy-diff, segmentation-matrix, listening-port, BGP-MANRS, and CMDB-sync posture pillars (`1176`–`1200`), reaching **1,300 combined posture domains & pillars (`1,200 Server + 100 Network`)**.
- **Cumulative Signed Milestone (`23.6.0-beta.1`–`24.0.0-beta.1`):**
  - Bundles **1,300 Combined Posture (`1,200 Server + 100 Network`)**, GovCon Shipley Color-Team Proposal Readiness Auditor (`k_govcon_shipley_proposal_gates`), GovCon DCAA ICS / Indirect-Rate Pool & Wrap-Rate Variance Auditor (`k_govcon_dcaa_indirect_rate_pools`), M&A Cyber Due-Diligence & TSA Exit Auditor (`k_ma_cyber_due_diligence_deals`), NIST AI RMF 1.0 / EU AI Act / OMB M-24-10 Auditor (`k_ai_rmf_eu_ai_act_systems`), and Firewall Suites `FWV125A`–`FWV128D` (`16` new RFC/CVE auditors).

## 23.9.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 1,175P / 1,275 Combined (`v2380-server-posture-1175p-deep-linux-win-patch-compliance`):**
  - Added 25 SCAP, Linux/Windows patch-compliance, and POA&M operational posture pillars (`1151`–`1175`), advancing MMIT to **1,275 combined posture domains & pillars (`1,175 Server + 100 Network`)**.
- **Enterprise AI Governance, NIST AI RMF 1.0, EU AI Act & OMB M-24-10 Auditor (`v2250-ai-rmf-eu-ai-act-model-governance-audit`):**
  - Added AI high-risk registry, model-governance, and federal AI compliance auditor (`k_ai_rmf_eu_ai_act_systems`, demo-seeded `AIS-01`..`AIS-06`, JSON + Markdown).
- **Enterprise Firewall Suite `FWV128A`–`FWV128D` (`v2380-fw-rpki8097-earlyhints-dnscds-snisplit-suite`):**
  - Added BGP RPKI (`RFC 8097`) OV-State Scrubbing (`FWV128A`), HTTP 103 Early Hints (`RFC 8297`) Smuggle Guard (`FWV128B`), DNS `CDS`/`CDNSKEY` (`RFC 7344`/`8078`) Rollover Guard (`FWV128C`), and TLS ClientHello Fragmentation & SNI-Splitting DPI-Evasion Guard (`FWV128D`).

## 23.8.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 1,150P / 1,250 Combined (`v2370-server-posture-1150p-deep-ai-k8s-gitops-sbom`):**
  - Added 25 AI, Kubernetes, GitOps, and SBOM operational posture pillars (`1126`–`1150`), advancing MMIT to **1,250 combined posture domains & pillars (`1,150 Server + 100 Network`)**.
- **Enterprise M&A Cyber Due-Diligence, TSA Exit & Post-Close Integration Auditor (`v2240-ma-cyber-due-diligence-tsa-post-close-audit`):**
  - Added M&A target security posture, Transition Service Agreement (TSA) exit, and Day-1/Day-90 post-close integration readiness auditor (`k_ma_cyber_due_diligence_deals`, demo-seeded `MNA-01`..`MNA-06`, JSON + Markdown).
- **Enterprise Firewall Suite `FWV127A`–`FWV127D` (`v2370-fw-ffdhe-dnscsync-bgpaigp-irdp-suite`):**
  - Added TLS `FFDHE` (`RFC 7919`) & `Logjam` DH Guard (`FWV127A`), DNS `CSYNC` (`RFC 7477`) Parent-Zone Sync Guard (`FWV127B`), BGP `AIGP` (`RFC 7311`) Boundary-Scrubbing Guard (`FWV127C`), and ICMPv4 `IRDP` (`RFC 1256`) Type 5/9/10 Spoof Drop Guard (`FWV127D`).

## 23.7.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 1,125P / 1,225 Combined (`v2360-server-posture-1125p-deep-zero-trust-pki-edr`):**
  - Added 25 Zero Trust, PAM, PKI, and EDR operational posture pillars (`1101`–`1125`), advancing MMIT to **1,225 combined posture domains & pillars (`1,125 Server + 100 Network`)**.
- **Enterprise GovCon DCAA ICS / Indirect-Rate Pool & Wrap-Rate Variance Auditor (`v2230-govcon-dcaa-ics-indirect-rate-pool-wrap-audit`):**
  - Added DCAA Incurred-Cost Submission (ICS/ICE), provisional billing rate, indirect-rate pool, and wrap-rate variance auditor (`k_govcon_dcaa_indirect_rate_pools`, demo-seeded `ICS-01`..`ICS-06`, JSON + Markdown).
- **Enterprise Firewall Suite `FWV126A`–`FWV126D` (`v2360-fw-altsvc-proxyproto-dnsnsid-dhcpv6iapd-suite`):**
  - Added HTTP `Alt-Svc` (`RFC 7838`) Origin-Poisoning Guard (`FWV126A`), HAProxy `PROXY` Protocol v2 Spoof Guard (`FWV126B`), DNS `NSID` (`RFC 5001`) & CHAOS `version.bind` Scrubbing Guard (`RFC 4892`, `FWV126C`), and DHCPv6 `IA_PD` Prefix-Delegation (`RFC 8415`) Route-Injection Guard (`FWV126D`).

## 23.6.0-beta.1 (2026-12-25)

### Highlights (1,200 Combined Posture Landmark)
- **Enterprise Server Posture 1,100P / 1,200 Combined Landmark (`v2350-server-posture-1100p-1200-combined-landmark`):**
  - Added 25 Cloud & DNS operational posture pillars (`1076`–`1100`), reaching the **1,200 combined posture domains & pillars landmark (`1,100 Server + 100 Network`)**.
- **Enterprise GovCon Capture-to-Win & Shipley Color-Team Proposal Readiness Auditor (`v2220-govcon-shipley-color-team-ptw-oci-proposal-audit`):**
  - Added Shipley Color-Team (Blue/Pink/Red/Gold), Price-to-Win (PTW), OCI, and compliance-matrix proposal gate auditor (`k_govcon_shipley_proposal_gates`, demo-seeded `BID-01`..`BID-06`, JSON + Markdown).
- **Enterprise Firewall Suite `FWV125A`–`FWV125D` (`v2350-fw-milestone-235-mega-suite`):**
  - Added QUIC `Retry` Token & 3x Amplification Guard (`RFC 9000`, `FWV125A`), HTTP/3 `QPACK` Dynamic-Table & Blocked-Streams Guard (`RFC 9204`, `FWV125B`), DNS `ZONEMD` Zone-Digest Integrity Guard (`RFC 8976`, `FWV125C`), and DNS `EDE` Extended DNS Errors & Diagnostic-Leak Guard (`RFC 8914`, `FWV125D`).

## 23.5.0-beta.1 (2026-12-25)

### Highlights (Ed25519-Signed Landmark Release)
- **Enterprise Server Posture 1,075P / 1,175 Combined (`v2340-server-posture-1075p-deep-iac-secrets-dr`):**
  - Added 25 deep IaC, secrets-hygiene, and DR operational posture pillars (`1051`–`1075`), advancing MMIT to **1,175 combined posture domains & pillars (`1,075 Server + 100 Network`)**.
- **Enterprise Firewall Suite `FWV124A`–`FWV124D` (`v2340-fw-h2continuation-ikev2cookie-bgpagg-dnskeytrap-suite`):**
  - Added HTTP/2 `CONTINUATION` Flood (`CVE-2024-27316` / `RFC 9113`) Guard (`FWV124A`), IPsec IKEv2 `COOKIE` Challenge (`RFC 7296`) Guard (`FWV124B`), BGP `ATOMIC_AGGREGATE` / `AGGREGATOR` (`RFC 4271` / `RFC 9774`) Guard (`FWV124C`), and DNS `KEYTRAP` (`CVE-2023-50868` / `RFC 4035`) `RRSIG`/`DNSKEY` Limits Guard (`FWV124D`).
- **Cumulative Signed Milestone (`23.1.0-beta.1`–`23.5.0-beta.1`):**
  - Bundles **1,175 Combined Posture (`1,075 Server + 100 Network`)**, **Certification Pack v22** (`v22_kev_pqc_finops_cscrm_rollups`) + refreshed Buyer GTM & Testing Matrix docs, CISA KEV / BOD 22-01, PQC CNSA 2.0 / FIPS 203-205, Cloud FinOps FOCUS v1.1, DFARS 252.204-7012 / NDAA 889 / FASC / NIST 800-161 C-SCRM, and Firewall `FWV121A`–`FWV124D`.

## 23.4.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 1,050P / 1,150 Combined (`v2330-server-posture-1050p-conmon-ansible-exports`):**
  - Added 25 ConMon, Ansible automation, and evidence-export operational posture pillars (`1026`–`1050`), advancing MMIT to **1,150 combined posture domains & pillars (`1,050 Server + 100 Network`)**.
- **Enterprise DFARS 252.204-7012 / NDAA Section 889 / FASC / NIST SP 800-161 C-SCRM Auditor (`v2200-dfars7012-ndaa889-fasc-cscrm-supply-chain-audit`):**
  - Added defense and federal supply-chain risk management subtier-vendor and hardware-provenance auditor (`k_cscrm_dfars7012_ndaa889_vendors`, demo-seeded `SCM-01`..`SCM-06`, JSON + Markdown).
- **Enterprise Certification Pack v22 + Buyer GTM & Testing Matrix Refresh (`v2210-cert-pack-v22-landmark-230-gtm-refresh`):**
  - Added `v22_kev_pqc_finops_cscrm_rollups` to `GET /api/v1/exec/enterprise-certification-pack` and refreshed `docs/EXECUTIVE-OVERVIEW.md`, `docs/COMPETITIVE-BATTLECARD.md`, `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, and `docs/TESTING-MATRIX.md` for `23.0.0-beta.1` and 1,100+ combined posture.

## 23.3.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 1,025P / 1,125 Combined (`v2320-server-posture-1025p-deep-cmdb-itsm`):**
  - Added 25 deep CMDB & ITSM operational posture pillars (`1001`–`1025`), advancing MMIT to **1,125 combined posture domains & pillars (`1,025 Server + 100 Network`)**.
- **Enterprise Cloud FinOps FOCUS v1.1 Governance Auditor (`v2190-finops-focus-v11-commitment-waste-anomaly-audit`):**
  - Added Cloud FinOps FOCUS v1.1 unit-economics, idle-resource waste, commitment utilization (RI/SP/CUD), and multi-cloud cost-anomaly governance auditor (`k_finops_focus_v11_governance`, demo-seeded `FIN-01`..`FIN-06`, JSON + Markdown).
- **Enterprise Firewall Suite `FWV123A`–`FWV123D` (`v2330-fw-bgporigin-dnsdname-smtpstarttls-icmpv6codes-suite`):**
  - Added BGP `ORIGIN` (`RFC 4271`) Incomplete-Leak Guard (`FWV123A`), DNS `DNAME` (`RFC 6672`) Subtree-Loop/Amplification Guard (`FWV123B`), SMTP `STARTTLS` (`RFC 3207`) Stripping/Downgrade Guard (`FWV123C`), and ICMPv6 (`RFC 4443`) Dest-Unreach/Param-Problem Filtering Guard (`FWV123D`).

## 23.2.0-beta.1 (2026-12-25)

### Highlights
- **HISTORIC 1,000 SERVER POSTURE PILLARS / 1,100 COMBINED LANDMARK (`v2310-server-posture-1000p-1100-combined-landmark`):**
  - Added pillars `976`–`1000`, crossing **1,000 Server Posture Pillars** and **1,100 Combined Posture Domains & Pillars (`1,000 Server + 100 Network`)**.
- **Enterprise PQC / NSA CNSA 2.0 / NIST FIPS 203-204-205 & OMB M-23-02 Crypto-Inventory Auditor (`v2180-pqc-cnsa2-fips203-omb-m2302-crypto-audit`):**
  - Added Post-Quantum Cryptography (ML-KEM / ML-DSA / SLH-DSA) & OMB M-23-02 migration readiness auditor (`k_pqc_cnsa2_crypto_systems`, demo-seeded `PQC-01`..`PQC-06`, JSON + Markdown).
- **Enterprise Firewall Suite `FWV122A`–`FWV122D` (`v2320-fw-radsec6614-ipv6ff02-tlsalpaca-sshregresshion-suite`):**
  - Added RADIUS Shared-Secret (`RFC 2865`) & `RadSec` (`RFC 6614` TLS 1.3) Guard (`FWV122A`), IPv6 `FF02::1` All-Nodes & ICMPv6 Echo Amplification Drop Guard (`FWV122B`), TLS `ALPN` (`RFC 7301`) `ALPACA` Protocol-Confusion Guard (`FWV122C`), and SSH `CVE-2024-6387` (`regreSSHion`) Pre-Auth Guard (`FWV122D`).

## 23.1.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 975P / 1,075 Combined (`v2300-server-posture-975p-compliance-automation`):**
  - Added 25 compliance-automation & operational posture pillars (`951`–`975`), advancing MMIT to **1,075 combined posture domains & pillars (`975 Server + 100 Network`)**.
- **Enterprise CISA KEV / BOD 22-01 CVE Remediation SLA Auditor (`v2170-cisa-kev-bod2201-cve-sla-remediation-audit`):**
  - Added CISA Known Exploited Vulnerabilities (KEV) / BOD 22-01 & ransomware-linked CVE remediation SLA, compensating-control, and patch-exception auditor (`k_cisa_kev_remediation_sla`, demo-seeded `KEV-01`..`KEV-06`, JSON + Markdown).
- **Enterprise Firewall Suite `FWV121A`–`FWV121D` (`v2310-fw-tcp5482-icmp6633-dnslame-bgpsoftreconfig-suite`):**
  - Added TCP `USER_TIMEOUT` (`RFC 5482`) & `FIN-WAIT`/`RST` State-Leak Guard (`FWV121A`), ICMPv4 Source-Quench (`RFC 6633`) & Timestamp/Address-Mask (`RFC 792`) Info-Leak Drop Guard (`FWV121B`), DNS Lame-Delegation (`RFC 1034`) & Zone-Apex `CNAME`/`ANAME` Hijack Guard (`FWV121C`), and BGP `soft-reconfiguration inbound` vs. `RFC 2918` Route-Refresh Guard (`FWV121D`).

## 23.0.0-beta.1 (2026-12-25)

### Highlights (Ed25519-Signed Landmark Release — 1,050 Combined Posture Domains & Pillars)
- **Enterprise Server Posture 950P / 1,050 Combined (`v2290-server-posture-950p-deep-secops`):**
  - Added 25 deep SecOps & posture hardening pillars (`926`–`950`), advancing MMIT to **1,050 combined posture domains & pillars (`950 Server + 100 Network`)** across `1,115` OpenAPI `SINGLE_OBJECTS` and `830` modules (culminating `22.6.0`–`23.0.0-beta.1`: 100% of all `k_*` tables + HISTORIC 1,000+ Combined Posture Landmark).
- **Enterprise Firewall Landmark Suite `FWV120A`–`FWV120D` (`v2300-fw-milestone-230-mega-suite`):**
  - Added IKEv2 `MOBIKE` (`RFC 4555`) Roaming Hijack Guard (`FWV120A`), OSPF Stub Router (`RFC 6987` `max-metric on-startup`) Graceful-Drain Guard (`FWV120B`), IPv6 `RA` `A`/`M`/`O` Flag Consistency (`RFC 4861`/`RFC 8415`) Drift Guard (`FWV120C`), and HTTP Reverse-Proxy Security-Header Perimeter (`Sec-Fetch-*`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`) Guard (`FWV120D`).
- **Cumulative `22.6.0`–`23.0.0-beta.1` Enterprise Governance & Compliance:**
  - Includes **Enterprise Certification Pack v21** + refreshed Buyer GTM & Testing Matrix docs, **SEC Form 8-K Item 1.05 & 10-K Reg S-K 106 Auditor**, **NIST CSF 2.0 Six-Function Tier Maturity Auditor**, and Firewall suites `FWV116A`–`FWV120D`.

## 22.9.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 925P / 1,025 Combined (`v2280-server-posture-925p-deep-hardening`):**
  - Added 25 deep operational hardening pillars (`901`–`925`), advancing MMIT to **1,025 combined posture domains & pillars (`925 Server + 100 Network`)**.
- **Enterprise Certification Pack v21 & Buyer GTM Refresh (`v2160-cert-pack-v21-landmark-225-gtm-refresh`):**
  - Shipped **Certification Pack v21** (`v21_zta_ssdf_sec_rollups` spanning ZTMM v2.0, SSDF/SLSA, SEC 8-K/10-K, and NIST CSF 2.0) and refreshed `docs/COMPETITIVE-BATTLECARD.md`, `docs/EXECUTIVE-OVERVIEW.md`, `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, and `docs/TESTING-MATRIX.md`.
- **Enterprise Firewall Suite `FWV119A`–`FWV119D` (`v2290-fw-bgpnh-dns6761-sshpivot-aaafallback-suite`):**
  - Added BGP Next-Hop Tracking (`NHT`, `RFC 4271`) Recursive-Lookup Guard (`FWV119A`), DNS Special-Use Domain (`RFC 6761`) Perimeter Leak Guard (`FWV119B`), SSH `ForwardAgent` & `AllowTcpForwarding` Pivot Guard (`FWV119C`), and AAA TACACS+/RADIUS Dead-Timer & Break-Glass Fallback Guard (`FWV119D`).

## 22.8.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise NIST CSF 2.0 Six-Function Tier Maturity & Profile Gap Auditor (`v2150-nist-csf2-six-function-tier-maturity-audit`):**
  - Added Govern/Identify/Protect/Detect/Respond/Recover Tier 1–4 maturity & Organizational Profile Gap auditor (`k_nist_csf2_function_profiles`, demo-seeded `CSF-01`..`CSF-06`, JSON + Markdown).
- **Enterprise Firewall Suite `FWV118A`–`FWV118D` (`v2280-fw-bgpasset-dnsecs-tlsems-ipv6nud-suite`):**
  - Added BGP `AS_SET` Deprecation (`RFC 9774` / `RFC 6472`) & RPKI ROV-Integrity Guard (`FWV118A`), DNS `EDNS0` Client-Subnet (`ECS`, `RFC 7871`) Privacy & Split-Horizon Guard (`FWV118B`), TLS 1.2 Extended Master Secret (`EMS`, `RFC 7627`) & Secure Renegotiation (`RFC 5746`) Guard (`FWV118C`), and IPv6 `NUD` (`RFC 7048`) & Router-Solicitation Flood Guard (`FWV118D`).

## 22.7.0-beta.1 (2026-12-25)

### Highlights
- **HISTORIC 1,000 COMBINED POSTURE LANDMARK — 900 Server + 100 Network (`v2270-server-posture-900p-1000-combined-landmark`):**
  - Added 24 deep cross-domain Enterprise Executive & Multi-Table Correlation pillars (`877`–`900`), crossing **900 Server Posture Pillars** and **1,000 Combined Posture Domains & Pillars (`900 Server + 100 Network`)**.
- **Enterprise Firewall Suite `FWV117A`–`FWV117D` (`v2270-fw-ntpkod-dnsrrl8482-qnamemin-ipv6rfc8981-suite`):**
  - Added NTP `monlist` (`CVE-2013-5211`) & `KoD` (`RFC 5905`) Amplification Guard (`FWV117A`), DNS Response Rate Limiting (`RRL`) & `ANY` Query (`RFC 8482`) Amplification Guard (`FWV117B`), DNS `QNAME` Minimization (`RFC 9156`) & Aggressive NSEC Caching (`RFC 8198`) Guard (`FWV117C`), and IPv6 Privacy Extensions (`RFC 8981`) vs. Stable-Opaque (`RFC 7217`) Attribution Guard (`FWV117D`).

## 22.6.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 876P / 976 Combined — 100% of ALL `k_*` Tables (`v2260-server-posture-876p-100pct-all-k-tables`):**
  - Added the final 26 `k_*` Enterprise posture audit pillars (`851`–`876`), achieving **100% coverage of all `k_*` tables** and advancing MMIT to **976 combined posture domains & pillars (`876 Server + 100 Network`)**.
- **Enterprise SEC Form 8-K Item 1.05 Cyber Materiality & 10-K Reg S-K 106 Auditor (`v2140-sec-8k-item105-materiality-10k-governance-audit`):**
  - Added SEC 4-business-day Form 8-K Item 1.05 materiality disclosure & 10-K Reg S-K 106 board-oversight governance auditor with demo seeding and JSON + Markdown output.
- **Enterprise Firewall Suite `FWV116A`–`FWV116D` (`v2260-fw-dhcpfailover-igmp3376-smtp25-tlsech-suite`):**
  - Added DHCPv4 Failover (RFC 3074 / ISC-Kea HA) `MCLT` & Split-Brain Guard (`FWV116A`), Multicast IGMPv3/MLDv2 (RFC 3376 / RFC 3810) Querier-Election Spoof Guard (`FWV116B`), Egress SMTP Port-25 (RFC 6409) Botnet-Relay Blocking Guard (`FWV116C`), and TLS 1.3 Encrypted Client Hello (ECH, RFC 9460) Decryption-Bypass Guard (`FWV116D`).

## 22.5.0-beta.1 (2026-12-25) — Ed25519-Signed Landmark Milestone: 950 Combined Posture (850 Server + 100 Network), 1,000+ Single-Object APIs, Cert Pack v20, ZTA/SSDF & FWV115A–D

### Highlights
- **Enterprise Server Posture 850P / 950 Combined Milestone (`v2240-server-posture-850p-k-enterprise`):**
  - Added 25 new `k_*` Enterprise posture audit pillars (`826`–`850`), advancing MMIT to **950 combined posture domains & pillars (`850 Server + 100 Network`)** and crossing **1,000+ single-object OpenAPI v1 endpoints (`SINGLE_OBJECTS=1013`)**.
- **Enterprise Firewall Landmark 22.5 Mega-Suite `FWV115A`–`FWV115D` (`v2250-fw-milestone-225-mega-suite`):**
  - Added BGP `max-med on-startup` & IGP-BGP Synchronization (RFC 5443 / RFC 6138 / RFC 6987) Cold-Boot Blackhole Guard (`FWV115A`), IPsec Tunnel-Mode DF-Bit (RFC 4301 Sec 8.1) & Outer-Header ECN (RFC 6040) Guard (`FWV115B`), Stateful Firewall TCP/UDP Session-Timeout Alignment (RFC 5382 / RFC 7857) & Zombie-Flow Guard (`FWV115C`), and Reverse-Proxy `X-Forwarded-For` / `Forwarded` (RFC 7239) IP-Spoofing & Trusted-Proxy CIDR Guard (`FWV115D`).
- **Cumulative `22.1.0`–`22.5.0-beta.1` Landmark Highlights:**
  - **950 Combined Posture Domains & Pillars (`850 Server + 100 Network`)**, Enterprise Certification Pack v20 + all 4 Buyer GTM & Testing Matrix doc refreshes, Zero-Trust Architecture (NIST SP 800-207 / CISA ZTMM v2.0 / OMB M-22-09), Software Supply-Chain (NIST SP 800-218 SSDF / EO 14028 / CISA Self-Attestation / SLSA Level-3), and Firewall Suites `FWV111A`–`FWV115D`.

## 22.4.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 825P / 925 Combined Milestone (`v2230-server-posture-825p-k-enterprise`):**
  - Added 25 new `k_*` Enterprise posture audit pillars (`801`–`825`), advancing MMIT to **925 combined posture domains & pillars (`825 Server + 100 Network`)** with full OpenAPI v1 coverage.
- **Enterprise Firewall Suite `FWV114A`–`FWV114D` (`v2240-fw-bgprov6811-icmptrace-ebgpmultihop-multipathrelax-suite`):**
  - Added BGP Prefix-Origin Validation ROV (RFC 6811 / RFC 8481 / RFC 8097) Invalid-Drop Policy Guard (`FWV114A`), ICMPv4/ICMPv6 Time-Exceeded (RFC 1812 / RFC 4443) & Traceroute Topology-Hiding Guard (`FWV114B`), Multi-Hop eBGP Loopback-Binding & Connected-Check Spoof Guard (`FWV114C`), and BGP `as-path multipath-relax` Multi-ISP ECMP Asymmetric-Return Guard (`FWV114D`).

## 22.3.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Software Supply-Chain & SSDF/SLSA Auditor (`v2130-ssdf-slsa-cisa-attestation-sbom-audit`):**
  - Added NIST SP 800-218 SSDF / EO 14028 / CISA Software Self-Attestation, SLSA Level-3 Provenance, CycloneDX/SPDX SBOM & Signed Release-Artifact auditor (`k_ssdf_slsa_software_releases`, `GET /api/v1/contracts/ssdf-slsa-cisa-attestation-sbom-audit`, JSON + `?format=md`, demo-seeded `SSD-01`..`SSD-06`).
- **Enterprise Firewall Suite `FWV113A`–`FWV113D` (`v2230-fw-ike9370-dualstack8305-bgp7606-qosl4s-suite`):**
  - Added IKEv2 Multiple Key Exchanges (RFC 9370) Hybrid ML-KEM Post-Quantum PFS & Child-SA Rekey Guard (`FWV113A`), IPv6 Happy-Eyeballs v2 (RFC 8305) Dual-Stack Firewall Policy-Parity Guard (`FWV113B`), BGP Revised Error-Handling (RFC 7606 Treat-as-Withdraw / RFC 9003 Shutdown Comm) Guard (`FWV113C`), and QoS DSCP Trust-Boundary Remarking & L4S/AccECN (RFC 9330 / RFC 9331) Guard (`FWV113D`).

## 22.2.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 800P / 900 Combined Landmark Milestone (`v2210` + `v2220-server-posture-800p-landmark`):**
  - Added 40 new `k_*` Enterprise Infra, Cloud, AI, DB, DR & Deep Cross-Domain Correlation posture audit pillars (`761`–`800`), advancing MMIT to **900 combined posture domains & pillars (`800 Server + 100 Network`)** with full OpenAPI v1 coverage.
- **Enterprise Certification Pack v20 & Buyer GTM / Testing Matrix Refresh (`v2120-cert-pack-v20-landmark-220-gtm-refresh`):**
  - Added `v20_defense_icfr_privacy_ot_rollups` across 4 live auditors (`v2060` CMMC 2.0, `v2080` SOX 404 ITGC, `v2090` GDPR/CCPA, `v2100` OT/ICS IEC 62443 & NERC CIP) and refreshed all 4 Buyer GTM & Testing Matrix docs (`COMPETITIVE-BATTLECARD.md`, `EXECUTIVE-OVERVIEW.md`, `GOVCON-CAPTURE-TO-DELIVERY.md`, `TESTING-MATRIX.md`).
- **Enterprise Firewall Suites `FWV111A`–`FWV112D` (`v2210` + `v2220`):**
  - Added BGP AS-Path Prepending Hygiene (`FWV111A`), BGP Only-to-Customer OTC RFC 9234 (`FWV111B`), OSPFv2/v3 SHA-256/512 RFC 5709/7474/7166 (`FWV111C`), Multicast PIM-SM RP/BSR Spoof & SSM RFC 4607 (`FWV111D`), BGP Extended Next-Hop RFC 8950 (`FWV112A`), IEEE 802.1AE WAN-MACsec 64-Bit XPN (`FWV112B`), BGP Dynamic-Neighbor Session-Cap (`FWV112C`), and Anycast VIP BGP RHI Flap & Blackhole (`FWV112D`) guards.

## 22.1.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise Server Posture 760P Cross-Table Correlation Milestone (`v2180-server-posture-760p-xcorr-milestone`):**
  - Added 13 cross-table security correlation posture audit pillars (`748`–`760`), advancing MMIT to **860 combined posture domains & pillars (`760 Server + 100 Network`)** with full OpenAPI v1 coverage.
- **Enterprise Zero-Trust Architecture Auditor (`v2110-zero-trust-nist800207-cisa-ztmm-audit`):**
  - Added NIST SP 800-207 / CISA ZTMM v2.0 / OMB M-22-09 / DoD Zero-Trust Strategy phishing-resistant FIDO2 MFA, micro-segmentation, continuous device-posture & mTLS PEP auditor (`k_zero_trust_ztmm_domains`, `GET /api/v1/contracts/zero-trust-nist800207-cisa-ztmm-audit`, JSON + `?format=md`, 7 filters, demo-seeded `ZTA-01`..`ZTA-06`).

## 22.0.0-beta.1 (2026-12-25) — Ed25519-Signed Landmark Milestone: 100% Server Schema Coverage (847 Combined Posture), Cert Pack v19, SOX/GDPR/OT-ICS & FWV110A–D

### Highlights
- **Enterprise Firewall Landmark 22.0 Mega-Suite `FWV110A`–`FWV110D` (`v2200-fw-milestone-220-mega-suite`):**
  - Added SSH Terrapin (CVE-2023-48795) Strict-KEX & Post-Quantum Management Plane Guard (`FWV110A`), BGP Graceful-Shutdown (GSHUT, RFC 8326) Community `65535:0` & Drain-Mode Guard (`FWV110B`), IPv6 Routing-Header Type-0 (RH0, RFC 5095) & Extension-Header Depth (RFC 9098) Perimeter Drop Guard (`FWV110C`), and TCP Blind In-Window Reset/SYN Injection (RFC 5961) & Challenge-ACK (CVE-2016-5696) Guard (`FWV110D`).
- **Cumulative `21.6.0`–`22.0.0-beta.1` Landmark Highlights:**
  - **100% Server Schema Coverage (`747 Server + 100 Network = 847 Combined Posture`)**, Enterprise Certification Pack v19 + 4 Buyer GTM / Testing Matrix doc refreshes, SOX 404 ITGC / PCAOB AS 2201, GDPR / CCPA-CPRA Privacy DSAR/ROPA/DPIA/SCC, NIST SP 800-82r3 / IEC 62443 / NERC CIP OT/ICS Purdue-level auditors, and Firewall Suites `FWV106A`–`FWV110D`.

## 21.9.0-beta.1 (2026-12-25) — NIST SP 800-82r3 / IEC 62443 / NERC CIP OT/ICS Purdue Audit & FWV109A–D

### Highlights
- **NIST SP 800-82 Rev. 3 / IEC 62443 / NERC CIP OT & ICS Purdue-Level Segmentation, Jump-Host MFA & Safety-PLC Air-Gap Auditor (`v2100-ot-ics-iec62443-nerc-cip-purdue-audit`):**
  - Added OT/ICS Purdue-level segmentation, jump-host MFA, and safety-PLC air-gap auditor (`compliance:read`, JSON + Markdown, 7 filters) with demo-seeded OT/ICS zones.
- **Enterprise Firewall Suite `FWV109A`–`FWV109D` (`v2190-fw-http2reset-edns1232-efpurpf-blastradius-suite`):**
  - Added HTTP/2 Rapid-Reset (CVE-2023-44487) & Stream-Concurrency WAF Flood Guard (`FWV109A`), DNS EDNS0 1232-Byte Flag Day Cap (RFC 6891) & Fragmentation Guard (`FWV109B`), Enhanced Feasible-Path uRPF (BCP 84 / RFC 8704) Multi-Homed SAV Guard (`FWV109C`), and Blast-RADIUS (CVE-2024-3596) UDP/1812 Message-Authenticator & Proxy-State Guard (`FWV109D`).

## 21.8.0-beta.1 (2026-12-25) — GDPR / CCPA-CPRA Privacy DSAR/ROPA/DPIA/SCC Audit & FWV108A–D

### Highlights
- **GDPR / CCPA-CPRA / US State Privacy DSAR 30-Day SLA, Art. 30 ROPA, Art. 35 DPIA & SCC Transfer Auditor (`v2090-gdpr-ccpa-dsar-ropa-dpia-scc-audit`):**
  - Added `k_privacy_ropa_dsar_systems` + `GET /api/v1/contracts/gdpr-ccpa-dsar-ropa-dpia-scc-audit` (`compliance:read`, JSON + Markdown, 7 filters) with demo-seeded `PRV-01`..`PRV-06`.
- **Enterprise Firewall Suite `FWV108A`–`FWV108D` (`v2180-fw-null0-dhcp4388-tlsstek-icmp2894-suite`):**
  - Added IPv4/IPv6 Static Null0 Summary-Sinkhole & Floating-Static AD Guard (`FWV108A`), DHCPv4/v6 Lease-Query (RFC 4388/5007) & Rogue-NAK Guard (`FWV108B`), TLS Session-Ticket Key (STEK) Rotation (RFC 5077/8446) & Forward-Secrecy Guard (`FWV108C`), and ICMPv6 Router-Renumbering (RFC 2894) & Node-Information Query (RFC 4620) Perimeter Guard (`FWV108D`).

## 21.7.0-beta.1 (2026-12-25) — 100% Server Schema Coverage (747 Server + 100 Network = 847 Combined Posture), SOX 404 ITGC / PCAOB AS 2201 & FWV107A–D

### Highlights
- **100% Server Schema Coverage Landmark -> 847 Combined Posture (`v2160-server-posture-747p-full-schema`):**
  - Added the final 27 server posture audit pillars (`721`–`747`), achieving **100% server schema coverage** and **847 combined posture domains & pillars (747 server + 100 network)** with full OpenAPI v1 coverage.
- **SOX 404 ITGC / PCAOB AS 2201 Change-Management, UAR & SoD Auditor (`v2080-sox404-itgc-pcaob-sod-uar-audit`):**
  - Added `k_sox_itgc_financial_apps` + `GET /api/v1/contracts/sox404-itgc-pcaob-sod-uar-audit` (`compliance:read`, JSON + Markdown, 7 filters) with demo-seeded `SOX-01`..`SOX-06`.
- **Enterprise Firewall Suite `FWV107A`–`FWV107D` (`v2170-fw-ikev2frag-bgpnexthop-ospflsa-embryonic-suite`):**
  - Added IKEv2 NAT-T (RFC 3948) / IKE Fragmentation (RFC 7383) & DPD Guard (`FWV107A`), BGP Next-Hop-Self / Third-Party Next-Hop Validation Guard (`FWV107B`), OSPF ABR Type-3/Type-5 LSA Filter & Max-LSA (RFC 1765) Guard (`FWV107C`), and TCP Embryonic / Half-Open Caps & Slowloris Idle-Timeout Guard (`FWV107D`).

## 21.6.0-beta.1 (2026-12-25) — 820 Combined Posture (720 Server + 100 Network), Cert Pack v19 + Buyer GTM Refresh & FWV106A–D

### Highlights
- **720-Pillar Server Posture Milestone -> 820 Combined Posture (`v2140-server-posture-720p-milestone`):**
  - Added 20 new server posture audit pillars (`701`–`720`), bringing MMIT to **820 combined posture domains & pillars (720 server + 100 network)** with full OpenAPI v1 coverage.
- **Enterprise Certification Pack v19 & Buyer GTM / Testing Matrix Refresh (`v2070-cert-pack-v19-regulated-compliance-gtm-refresh`):**
  - Added `v19_milestone = "21.5.0-beta.1"` and `v19_regulated_compliance_assurance_rollups` across all 7 live regulated-industry auditors (`v1980`–`v2050`, org-scoped, JSON + Markdown) to `GET /api/v1/exec/enterprise-certification-pack`, and refreshed `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, `docs/EXECUTIVE-OVERVIEW.md`, `docs/COMPETITIVE-BATTLECARD.md`, and `docs/TESTING-MATRIX.md`.
- **Enterprise Firewall Suite `FWV106A`–`FWV106D` (`v2160-fw-directedbcast-tcpao-macmove-grekeep-suite`):**
  - Added IP Directed-Broadcast (RFC 2644) Smurf/Fraggle & WoL Isolation Guard (`FWV106A`), BGP TCP-AO (RFC 5925/5926) HMAC-SHA-256 Keychain Rotation & Legacy TCP-MD5 Sunset Guard (`FWV106B`), L2 MAC-Move / Flap-Detection & Errdisable Recovery Guard (`FWV106C`), and GRE Key (RFC 2890), Keepalive Spoof-Protection & Tunnel-Endpoint Isolation Guard (`FWV106D`).

## 21.5.0-beta.1 (2026-12-25) — Ed25519-Signed Landmark Milestone: 800 Combined Posture (700 Server + 100 Network), Full Regulated Compliance Suite & FWV105A–D

### Highlights
- **700-Pillar Server Posture Landmark -> 800 Combined Posture (`v2130-server-posture-700p-landmark`):**
  - Added 20 new server posture audit pillars (`681`–`700`), reaching the **800 combined posture domains & pillars milestone (700 server + 100 network)** with full OpenAPI v1 coverage.
- **Enterprise Firewall Landmark 21.5 Mega-Suite `FWV105A`–`FWV105D` (`v2150-fw-milestone-215-mega-suite`):**
  - Added ECMP Hash-Polarization (RFC 2991/7690) & Active-Active Firewall Asymmetric-Routing Guard (`FWV105A`), IPv6 Neighbor Discovery Cache Exhaustion (RFC 6583) & DAD-DoS Guard (`FWV105B`), BGP 4-Byte ASN (RFC 6793) AS_TRANS/AS23456 Sanitization & Max-AS-Path Guard (`FWV105C`), and BGP UCMP & Link-Bandwidth Extended Community Guard (`FWV105D`).
- **Cumulative Regulated Industry Compliance Wave (`21.1.0`–`21.5.0-beta.1`):**
  - Ships alongside PCI DSS v4.0 CDE/ASV/Tokenization, HIPAA/HITECH ePHI/BAA/Breach, ISO/IEC 27001:2022 ISMS SoA/CAPA, SOC 2 Type II TSC/Bridge-Letter/CUEC, and CMMC 2.0 / NIST SP 800-171 Rev. 3 SPRS/CUI Enclave auditors plus `FWV103A`–`FWV105D`.

## 21.4.0-beta.1 (2026-12-25) — 780 Combined Posture (680 Server + 100 Network), CMMC 2.0 / NIST 800-171r3 SPRS & FWV104A–D

### Highlights
- **680-Pillar Server Posture Milestone -> 780 Combined Posture (`v2120-server-posture-680p-milestone`):**
  - Added 10 new server posture audit pillars (`671`–`680`), bringing MMIT to **780 combined posture domains & pillars (680 server + 100 network)** with full OpenAPI v1 coverage.
- **CMMC 2.0 / NIST SP 800-171 Rev. 3 SPRS Score, CUI Enclave & ESP FedRAMP-Equivalency Auditor (`v2060-cmmc2-nist800171r3-sprs-cui-audit`):**
  - Added `k_cmmc2_sprs_enclaves` + `GET /api/v1/contracts/cmmc2-nist800171r3-sprs-cui-audit` (`compliance:read`, JSON + Markdown, 7 filters) with demo-seeded CUI enclaves.
- **Enterprise Firewall Suite `FWV104A`–`FWV104D` (`v2130-fw-largecomm-mss-nat6056-dnsrebind-suite`):**
  - Added BGP Large Communities (RFC 8092) & Inbound Community-Scrubbing Guard (`FWV104A`), TCP MSS Clamping (RFC 6691) & Overlay Tunnel Path-MTU Blackhole Guard (`FWV104B`), NAT Port-Randomization (RFC 6056) & Legacy ALG Hardening Guard (`FWV104C`), and DNS Rebinding (RFC 1918/ULA Response Filtering), Split-Horizon & NXDOMAIN Flood Guard (`FWV104D`).

## 21.3.0-beta.1 (2026-12-25) — SOC 2 Type II TSC, Bridge-Letter & Subservice CUEC/CSOC Audit

### Highlights
- **SOC 2 Type II Trust Services Criteria (TSC), Observation-Window Continuity, Bridge-Letter & Subservice CUEC/CSOC Auditor (`v2050-soc2-type2-tsc-bridge-cuec-audit`):**
  - Added `k_soc2_type2_reports` + `GET /api/v1/contracts/soc2-type2-tsc-bridge-cuec-audit` (`compliance:read`, JSON + Markdown, 7 filters) with demo-seeded `SOC-01`..`SOC-06`.

## 21.2.0-beta.1 (2026-12-25) — 770 Combined Posture (670 Server + 100 Network) & ISO/IEC 27001:2022 ISMS/SoA/CAPA Audit

### Highlights
- **Enterprise Server Posture 670-Pillar Milestone (`v2110-server-posture-670p-milestone`):**
  - Added Server Posture Pillars 661–670, advancing MMIT to **770 Combined Posture Domains & Pillars (670 Server + 100 Network)**.
- **ISO/IEC 27001:2022 ISMS, Statement of Applicability (SoA) & CAPA Readiness Auditor (`v2040-iso27001-2022-isms-soa-capa-audit`):**
  - Added `GET /api/v1/contracts/iso27001-2022-isms-soa-capa-audit` (`compliance:read`, JSON + Markdown) with demo-seeded ISMS scopes.

## 21.1.0-beta.1 (2026-12-25) — 760 Combined Posture (660 Server + 100 Network) & PCI DSS v4.0.1 CDE/ASV/Tokenization Audit

### Highlights
- **Enterprise Server Posture 650p + 660p Milestones (`v2080` + `v2090`):**
  - Added Server Posture Pillars 641–660, advancing MMIT to **760 Combined Posture Domains & Pillars (660 Server + 100 Network)**.
- **PCI DSS v4.0.1 CDE Enclave, Segmentation Pentest, ASV Quarterly Scan, Req. 6.4.3/11.6.1 Payment Script Integrity & PAN Tokenization Auditor (`v2020-pci-dss-v4-cde-asv-tokenization-audit`):**
  - Added `GET /api/v1/contracts/pci-dss-v4-cde-asv-tokenization-audit` (`compliance:read`, JSON + Markdown) with demo-seeded enclaves.
- **HIPAA Security Rule / HITECH ePHI Safeguards, BAA Currency & 60-Day Breach-Notify Auditor (`v2030-hipaa-hitech-ephi-baa-breach-audit`):**
  - Added `k_hipaa_ephi_systems` + `GET /api/v1/contracts/hipaa-hitech-ephi-baa-breach-audit` (`compliance:read`, JSON + Markdown, `HIP-01`..`HIP-06` demo-seeded).
- **IPsec ESN/Anti-Replay, CoPP/ICMPv4/v6, BGP RFD/MRAI & TCP PAWS/ECN Suite (`v2110-fw-esn-copp-rfd-paws-suite`, `FWV103A`–`FWV103D`):**
  - Added four enterprise network/firewall auditors covering IPsec ESP Anti-Replay/ESN (RFC 4303/4304), CoPP & ICMPv4/v6 (RFC 4443), BGP Route-Flap Dampening/MRAI (RFC 2439/7196), and TCP PAWS/ECN (RFC 7323/3168).

## 21.0.0-beta.1 (2026-12-25) — Ed25519-Signed Landmark Milestone: 740 Combined Posture (640 Server + 100 Network), FedRAMP ConMon/POA&M/3PAO & DHCP/VRF/Fragment/BGP-Loop Suite

### Highlights
- **Enterprise Server Posture 640-Pillar Milestone (`v2070-server-posture-640p-milestone`):**
  - Added Server Posture Pillars 631–640, advancing MMIT to **740 Combined Posture Domains & Pillars (640 Server + 100 Network)**.
- **FedRAMP High / DoD IL5 / CMMC L2 / StateRAMP ConMon, POA&M & 3PAO Assessment Readiness Audit (`v2010-fedramp-conmon-poam-3pao-audit`):**
  - Extended `k_fedramp_conmon_packages` and added `GET /api/v1/contracts/fedramp-conmon-poam-3pao-audit` (JSON + Markdown, 7 filters) auditing monthly ConMon scans, 30/90/180-day POA&M SLA aging, Deviation Requests, Significant-Change Requests, and Annual 3PAO readiness (`CON-01`..`CON-06` demo-seeded).
- **Landmark 21.0 Mega-Suite (`v2100-fw-milestone-210-mega-suite`, `FWV102A`–`FWV102D`):**
  - Added four enterprise network/firewall auditors covering DHCPv4/v6 Relay-Agent Option-82/18/37 & Rogue-Server, VRF-Lite & Cross-VRF Route-Leaking Tenant-Isolation, IPv4 Tiny-Fragment/Overlap & IPv6 Atomic-Fragment Reassembly, and BGP `allowas-in`/`as-override` SoO routing-loop protection.
- **Ed25519-Signed Release (`mmit-v21.0.0-beta.1`):**
  - Published Ed25519-signed GitHub Prerelease with SHA256SUMS, CycloneDX SBOM, and 3/3 archive parity verification.

## 20.9.0-beta.1 (2026-12-25) — 730 Combined Posture (630 Server + 100 Network) & Storm-Control/TFO/MED/Bogon Suite

### Highlights
- **Enterprise Server Posture 630-Pillar Milestone (`v2060-server-posture-630p-milestone`):**
  - Added Server Posture Pillars 621–630, advancing MMIT to **730 Combined Posture Domains & Pillars (630 Server + 100 Network)**.
- **L2 Storm-Control/Pause-Frame, TCP Fast-Open, BGP MED & Full-Bogon/Martian Suite (`v2090-fw-storm-tfo-med-bogon-suite`, `FWV101A`–`FWV101D`):**
  - Added four enterprise network/firewall auditors covering L2 Storm-Control & IEEE 802.3x Pause-Frame Flood, TCP Fast-Open (RFC 7413), BGP MED (RFC 4451), and IPv4/IPv6 Full-Bogon & RFC 6890 Martian perimeter filtering.

## 20.8.0-beta.1 (2026-12-25) — 720 Combined Posture (620 Server + 100 Network), Cert Pack v18 & Century-100 Firewall Suite

### Highlights
- **Enterprise Server Posture 620-Pillar Milestone (`v2050-server-posture-620p-milestone`):**
  - Added Server Posture Pillars 611–620, advancing MMIT to **720 Combined Posture Domains & Pillars (620 Server + 100 Network)**.
- **Enterprise Certification Pack v18 & Buyer GTM / Testing Matrix Refresh (`v2000-cert-pack-v18-sovereign-cloud-cscrm-rollup`):**
  - Extended `GET /api/v1/exec/enterprise-certification-pack` with `v18_sovereign_cloud_resilience_cscrm_rollups` across 5 live auditors (`v1930`–`v1970`) and refreshed all 4 Buyer GTM / Testing Matrix docs.
- **Century-100 Enterprise Firewall Suite (`v2080-fw-century-100-suite`, `FWV100A`–`FWV100D`):**
  - Added four landmark enterprise network/firewall auditors reaching **100 waves (`400` auditors)** in the enterprise firewall suite.

## 20.7.0-beta.1 (2026-12-25) — BGP Add-Path/PIC, MPLS PHP/Explicit-Null, BGP ORF/Route-Refresh & MT-ISIS Suite

### Highlights
- **BGP Add-Path/PIC, MPLS PHP/Explicit-Null, BGP ORF & Multi-Topology IS-IS Suite (`v2070-fw-addpath-php-orf-mtisis-suite`, `FWV99A`–`FWV99D`):**
  - Added four enterprise network/firewall auditors covering BGP Add-Path (RFC 7911) / BGP-PIC Edge, MPLS PHP & Explicit-Null (RFC 3032), BGP ORF (RFC 5291) & Enhanced Route-Refresh (RFC 7313), and Multi-Topology IS-IS (RFC 5120).

## 20.6.0-beta.1 (2026-12-25) — EU DORA / NYDFS / FFIEC ICT Operational Resilience & SRLG/SACK-Panic/Proxy-ARP/EEM Suite

### Highlights
- **EU DORA / NYDFS 23 NYCRR Part 500 / FFIEC ICT Operational Resilience & TLPT Auditor (`v1990-dora-tlpt-ict-resilience-audit`):**
  - Added `GET /api/v1/contracts/dora-tlpt-ict-resilience-audit` auditing 4h major-incident notify SLA, TLPT/TIBER-EU, Critical ICT Third-Party concentration & exit strategy, Register of Information, and RTO/RPO drills (`k_dora_ict_resilience_services`).
- **MPLS-TE SRLG, TCP SACK-Panic/RFC 5961, Proxy-ARP/GARP & NetOps EEM/XML-API Suite (`v2060-fw-srlg-sack-garp-eem-suite`, `FWV98A`–`FWV98D`):**
  - Added four enterprise network/firewall auditors covering MPLS-TE SRLG (RFC 4202/4203), TCP SYN-Cookies / SACK-Panic / RFC 5961 RST, Proxy-ARP (RFC 1027) & GARP flood/cache-poisoning, and NetOps EEM / Junos Event-Scripts / PAN-OS XML-API least-privilege RBAC.

## 20.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 710 Combined Posture (610 Server + 100 Network), GenAI/Shadow-LLM DLP & CARP/BGP-RR/PMTUD/NSSA Suite

### Highlights
- **Enterprise Server Posture 610-Pillar Milestone (`v2040-server-posture-610p-milestone`):**
  - Added Server Posture Pillars 601–610, advancing MMIT to **710 Combined Posture Domains & Pillars (610 Server + 100 Network)**.
- **Generative-AI & Shadow-LLM DLP Egress, ZDR & Guardrail Auditor (`v1980-genai-shadow-llm-dlp-guardrail-audit`):**
  - Added `GET /api/v1/contracts/genai-shadow-llm-dlp-guardrail-audit` auditing DLP egress redaction, Zero-Data-Retention, prompt-injection guardrails, RAG ACL trimming, HITL high-risk approval, signed model cards, and NIST AI 600-1 / OWASP LLM / EU AI Act Art. 53 (`k_genai_llm_deployments`).
- **CARP/pfsync HA, BGP RR/Confed/Private-ASN, ICMPv6 PMTUD & OSPF NSSA Milestone Suite (`v2050-fw-milestone-205-mega-suite`, `FWV97A`–`FWV97D`):**
  - Added four enterprise network/firewall auditors covering CARP/pfsync HA state-sync isolation, BGP Route-Reflector (RFC 4456) / Confederation (RFC 5065) / Private-ASN (RFC 6996), ICMPv6 PMTUD (RFC 8201) blackhole guard, and OSPF NSSA (RFC 3101) Type-7/Type-5 translator integrity.

## 20.4.0-beta.1 (2026-12-25) — 700 Combined Posture (600 Server + 100 Network), C-SCRM / NDAA Sec. 889 Hardware Provenance & GUE/OTV/LSRR/DSCP Suite

### Highlights
- **Enterprise Server Posture 600-Pillar Landmark (`v2030-server-posture-600p-milestone`):**
  - Added Server Posture Pillars 591–600, advancing MMIT to **700 Combined Posture Domains & Pillars (600 Server + 100 Network)**.
- **C-SCRM / NDAA Sec. 889 / DFARS 252.246-7007 Counterfeit-Hardware & Provenance Auditor (`v1970-cscrm-ndaa889-counterfeit-hw-audit`):**
  - Added `GET /api/v1/contracts/cscrm-ndaa889-counterfeit-hw-audit` auditing NIST SP 800-161r1 C-SCRM, NDAA Sec. 889 prohibited OEMs, authorized-distributor provenance, GIDEP alerts, HBOM, and FIPS 140-3 Hardware Root-of-Trust (`k_cscrm_hardware_lots`).
- **GUE/FOU, OTV/FabricPath, LSRR/RH0/ICMP & QoS DSCP Trust-Boundary Suite (`v2040-fw-gue-otv-lsrr-dscp-suite`, `FWV96A`–`FWV96D`):**
  - Added four enterprise network/firewall auditors covering GUE & FOU (RFC 8086), OTV & FabricPath AED/IS-IS, IPv4 LSRR/SSRR (RFC 7126) / IPv6 RH0 (RFC 5095) & ICMP Redirect/Timestamp, and QoS DSCP trust-boundary / CS6-EF starvation guard.

## 20.3.0-beta.1 (2026-12-25) — 690 Combined Posture (590 Server + 100 Network), IoT/Edge SB-327/CRA Firmware Auditor & OSPF-TE/DCCP/MVR/MIPv4 Suite

### Highlights
- **Enterprise Server Posture 590-Pillar Milestone (`v2020-server-posture-590p-milestone`):**
  - Added Server Posture Pillars 581–590, advancing MMIT to **690 Combined Posture Domains & Pillars (590 Server + 100 Network)**.
- **IoT & Edge-Device Firmware / NIST SP 800-213 / EU CRA / CA SB-327 Fleet Auditor (`v1960-iot-edge-firmware-sb327-cra-audit`):**
  - Added `GET /api/v1/contracts/iot-edge-firmware-sb327-cra-audit` auditing default-credential elimination, signed-firmware OTA, micro-VLAN quarantine, SBOM, and CVE/EOL hygiene (`k_iot_edge_device_fleets`).
- **OSPF-TE/IS-IS TE, DCCP/UDP-Lite, MVR/PIM Snooping & Mobile IPv4 Suite (`v2030-fw-ospfte-dccp-mvr-mipv4-suite`, `FWV95A`–`FWV95D`):**
  - Added four enterprise network/firewall auditors covering OSPF-TE (RFC 3630) / IS-IS TE (RFC 5305), DCCP (RFC 4340) / UDP-Lite (RFC 3828), MVR & PIM Snooping L2 receiver-leakage guard, and Mobile IPv4 (RFC 5944 / UDP 434) sunset guard.

## 20.2.0-beta.1 (2026-12-25) — 680 Combined Posture (580 Server + 100 Network), Ransomware Clean-Room WORM Vaults & BIER/DetNet/RPL/PMIPv6 Suite

### Highlights
- **Enterprise Server Posture 580-Pillar Milestone (`v2000-server-posture-580p-milestone`):**
  - Added Server Posture Pillars 571–580, advancing MMIT to **680 Combined Posture Domains & Pillars (580 Server + 100 Network)**.
- **Enterprise Ransomware Resilience, Immutable Air-Gapped WORM Vaults & Clean-Room Restore Auditor (`v1950-ransomware-immutable-cleanroom-audit`):**
  - Added `GET /api/v1/contracts/ransomware-immutable-cleanroom-audit` covering 3-2-1-1-0 WORM vaults, AD Tier-0 quarantine, and clean-room restore drills (`k_ransomware_cleanroom_vaults`).
- **BIER, DetNet/TSN, RPL/6LoWPAN & Proxy Mobile IPv6 Suite (`v2020-fw-bier-detnet-rpl-pmipv6-suite`, `FWV94A`–`FWV94D`):**
  - Added four enterprise network/firewall auditors covering BIER (RFC 8279/8296), DetNet (RFC 8655) / IEEE 802.1Qci TSN PREOF, RPL (RFC 6550) / 6LoWPAN DODAG rank-attack guard, and Proxy Mobile IPv6 (RFC 5213) MAG-LMA IPsec guard.

## 20.1.0-beta.1 (2026-12-25) — Multi-Cloud CSPM/IMDSv2/IaC-Drift Auditor & mLDP/BGP-LU/MVPN/6VPE Suite

### Highlights
- **Enterprise Multi-Cloud CSPM, Public-Bucket Block, IMDSv2, Immutable Audit-Log & IaC-Drift Auditor (`v1940-cloud-cspm-imds-bucket-drift-audit`):**
  - Added `GET /api/v1/contracts/cloud-cspm-imds-bucket-drift-audit` covering CIS AWS/Azure/GCP Foundations, public-bucket block, IMDSv2, immutable audit logs, and IaC drift (`k_cloud_cspm_accounts`).
- **mLDP, BGP-LU, Next-Gen MVPN & MPLS 6PE/6VPE Suite (`v2010-fw-mldp-bgplu-mvpn-6vpe-suite`, `FWV93A`–`FWV93D`):**
  - Added four enterprise network/firewall auditors covering mLDP (RFC 6388) / P2MP RSVP-TE, BGP-LU (RFC 8277) Inter-AS Option-C, Next-Gen BGP MVPN (RFC 6513/6514), and MPLS 6PE/6VPE (RFC 4798/4659) RT-isolation & label-leak guard.

## 20.0.0-beta.1 (2026-12-25) — Ed25519-Signed Landmark Milestone: 670 Combined Posture (570 Server + 100 Network), Cert Pack v17, Data Residency/Sovereign CMEK & Milestone 20.0 Mega Network Suite

### Highlights
- **Ed25519-Signed Landmark Milestone Prerelease (`mmit-v20.0.0-beta.1`):**
  - Signed bundle covering **670 Combined Posture Domains & Pillars (570 Server + 100 Network)**, Enterprise Certification Pack v17 + Buyer GTM / Testing Matrix refresh, Data Residency / Sovereign Cloud / CMEK Governance, and `FWV89A`–`FWV92D` (`MODULES=718`, `SINGLE_OBJECTS=716`).
- **Milestone 20.0 Mega Network Suite (`v2000-fw-milestone-200-mega-suite`, `FWV92A`–`FWV92D`):**
  - Added four enterprise network/firewall auditors covering MPLS-TP (RFC 5960 / G.8113.1) G-ACh OAM & Linear Protection, AMT (RFC 7450) / Mtrace2 (RFC 8487) Multicast Topology-Leakage Guard, DLEP (RFC 8175) Radio/SATCOM TLS Peer-Auth Guard, and GMPLS LMP (RFC 4204) Optical Control-Channel IPsec Guard.

## 19.9.0-beta.1 (2026-12-25) — 670 Combined Posture (570 Server + 100 Network) & EFM/FCoE/IP-SLA/Flex-Algo Suite

### Highlights
- **Enterprise Server Posture 570-Pillar Milestone (`v1980-server-posture-570p-milestone`):**
  - Added Server Posture Pillars 561–570, advancing MMIT to **670 Combined Posture Domains & Pillars (570 Server + 100 Network)**.
- **EFM Link OAM, FCoE/FIP, IP-SLA & SR Flex-Algo Suite (`v1990-fw-efm-fcoe-ipsla-flexalgo-suite`, `FWV91A`–`FWV91D`):**
  - Added four enterprise network/firewall auditors covering IEEE 802.3ah EFM Link OAM, FCoE/FIP T11 FC-BB-5 storage-VLAN isolation, IP-SLA UDP-1967 responder auth, and SR Flex-Algo (RFC 9350) FAD election & affinity-bypass guard.

## 19.8.0-beta.1 (2026-12-25) — 660 Combined Posture (560 Server + 100 Network), Data Residency/Sovereign CMEK & ERPS/PBR/Babel/MVRP Suite

### Highlights
- **Enterprise Server Posture 560-Pillar Milestone (`v1970-server-posture-560p-milestone`):**
  - Added Server Posture Pillars 551–560, advancing MMIT to **660 Combined Posture Domains & Pillars (560 Server + 100 Network)**.
- **Enterprise Data Residency, Sovereign Cloud & CMEK Auditor (`v1930-data-residency-sovereign-cmek-audit`):**
  - Added data residency, sovereign-cloud geo-fencing, and customer-managed encryption key (CMEK) auditor under `/api/v1/contracts/`.
- **ERPS, PBR, Babel Mesh & MVRP/GVRP Suite (`v1970-fw-erps-pbr-babel-mvrp-suite`, `FWV90A`–`FWV90D`):**
  - Added four enterprise network/firewall auditors covering ITU-T G.8032 ERPS R-APS spoof guard, PBR next-hop redirect integrity, Babel (RFC 8966/8967) HMAC-SHA256/DTLS mesh routing guard, and IEEE 802.1Q MVRP/GVRP/MMRP dynamic VLAN hijack guard.

## 19.7.0-beta.1 (2026-12-25) — 650 Combined Posture (550 Server + 100 Network) & PPTP/SAVI/PVLAN/CFM Suite

### Highlights
- **Enterprise Server Posture 550-Pillar Milestone (`v1960-server-posture-550p-milestone`):**
  - Added Server Posture Pillars 541–550, advancing MMIT to **650 Combined Posture Domains & Pillars (550 Server + 100 Network)**.
- **PPTP Sunset, IPv6 SAVI, Private VLAN & IEEE 802.1ag CFM Suite (`v1960-fw-pptp-savi-pvlan-cfm-suite`, `FWV89A`–`FWV89D`):**
  - Added four enterprise network/firewall auditors covering PPTP (RFC 2637) / MS-CHAPv2 legacy VPN sunset, IPv6 SAVI (RFC 7039), Private VLAN (RFC 5517) port-leakage guard, and IEEE 802.1ag CFM / ITU-T Y.1731 Ethernet OAM guard.

## 19.6.0-beta.1 (2026-12-25) — 640 Combined Posture (540 Server + 100 Network) & Cert Pack v17 Workforce/Endpoint/NHI Rollup

### Highlights
- **Enterprise Server Posture 540-Pillar Milestone (`v1950-server-posture-540p-milestone`):**
  - Added Server Posture Pillars 531–540, advancing MMIT to **640 Combined Posture Domains & Pillars (540 Server + 100 Network)**.
- **Enterprise Certification Pack v17 & Workforce / Endpoint / SaaS / NHI Rollup (`v1920-cert-pack-v17-workforce-endpoint-nhi-rollup`):**
  - Added Certification Pack v17 rollup endpoint in `app/p4/exec_scorecard.py` and refreshed `docs/COMPETITIVE-BATTLECARD.md`, `docs/EXECUTIVE-OVERVIEW.md`, `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, and `docs/TESTING-MATRIX.md`.

## 19.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 630 Combined Posture, Sec-Awareness & Board Cyber-Governance, and Milestone 19.5 Mega Network Suite

### Highlights
- **Ed25519-Signed Milestone Prerelease (`mmit-v19.5.0-beta.1`):**
  - Signed bundle covering **630 Combined Posture Domains & Pillars (530 Server + 100 Network)**, SaaS SSPM, Endpoint EDR/MDM/FDE/CIS, NHI Secret-Vault & Git Secret-Scanning, Security Awareness & Board Cyber-Governance, and `FWV84A`–`FWV88D` (`MODULES=702`).
- **Enterprise Security Awareness Training, Role-Based Secure-Coding, IR Tabletop & Board Cyber-Governance Auditor (`v1910-sec-awareness-training-board-gov-audit`):**
  - Added `GET /api/v1/contracts/sec-awareness-training-board-gov-audit` covering OWASP/NIST SSDF role-based training, IR tabletop exercises, and SEC 4-day materiality / NIST CSF 2.0 board cyber-governance (`k_sec_awareness_board_programs`).
- **Milestone 19.5 Mega Network Suite (`v1950-fw-milestone-195-mega-suite`, `FWV88A`–`FWV88D`):**
  - Added four enterprise network/firewall auditors covering GRE (RFC 2784) / NVGRE (RFC 7637), EIGRP (RFC 7868) HMAC-SHA256/Stub/SIA, VTPv3/DTP Dynamic Trunk Hijack, and LACP 802.1AX / PAgP Link-Aggregation Spoof Guard.

## 19.4.0-beta.1 (2026-12-25) — 630 Combined Posture (530 Server + 100 Network) & MPLS-LDP/IGMP-Snooping/TI-LFA/RIPv2 Suite

### Highlights
- **Enterprise Server Posture 530-Pillar Milestone (`v1930-server-posture-530p-milestone`):**
  - Added Server Posture Pillars 521–530, advancing MMIT to **630 Combined Posture Domains & Pillars (530 Server + 100 Network)**.
- **MPLS LDP, IGMP/MLD Snooping, TI-LFA IP-FRR & RIPv2/RIPng Legacy Sunset Suite (`v1940-fw-mplsldp-igmp4541-tilfa-ripv2-suite`, `FWV87A`–`FWV87D`):**
  - Added four enterprise network/firewall auditors covering RFC 5036 MPLS LDP targeted-session auth, RFC 4541 IGMP/MLD snooping mrouter-guard, RFC 5714 TI-LFA microloop guard, and RFC 4822 RIPv2/RIPng legacy sunset.

## 19.3.0-beta.1 (2026-12-25) — 620 Combined Posture (520 Server + 100 Network), NHI Secrets Vault Auditor & NPTv6/BIDIR-PIM/SPB/IP-in-IP Suite

### Highlights
- **Enterprise Server Posture 510-Pillar & 520-Pillar Milestones (`v1910-server-posture-510p-milestone` + `v1920-server-posture-520p-milestone`):**
  - Added Server Posture Pillars 501–520, advancing MMIT to **620 Combined Posture Domains & Pillars (520 Server + 100 Network)**.
- **Enterprise Non-Human Identity (NHI) Secrets Vault Management & Secret-Scanning Auditor (`v1900-nhi-secrets-vault-scanning-audit`):**
  - Added `GET /api/v1/contracts/nhi-secrets-vault-scanning-audit` and `k_nhi_secret_vault_domains` with demo seeding.
- **NPTv6, BIDIR-PIM, SPB/TRILL & IP-in-IP/6in4 Suite (`v1930-fw-nptv6-pimbidir-spb-ipip-suite`, `FWV86A`–`FWV86D`):**
  - Added four enterprise network/firewall auditors covering NPTv6 (RFC 6296), BIDIR-PIM (RFC 5015), SPB/TRILL fabric IS-IS, and IP-in-IP/6in4 tunnel blocking.

## 19.2.0-beta.1 (2026-12-25) — 600 Combined Posture Landmark (500 Server + 100 Network) & Enterprise Endpoint EDR/MDM/FDE/CIS Auditor

### Highlights
- **Enterprise Server Posture 500-Pillar / 600 Combined Posture Landmark (`v1900-server-posture-500p-landmark`):**
  - Added Server Posture Pillars 491–500, reaching the **600 Combined Posture Domains & Pillars Landmark (500 Server + 100 Network)**.
- **Enterprise Endpoint EDR, MDM, Full-Disk Encryption (FDE) & CIS Hardening Governance Auditor (`v1890-endpoint-edr-mdm-fde-cis-audit`):**
  - Added `GET /api/v1/contracts/endpoint-edr-mdm-fde-cis-audit` and `k_endpoint_edr_mdm_fleets` with seeded demo fleet telemetry.
- **OSPF/IS-IS Graceful Restart NSF, S-BFD, MSDP Anycast-RP & 802.1ad QinQ Suite (`v1920-fw-nsf-sbfd-msdp-qinq-suite`, `FWV85A`–`FWV85D`):**
  - Added four enterprise network/firewall auditors covering OSPF/IS-IS NSF helper hardening, RFC 7880 S-BFD SR-TE liveness, RFC 3618 MSDP SA-filtering, and 802.1ad QinQ double-tag VLAN-hopping defense.

## 19.1.0-beta.1 (2026-12-25) — 590 Combined Posture (490 Server + 100 Network), SaaS SSPM/OAuth Auditor & PPPoE/MPLS-OAM/VPLS/BGP-RTC Suite

### Highlights
- **Enterprise Server Posture 490-Pillar Milestone (`v1890-server-posture-490p-milestone`):**
  - Added Server Posture Pillars 481–490, advancing MMIT to **590 Combined Posture Domains & Pillars (490 Server + 100 Network)**.
- **Enterprise SaaS Security Posture Management (SSPM), Shadow-SaaS OAuth-App Consent & External-Sharing Auditor (`v1880-saas-sspm-oauth-shadow-sharing-audit`):**
  - Added `GET /api/v1/contracts/saas-sspm-oauth-shadow-sharing-audit` and `k_saas_sspm_tenants` (6 seeded demo tenants `SSP-01`..`SSP-06`).
- **PPPoE/BNG, MPLS OAM LSP-Ping/BFD, VPLS BGP MAC-Withdraw & BGP RTC Suite (`v1910-fw-pppoe-mplsoam-vpls-bgprtc-suite`, `FWV84A`–`FWV84D`):**
  - Added four enterprise network/firewall auditors covering RFC 2516 PPPoE/BNG subscriber isolation, RFC 8029/5884 MPLS OAM, RFC 4761 VPLS BGP MAC-withdraw storm protection, and RFC 4684 BGP Route-Target Constraint.

## 19.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 580 Combined Posture, Cert Pack v16, Cloud/K8s/DB/Email Auditors & `FWV79A`–`FWV83D` Mega-Suite

### Highlights
- **Network Boot, CAPWAP/WLC DTLS, Legacy IPv6 Tunnel Block & Automated PKI Enrollment (`v1900-fw-milestone-190-mega-suite`, `FWV83A`–`FWV83D`):**
  - Added four enterprise network/firewall auditors covering UEFI HTTP-Boot/Secure-Boot/PXE/TFTP isolation, CAPWAP (RFC 5415) DTLS control/data tunnels, Teredo/6to4/ISATAP bypass-prevention, and EST (RFC 7030) / ACME-EAB (RFC 8555) / SCEP-sunset device PKI enrollment.
- **Cumulative Milestone Rollup Since Ed25519-Signed `18.5.0-beta.1`:**
  - **580 Combined Posture Domains & Pillars (480 Server + 100 Network)** (Server Pillars 441–480).
  - **Enterprise Cloud/Platform Governance Auditors:** Kubernetes Cosign/OPA/Kyverno/Falco/NSA-CISA (`k_k8s_nsa_cisa_clusters`), Database TDE/Masking/DBA Privilege (`k_db_security_tde_clusters`), Email Auth CISA BOD 18-01 DMARC/SPF/DKIM/MTA-STS/DANE & Phishing-Sim (`k_email_dmarc_phishing_domains`), plus **Enterprise Certification Pack v16** & 4 refreshed Buyer GTM/Testing Matrix docs.
  - **20 Enterprise Network/Firewall Auditors (`FWV79A`–`FWV83D`)** across 5 suites (`MODULES=682`).

## 18.9.0-beta.1 (2026-12-25) — 580 Combined Posture (480 Server + 100 Network), Email Auth/DMARC/Phishing Auditor & MPLS Sham-Link/UPnP/DHCPv6-PD/SOCKS5 Suite

### Highlights
- **Enterprise Server Posture 480-Pillar Milestone (`v1880-server-posture-480p-milestone`):**
  - Added Server Posture Pillars 471–480, advancing MMIT to **580 Combined Posture Domains & Pillars (480 Server + 100 Network)**.
- **Enterprise Email Authentication (CISA BOD 18-01 DMARC/SPF/DKIM/MTA-STS/DANE) & Phishing-Simulation Auditor (`v1870-email-dmarc-mtasts-phishing-sim-audit`):**
  - Added `GET /api/v1/contracts/email-dmarc-mtasts-phishing-sim-audit` and `k_email_dmarc_phishing_domains` (6 seeded demo domains `EML-01`..`EML-06`).
- **MPLS Sham-Link/SoO, UPnP/NAT-PMP/PCP, DHCPv6-PD/SLAAC & SOCKS5/HTTP CONNECT Suite (`v1880-fw-mplssham-upnp-dhcpv6pd-socks5-suite`, `FWV82A`–`FWV82D`):**
  - Added four enterprise network/firewall auditors covering RFC 4577 MPLS L3VPN loop prevention, RFC 6887 unauthorized pinholing, RFC 8415 DHCPv6-PD/SLAAC rogue-prefix defense, and RFC 1928 SOCKS5/CONNECT egress proxy anti-pivot controls.

## 18.8.0-beta.1 (2026-12-25) — 570 Combined Posture (470 Server + 100 Network), Cert Pack v16 & GETVPN/L2TPv3/ICAP-TLS/SCTP-DTLS Suite

### Highlights
- **Enterprise Server Posture 470-Pillar Milestone (`v1870-server-posture-470p-milestone`):**
  - Added Server Posture Pillars 461–470, advancing MMIT to **570 Combined Posture Domains & Pillars (470 Server + 100 Network)**.
- **Enterprise Certification Pack v16 & Modern Cloud/Zero-Trust/OT/API Assurance Rollup (`v1860-cert-pack-v16-zt-ot-api-rollup`):**
  - Added `v16_modern_cloud_zt_ot_api_rollups` across 6 live enterprise auditors (`SOC/SIEM`, `ZTA`, `OT/ICS`, `API Security`, `Kubernetes`, `DB TDE`) and refreshed all 4 Buyer GTM & Testing Matrix docs.
- **GETVPN/GDOI, L2TPv3/VCCV, ICAP-over-TLS/WCCPv2 & SCTP-over-DTLS Suite (`v1870-fw-getvpn-l2tpv3-icaptls-sctpdtls-suite`, `FWV81A`–`FWV81D`):**
  - Added four enterprise network/firewall auditors covering GETVPN/GDOI (RFC 6407), L2TPv3/VCCV (RFC 3931/5085), ICAP-over-TLS/WCCPv2 DLP proxy, and SCTP-over-DTLS (RFC 6083) signaling defense.

## 18.7.0-beta.1 (2026-12-25) — 560 Combined Posture (460 Server + 100 Network), DB TDE/Masking Auditor & BCP38/DTLS 1.3/Geneve/SymIRB Suite

### Highlights
- **Enterprise Server Posture 450p & 460p Milestones (`v1850-server-posture-450p-milestone` + `v1860-server-posture-460p-milestone`):**
  - Added Server Posture Pillars 441–460, advancing MMIT to **560 Combined Posture Domains & Pillars (460 Server + 100 Network)**.
- **Enterprise Database Security, TDE, Dynamic Data Masking & DBA Privilege Auditor (`v1850-db-security-tde-masking-dba-audit`):**
  - Added database TDE, masking, DBA privilege separation, and audit logging governance auditor with demo seeding.
- **BCP38, DTLS 1.3, Geneve Overlay & EVPN Symmetric IRB Suite (`v1860-fw-bcp38-dtls13-geneve-symirb-suite`, `FWV80A`–`FWV80D`):**
  - Added four enterprise network/firewall auditors covering BCP38/uRPF ingress filtering, DTLS 1.3 transport hardening, Geneve overlay segmentation, and EVPN Symmetric IRB route-leaking defense.

## 18.6.0-beta.1 (2026-12-25) — Kubernetes NSA/CISA Admission Auditor & SyncE / MPTCP / IGP Auth / BGP LLGR Suite

### Highlights
- **Enterprise Cloud-Native Kubernetes, Container Admission (Cosign/OPA/Kyverno), Falco/eBPF & NSA/CISA Hardening Auditor (`v1840-k8s-container-nsa-cisa-admission-audit`):**
  - Added Kubernetes cluster admission, signed image verification, runtime eBPF/Falco, and NSA/CISA hardening governance auditing (`k_k8s_nsa_cisa_clusters`, `K8S-01`..`K8S-06` seeded).
- **SyncE ESMC, MPTCP/QUIC 0-RTT, IS-IS/OSPFv3 Crypto Auth & BGP LLGR Suite (`v1850-fw-milestone-185-mega-suite`, `FWV79A`–`FWV79D`):**
  - Added four enterprise network/firewall auditors covering SyncE/G.8264 ESMC timing anti-spoofing, MPTCP & QUIC 0-RTT replay defense, IS-IS RFC 5310/OSPFv3 RFC 7166 control-plane auth, and BGP LLGR (RFC 9494)/Send-Hold-Timer DoS resilience.

## 18.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 540 Combined Posture (440 Server + 100 Network), OWASP API Security & CT-Log/464XLAT/TWAMP/RPKI-RTR Suite

### Highlights
- **Enterprise Server Posture 440-Pillar Milestone (`v1840-server-posture-440p-milestone`):**
  - Added Server Posture Pillars 431–440, advancing MMIT to **540 Combined Posture Domains & Pillars (440 Server + 100 Network)**.
- **Enterprise API Security (OWASP API Top 10 2023), Shadow-API & OAuth2/mTLS Governance Auditor (`v1830-api-security-owasp-shadow-oauth-audit`):**
  - Added OWASP API Top 10 2023, shadow-API inventory, OAuth2/mTLS enforcement, and rate-limit WAF auditing (`k_api_security_owasp_gateways`, `API-01`..`API-06` seeded).
- **CT-Log/OCSP/CAA, IPv6-Only 464XLAT/DNS64, TWAMP/OWAMP/BFD Auth & RPKI-RTR/ASPA Suite (`v1840-fw-ctlog-464xlat-twamp-rpkirtr-suite`, `FWV78A`–`FWV78D`):**
  - Added four enterprise network/firewall auditors covering Certificate Transparency SCT/OCSP Must-Staple/CAA, IPv6-only 464XLAT/DNS64/PREF64, TWAMP/OWAMP/BFD auth, and RPKI-to-Router (RFC 8210)/BGP ASPA route-leak defense.
- **Ed25519-Signed Public Beta Prerelease:** Published signed bundles, CycloneDX SBOM, `SHA256SUMS.sig`, and `.cdx.json.sig` as `mmit-v18.5.0-beta.1`.

## 18.4.0-beta.1 (2026-12-25) — 530 Combined Posture Domains & Pillars (430 Server + 100 Network)

### Highlights
- **Enterprise Server Posture 420p & 430p Milestones (`v1820-server-posture-420p-milestone` + `v1830-server-posture-430p-milestone`):**
  - Added Server Posture Pillars 411–430, advancing MMIT to **530 Combined Posture Domains & Pillars (430 Server + 100 Network)**.

## 18.3.0-beta.1 (2026-12-25) — OT/ICS NERC CIP & IEC 62443 Auditor + OCI / EVPN-MPLS / IMDSv2 / MLAG Suite

### Highlights
- **Enterprise OT / ICS / Purdue-Model Segmentation & NERC CIP / IEC 62443 Auditor (`v1820-ot-ics-nerc-cip-iec62443-audit`):**
  - Added OT/ICS Purdue-Model zone, NERC CIP, IEC 62443, NIST SP 800-82r3, and Safety-Instrumented System (SIS) governance auditing (`k_ot_ics_iec62443_zones`, `OTZ-01`..`OTZ-06` seeded).
- **OCI Air-Gapped Registry, BGP EVPN-MPLS, Cloud Serverless IMDSv2 & Data-Center MLAG/vPC Suite (`v1820-fw-oci-evpnmpls-imdsv2-mlag-suite`, `FWV77A`–`FWV77D`):**
  - Added four enterprise network/firewall auditors covering OCI pull-through registry proxy, EVPN-MPLS ESI multihoming (RFC 7432), serverless VPC egress/PrivateLink/IMDSv2, and MLAG/vPC peer-link split-brain defense.

## 18.2.0-beta.1 (2026-12-25) — 510 Combined Posture (410 Server + 100 Network) & Zero Trust Architecture (CISA ZTMM v2.0 / DoD ZT / OMB M-22-09)

### Highlights
- **Enterprise Server Posture 410-Pillar Milestone (`v1810-server-posture-410p-milestone`):**
  - Added Server Posture Pillars 401–410, advancing MMIT to **510 Combined Posture Domains & Pillars (410 Server + 100 Network)**.
- **Enterprise Zero Trust Architecture (ZTA) Maturity Auditor (`v1790-zta-cisa-ztmm-dod-m2209-audit`):**
  - Added CISA ZTMM v2.0 / DoD ZT Strategy FY27 / OMB M-22-09 microsegmentation and phishing-resistant FIDO2/PIV enforcement governance auditor (`k_zta_cisa_ztmm_enclaves`, `ZTA-01`..`ZTA-06` seeded).

## 18.1.0-beta.1 (2026-12-25) — SOC SIEM OMB M-21-31 Log Audit & IPsec VTI / DNS Cookies / SSH-CA / IXP Firewall Suite

### Highlights
- **Enterprise SOC MTTD/MTTR, SIEM Log-Retention (OMB M-21-31), SOAR Playbook & Threat-Hunting Cadence Auditor (`v1780-soc-siem-omb-m2131-log-audit`):**
  - Added SOC/SIEM log-retention and response-governance auditing with seeded demo data.
- **IPsec VTI/BGP, DNS Cookies/RRL, Network SSH-CA/FIDO2 & IXP Route-Server/RPKI Suite (`v1810-fw-vti-dnscookie-sshca-ixprs-suite`, `FWV76A`–`FWV76D`):**
  - Added four enterprise network/firewall auditors covering route-based IPsec VTI, DNS cookie/RRL amplification defense, network SSH-CA/FIDO2 admin access, and IXP route-server RPKI.

## 18.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 500 Combined Posture Domains & Pillars (400 Server + 100 Network), Certification Pack v15 & Milestone 180 Firewall Suite

### Highlights
- **500 Combined Posture Domains & Pillars (400 Server + 100 Network — `v1780-server-posture-400p-milestone`):**
  - Crossed the **500 Combined Posture Domains & Pillars** mark with Enterprise Server Posture **400 Pillars (Pillars 391–400)** + **100 Network/Firewall Posture Domains**, regenerated OpenAPI v1 specs, and full test coverage.
- **Enterprise Certification Pack v15 & Assurance Rollup (`v1730-cert-pack-v15-assurance-rollup`):**
  - Added `v15_enterprise_assurance_rollups` + `total_v15_tracked_records` across all 7 enterprise assurance auditors (JSON + `?format=md`, preserving all prior milestone keys) and refreshed `docs/COMPETITIVE-BATTLECARD.md`, `docs/EXECUTIVE-OVERVIEW.md`, `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, and `docs/TESTING-MATRIX.md`.
- **Milestone 180 Enterprise Firewall Suite (`v1800-fw-milestone-180-mega-suite`, `FWV75A`–`FWV75D`):**
  - Added Linux Host eBPF/XDP & nftables Kernel Firewall, Utility ICCP/TASE.2 & IEC 60870-5-104 SCADA, SDN Controller OpenFlow/PCEP/BGP-LS Control-Plane, and Cisco DMVPN/FlexVPN NHRP Phase-3 IPsec auditors.

## 17.8.0-beta.1 (2026-12-25) — 490 Combined Posture Domains & Pillars (390 Server + 100 Network) & SWIFT / LoRaWAN / TSN / Matter Suite

### Highlights
- **490 Combined Posture Domains & Pillars (390 Server + 100 Network — `v1760-server-posture-390p-milestone`):**
  - Expanded Enterprise Server Posture through **390 Pillars (Pillars 381–390)** with regenerated OpenAPI v1 specs and full test coverage.
- **SWIFT Alliance/ISO 20022/FIX, Private LoRaWAN/LPWAN/NTN, Industrial TSN 802.1Qbv/Qci & Matter/Thread/Zigbee/BLE Suite (`v1760-fw-swift-lorawan-tsn-matter-suite`, `FWV74A`–`FWV74D`):**
  - Added four specialized enterprise network/firewall posture auditors covering financial payment switches, private LPWAN/satellite backhaul, deterministic industrial TSN OT, and smart-facility IoT border routers.

## 17.7.0-beta.1 (2026-12-25) — 480 Combined Posture Domains & Pillars (380 Server + 100 Network) & PKI / KMS / HSM / PQC Agility Auditor

### Highlights
- **480 Combined Posture Domains & Pillars (380 Server + 100 Network — `v1740-server-posture-380p-milestone`):**
  - Expanded Enterprise Server Posture through **380 Pillars (Pillars 371–380)** with regenerated OpenAPI v1 specs and full test coverage.
- **PKI / KMS / HSM & Post-Quantum Crypto-Agility (CNSA 2.0 / FIPS 203-205) Auditor (`v1720-pki-kms-hsm-pqc-agility-audit`):**
  - Added enterprise PKI CA hierarchy, FIPS 140-3 HSM/KMS key-lifecycle, and PQC crypto-agility readiness auditing with seeded demo data.

## 17.6.0-beta.1 (2026-12-25) — Multi-Cloud IAM Root MFA/OIDC & Confidential Computing / AD DNS / IBM zSystems / NPB Tap Suite

### Highlights
- **Multi-Cloud IAM Root Hardware MFA, Static-Key Hygiene & OIDC Workload-Identity Federation Auditor (`v1710-cloud-iam-root-mfa-oidc-audit`):**
  - Added enterprise AWS/Azure/GCP IAM root MFA, static key rotation, cross-account role trust, and OIDC federation auditing (`k_cloud_iam_federation_accounts`, `CLD-01`..`CLD-06` seeded).
- **Confidential Computing, Split-Horizon AD DNS, IBM zSystems TN3270E & NPB Tap/ERSPAN Suite (`v1750-fw-milestone-175-mega-suite`, `FWV73A`–`FWV73D`):**
  - Added four enterprise network/firewall auditors covering Confidential Computing Enclave RA-TLS attestation, Split-Horizon AD DNS TSIG/AXFR, IBM zSystems TN3270E AT-TLS/OSA-Express, and Network Packet Broker SPAN/ERSPAN mirroring integrity.

## 17.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 470 Combined Posture Domains & Pillars (370 Server + 100 Network) & DR Failover / Immutable Backup RTO/RPO Auditor

### Highlights
- **470 Combined Posture Domains & Pillars (370 Server + 100 Network — `v1730-server-posture-370p-milestone`):**
  - Expanded Enterprise Server Posture through **370 Pillars (Pillars 361–370)** with regenerated OpenAPI v1 specs and full test coverage.
- **Disaster Recovery Failover, Immutable Backup & RTO/RPO Compliance Auditor (`v1700-dr-failover-immutable-rto-rpo-audit`):**
  - Added enterprise DR failover testing, air-gapped/immutable backup verification, and RTO/RPO SLA compliance auditing with seeded demo data.
- **Signed Prerelease Rollup (`17.1.0-beta.1` -> `17.5.0-beta.1`):**
  - Includes Privacy/DSAR/GDPR/CPRA Breach, VDP/CVD/Pentest SLA, SOX ITGC Change/CAB/SoD, NIST SSDF/SLSA/SBOM Provenance, DR Failover/RTO/RPO, K8s Cilium/Service Mesh/WAAP/OOB, TLS 1.3/SASE/PDNS/Multi-Cloud, and ICS/OT IEC 62443/SD-WAN/DCI suites.

## 17.4.0-beta.1 (2026-12-25) — NIST SSDF/SLSA/SBOM Provenance & Enterprise ICS/IEC 62443/SD-WAN/DCI Suite

### Highlights
- **NIST SSDF / SLSA / SBOM Software Supply-Chain Provenance Auditor (`v1690-ssdf-slsa-sbom-provenance-audit`):**
  - Added enterprise SSDF (SP 800-218), SLSA build provenance, and CycloneDX/SPDX SBOM auditing with seeded demo data.
- **Enterprise ICS/OT IEC 62443, SD-WAN & DCI Encryption Suite (`v1720-fw-ics-iec62443-sdwan-dci-suite`):**
  - Added four firewall/network posture auditors covering ICS/OT Purdue/IEC 62443 segmentation, SD-WAN overlay crypto & control-plane posture, and Data Center Interconnect (DCI) encryption.

## 17.3.0-beta.1 (2026-12-25) — 460 Combined Posture Domains & Pillars (360 Server + 100 Network) & SOX ITGC Change/CAB/SoD Auditor

### Highlights
- **460 Combined Posture Domains & Pillars (360 Server + 100 Network — `v1700-server-posture-360p-milestone`):**
  - Expanded Enterprise Server Posture through **360 Pillars (Pillars 351–360)** with regenerated OpenAPI v1 specs and full test coverage.
- **SOX ITGC Change Management, Emergency CAB / Separation-of-Duties & Production Release-Gate Compliance Auditor (`v1680-itgc-change-cab-sod-audit`):**
  - Added enterprise SOX ITGC / PCAOB AS 2201 / COBIT change-control & SoD auditing with seeded demo data.

## 17.2.0-beta.1 (2026-12-25) — VDP/CVD/Pentest SLA & TLS 1.3 Inspection / SASE-SSE / Protective DNS / Multi-Cloud Transit Auditors

### Highlights
- **Coordinated Vulnerability Disclosure (VDP / CVD / CISA BOD 20-01 / RFC 9116), Bug Bounty & Annual Pentest Remediation SLA Auditor (`v1670-vdp-cvd-pentest-sla-audit`):**
  - Added enterprise & GovCon VDP/CVD/pentest SLA compliance auditing with 6 seeded demo programs (`VDP-01`–`VDP-06`).
- **4 Cloud-Edge, TLS & Multi-Cloud Transit Security Auditors (`v1710-fw-tls-sase-pdns-multicloud-suite`, `FWV71A`–`FWV71D`):**
  - **Enterprise TLS 1.3 Inspection / HSM Keyless-SSL / JA4+ Fingerprinting** auditor.
  - **SASE / SSE Unified Edge (ZTNA / SWG / Inline CASB / DLP / RBI)** auditor.
  - **Protective DNS (PDNS) / RPZ / DGA / Tunneling Guard** auditor.
  - **Multi-Cloud Transit Inspection (AWS GWLB / Azure vWAN / GCP Cloud NGFW)** auditor.

## 17.1.0-beta.1 (2026-12-25) — Privacy DSAR/GDPR/CPRA/HIPAA Breach SLA & eBPF CNI / Service Mesh / WAAP / OOB BMC Isolation Auditors

### Highlights
- **Data Privacy DSAR / GDPR / CPRA / HIPAA 72h Breach-Notification SLA & Cross-Border SCC/TIA Auditor (`v1660-privacy-dsar-gdpr-cpra-breach-audit`):**
  - Added enterprise privacy DSAR, 72-hour breach notification SLA, and SCC/TIA transfer compliance auditing with 6 seeded demo programs (`PRV-01`–`PRV-06`).
- **4 Cloud-Native, API & Out-of-Band Security Auditors (`v1700-fw-milestone-170-mega-suite`, `FWV70A`–`FWV70D`):**
  - **Kubernetes eBPF CNI (Cilium / Tetragon) Default-Deny NetworkPolicy & L7 Envoy Guard** auditor.
  - **Service Mesh Zero-Trust (Istio / Linkerd / SPIFFE-SPIRE) Strict mTLS** auditor.
  - **Enterprise WAAP / API Gateway (OpenAPI Schema / GraphQL / Bot Guard)** auditor.
  - **Out-of-Band (OOB) Console & BMC (iDRAC / iLO / IPMI) Isolation** auditor.

## 17.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 450 Combined Posture Domains & Pillars (350 Server + 100 Network), Cert Pack v14, Insider Threat/DLP & MACsec/NAC/BGP Flowspec

### Highlights
- **450 Combined Posture Domains & Pillars (350 Server + 100 Network — `v1680-server-posture-350p-milestone`):**
  - Expanded Enterprise Server Posture through **350 Pillars (Pillars 341–350)**.
- **Enterprise Certification Pack v14 & Buyer GTM Refresh (`v1640-cert-pack-v14-governance-rollup`):**
  - Added `v14_enterprise_governance_rollups` spanning TPRM, ESG/CSRD, SAM License Defense, M&A Cyber Diligence, Legal-Hold WORM & IAM JML Access Review, plus refreshed Executive Overview, Competitive Battlecard, GovCon Capture-to-Delivery & Testing Matrix docs.
- **Insider Threat Program, Privileged UEBA, DLP Egress & Dual-Person Integrity Auditor (`v1650-insider-threat-dlp-ueba-audit`):**
  - Added enterprise & GovCon NISPOM/NIST 800-53 Insider Threat/DLP/UEBA auditing with 6 seeded demo units (`ITP-01`–`ITP-06`).
- **4 Enterprise L2/Campus/DDoS Security Auditors (`v1680-fw-nac-8021x-macsec-mka-suite`, `FWV69A`–`FWV69D`):**
  - **MACsec 802.1AE / MKA GCM-AES-XPN-256** line-rate link encryption auditor.
  - **Campus NAC 802.1X / MAB Closed-Mode** port-security auditor.
  - **L2 STP BPDU Guard / Root Guard / Loop Guard & UDLD** auditor.
  - **Automated DDoS BGP Flowspec (RFC 8955/8956) & Scrubbing Failover** auditor.
- **Ed25519-Signed GitHub Prerelease (`mmit-v17.0.0-beta.1`):**
  - Signed release archives, CycloneDX SBOM, and `SHA256SUMS.sig` verified against the repository's public Ed25519 release key.

## 16.9.0-beta.1 (2026-12-25) — 440 Combined Posture Domains & Pillars (340 Server + 100 Network)

### Highlights
- **Server Posture Milestone — 340 Pillars (`v1660-server-posture-340p-milestone`, Pillars 331–340):**
  - Expanded Enterprise Server Posture to **340 Pillars** (**440 Combined Posture Domains & Pillars: 340 Server + 100 Network**), with regenerated OpenAPI v1 specs and full test coverage.

## 16.8.0-beta.1 (2026-12-25) — Physical Facility / SCIF Security & DNSSEC/RPKI/EVPN-VXLAN/Post-Quantum IPsec Auditors

### Highlights
- **Physical Facility Security, SCIF / Classified-Area Access, Visitor-Escort & CCTV Retention Auditor (`v1630-physical-facility-scif-pe-audit`):**
  - Added enterprise & GovCon NIST 800-53 PE / SCIF physical security compliance auditing with 6 seeded demo sites (`PHY-01`–`PHY-06`).
- **4 Enterprise Routing, Fabric & Post-Quantum Crypto Auditors (`v1670-fw-dnssec-rpki-bgpsec-evpn-suite`, `FWV68A`–`FWV68D`):**
  - **DNSSEC KSK/ZSK Rollover, NSEC3 & DANE/TLSA** auditor.
  - **BGP RPKI ROV Drop-Invalid, ASPA & RFC 9234 Roles** auditor.
  - **Data-Center EVPN-VXLAN Rogue VTEP, MAC-Mobility & BUM Guard** auditor.
  - **Post-Quantum IPsec IKEv2 PPK (RFC 8784) & ML-KEM-1024 (RFC 9370)** auditor.

## 16.7.0-beta.1 (2026-12-25) — 430 Combined Posture Domains & Pillars (330 Server + 100 Network)

### Highlights
- **Server Posture Milestone — 330 Pillars (`v1640-server-posture-330p-milestone`, Pillars 321–330):**
  - Expanded Enterprise Server Posture to **330 Pillars** (**430 Combined Posture Domains & Pillars: 330 Server + 100 Network**), covering MCP pull-record integrity, auth-failure brute-force bursts, CISA BOD 26-02 EOS catalog freshness & overdue remediation plans, and catalog fulfillment access-grant/CA-profile/DNS/PQC-WinRM/server-cred binding hygiene.

## 16.6.0-beta.1 (2026-12-25) — L2 DHCP Snooping/DAI, NTS/PTPv2.1 Time-Sync, SNMPv3/gNMI Telemetry & Syslog-TLS/IPFIX SIEM Auditors

### Highlights
- **4 Enterprise Network Infrastructure & Telemetry Security Auditors (`v1660-fw-dhcp-ntp-snmp-syslog-suite`, `FWV67A`–`FWV67D`):**
  - **L2 DHCP Snooping, Dynamic ARP Inspection (DAI) & IP Source Guard** auditor.
  - **Enterprise Time-Sync (NTS RFC 8915 & PTPv2.1)** clock-tampering & stratum integrity auditor.
  - **Network Management Telemetry (SNMPv3 AuthPriv / NETCONF / gNMI mTLS)** auditor.
  - **Syslog-over-TLS (RFC 5425) & IPFIX SIEM Integrity** auditor.

## 16.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: Workforce IAM JML Access Recertification & Anycast DNS / QUIC-MASQUE / Zero-Trust Microseg / Wi-Fi 802.1X-RadSec Auditors

### Highlights
- **Workforce IAM Joiner-Mover-Leaver (JML), Orphaned-Account & Privileged Access Recertification Auditor (`v1620-iam-jml-access-review-audit`):**
  - Added enterprise IAM JML lifecycle, orphaned account detection, and privileged access recertification compliance auditing with seeded demo data.
- **4 Milestone Network & Zero-Trust Security Auditors (`v1650-fw-milestone-165-mega-suite`, `FWV66A`–`FWV66D`):**
  - **Global Anycast DNS / BGP ECMP Health-Check DR** blackhole & withdrawal guard auditor.
  - **QUIC / HTTP/3 & MASQUE UDP/443 DPI-Evasion Egress Firewall** auditor.
  - **Host-Based Zero-Trust Microsegmentation (Illumio / Guardicore / WFP / nftables)** lateral-movement isolation auditor.
  - **Enterprise Wi-Fi 802.1X / RadSec / Passpoint HS2.0 WIPS** wireless perimeter auditor.
- **Ed25519-Signed GitHub Prerelease (`mmit-v16.5.0-beta.1`):**
  - Signed release archives, CycloneDX SBOM, and `SHA256SUMS.sig` verified against the repository's public Ed25519 release key.

## 16.4.0-beta.1 (2026-12-25) — Multicast IGMPv3/PIM-SSM, L2 Discovery LLDP/CDP Guard, IPv6 First-Hop Security & Telecom/5G SEPP Signaling FW Auditors

### Highlights
- **4 Enterprise Network & Telecom Security Auditors (`v1630-fw-igmp-lldp-dhcpv6-sctp-suite`, `FWV65A`–`FWV65D`):**
  - **Enterprise Multicast (IGMPv3 / MLDv2 / PIM-SSM / Anycast-RP / MSDP)** flood & RP-spoofing auditor.
  - **Layer-2 Discovery (LLDP / CDP / EDP)** topology-leak & PoE guard auditor.
  - **IPv6 First-Hop Security (RA-Guard / DHCPv6-Guard / SEND / NDP / SAVI)** exhaustion & spoofing auditor.
  - **Telecom & Private-5G Signaling Firewall (SCTP / Diameter / GTP / HTTP/2 SEPP)** roaming & signaling auditor.

## 16.3.0-beta.1 (2026-12-25) — Legal-Hold Preservation, Spoliation-Risk & WORM Retention Compliance Auditor

### Highlights
- **Legal-Hold Preservation, Spoliation-Risk & WORM Retention Compliance Auditor (`v1610-legal-hold-worm-retention-audit`):**
  - Added `GET /api/v1/contracts/legal-hold-worm-retention-audit` (JSON + `?format=md`) and `k_legal_hold_matters` (6 matters `LHM-01`..`LHM-06` seeded in demo), scoring custodian notice acknowledgements, SEC 17a-4 / FRCP 37(e) WORM immutability locks, auto-delete suspension, and spoliation exposure.

## 16.2.0-beta.1 (2026-12-25) — FHRP First-Hop Gateway Hijack, K8s Gateway API v1.x, Transportation OT & RoCEv2 PFC Congestion Guard Auditors

### Highlights
- **4 Enterprise Network & Vertical-Security Auditors (`v1620-fw-fhrp-gwapi-transport-pfc-suite`, `FWV64A`–`FWV64D`):**
  - **FHRP (VRRP v3 / HSRP v2 / GLBP)** first-hop gateway hijack & authentication auditor.
  - **Kubernetes Gateway API v1.x** ReferenceGrant & Envoy HTTPRoute cross-namespace isolation auditor.
  - **Transportation OT Perimeter** (Aviation / Rail PTC / Maritime ECDIS) segmentation auditor.
  - **Lossless RDMA / RoCEv2 PFC Watchdog & ECN/DCQCN Congestion Guard** auditor.

## 16.1.0-beta.1 (2026-12-25) — 420 Combined Posture Domains & Pillars (320 Server + 100 Network), M&A Cyber Due-Diligence & LISP / RSVP-TE / DWDM / SMPTE ST 2110 Auditors

### Highlights
- **320-Pillar Enterprise Server Posture Milestone (`v1600-server-posture-320p-milestone`, Pillars 311–320):**
  - Expanded Enterprise Server Posture to **320 pillars**, bringing MMIT to **420 Combined Posture Domains & Pillars (320 Server + 100 Network)**.
- **M&A / Divestiture IT & Cyber Due-Diligence Data-Room Readiness Auditor (`v1600-ma-it-cyber-due-diligence-audit`):**
  - Added `GET /api/v1/contracts/ma-it-cyber-due-diligence-audit` and `k_ma_cyber_diligence_targets` (6 M&A deals `MAD-01`..`MAD-06` seeded in demo).
- **4 Enterprise Network & Vertical-Security Auditors (`v1610-fw-lisp-rsvp-dwdm-smpte-suite`, `FWV63A`–`FWV63D`):**
  - **LISP / Cisco SD-Access (RFC 9300)** Map-Server control-plane authentication auditor.
  - **RSVP-TE / MPLS-TE (RFC 2747) & RFC 4090 FRR** tunnel authentication & fast-reroute resilience auditor.
  - **DWDM / 400G-ZR+ Coherent Optical L1 Crypto & OTDR Fiber-Tap Detection** auditor.
  - **Broadcast Media SMPTE ST 2110 Video-over-IP** PTP & multicast firewall auditor.

## 16.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 410 Combined Posture Domains & Pillars (310 Server + 100 Network) + Digital Twin / NetOps Vault / MEF 3.0 / Low-Latency Trading Auditors

### Highlights
- **310-Pillar Enterprise Server Posture Milestone (`v1580-server-posture-310p-milestone`, Pillars 301–310):**
  - Expanded Enterprise Server Posture to **310 pillars**, bringing MMIT to **410 Combined Posture Domains & Pillars (310 Server + 100 Network)** across Linux, Windows, Cloud, K8s, Identity, Crypto, and GovCon workloads.
- **4 Milestone Network & Vertical-Security Auditors (`v1600-fw-milestone-160-mega-suite`, `FWV62A`–`FWV62D`):**
  - **Network Digital Twin & Formal Reachability CI** (Forward Networks / SuzieQ pre-change blast-radius & policy verification).
  - **NetOps Automation Vault & NetBox SoT Ephemeral Secrets** (short-lived Vault/OIDC credentials & secret-sprawl guard).
  - **Carrier Ethernet / MEF 3.0 UNI L2CP & QinQ Guard** (E-Line/E-LAN L2CP tunneling & outer-tag isolation).
  - **Low-Latency Financial Trading (FIX / ITCH / OUCH + FPGA SEC 15c3-5 Kill-Switch)** deterministic pre-trade risk & kernel-bypass isolation auditor.
- **Ed25519-Signed GitHub Prerelease (`mmit-v16.0.0-beta.1`):**
  - Signed release archives, CycloneDX SBOM, and `SHA256SUMS.sig` verified against the repository's public Ed25519 release key.

## 15.9.0-beta.1 (2026-12-25) — SAM Mega-Vendor License Audit Defense & BMP / L2VPN / Healthcare IoMT / Physical PACS Auditors

### Highlights
- **SAM Mega-Vendor License Audit Defense & True-Up Exposure Auditor (`v1590-sam-license-audit-defense-audit`):**
  - Added enterprise Software Asset Management (SAM) mega-vendor audit defense & true-up exposure tracking across Oracle, SAP, Microsoft, IBM, VMware/Broadcom, and Salesforce (`k_sam_license_audit_exposures` seeded in demo).
- **4 Enterprise Network & Vertical-Security Auditors (`v1580-fw-bmp-l2vpn-iomt-pacs-suite`, `FWV61A`–`FWV61D`):**
  - **BGP Monitoring Protocol (BMP / RFC 7854 & 8671)** route-hijack & Adj-RIB-In monitoring auditor.
  - **L2VPN / VPLS / EVPN-VPWS Pseudowire Isolation (RFC 4385)** control-word & split-horizon auditor.
  - **Healthcare Medical IoMT (DICOM / HL7)** clinical VLAN isolation & legacy-protocol segmentation auditor.
  - **Physical Security PACS (LenelS2 / Genetec / ONVIF PoE)** VLAN & 802.1X/MACsec isolation auditor.

## 15.8.0-beta.1 (2026-12-25) — Enterprise Certification Pack v13 & 400 Combined Posture Milestone Buyer GTM Refresh

### Highlights
- **Enterprise Certification Pack v13 (`v1580-cert-pack-v13-400p-gtm-refresh`):**
  - Added `v13_resilience_finops_ai_rollups` across NDAA 889, ISO 22301 BCMS, FinOps FOCUS v1.1, Cyber Insurance Underwriting, and NIST AI RMF 1.0 / ISO 42001 (preserving all v1..v12 keys).
  - Refreshed all 4 buyer GTM & Testing Matrix docs (`docs/EXECUTIVE-OVERVIEW.md`, `docs/COMPETITIVE-BATTLECARD.md`, `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, `docs/TESTING-MATRIX.md`) for the **400 Combined Posture Domains & Pillars (300 Server + 100 Network)** milestone.

## 15.7.0-beta.1 (2026-12-25) — SmartNIC/DPU Hardware-Offload Firewall, SDP/SPA Dark-Cloud, Hardware Root-of-Trust & SRv6 Auditors

### Highlights
- **Enterprise Network & Firewall v15.6.0 Suite (`v1560-fw-dpu-sdp-hwrot-srv6-suite`, `FWV60A`–`FWV60D`):**
  - SmartNIC / DPU Hardware-Offload Firewall (NVIDIA BlueField / AMD Pensando / Intel IPU) Auditor.
  - Software-Defined Perimeter (SDP / SPA Dark-Cloud) Auditor.
  - Network Hardware Root-of-Trust / SUDI / TPM 2.0 Secure Boot Auditor.
  - Segment Routing (SRv6 / SR-MPLS) SID Boundary & HMAC Integrity Auditor.

## 15.6.0-beta.1 (2026-12-25) — TPRM SIG-Lite / SOC 2 Bridge-Letter / Fourth-Party Concentration & ESG / EU CSRD / ISSB IFRS S2 IT Carbon & PUE Auditors

### Highlights
- **Third-Party Vendor Risk Management (TPRM) Auditor (`v1560-tprm-sig-soc2-fourthparty-audit`):**
  - `GET /api/v1/contracts/tprm-sig-soc2-fourthparty-audit`: SIG-Lite, SOC 2 bridge-letter, and fourth-party concentration governance (`k_tprm_vendor_risk_assessments`, 6 seeded critical vendors `TPR-01`..`TPR-06`).
- **ESG / EU CSRD (ESRS E1) / ISSB IFRS S2 IT Data-Center Carbon, PUE & R2v3 E-Waste Auditor (`v1570-esg-csrd-it-carbon-pue-audit`):**
  - Scope 1-2-3 IT data-center carbon disclosure, PUE efficiency, and R2v3 e-waste chain-of-custody governance with seeded demo records.

## 15.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 400 Combined Posture Domains & Pillars (300 Server + 100 Network), Cyber Insurance Underwriting, NIST AI RMF / ISO 42001 & FW Milestone 15.5 Mega Suite

### Highlights
- **300-Pillar Enterprise Server Posture Milestone (`v1530-server-posture-300p-milestone`):**
  - Added Pillars 291–300, reaching **300 Enterprise Server Posture Pillars** and **400 Combined Posture Domains & Pillars** (100 Network + 300 Server)!
- **Cyber Insurance Policy Underwriting Readiness & Ransomware Control Attestation Auditor (`v1540-cyber-insurance-underwriting-audit`):**
  - `GET /api/v1/contracts/cyber-insurance-underwriting-audit`: audits policy underwriting controls, MFA/EDR/immutable-backup/IR warranties, sublimits, and questionnaire misrepresentation risk (6 seeded demo policies `CYI-01`..`CYI-06`).
- **NIST AI RMF 1.0 / ISO/IEC 42001:2023 (AIMS) & OMB M-24-10 Enterprise AI Governance Auditor (`v1550-nist-ai-rmf-iso42001-audit`):**
  - `GET /api/v1/contracts/nist-ai-rmf-iso42001-audit`: audits enterprise AI systems, model cards, GenAI shadow-AI controls, and OMB M-24-10 safety/rights-impacting safeguards (`k_ai_rmf_iso42001_systems`, 6 seeded AI systems `AIR-01`..`AIR-06`).
- **Enterprise Network & Firewall Milestone 15.5 Mega Suite (`v1550-fw-milestone-155-mega-suite`, `FWV59A`–`FWV59D`):**
  - Identity-Aware Proxy (IAP/Teleport) Bastionless SSH/RDP, DDI (Infoblox/BlueCat) Grid HA & Split-Horizon, CDN/Edge WAF Origin mTLS & Cache-Poisoning Guard, and Full-PCAP Network Forensics Chain-of-Custody Auditors.

## 15.3.0-beta.1 (2026-12-25) — 390 Combined Posture Domains & Pillars (290 Server + 100 Network), FinOps FOCUS v1.1 Multi-Cloud Spend Auditor & FW v15.3.0 + v15.4.0 Suites

### Highlights
- **290-Pillar Enterprise Server Posture Milestone (`v1510-server-posture-290p-milestone`):**
  - Added Pillars 281–290 (AI Inference Redaction & Provenance, API Gateway Error Burst & Latency, Asset TLS Cert Watch Coverage, Asset Package SBOM Provenance, Auth Event Anomaly & Break-Glass, Cert Renewal Milestone SLA, Config Export Destination TLS/Secrets, Config Backup Target Legacy SSH, Standard Change Model Governance, Cloud Inventory Connector Sync & Findings), bringing MMIT to **390 Combined Posture Domains & Pillars** (100 Network + 290 Server — 10 away from 300 Server / 400 Combined!).
- **FinOps FOCUS v1.1 Multi-Cloud Spend Governance Auditor (`v1530-finops-focus-cloud-spend-audit`):**
  - `GET /api/v1/contracts/finops-focus-cloud-spend-audit` (`k_finops_focus_cloud_accounts`, 6 seeded Multi-Cloud accounts): tagging hygiene, commitment utilization, and budget-anomaly governance.
- **Enterprise Network & Firewall v15.3.0 + v15.4.0 Suites (`FWV57A`–`FWV58D`):**
  - NAC (ISE/ClearPass/Forescout) IoT & CoA Quarantine, Firewall Rule Hygiene & Shadow/Unused Pruning, Outbound TLS 1.3 Decrypt Privacy & WAN IPsec/WireGuard Crypto Auditors.
  - BGP FlowSpec (RFC 8955) & RTBH Edge DDoS Filter, Firewall HA State-Sync & Split-Brain Failover, Network Management Plane (TACACS+/SNMPv3/NETCONF TLS) & Kubernetes eBPF CNI (Cilium/Calico) Default-Deny NetworkPolicy Auditors.

## 15.2.0-beta.1 (2026-12-25) — ISO 22301:2019 BCMS/BIA/DR Auditor & NDR/Protective-DNS/VoIP-SBC/Multi-Cloud Egress FW Suite

### Highlights
- **ISO 22301:2019 BCMS, BIA & Failover RTO/RPO Readiness Auditor (`v1520-iso22301-bcms-bia-dr-audit`):**
  - Added mission-critical service continuity & RTO/RPO failover readiness auditor (`GET /api/v1/contracts/iso22301-bcms-bia-dr-audit`, `k_iso22301_bcms_services` seeded with 6 mission-critical services).
- **Enterprise Network & Firewall v15.2.0 Suite (`v1520-fw-ndr-pdns-sbc-cloudegress-suite`):**
  - NDR Zeek / Suricata JA4+ Beaconing & Encrypted-Traffic Analysis Auditor.
  - Protective DNS RPZ / DoH Guard & C2 Sinkhole Auditor.
  - VoIP SIP Session Border Controller (SBC) SRTP / TLS & Toll-Fraud Auditor.
  - Multi-Cloud Egress FQDN Firewall & NAT-Gateway Filtering Auditor.

## 15.1.0-beta.1 (2026-12-25) — NDAA Section 889 / FASC ICTS Supply-Chain Auditor & IPv6/Anycast-DDoS/NTS/OOB-5G FW Suite

### Highlights
- **NDAA Section 889 & FASC / ICTS Prohibited Telecom Supply-Chain Auditor (`v1510-ndaa-889-fasc-ict-supply-audit`):**
  - Added FAR 52.204-24 / 52.204-25 Part A & Part B & FASC/ICTS hardware supply-chain attestation auditor (`GET /api/v1/contracts/ndaa-889-fasc-ict-supply-audit`, `k_ndaa_889_fasc_vendors` seeded with 6 Federal/Enterprise vendors).
- **Enterprise Network & Firewall v15.1.0 Suite (`v1510-fw-ipv6-anycast-nts-oob-suite`, `FWV55A`–`FWV55D`):**
  - IPv6 Dual-Stack NDP RA Guard & DHCPv6 Policy Parity (`POST /api/v1/network/ipv6-dualstack-ndp-ra-guard-parity/audit` + `.md`).
  - Anycast Edge BGP DDoS Scrubbing GRE / Direct-Connect PNI (`POST /api/v1/network/anycast-ddos-scrubbing-gre-pni-sec/audit` + `.md`).
  - Authenticated Network Time NTS RFC 8915 & Stratum-1 Chrony (`POST /api/v1/network/ntp-stratum1-nts-rfc8915-time-sec/audit` + `.md`).
  - Out-of-Band (OOB) 5G Cellular Serial Console Bastion Break-Glass (`POST /api/v1/network/oob-5g-serial-console-bastion-sec/audit` + `.md`).

## 15.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 380 Combined Posture Pillars, Certification Pack v12 & Network DLP/Clos-BGP/HSM-KMIP/Campus-802.1X FW Suite

### Highlights
- **Enterprise Certification Pack v12 & Buyer GTM / Testing Matrix Refresh (`v1490-cert-pack-v12-gtm-refresh`):**
  - Added `v12_critical_infra_finance_zt_rollups` across SEC 8-K/10-K, CISA CIRCIA/TSA 72h, OMB M-22-09/DoD ZTMM v2.0, TISAX/ISO 21434 CSMS, and SWIFT CSCF v2025/ISO 20022.
  - Refreshed `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, `docs/EXECUTIVE-OVERVIEW.md`, `docs/COMPETITIVE-BATTLECARD.md`, and `docs/TESTING-MATRIX.md`.
- **Enterprise Network & Firewall v15.0.0 Milestone Mega-Suite (`v1500-fw-milestone-150-mega-suite`, `FWV54A`–`FWV54D`):**
  - Network DLP ICAP / TLS Egress Exfiltration Prevention (`POST /api/v1/network/network-dlp-icap-tls-exfil-sec/audit` + `.md`).
  - Data Center Leaf-Spine Clos eBGP Underlay / BFD / ECMP Resilience (`POST /api/v1/network/dc-leaf-spine-clos-ebgp-bfd-ecmp-sec/audit` + `.md`).
  - Network HSM FIPS 140-3 / KMIP TLS-Key Custody (`POST /api/v1/network/network-hsm-fips140-3-kmip-key-sec/audit` + `.md`).
  - Campus Access-Switch L2 802.1X / MAB / DHCP Snooping / DAI (`POST /api/v1/network/campus-l2-8021x-dhcp-snooping-dai-sec/audit` + `.md`).
- **Cumulative Milestone (`14.6`–`15.0`):**
  - **380 Combined Posture Domains & Pillars** (100 Network + 280 Server) plus 100+ Enterprise Firewall/Network Auditors and Ed25519-signed GitHub Prerelease artifacts.

## 14.9.0-beta.1 (2026-12-25) — 380 Combined Posture Domains & Pillars (280 Server + 100 Network) & Service Mesh/API-GW/NPB/SASE FW Suite

### Highlights
- **280-Pillar Enterprise Server Posture Milestone (`v1480-server-posture-280p-milestone`):**
  - Added Pillars 271–280 (Agency Checklist Findings, API Write-Toggle Exposure, AWS Posture Run/Auth, Automated Evidence Hashing, Privileged Access Reviews, Asset Tombstone Hygiene, Agent Host Default-Route Drift, API PII Grant Staleness, Vuln SLA Extensions, Application CMDB Ownership), bringing MMIT to **380 Combined Posture Domains & Pillars** (100 Network + 280 Server).
- **Enterprise Network & Firewall v14.9.0 Suite (`v1490-fw-mesh-apigw-npb-sase-suite`):**
  - Service Mesh Istio / Linkerd mTLS & SPIFFE/SPIRE East-West (`POST /api/v1/network/service-mesh-istio-spiffe-mtls-ew-sec/audit` + `.md`).
  - API Gateway OpenAPI / GraphQL / gRPC BOLA & Schema WAF Shield (`POST /api/v1/network/api-gateway-openapi-graphql-bola-waf-sec/audit` + `.md`).
  - Network Packet Broker (NPB) Gigamon TAP & TLS Decrypt Mirror (`POST /api/v1/network/npb-tap-tls-decrypt-mirror-sec/audit` + `.md`).
  - SASE / SSE ZTNA Private-App Connector Posture & DLP (`POST /api/v1/network/sase-sse-ztna-connector-dlp-sec/audit` + `.md`).

## 14.8.0-beta.1 (2026-12-25) — 370 Combined Posture Domains & Pillars (270 Server + 100 Network), SWIFT CSCF v2025/ISO 20022 & PQC/MACsec/SDN/CGNAT FW Suite

### Highlights
- **270-Pillar Enterprise Server Posture Milestone (`v1460-server-posture-270p-milestone`):**
  - Added Pillars 266–270 (AuditBundle, VendorAttest, WebAuthn, AgentScriptNIC, AIGolden), bringing MMIT to **370 Combined Posture Domains & Pillars** (100 Network + 270 Server).
- **SWIFT CSCF v2025 & ISO 20022 Payment Rail Auditor (`v1450-swift-cscf-iso20022-payment-audit`):**
  - Added Customer Security Controls Framework v2025 & ISO 20022 payment rail / KYC-SA independent attestation auditor with demo seeding.
- **Enterprise Network & Firewall v14.8.0 Suite (`v1480-fw-pqc-macsec-sdn-cgnat-suite`, `FWV52A`–`FWV52D`):**
  - Post-Quantum PQC ML-KEM Hybrid VPN/TLS Readiness (`POST /api/v1/network/pqc-mlkem-hybrid-vpn-tls-sec/audit` + `.md`).
  - MACsec IEEE 802.1AE DCI Dark-Fiber Wire-Speed Crypto (`POST /api/v1/network/macsec-8021ae-dci-darkfiber-sec/audit` + `.md`).
  - SDN Controller ACI / NSX / DNAC / APIC East-West Fabric (`POST /api/v1/network/sdn-aci-nsx-dnac-controlplane-sec/audit` + `.md`).
  - CGNAT / NAT64 Egress IP Reputation & Abuse Logging (`POST /api/v1/network/cgnat-egress-nat-reputation-log-sec/audit` + `.md`).

## 14.7.0-beta.1 (2026-12-25) — 365 Combined Posture Domains & Pillars (265 Server + 100 Network), TISAX/ISO 21434 CSMS & Proxy/BGP-RPKI/gNMI/OT-SCADA FW Suite

### Highlights
- **265-Pillar Enterprise Server Posture Milestone (`v1450-server-posture-265p-milestone`):**
  - Added Pillars 261–265 (BackupDR, AnsibleRunner, AuditPBC, AuthLockout, VulnScanner), bringing MMIT to **365 Combined Posture Domains & Pillars** (100 Network + 265 Server).
- **TISAX (VDA ISA 6.0) & ISO/SAE 21434 Vehicle CSMS Auditor (`v1440-tisax-vda-iso21434-csms-audit`):**
  - Added automotive / manufacturing supplier security & UNECE WP.29 R155-R156 CSMS auditor with demo seeding.
- **Enterprise Network & Firewall v14.7.0 Suite (`v1470-fw-proxy-bgpsec-telem-otscada-suite`, `FWV51A`–`FWV51D`):**
  - Edge Reverse Proxy HTTP Smuggling/H2 (`POST /api/v1/network/edge-proxy-http-smuggling-h2-sec/audit` + `.md`).
  - BGP RPKI ROV / IRR / ASPA Route-Leak Guard (`POST /api/v1/network/bgp-rpki-rov-aspa-route-leak-sec/audit` + `.md`).
  - Network Telemetry Streaming gNMI / IPFIX / sFlow SIEM Pipeline (`POST /api/v1/network/net-telemetry-gnmi-ipfix-siem-sec/audit` + `.md`).
  - OT/ICS SCADA Modbus / DNP3 / IEC 61850 Purdue & Data-Diode (`POST /api/v1/network/ot-ics-scada-purdue-diode-sec/audit` + `.md`).

## 14.6.0-beta.1 (2026-12-25) — OMB M-22-09 / DoD ZT FY2027 / CISA ZTMM v2.0 Auditor & PCI-CDE / Wi-Fi 6E-7 / Ransomware Canary / Authoritative DNS FW Suite

### Highlights
- **OMB M-22-09 / DoD Zero Trust Strategy FY2027 & CISA ZTMM v2.0 Auditor (`v1430-omb-m2209-dod-ztmm-maturity-audit`):**
  - Added `GET /api/v1/contracts/omb-m2209-dod-ztmm-maturity-audit` (`JSON` + `?format=md`, `k_ztmm_dod_m2209_programs`, 6 seeded Federal/DoD/Enterprise ZTA programs).
- **Enterprise Network & Firewall v14.5.0 Suite (`v1450-fw-milestone-145-mega-suite`, `FWV50A`–`FWV50D`):**
  - PCI-DSS v4.0 CDE Scope-Reduction Segmentation (`POST /api/v1/network/pci-dss-v4-cde-segmentation-sec/audit` + `.md`).
  - Campus Wi-Fi 6E/7 WPA3-Enterprise, OWE & Rogue-AP WIPS (`POST /api/v1/network/wifi6e-wpa3-ent-owe-rogue-wips/audit` + `.md`).
  - East-West Ransomware Lateral-Movement Containment & Canary (`POST /api/v1/network/ransomware-lateral-containment-canary/audit` + `.md`).
  - Authoritative DNS, DNSSEC, CAA & Dangling-CNAME Takeover (`POST /api/v1/network/dns-auth-dnssec-caa-takeover-sec/audit` + `.md`).

## 14.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone: 360 Combined Posture Domains & Pillars + CISA CIRCIA & TSA Security Directive Auditor

### Highlights
- **Ed25519-Signed Milestone Release (`mmit-v14.5.0-beta.1`):**
  - Cumulative signed milestone bundling **360 Combined Posture Domains & Pillars** (100 Network + 260 Server), Enterprise Certification Pack v11 GTM refresh, SEC 8-K/10-K Cyber Disclosure auditor, Firewall v14.1–v14.4 enterprise suites (`FWV47A`–`FWV49D`), and CISA CIRCIA / TSA Critical-Infrastructure Security Directives.
- **CISA CIRCIA & TSA Critical-Infrastructure Security Directive Auditor (`v1420-circia-tsa-72h-incident-audit`):**
  - Added `GET /api/v1/contracts/circia-tsa-72h-incident-audit` (72h Substantial Cyber Incident, 24h Ransom Payment, 24-Month Evidence Preservation, TSA CIP/CAP & OT/IT Segmentation) with demo seeding (`k_circia_tsa_ci_entities`, 6 entities).

## 14.4.0-beta.1 (2026-12-25) — 360 Combined Posture Domains & Pillars (260 Server + 100 Network) & PTP/MPLS/Bot-WAF/Config-DR FW Suite

### Highlights
- **260-Pillar Enterprise Server Posture Milestone (`v1430-server-posture-260p-milestone`):**
  - Added Pillars 256–260 (CleartextPorts, Property, ADAudit, ServiceNow, Jobs), bringing MMIT to **360 Combined Posture Domains & Pillars** (100 Network + 260 Server).
- **Enterprise Network & Firewall v14.4.0 Suite (`v1440-fw-ptp-mpls-botwaf-cfgdr-suite`, `FWV49A`–`FWV49D`):**
  - IEEE 1588 PTP / GNSS Anti-Spoofing & NTP-NTS Timing Security (`POST /api/v1/network/ptp-ieee1588-gnss-ntp-nts-sec/audit` + `.md`).
  - MPLS L3VPN VRF Route-Target Leak Isolation (`POST /api/v1/network/mpls-l3vpn-vrf-rt-leak-isolation/audit` + `.md`).
  - Edge WAF Bot Management & Credential Stuffing JA4 Guard (`POST /api/v1/network/waf-bot-mgmt-cred-stuffing-sec/audit` + `.md`).
  - Network Config Backup (Oxidized/RANCID) Immutable DR (`POST /api/v1/network/net-config-backup-immutable-dr/audit` + `.md`).

## 14.3.0-beta.1 (2026-12-25) — 355 Combined Posture Domains & Pillars (255 Server + 100 Network) & EVPN/RA-VPN/Microseg/SD-WAN DIA FW Suite

### Highlights
- **255-Pillar Enterprise Server Posture Milestone (`v1420-server-posture-255p-milestone`):**
  - Added Pillars 251–255 (Enroll Tokens, Asset EOL, Scan Scores, Upstream Outages, Threat Intel IOCs), bringing MMIT to **355 Combined Posture Domains & Pillars** (100 Network + 255 Server).
- **Enterprise Network & Firewall v14.2.0 Suite (`v1420-fw-evpn-ravpn-microseg-sddia-suite`, `FWV48A`–`FWV48D`):**
  - DC BGP EVPN-VXLAN Underlay & MAC-Mobility/Storm Guard (`POST /api/v1/network/dc-evpn-vxlan-underlay-mac-sec/audit` + `.md`).
  - Remote-Access VPN Always-On, Split-Tunnel & HIP Posture (`POST /api/v1/network/ravpn-alwayson-splittunnel-hip-sec/audit` + `.md`).
  - Host-Agent Microsegmentation Ringfencing (`POST /api/v1/network/host-microseg-illumio-ringfence-sec/audit` + `.md`).
  - SD-WAN Branch Local DIA & SASE Breakout (`POST /api/v1/network/sdwan-branch-dia-sase-breakout-sec/audit` + `.md`).

## 14.2.0-beta.1 (2026-12-25) — AI/GPU Fabric, LEO Satcom/5G WAN, DoH/QUIC Guard & Multi-Cloud TGW Suite + SEC 8-K/10-K Cyber Disclosure Auditor

### Highlights
- **Enterprise Network & Firewall v14.1.0 Suite (`v1410-fw-aigpu-satcom-doh-tgw-suite`, `FWV47A`–`FWV47D`):**
  - AI/GPU InfiniBand & RoCEv2 RDMA Fabric Isolation (`POST /api/v1/network/ai-gpu-rocev2-infiniband-fabric-sec/audit` + `.md`).
  - LEO Satellite (Starlink) & Cellular 5G Backup WAN IPsec Overlay (`POST /api/v1/network/leo-satcom-5g-backup-wan-ipsec-sec/audit` + `.md`).
  - DoH/DoT/QUIC Egress Bypass Blocking & ECH Governance (`POST /api/v1/network/doh-dot-quic-egress-bypass-guard/audit` + `.md`).
  - Multi-Cloud Transit Gateway / Azure vWAN / GCP NCC Hub-Spoke Inspection (`POST /api/v1/network/multicloud-tgw-vwan-hub-inspection/audit` + `.md`).
- **SEC Cybersecurity Disclosure Rules Auditor (`v1410-sec-8k-10k-cyber-disclosure-audit`):**
  - Added 17 CFR Parts 229 & 249 Item 1.05 Form 8-K 4-Business-Day Materiality & Item 106 Reg S-K Board/CISO Governance auditor with demo seeding (`k_sec_cyber_disclosures`).

## 14.1.0-beta.1 (2026-12-25) — 350 Combined Posture Domains & Pillars (250 Server + 100 Network) & Enterprise Certification Pack v11 GTM Refresh

### Highlights
- **250-Pillar Enterprise Server Posture Milestone (`v1390-server-posture-250p-milestone`):**
  - Added Pillars 246–250 (Listeners, Hygiene, SSP, LDAPS, AWS Posture), bringing MMIT to **350 Combined Posture Domains & Pillars** (100 Network + 250 Server).
- **Enterprise Certification Pack v11 & Buyer GTM / Testing Matrix Refresh (`v1400-cert-pack-v11-gtm-refresh`):**
  - Extended `GET /api/v1/exec/enterprise-certification-pack` with `v11_defense_supply_privacy_rollups` across EU DORA, ITAR/EAR, NISPOM FCL/FOCI, CISA SSDF/EO 14028, and GDPR/CPRA (`JSON` + `?format=md`), and refreshed all 4 buyer GTM & Testing Matrix docs.

## 14.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone (345 Combined Posture Domains & Pillars: 245 Server + 100 Network + Milestone 14.0 FW Mega-Suite)

### Highlights
- **245-Pillar Enterprise Server Posture Milestone (`v1380-server-posture-245p-milestone`):**
  - Added Pillars 241–245 (Vault Credential Overdue Rotation & Sudo PAM Checkout, Endpoint Local TLS Cert Expiry & Self-Signed Hygiene, Remote Agent Script Dual-Control Approval & Exit Status, Host OS Security Patch Backlog & Reboot Pending, Access Review Overdue Campaigns & SHA-256 Attestation), bringing MMIT to **345 Combined Posture Domains & Pillars** (100 Network + 245 Server).
- **Enterprise Network & Firewall Milestone 14.0 Mega-Suite (`v1400-fw-milestone-14-mega-suite`):**
  - NetSecOps GitOps / Batfish Pre-Deploy Verification Auditor.
  - NDR Optical TAP / JA4+ Encrypted-Traffic Telemetry Auditor.
  - Cloud PrivateLink Data-Perimeter & VPC Endpoint Policy Auditor.
  - Global Anycast / GSLB Multi-Region DR Failover Auditor.

## 13.9.0-beta.1 (2026-12-25) — GDPR/CCPA/CPRA Multi-State Privacy Auditor & SWG/DDoS/802.1X-NAC/IoT-Microseg FW Suite

### Highlights
- **GDPR (EU 2016/679) & US Multi-State Privacy (CCPA/CPRA, CPA, TDPSA) ROPA, DPIA, Cross-Border SCC/TIA & DSAR / 72h Breach SLA Auditor (`v1350-gdpr-cpra-privacy-dsar-audit`):**
  - Added multi-jurisdiction privacy auditor (`GET /api/v1/contracts/gdpr-cpra-privacy-dsar-audit` + `?format=md`), backed by `k_gdpr_cpra_privacy_programs` and demo seed data.
- **Enterprise Network & Firewall Suite (`v1390-fw-swg-ddos-nac-iot-suite`):**
  - SWG Forward Proxy, Signed PAC, NRD/RBI Isolation & Shadow-SaaS/GenAI DLP Auditor.
  - DDoS BGP Flowspec, RTBH & Always-On Scrubbing Volumetric Resilience Auditor.
  - 802.1X EAP-TLS NAC Posture Quarantine & Profiled MAB Anti-Spoofing Auditor.
  - IoT / IIoT Camera, Printer & Badge Reader Zero-East-West Microsegmentation Auditor.

## 13.8.0-beta.1 (2026-12-25) — Enterprise VoIP/SBC, Storage SAN/NVMe-oF, OOB/BMC & IPv6 Dual-Stack FW Suite

### Highlights
- **Enterprise Network & Firewall Suite (`v1380-fw-voip-storage-oob-ipv6-suite`):**
  - VoIP / SIP SBC SIPS/SRTP & International Toll-Fraud Perimeter Auditor.
  - Storage SAN / iSCSI / NVMe-oF / FC WWN Zoning & Air-Gapped Vault Isolation Auditor.
  - Out-of-Band Console Server / BMC / iDRAC / iLO / IPMI Isolation Auditor.
  - IPv6 Dual-Stack RA-Guard, DHCPv6-Guard & IPv4/IPv6 Firewall Policy Parity Auditor.

## 13.7.0-beta.1 (2026-12-25) — CISA SSDF/EO 14028 SBOM Attestation Auditor & AD-Protocol/K8s-CNI/DDI/B2B-VPN FW Suite

### Highlights
- **CISA Secure Software Development Attestation (EO 14028 / OMB M-22-18 / M-23-16 / NIST SP 800-218 SSDF), SBOM/VEX & SLSA Provenance Supply-Chain Auditor (`v1340-ssdf-eo14028-sbom-attest-audit`):**
  - Added supply-chain attestation auditor (`GET /api/v1/contracts/ssdf-eo14028-sbom-attest-audit` + `?format=md`), backed by `k_ssdf_eo14028_attestations` and demo seed data.
- **Enterprise Network & Firewall Suite (`v1370-fw-adproto-k8scni-ddi-b2bvpn-suite`):**
  - AD LDAPS, SMBv3 Signing & NTLMv1/LLMNR/WPAD Protocol Security Auditor.
  - Kubernetes CNI Cilium/Calico Default-Deny NetworkPolicy & Ingress WAF/TLS 1.3 Auditor.
  - DDI DHCP/IPAM Failover HA, TSIG DDNS & Rogue-Lease Exhaustion Auditor.
  - Third-Party B2B Extranet Partner VPN VRF & Double-NAT Isolation Auditor.

## 13.6.0-beta.1 (2026-12-25) — 340 Combined Posture Domains & Pillars (240 Server + 100 Network), NISPOM FCL/FOCI/Insider Threat Auditor & Private-5G/SEG/Bastion/Mgmt-Plane FW Suite

### Highlights
- **240-Pillar Enterprise Server Posture Milestone (`v1350-server-posture-240p-milestone`):**
  - Added Pillars 236–240 (POAM Slip, Risk Waivers, Host Firewall Drift, DISA STIG Re-Review, CT Log Shadow Certs), bringing MMIT to **340 Combined Posture Domains & Pillars** (100 Network + 240 Server).
- **NISPOM (32 CFR Part 117) FCL, FOCI Mitigation, Insider Threat Program & DCSA SVA Auditor (`v1330-nispom-fcl-foci-insider-audit`):**
  - Added cleared-facility compliance auditor (`GET /api/v1/contracts/nispom-fcl-foci-insider-audit` + `?format=md`), backed by `k_nispom_fcl_foci_facilities` and demo seed data.
- **Enterprise Network & Firewall Suite (`v1360-fw-p5g-seg-bastion-mgmtplane-suite`):**
  - Private 5G / CBRS & MEC Network-Slicing Firewall Auditor.
  - Secure Email Gateway (SEG) DMARC `p=reject`, DKIM & MTA-STS Perimeter Auditor.
  - Network Bastion / Jump-Host Ephemeral SSH-CA & Session Recording Auditor.
  - Network Mgmt-Plane NETCONF/RESTCONF TLS & SNMPv3 Hardening Auditor.

## 13.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone (335 Combined Posture Domains & Pillars + ITAR/EAR Export Control + Ransomware-Killswitch/Cloud-Egress/WPA3-WIPS/Dual-WAN Suite)

### Highlights
- **ITAR (22 CFR Parts 120–130), EAR (15 CFR Parts 730–774), TAA/License & Deemed-Export Compliance Auditor (`v1320-itar-ear-export-control-audit`):**
  - Added ITAR/EAR Defense & Dual-Use Export Control Auditor (`GET /api/v1/contracts/itar-ear-export-control-audit` + `?format=md`), backed by `k_itar_ear_export_programs` and demo seed data.
- **Enterprise Network & Firewall Milestone 13.5 Mega-Suite (`v1350-fw-milestone-135-mega-suite`):**
  - East-West Ransomware Containment & Lateral-Killswitch Auditor.
  - Cloud Egress Firewall FQDN Filtering & IMDSv2 Guard Auditor.
  - Wi-Fi 6E / WPA3-Enterprise EAP-TLS, PMF & WIPS Rogue-AP Auditor.
  - Dual-Carrier WAN Diversity, BFD Sub-Second Failover & Symmetry Auditor.

## 13.4.0-beta.1 (2026-12-25) — Triple-Bot Sweep (335 Combined Posture Domains & Pillars + EU DORA ICT/TLPT + Flow/Tunnel/PCI-CDE/Firmware Suite)

### Highlights
- **235-Pillar Enterprise Server Posture Milestone — 335 Combined Posture Domains & Pillars (100 Network + 235 Server, `v1330-server-posture-235p-milestone`):**
  - Added Server Pillars 231–235: Agent Fleet Hygiene, Patch Job Execution, SBOM/KEV/EPSS Prioritization, Container Runtime Hygiene, and DR Exercise Verification.
- **EU DORA (Regulation 2022/2554) ICT Third-Party Register of Information, TLPT & Major ICT Incident Readiness Auditor (`v1310-dora-ict-tlpt-register-audit`):**
  - Added EU DORA ICT Third-Party Risk RoI, TLPT & Major ICT Incident Readiness Auditor (`GET /api/v1/contracts/dora-ict-tlpt-register-audit` + `?format=md`), backed by `k_dora_ict_tp_arrangements` and demo seed data.
- **Enterprise Network & Firewall Flow / Tunnel / PCI-CDE / Firmware Suite (`v1340-fw-flow-tunnel-pcicde-firmware-suite`):**
  - NetFlow v9 / IPFIX / sFlow / VPC Flow-Log Visibility & Forensic Retention Auditor.
  - Edge GRE / IP-in-IP / GENEVE / VXLAN Anti-Spoofing & IPsec Wrapping Auditor.
  - Retail / Branch POS & PCI-DSS v4.0 CDE Network Segmentation Auditor.
  - Firewall & Network OS Firmware PSIRT / CISA KEV SLA & Secure-Boot Integrity Auditor.

## 13.3.0-beta.1 (2026-12-25) — Double-Bot Sweep (330 Combined Posture Domains & Pillars + WAAP/TLS-Decrypt/VDI/Net-DLP Suite)

### Highlights
- **230-Pillar Enterprise Server Posture Milestone — 330 Combined Posture Domains & Pillars (100 Network + 230 Server, `v1320-server-posture-230p-milestone`):**
  - Added Server Pillars 221–230: Webhook TLS/HMAC, Maintenance Window Governance, Charge-Code Billing, Audit Hash-Chain, Project Schedule/WBS, PAM Overdue/Reveals, API Token Wildcard/Expiry, Admin Session Hijack, Backup Run Failures, and Critical FIM Drift.
- **Enterprise Network & Firewall WAAP / TLS-Decryption / VDI-DLP / Network-DLP Suite (`v1330-fw-waap-tlsdec-vdi-netdlp-suite`):**
  - API Gateway & WAAP Schema Validation, GraphQL Depth & BOLA Rate-Limiting Auditor.
  - Outbound TLS 1.3 SSL-Decryption Inspection & Privacy-Bypass Governance Auditor.
  - VDI / DaaS Gateway (Citrix / Omnissa / AVD) Egress & Clipboard-DLP Auditor.
  - Network DLP (ICAP / SMTP-TLS / SFTP / Web-Upload) Data-Exfiltration Prevention Auditor.

## 13.2.0-beta.1 (2026-12-25) — Enterprise Network & Firewall DNSSEC / BGP RPKI / AAA / OT Purdue L3.5 IDMZ Suite

### Highlights
- **Enterprise Network & Firewall DNSSEC / RPKI / AAA / OT-IDMZ Suite (`v1320-fw-dnssec-rpki-aaa-otdmz-suite`):**
  - DNSSEC Signing, RPZ Sinkholing & Dangling CNAME Subdomain-Takeover Auditor.
  - Internet Edge BGP RPKI ROV, ROA Signing & Anti-Route-Leak Auditor.
  - Network AAA (TACACS+ / RadSec TLS) & Firewall Admin MFA Auditor.
  - Industrial OT / ICS Purdue Level 3.5 IDMZ, Data-Diode & Jump-Host Auditor.

## 13.1.0-beta.1 (2026-12-25) — Triple-Bot Sweep (320 Combined Posture Domains & Pillars + Cert Pack v10 GTM Refresh + SASE/Rulebase/OCSP/L2-DAI Suite)

### Highlights
- **220-Pillar Enterprise Server Posture Milestone — 320 Combined Posture Domains & Pillars (100 Network + 220 Server, `v1300-server-posture-220p-milestone`):**
  - Added Server Pillars 216–220: Major Incident SLA, CAB Backout/PIR, Contract TBM, Entitlement Orphan, and Executive Milestone 13 Synthesis.
- **Enterprise Certification Pack v10 & Buyer GTM Refresh (`v1300-cert-pack-v10-gtm-refresh`):**
  - Added Certification Pack v10 rollups in `app/p4/exec_scorecard.py` for Ed25519-Signed Milestone `13.0.0-beta.1` and refreshed all 4 buyer GTM & Testing Matrix docs (`COMPETITIVE-BATTLECARD.md`, `EXECUTIVE-OVERVIEW.md`, `GOVCON-CAPTURE-TO-DELIVERY.md`, `TESTING-MATRIX.md`).
- **Enterprise Network & Firewall SASE / Rulebase / OCSP / L2-DAI Suite (`v1310-fw-sase-rulebase-ocsp-l2dai-suite`):**
  - SASE / SSE / ZTNA Private-Access Connector HA & Least-Privilege Auditor.
  - Firewall Rulebase Hit-Count, Zero-Hit Stale & Shadowed-Rule Cleanup Auditor.
  - Edge TLS / PKI OCSP Stapling, CRL Reachability & Fail-Closed Revocation Auditor.
  - Campus & DC Layer-2 DAI, DHCP Snooping, BPDU Guard & LLDP/CDP Guard Auditor.

## 13.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone (315 Combined Posture Domains & Pillars + FERPA/COPPA EdTech DSA + Deception/DX-MACsec/Service-Mesh/NAT-PAT Suite)

### Highlights
- **215-Pillar Enterprise Server Posture Milestone — 315 Combined Posture Domains & Pillars (100 Network + 215 Server, `v1290-server-posture-215p-milestone`):**
  - Added Server Pillars 211–215: Warranty/Lifecycle Exposure, CISA BOD/ISSO Readiness, Cloud Budget Governance, SNMPv3/DCIM Hygiene, and Alert Storm/Webhook Reliability.
- **FERPA (34 CFR Part 99), COPPA (16 CFR Part 312) & Higher-Ed/EdTech Student DSA Auditor (`v1280-ferpa-coppa-edtech-dsa-audit`):**
  - Added FERPA/COPPA Student Data-Sharing Agreement (DSA) & Subprocessor Auditor (`GET /api/v1/contracts/ferpa-coppa-edtech-dsa-audit` + `?format=md`), backed by `k_ferpa_coppa_edtech_dsas` and demo seed data.
- **Enterprise Network & Firewall Milestone 13 Mega-Suite (`v1300-fw-milestone-13-mega-suite`):**
  - Deception, Honeypot Canary & Lateral-Movement Traps Auditor.
  - Cloud Direct Connect / ExpressRoute MACsec & Peering Auditor.
  - Kubernetes Service Mesh (Istio/Cilium/Linkerd) STRICT mTLS & L7 AuthZ Auditor.
  - Edge NAT/PAT Port-Exhaustion, Hairpin & Shadow-DNAT Exposure Auditor.

## 12.9.0-beta.1 (2026-12-25) — Triple-Bot Sweep (310 Combined Posture Domains & Pillars + EU NIS2/UK-CAF + PQC/MACsec/BMS/CDN Suite)

### Highlights
- **210-Pillar Enterprise Server Posture Milestone — 310 Combined Posture Domains & Pillars (100 Network + 210 Server, `v1280-server-posture-210p-milestone`):**
  - Added Server Pillars 206–210: SNMP/Telemetry Coverage, Ansible Drift Remediation, Vendor RMA Escalation, Effort/Time Integrity, and PKI/ACME Renewal Health.
- **EU NIS2 Directive (2022/2555) & UK NCSC CAF v3.2 Auditor (`v1270-nis2-ukcaf-entity-audit`):**
  - Added EU NIS2 & UK NCSC CAF v3.2 Essential/Important Entity 24h/72h Incident Notification, Management-Body Liability & Supply-Chain Security Auditor (`GET /api/v1/contracts/nis2-ukcaf-entity-audit` + `?format=md`), backed by `k_nis2_ukcaf_entities` and demo seed data.
- **Enterprise Network & Firewall PQC / MACsec / BMS / CDN Suite (`v1280-fw-pqc-macsec-bms-cdn-suite`):**
  - Post-Quantum (ML-KEM-768 Hybrid TLS 1.3 & IKEv2 PPK) Network Readiness Auditor.
  - MACsec (IEEE 802.1AE) L2 Link Encryption & MKA CAK-Rotation Auditor.
  - Smart-Building BMS (BACnet/HVAC, PoE Cameras & Badge Access) Isolation Auditor.
  - CDN Origin-Shield mTLS, Direct-Origin IP Lockdown & Cache-Poisoning Auditor.

## 12.8.0-beta.1 (2026-12-25) — Triple-Bot Sweep (305 Combined Posture Domains & Pillars + FDA 21 CFR Part 11/GxP + ADC/IGP/Multicast/GitOps Suite)

### Highlights
- **205-Pillar Enterprise Server Posture Milestone — 305 Combined Posture Domains & Pillars (100 Network + 205 Server, `v1270-server-posture-205p-milestone`):**
  - Added Server Pillars 201–205: Backup/DR Readiness, Patch Window Adherence, Capacity & Budget Drift, Privileged RBAC Hygiene, and Zombie EOL Decommission.
- **FDA 21 CFR Part 11 & GxP Electronic Records/Signatures (ERES) Auditor (`v1260-fda-21cfr11-gxp-eres-audit`):**
  - Added FDA 21 CFR Part 11 & GxP ERES, CSA/CSV Validation & Audit-Trail Integrity Auditor (`GET /api/v1/contracts/fda-21cfr11-gxp-eres-audit` + `?format=md`), backed by `k_fda_21cfr11_gxp_systems` and demo seed data.
- **Enterprise Network & Firewall ADC / IGP / Multicast / GitOps Suite (`v1270-fw-adc-igp-multicast-gitops-suite`):**
  - ADC / Load Balancer HTTP Request-Smuggling, SSL Offload & Backend-mTLS Auditor.
  - IGP (OSPF / IS-IS) Routing Authentication, Passive-Interface & Adjacency Auditor.
  - Multicast (PIM-SM / IGMPv3 / MLDv2) Snooping, RP Filtering & Flood Guard Auditor.
  - Network GitOps / IaC (Terraform / Ansible / Batfish) Pre-Flight & Drift Auditor.

## 12.7.0-beta.1 (2026-12-25) — Triple-Bot Sweep (HISTORIC 300 Combined Posture Domains & Pillars + EU AI Act + NTP/MPLS/WireGuard/SAN Suite)

### Highlights
- **HISTORIC 200-Pillar Enterprise Server Posture Milestone — 300 Combined Posture Domains & Pillars (100 Network + 200 Server, `v1260-server-posture-200p-milestone`):**
  - Added Board-Level Server Pillars 196–200 (Subnet/IPAM Reconciliation, Ticket SLA & Vendor Escalation Hygiene, Circuit-Contract-Capacity Alignment, Entitlement/License True-Up, and Executive 200-Pillar Server Posture Readiness) completing 200 Server Posture Pillars and 300 Combined Posture Domains & Pillars.
- **EU AI Act (Regulation 2024/1689) High-Risk AI System Auditor (`v1250-eu-ai-act-highrisk-audit`):**
  - Added EU AI Act High-Risk AI System Registry, Conformity Assessment, Fundamental Rights Impact Assessment (FRIA), Human Oversight & Post-Market Monitoring Auditor (`GET /api/v1/contracts/eu-ai-act-highrisk-audit` + `?format=md`), backed by `k_eu_ai_act_systems` and demo seed data.
- **Enterprise Network & Firewall NTP / MPLS / WireGuard / SAN Suite (`v1260-fw-ntp-mpls-wireguard-san-suite`):**
  - Authenticated NTP / NTS / PTP Time-Sync Integrity & Stratum Drift Auditor.
  - MPLS L3VPN VRF Route-Target Leak, Inter-VRF Firewall & PE Hardening Auditor.
  - WireGuard Mesh Overlay, Ephemeral Key Rotation & Peer-ACL Auditor.
  - SAN Storage Fabric (Fibre Channel / iSCSI / NVMe-oF) Zoning & Air-Gap Auditor.

## 12.6.0-beta.1 (2026-12-25) — Triple-Bot Sweep (295 Combined Posture Domains & Pillars + NERC CIP + Microseg/NPB/IPv6/LEO-5G Suite)

### Highlights
- **195-Pillar Enterprise Server Posture Milestone — 295 Combined Posture Domains & Pillars (100 Network + 195 Server, `v1250-server-posture-195p-milestone`):**
  - Added Cross-Table Server Pillars 191–195: KEV Blast-Radius, EOL Compliance Exposure, Change-Incident Stability, Cloud Orphan Run-Rate, and Privileged Audit Integrity.
- **NERC CIP (CIP-002 through CIP-014) Critical Infrastructure BES/ESP Auditor (`v1240-nerc-cip-bes-esp-audit`):**
  - Added NERC CIP BES Cyber System, ESP/PSP Perimeter, 35-Day Patch Evaluation & CIP-013 Supply-Chain Risk Auditor (`GET /api/v1/contracts/nerc-cip-bes-esp-audit` + `?format=md`), backed by `k_nerc_cip_bes_systems` and demo seed data.
- **Enterprise Network & Firewall Microseg / NPB-TAP / IPv6 / LEO-5G Suite (`v1250-fw-milestone-125-mega-suite`):**
  - Zero-Trust Host Microsegmentation & Workload Firewall Policy Auditor.
  - Network Packet Broker (NPB), Optical TAP & NDR Visibility Fabric Auditor.
  - IPv6 Dual-Stack Firewall Policy Parity, RA-Guard & NDP Security Auditor.
  - Satellite (LEO/Starlink) & Private 5G/LTE WAN Failover Security Auditor.

## 12.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone (290 Combined Posture Domains & Pillars + FastAPI Lifespan Scale Fix + DDoS/RA-VPN/VoIP-SBC/802.1X NAC Suite)

### Highlights
- **190-Pillar Enterprise Server Posture Milestone — 290 Combined Posture Domains & Pillars (100 Network + 190 Server, `v1220-server-posture-190p-milestone`):**
  - Added Server Pillars 186–190: CAB Change & Runbook Playbooks, Core Compliance & Findings SLA, IT Contract / Vendor / Budget Governance, IT Project / Task / RACI Delivery, and Alerts / Catalog / Settings Posture.
- **Platform Scale Fix (`app/p4/__init__.py`):**
  - Eliminated FastAPI's O(N) `merged_lifespan` recursion depth on stateless `p4` routers so MMIT scales past 470+ modules cleanly without hitting `RecursionError`.
- **Enterprise Network & Firewall DDoS / RA-VPN / VoIP-SBC / 802.1X NAC Suite (`v1240-fw-ddos-vpn-voip-nac-suite`):**
  - DDoS Volumetric Scrubbing, BGP RTBH & FlowSpec Mitigation Auditor.
  - Remote-Access VPN MFA, Device-HIP Posture & Split-Tunnel Auditor.
  - VoIP / SIP Trunking SBC, SIPS-TLS/SRTP & Toll-Fraud Shield Auditor.
  - Campus 802.1X NAC, Closed-Mode Enforcement & Rogue-Port Quarantine Auditor.
- **Signed Milestone Rollup (since `mmit-v12.0.0-beta.1`):**
  - Includes 185- & 190-Pillar Server Posture milestones (290 combined domains & pillars), CJIS v5.9.5 / IRS Pub 1075 / StateRAMP Auditor, GLBA Safeguards Rule & NYDFS 23 NYCRR Part 500 Financial Services Auditor, Enterprise Certification Pack v9 & Buyer GTM Refresh, and 12 new Enterprise Firewall/Network Auditors across IPS/SD-WAN/Syslog-TLS/EVPN, HA/OOB/DoH-DoT/Guest Wi-Fi, and DDoS/RA-VPN/VoIP-SBC/802.1X NAC.

## 12.4.0-beta.1 (2026-12-25) — Enterprise Certification Pack v9 & Buyer GTM Refresh

### Highlights
- **Enterprise Certification Pack v9 & Buyer GTM / Testing Matrix Refresh (`v1200-cert-pack-v9-gtm-refresh`):**
  - Extended `GET /api/v1/exec/enterprise-certification-pack` with `v9_milestone` (`12.0.0-beta.1`) and live `v9_regulated_enterprise_rollups` across SOX 404 ITGC, HIPAA / HITECH BAA, PCI-DSS v4.0.1, FedRAMP Rev 5 ConMon, CMMC 2.0 SPRS, and ISO/IEC 27001:2022 ISMS & SOC 2 Type II while preserving all v1–v8 keys.
  - Refreshed `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, `docs/EXECUTIVE-OVERVIEW.md`, `docs/COMPETITIVE-BATTLECARD.md`, and `docs/TESTING-MATRIX.md`.

## 12.3.0-beta.1 (2026-12-25) — Firewall HA, OOB Console, DoH/DoT Sinkhole & Guest Wi-Fi Suite

### Highlights
- **Enterprise Network & Firewall HA / OOB / DoH-DoT / Guest Wi-Fi Suite (`v1230-fw-ha-oob-doh-guestwifi-suite`):**
  - Firewall HA Cluster Stateful-Failover, Split-Brain & Parity Auditor (`POST /api/v1/network/fw-ha-stateful-failover-parity/audit` + `.md`).
  - Out-of-Band (OOB) Console Server, Cellular Failover & Serial Break-Glass Auditor (`POST /api/v1/network/oob-console-server-lte-breakglass/audit` + `.md`).
  - DoH / DoT Bypass Prevention, Internal Resolver Pinning & Sinkhole Auditor (`POST /api/v1/network/doh-dot-bypass-resolver-sinkhole/audit` + `.md`).
  - Guest Wi-Fi Captive Portal, L2 Client Isolation & Bandwidth-QoS Auditor (`POST /api/v1/network/guest-wifi-client-iso-captive/audit` + `.md`).

## 12.2.0-beta.1 (2026-12-25) — Double-Bot Sweep (GLBA/NYDFS-500 FinServ + IPS/SD-WAN/Syslog-TLS/EVPN Suite)

### Highlights
- **GLBA Safeguards Rule & NYDFS 23 NYCRR Part 500 Financial Services Auditor (`v1190-glba-nydfs500-finserv-audit`):**
  - Added GLBA Safeguards Rule (16 CFR Part 314) & NYDFS 23 NYCRR Part 500 Financial Services Cybersecurity, Qualified Individual Board Report, 72-Hour Incident SLA & Annual CISO Certification Auditor (`GET /api/v1/contracts/glba-nydfs500-finserv-audit` + `?format=md`), backed by `k_glba_nydfs500_programs` and demo seed data.
- **Enterprise Network & Firewall IPS / SD-WAN / Syslog-TLS / EVPN Suite (`v1220-fw-ips-sdwan-syslog-evpn-suite`):**
  - Inline IPS / IDS CVE Signature Freshness & Blocking Auditor.
  - SD-WAN Overlay VRF, DIA & Control-Plane Certificates Auditor.
  - Firewall Syslog-over-TLS (RFC 5425) Pipeline Auditor.
  - Data-Center VXLAN / EVPN VTEP & Underlay Isolation Auditor.

## 12.1.0-beta.1 (2026-12-25) — Double-Bot Sweep (285 Combined Posture Domains & Pillars + CJIS/IRS-1075/StateRAMP)

### Highlights (285 Combined Posture Domains & Pillars — 100 Network + 185 Server)
- **185-Pillar Enterprise Server Posture Milestone (`v1200-server-posture-185p-milestone`, Pillars 181–185):**
  - Expanded core server telemetry, TLS certificate inventory, CVE KEV SLA, CMDB EOL & cloud cost/account hygiene posture checks (`app/p4/grc.py`).
- **CJIS v5.9.5, IRS Publication 1075 (FTI) & StateRAMP / GovRAMP Auditor (`v1180-cjis-irs1075-stateramp-audit`):**
  - Added public-sector assurance auditor (`GET /api/v1/contracts/cjis-irs1075-stateramp-audit` + `?format=md`), backed by `k_cjis_irs1075_stateramp_enclaves` and demo seed data.

## 12.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone Release (280 Combined Posture Domains & Pillars)

### Highlights (280 Combined Posture Domains & Pillars — 100 Network + 180 Server)
- **180-Pillar Enterprise Server Posture Milestone (`v1180-server-posture-180p-milestone`, Pillars 176–180):**
  - Pillar 176 — Change Journal & Backout Evidence (`app/p4/records.py`).
  - Pillar 177 — Report Catalog & Alert Threshold Hygiene (`app/p4/repcatalog.py`).
  - Pillar 178 — RFP Shred Custody & Requirement Traceability (`app/p4/rfpshred.py`).
  - Pillar 179 — IPAM & Switchport VLAN-1 Hygiene (`app/p4/grc.py`).
  - Pillar 180 — Circuit, Entitlement & Ansible Drift Posture (`app/p4/grc.py`).
- **ISO/IEC 27001:2022 ISMS & SOC 2 Type II Readiness Auditor (`v1170-iso27001-soc2-isms-audit`):**
  - Added ISO/IEC 27001:2022 ISMS & SOC 2 Type II Continuous Control, Surveillance Audit, Statement of Applicability (SoA) & Bridge-Letter Readiness Auditor (`GET /api/v1/contracts/iso27001-soc2-isms-audit` + `?format=md`), backed by `k_iso27001_soc2_isms_programs` and demo seed data.
- **Enterprise Network & Firewall Enclave / Mgmt API / PrivateLink / BGP Suite (`v1210-fw-enclave-gnmi-privlink-bgp-suite`):**
  - Regulated Enclave (PCI CDE / HIPAA / CMMC CUI) Segmentation Auditor.
  - SNMPv3 / NETCONF / RESTCONF / gNMI Management API Hardening Auditor.
  - Cloud PrivateLink / VPC-Endpoint Storage-Exfiltration Policy Auditor.
  - Edge BGP Max-Prefix, GTSM & Bogon Hardening Auditor.
- **Cumulative Milestone Rollup (`11.6.0-beta.1` → `12.0.0-beta.1`):**
  - Ships 15 new Server Posture Pillars (166–180), FedRAMP Rev 5 ConMon/3PAO, CMMC 2.0 SPRS/CUI Enclave, ISO 27001:2022/SOC 2 Type II, and 24 new Enterprise Network & Firewall Auditors.
  - Signed with the MMIT Ed25519 release key and published as GitHub Prerelease `mmit-v12.0.0-beta.1`.

## 11.9.0-beta.1 (2026-12-25) — Double-Bot Sweep (275 Combined Posture Domains & Pillars + Milestone-12 Firewall Mega-Suite)

### Highlights (275 Combined Posture Domains & Pillars — 100 Network + 175 Server)
- **175-Pillar Enterprise Server Posture Milestone (`v1170-server-posture-175p-milestone`, Pillars 171–175):**
  - Pillar 171 — BD Capture Gate E-Signature & SAM Feed Hygiene (`app/p4/bdcapture.py`).
  - Pillar 172 — Contract CLIN Funding, Modification Custody & CPARS SLA (`app/p4/kcontracts.py`).
  - Pillar 173 — Opportunity Radar Source TLS & Watchlist Hygiene (`app/p4/opportunity_radar.py`).
  - Pillar 174 — Pricing Model Indirect-Rate, BOE & Benchmark Freshness (`app/p4/pricing.py`).
  - Pillar 175 — Proposal Content Library, Past Performance & Key Personnel (`app/p4/propcontent.py`).
- **Firewall & Network Mega-Suite (`v1200-fw-milestone-12-mega-suite`):**
  - Firewall Rulebase Shadow, Unused & Bloat Hygiene Auditor.
  - Multi-Cloud Transit Hub East-West Inspection Auditor.
  - OT / ICS Purdue Data Diode Unidirectional Gateway Auditor.
  - DDI / IPAM / DHCP Rogue Lease & Exhaustion Guard Auditor.

## 11.8.0-beta.1 (2026-12-25) — Double-Suite Network & Firewall Sweep (8 Enterprise Auditors)

### Highlights
- **Network Device AAA, DNSSEC, WAF OWASP CRS & Config Drift Suite (`v1170-fw-aaa-dnssec-waf-drift-suite`):**
  - Network Device AAA (TACACS+ / RADSEC / Command Accounting) Auditor.
  - Authoritative DNSSEC, AXFR-TSIG & Dangling-CNAME Auditor.
  - WAF OWASP CRS Virtual-Patching SLA Auditor.
  - Network Config Backup, Encrypted Vault & STIG Drift Auditor.
- **SWG Shadow-AI, PAM Bastion, Email Perimeter & Optical WAN Suite (`v1180-fw-swg-pam-email-wan-suite`):**
  - SWG TLS-Decrypt, DLP & Shadow-AI Egress Auditor.
  - PAM Bastion SSH / RDP Session-Recording Auditor.
  - Email Perimeter DMARC, MTA-STS, DANE & TLS-RPT Auditor.
  - Carrier WAN Optical L1 / MACsec & Physical Diversity Auditor.

## 11.7.0-beta.1 (2026-12-25) — Double-Bot Sweep (CMMC 2.0 SPRS CUI Enclave + SASE/NetFlow/CNI/TLS1.3 Suite)

### Highlights
- **Enterprise CMMC 2.0 / DFARS SPRS & CUI Enclave Auditor (`v1150-cmmc-sprs-cui-enclave-audit`):**
  - Added CMMC 2.0 / DFARS 252.204-7019/7020/7021 SPRS Score Currency, Annual Executive Affirmation, C3PAO / DIBCAC CUI Enclave Certification & 180-Day Conditional POA&M Auditor (`GET /api/v1/contracts/cmmc-sprs-cui-enclave-audit` + `?format=md`), backed by `k_cmmc_sprs_enclaves` and demo seed data.
- **Firewall & Network Suite (`v1160-fw-sase-netflow-cni-tls13-suite`):**
  - SASE / ZTNA Private-App Connector Posture Auditor.
  - NetFlow / IPFIX / sFlow East-West Telemetry Collector Auditor.
  - Kubernetes CNI NetworkPolicy Default-Deny & IMDS Egress Auditor.
  - External TLS 1.3 Cipher, HSTS & Certificate Transparency Log Monitor Auditor.

## 11.6.0-beta.1 (2026-12-25) — Triple-Bot Sweep (270 Combined Posture Domains & Pillars)

### Highlights (270 Combined Posture Domains & Pillars — 100 Network + 170 Server)
- **170-Pillar Enterprise Server Posture Milestone (`v1140-server-posture-170p-milestone`, Pillars 166–170):**
  - Pillar 166 — Procurement & Asset Disposal Custody (`app/p4/finproc.py`).
  - Pillar 167 — P2P Delegation & Budget Governance (`app/p4/p2p.py`).
  - Pillar 168 — SAM.gov Entity Intelligence Hygiene (`app/p4/intel.py`).
  - Pillar 169 — Capture Plan Gate Governance (`app/p4/capture.py`).
  - Pillar 170 — Proposal Pipeline & Contract Governance (`app/p4/proposals.py`).
- **Enterprise FedRAMP Rev 5 ConMon & 3PAO Auditor (`v1130-fedramp-conmon-3pao-audit`):**
  - Added FedRAMP Rev 5 Continuous Monitoring (ConMon), 3PAO Annual Assessment, Significant Change Request (SCR) & 30/90/180-Day POA&M SLA Auditor (`GET /api/v1/contracts/fedramp-conmon-3pao-audit` + `?format=md`), backed by `k_fedramp_conmon_packages` and demo seed data.
- **Firewall & Network Mega-Suite (`v1150-fw-milestone-115-mega-suite`):**
  - Zero-Trust API Gateway GraphQL / gRPC WAF Perimeter Auditor.
  - Enterprise WAN Site-to-Site IPsec / IKEv2 Crypto & PFS Auditor.
  - Edge WAF Bot Management & AI-Scraper / ATO Shield Auditor.
  - Campus L2 Switch DHCP-Snooping, DAI & BPDU-Guard Auditor.

## 11.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone Release

### Highlights (265 Combined Posture Domains & Pillars — 100 Network + 165 Server)
- **165-Pillar Enterprise Server Posture Milestone (`v1130-server-posture-165p-milestone`, Pillars 161–165):**
  - Pillar 161 — Program Management RAID & Gate Governance (`app/p4/pm.py`).
  - Pillar 162 — Custom Report Builder PII & Export Governance (`app/p4/report_builder.py`).
  - Pillar 163 — OCR Pipeline Integrity & Custody (`app/p4/ocr.py`).
  - Pillar 164 — Timekeeping DCAA Approval & Floor-Check Hygiene (`app/p4/timekeep.py`).
  - Pillar 165 — HR Offboarding & Access Revocation SLA (`app/p4/hr.py`).
- **Firewall & Network Enterprise Suite (`v1130-fw-pqc-iiot-cloudfw-ndr-suite`):**
  - Post-Quantum (ML-KEM) Hybrid TLS & IPsec Readiness Auditor (`POST /api/v1/network/pqc-mlkem-hybrid-tls-ipsec-readiness/audit` + `.md`).
  - Industrial IIoT OPC-UA / MQTT Broker & Historian DMZ Auditor (`POST /api/v1/network/iiot-opcua-mqtt-broker-historian-dmz/audit` + `.md`).
  - Cloud Egress NAT Gateway & Central FQDN Inspection Firewall Auditor (`POST /api/v1/network/cloud-egress-nat-central-inspection-fw/audit` + `.md`).
  - Network Packet Broker (NPB), TAP & NDR Sensor Visibility Auditor (`POST /api/v1/network/npb-tap-ndr-sensor-visibility-audit/audit` + `.md`).
- **Cumulative Milestone Rollup (`11.1.0-beta.1` → `11.5.0-beta.1`):**
  - Added HIPAA / HITECH Security Rule & BAA ePHI Safeguards Auditor (`11.2.0-beta.1`) and PCI-DSS v4.0.1 Merchant/Service-Provider AoC & CDE Segmentation Auditor (`11.4.0-beta.1`).
  - Added 16 new Enterprise Firewall & Network Auditors across AI/LLM/MCP Egress, Zero-Trust Microsegmentation, Protective DNS DGA, Hybrid PKI OCSP/CRL, Private 5G/CBRS, BGP Flowspec, GSLB ADC TLS Parity, DB Proxy SQL FW, NTP/NTS/PTPv2, IPv6 Dual-Stack RA-Guard, K8s Service Mesh SPIFFE mTLS, SSL VPN FIDO2 Hardening, PQC ML-KEM, IIoT OPC-UA/MQTT, Cloud Egress Central FW, and NPB/TAP/NDR Visibility.

## 11.4.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise PCI-DSS v4.0.1 Merchant & Service-Provider AoC Auditor (`v1110-pci-dss-v4-merchant-aoc-audit`):**
  - Added PCI-DSS v4.0.1 Merchant & Service-Provider Attestation of Compliance (AoC), Quarterly ASV Scan, CDE Segmentation & Req 6.4.3 / 11.6.1 Payment-Page Script Integrity Auditor (`GET /api/v1/contracts/pci-dss-v4-merchant-aoc-audit` + `?format=md`, IDs + crosswalks only), backed by `k_pci_dss_v4_environments` and demo seed data.

## 11.3.0-beta.1 (2026-12-25)

### Highlights (260 Combined Posture Domains & Pillars — 100 Network + 160 Server)
- **160-Pillar Enterprise Server Posture Milestone (`v1100-server-posture-160p-milestone`, Pillars 156–160):**
  - Pillar 156 — Vulnerability Scan Fleet & KEV Hygiene (`app/p4/vulnscan.py`).
  - Pillar 157 — RBAC Template & IdP Group Hygiene (`app/p4/rbac.py`).
  - Pillar 158 — POA&M Slippage & Remediation SLA (`app/p4/poam.py`).
  - Pillar 159 — Policy Diff Exposure Governance (`app/p4/policy_diff.py`).
  - Pillar 160 — Network-Intel RPKI & Prefix Freshness (`app/p4/net_intel.py`).
- **Firewall & Network Enterprise Suite (`v1120-fw-nts-ipv6-mesh-sslvpn-suite`):**
  - NTP / NTS / PTPv2 Time-Sync Perimeter Auditor (`POST /api/v1/network/ntp-nts-ptpv2-time-sync-perimeter/audit` + `.md`).
  - IPv6 Dual-Stack NDP RA-Guard & DHCPv6 Security Parity Auditor (`POST /api/v1/network/ipv6-dualstack-raguard-dhcpv6-parity/audit` + `.md`).
  - Kubernetes Service Mesh (Istio / Cilium) SPIFFE mTLS & L7 AuthZ Auditor (`POST /api/v1/network/k8s-service-mesh-spiffe-mtls-authz/audit` + `.md`).
  - SSL VPN Gateway FIDO2 / WebAuthn & Zero-Day Hardening Auditor (`POST /api/v1/network/sslvpn-gateway-fido2-zeroday-hardening/audit` + `.md`).

## 11.2.0-beta.1 (2026-12-25)

### Highlights
- **Enterprise HIPAA / HITECH BAA & ePHI Safeguards Auditor (`v1090-hipaa-hitech-baa-phi-audit`):**
  - Added HIPAA / HITECH Security Rule (45 CFR Part 164), BAA Subcontractor Governance, ePHI Safeguards (6-Year Audit Retention, Encryption, Annual SRA) & 60-Day HHS OCR Breach Notification SLA Auditor (`GET /api/v1/contracts/hipaa-hitech-baa-phi-audit` + `?format=md`), backed by `k_hipaa_baa_ephi_systems` and demo seed data.

## 11.1.0-beta.1 (2026-12-25)

### Highlights (8 New Enterprise Firewall & Network Auditors)
- **Firewall & Network Mega-Suite (`v1100-fw-milestone-11-mega-suite`):**
  - AI / LLM / MCP Agent Egress Firewall Auditor (`POST /api/v1/network/ai-llm-mcp-agent-egress-firewall/audit` + `.md`).
  - Zero-Trust Microsegmentation Host East-West Policy Auditor (`POST /api/v1/network/zt-microsegmentation-host-ew-policy/audit` + `.md`).
  - Cloud Protective DNS Firewall DGA / NRD / C2 Beaconing Auditor (`POST /api/v1/network/dns-firewall-dga-nrd-c2-beaconing/audit` + `.md`).
  - Hybrid PKI OCSP Stapling & CRL Revocation Reachability Auditor (`POST /api/v1/network/pki-ocsp-stapling-crl-revocation-net/audit` + `.md`).
- **Firewall & Network Carrier/Edge/DB Suite (`v1110-fw-p5g-bgp-gslb-dbproxy-suite`):**
  - Private 5G / CBRS MEC Slice Isolation Auditor (`app/p4/fw_enterprise_private_5g_cbrs_mec_slice_isolation_auditor.py`).
  - BGP Peering RPKI / Flowspec / RTBH Filter Auditor (`app/p4/fw_enterprise_bgp_flowspec_rtbh_peering_filter_auditor.py`).
  - GSLB / ADC Anycast Failover & TLS Parity Auditor (`app/p4/fw_enterprise_load_balancer_gslb_anycast_failover_tls_auditor.py`).
  - Database Proxy Wire-TLS & SQL Firewall Auditor (`app/p4/fw_enterprise_database_proxy_wire_tls_sql_firewall_auditor.py`).

## 11.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone Release

### Highlights (255+ Combined Posture Domains & Pillars + Enterprise SOX 404 ITGC/ICFR)
- **Enterprise SOX 404 ITGC & ICFR Auditor (`v1080-sox-itgc-icfr-audit`):**
  - Added PCAOB AS 2201 / COSO 2013 IT General Controls, Segregation of Duties (SoD), Quarterly User Access Review (UAR), Change Management & External Audit Readiness auditor (`GET /api/v1/contracts/sox-itgc-icfr-audit` + `?format=md`), backed by `k_sox_itgc_systems` and demo seed data.
- **Cumulative Milestone Rollup (`10.6.0-beta.1` → `11.0.0-beta.1`):**
  - **155-Pillar Enterprise Server Posture (`255` Combined Posture Domains & Pillars):** Added Pillars 141–155 (FIM, Host FW, PAM, Patching, OS Hardening, DCIM Rack/Power, Evidence Chain, ITSM SLA, KB Runbooks, Asset Lifecycle EOS, Cloud Inventory Posture, Catalog Fulfillment, Customer Directory/ChargeCode, Exec Board Pack Custody, Milestone Notice Delivery).
  - **16 New Enterprise Firewall & Network Auditors:** MPLS/L3VPN, CDN Origin-Shield, UC/SIP SBC, 802.1X NAC, WireGuard/Tailscale Mesh VPN ACL, VDI/DaaS Perimeter, Self-Hosted CI/CD Runner Signing, Wi-Fi 6E WIPS Rogue AP, Anycast BGP DDoS Scrubbing, MFT AS2/SFTP DMZ DLP, CCTV/Badge PoE IoT VLAN, SaaS CASB Tenant-Restriction Headers, DCI Dark-Fiber MACsec, HTTP/3 QUIC Bypass, Deception Honeypot VLAN, and LEO/5G WAN Failover.
  - **Certification Pack v8 & Buyer GTM Refresh:** Updated Executive Scorecard, Competitive Battlecard, Executive Overview, GovCon Capture-to-Delivery, and Testing Matrix.

## 10.9.0-beta.1 (2026-12-25)

### Highlights (255 Combined Posture Domains & Pillars — 100 Network + 155 Server)
- **155-Pillar Enterprise Server Posture Milestone (`v1070-server-posture-155p-milestone`, Pillars 151–155):**
  - Pillar 151 — Cloud Inventory Posture Hygiene (`app/p4/cloud_posture.py`).
  - Pillar 152 — Catalog Fulfillment Hygiene (`app/p4/catfulfill.py`).
  - Pillar 153 — Customer Directory & Charge-Code Hygiene (`app/p4/custdir.py`).
  - Pillar 154 — Executive Board Pack Custody Hygiene (`app/p4/execdash.py`).
  - Pillar 155 — Milestone Notice Delivery Hygiene (`app/p4/milestones.py`).
- **Firewall & Network Enterprise Suite (`v1080-fw-dci-quic-deception-leo5g-suite`):**
  - DCI Dark-Fiber MACsec AES-256-GCM Auditor (`POST /api/v1/network/dci-dark-fiber-macsec-aes256/audit` + `.md`).
  - HTTP/3 QUIC (UDP/443) Inspection Bypass Auditor (`POST /api/v1/network/http3-quic-udp443-inspection-bypass/audit` + `.md`).
  - Network Deception Honeypot & Canary VLAN Containment Auditor (`POST /api/v1/network/deception-honeypot-canary-vlan-containment/audit` + `.md`).
  - LEO Satellite (Starlink) & LTE/5G WAN Failover Security Auditor (`POST /api/v1/network/leo-satellite-5g-wan-failover-security/audit` + `.md`).

## 10.8.0-beta.1 (2026-12-25)

### Highlights
- **Certification Pack v8 & Buyer GTM Refresh (`v950-cert-pack-v8-gtm-refresh`):**
  - Updated `app/p4/exec_scorecard.py` with Certification Pack v8 readiness & executive GTM metrics.
  - Refreshed `docs/EXECUTIVE-OVERVIEW.md`, `docs/COMPETITIVE-BATTLECARD.md`, `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, and `docs/TESTING-MATRIX.md`.
- **Firewall & Network Enterprise Suite (`v1070-fw-ddos-mft-cctv-casb-suite`):**
  - Anycast BGP DDoS Scrubbing & GRE Return Tunnel Auditor (`POST /api/v1/network/anycast-ddos-scrubbing-gre-return/audit` + `.md`).
  - Managed File Transfer (AS2/SFTP) DMZ & DLP Gateway Auditor (`POST /api/v1/network/mft-as2-sftp-dmz-dlp-gateway/audit` + `.md`).
  - Physical Security Smart-Building CCTV, Badge & PoE IoT VLAN Isolation Auditor (`POST /api/v1/network/physical-security-cctv-badge-iot-vlan/audit` + `.md`).
  - SaaS CASB Tenant-Restriction Proxy Header Auditor (`POST /api/v1/network/saas-casb-tenant-restriction-headers/audit` + `.md`).

## 10.7.0-beta.1 (2026-12-25) — Historic 250 Combined Posture Domains & Pillars

### Highlights (250 Combined Posture Domains & Pillars — 100 Network + 150 Server)
- **150-Pillar Enterprise Server Posture Milestone (`v1060-server-posture-150p-milestone`, Pillars 146–150):**
  - Pillar 146 — DCIM Rack & Power Capacity Hygiene (`app/p4/dcim.py`).
  - Pillar 147 — Evidence Chain Evaluation Hygiene (`app/p4/evidence.py`).
  - Pillar 148 — ITSM Service SLA Hygiene (`app/p4/itsm.py`).
  - Pillar 149 — Knowledge Base Runbook Currency (`app/p4/kb.py`).
  - Pillar 150 — Asset Lifecycle & EOS Risk Hygiene (`app/p4/lifecycle.py`).
- **Firewall & Network Enterprise Suite (`v1060-fw-meshvpn-vdi-cicd-wifi6e-suite`):**
  - WireGuard / Tailscale Mesh VPN ACL Auditor (`POST /api/v1/network/mesh-vpn-wireguard-tailscale-acl/audit` + `.md`).
  - VDI / DaaS Citrix & AVD RDP/Clipboard Perimeter Auditor (`POST /api/v1/network/vdi-daas-citrix-avd-perimeter/audit` + `.md`).
  - Self-Hosted CI/CD Runner Signing & Egress Perimeter Auditor (`POST /api/v1/network/selfhosted-cicd-runner-signing-perimeter/audit` + `.md`).
  - Enterprise Wi-Fi 6E / WPA3-Enterprise & Rogue AP WIPS Auditor (`POST /api/v1/network/wifi6e-wpa3-enterprise-wips-rogue-ap/audit` + `.md`).

## 10.6.0-beta.1 (2026-12-25)

### Highlights (245 Combined Posture Domains & Pillars — 100 Network + 145 Server)
- **145-Pillar Enterprise Server Posture Milestone (`v1040-server-posture-145p-milestone`, Pillars 141–145):**
  - Pillar 141 — FIM Baseline & Tamper Alert Hygiene (`app/p4/fim.py`).
  - Pillar 142 — Host Firewall Governance Hygiene (`app/p4/hostfw.py`).
  - Pillar 143 — PAM Checkout & Break-Glass Hygiene (`app/p4/pam.py`).
  - Pillar 144 — Server Patching Fleet Hygiene (`app/p4/patching.py`).
  - Pillar 145 — OS Hardening Run Hygiene (`app/p4/harden.py`).
- **Firewall & Network Enterprise Mega-Suite (`v1050-fw-milestone-105-mega-suite`):**
  - Enterprise MPLS / L3VPN VRF Route-Leak & Carrier-Edge Hardening Auditor (`POST /api/v1/network/mpls-l3vpn-vrf-route-leak-isolation/audit` + `.md`).
  - CDN Cache-Poisoning, Request-Smuggling & Origin-Shield Hardening Auditor (`POST /api/v1/network/cdn-cache-poisoning-origin-shield/audit` + `.md`).
  - Enterprise UC / SIP Trunk SBC TLS+SRTP & Toll-Fraud Perimeter Auditor (`POST /api/v1/network/uc-sip-sbc-tls-srtp-toll-fraud/audit` + `.md`).
  - Campus 802.1X / EAP-TLS NAC & Dynamic Quarantine VLAN Enforcement Auditor (`POST /api/v1/network/campus-8021x-eaptls-nac-quarantine/audit` + `.md`).

## 10.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone

### Highlights (240 Combined Posture Domains & Pillars — 100 Network + 140 Server)
- **140-Pillar Enterprise Server Posture Milestone (`v1010-server-posture-140p-milestone`, Pillars 136–140):**
  - Pillar 136 — FortiGate Firmware Upgrade Execution & HA Safety Hygiene (`GET /api/v1/compliance/fortigate-upgrade-exec-audit`).
  - Pillar 137 — Firewall Rulebase Analysis & Risk Hygiene (`GET /api/v1/compliance/fw-rulebase-analysis-audit`).
  - Pillar 138 — Passkey Credential Attestation & Sign-Count Integrity (`GET /api/v1/compliance/passkey-credential-integrity-audit`).
  - Pillar 139 — Workforce Directory & Operational Team Ownership Hygiene (`GET /api/v1/compliance/people-team-ownership-audit`).
  - Pillar 140 — Tenant Onboarding & Org Assignment Governance Hygiene (`GET /api/v1/compliance/tenant-onboarding-hygiene-audit`).
- **Cumulative Milestone Rollup since Signed `10.0.0-beta.1`:**
  - 16 Enterprise Firewall & Network Auditors across SIEM Syslog-TLS/eBPF/M&A/DNS-RPZ (`10.1.0`), Win Lateral/PrivateLink/SD-WAN-DIA/PCI-HSM (`10.2.0`), EVPN-VXLAN/PAC-WPAD/SCADA-DPI/WAF-ATO (`10.3.0`), and BMC-OOB/K8s-Ingress/Backup-Ransomware/Public-DNS-CAA-MTA-STS (`10.4.0`).

## 10.4.0-beta.1 (2026-12-25)

### Highlights
- **Firewall & Network Enterprise Suite (`v1030-fw-bmc-k8singress-backup-caa-suite`):**
  - Out-of-Band Server BMC / iDRAC / iLO / IPMI Network Hardening Auditor (`POST /api/v1/network/bmc-idrac-ilo-ipmi-oob-hardening/audit` + `.md`).
  - Kubernetes Ingress / Gateway API External TLS, WAF & Rate-Limit Auditor (`POST /api/v1/network/k8s-ingress-gateway-api-tls-waf/audit` + `.md`).
  - Enterprise NAS & Backup Repository Anti-Ransomware Isolation Auditor (`POST /api/v1/network/nas-backup-repo-ransomware-isolation/audit` + `.md`).
  - Public Domain Trust Perimeter (CAA, MTA-STS, TLS-RPT & Subdomain Takeover) Auditor (`POST /api/v1/network/public-dns-caa-mta-sts-takeover/audit` + `.md`).

## 10.3.0-beta.1 (2026-12-25)

### Highlights
- **Firewall & Network Enterprise Suite (`v1020-fw-evpn-wpad-scada-ato-suite`):**
  - Data Center EVPN-VXLAN VTEP Authentication & Multi-Tenant VNI Isolation Auditor (`POST /api/v1/network/dc-evpn-vxlan-vtep-isolation/audit` + `.md`).
  - Enterprise Proxy PAC / WPAD Spoofing & SSL Bypass Perimeter Auditor (`POST /api/v1/network/proxy-pac-wpad-spoofing-hardening/audit` + `.md`).
  - Industrial SCADA Protocol DPI (Modbus / DNP3 / IEC-104) Firewall Auditor (`POST /api/v1/network/scada-dnp3-modbus-iec104-dpi/audit` + `.md`).
  - Edge WAF Credential-Stuffing, Account-Takeover & Origin Cloaking Auditor (`POST /api/v1/network/edge-waf-ato-credential-stuffing/audit` + `.md`).

## 10.2.0-beta.1 (2026-12-25)

### Highlights
- **Firewall & Network Enterprise Suite (`v1010-fw-lateral-privlink-sdwan-pci-suite`):**
  - Windows East-West Lateral Movement (SMB/RDP/WinRM) Perimeter Auditor (`POST /api/v1/network/win-lateral-smb-rdp-winrm-perimeter/audit` + `.md`).
  - Cloud PrivateLink / Private Endpoints & VPC Service Controls Auditor (`POST /api/v1/network/cloud-privatelink-vpc-service-controls/audit` + `.md`).
  - SD-WAN Direct Internet Breakout (DIA) & SSE/SWG Cloud Inspection Auditor (`POST /api/v1/network/sdwan-dia-sse-cloud-inspection/audit` + `.md`).
  - Payment HSM & PCI-DSS CDE Network Segmentation Auditor (`POST /api/v1/network/pci-cde-hsm-network-segmentation/audit` + `.md`).

## 10.1.0-beta.1 (2026-12-25)

### Highlights
- **Firewall & Network Enterprise Mega-Suite (`v1000-fw-milestone-10-mega-suite`):**
  - SIEM / SOAR Syslog-over-TLS 1.3 & mTLS Ingestion Perimeter Auditor (`POST /api/v1/network/siem-syslog-tls-ingestion-perimeter/audit` + `.md`).
  - eBPF Container Runtime Network & L7 Process-Identity Egress Auditor (`POST /api/v1/network/ebpf-runtime-container-network-guard/audit` + `.md`).
  - M&A / Divestiture Untrusted Network Interconnect & Quarantine DMZ Auditor (`POST /api/v1/network/ma-untrusted-interconnect-quarantine/audit` + `.md`).
  - Enterprise DNS RPZ, Split-Horizon & AXFR/TSIG Hardening Auditor (`POST /api/v1/network/dns-rpz-split-horizon-axfr/audit` + `.md`).

## 10.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone

### Highlights (235 Combined Posture Domains & Pillars — 100 Network + 135 Server)
- **135-Pillar Enterprise Server Posture Milestone (`v980-server-posture-135p-milestone`, Pillars 131–135):**
  - Pillar 131 — Cisco Catalyst Center / DNAC Sync Hygiene (`GET /api/v1/compliance/cisco-dnac-sync-hygiene-audit`).
  - Pillar 132 — Juniper Mist Cloud Sync Hygiene (`GET /api/v1/compliance/juniper-mist-sync-hygiene-audit`).
  - Pillar 133 — Cisco Meraki Fleet Sync Hygiene (`GET /api/v1/compliance/meraki-fleet-sync-hygiene-audit`).
  - Pillar 134 — Firewall Config Retrieval Freshness (`GET /api/v1/compliance/fw-retrieval-freshness-audit`).
  - Pillar 135 — Firewall Firmware Upgrade Execution Hygiene (`GET /api/v1/compliance/fw-upgrade-exec-hygiene-audit`).
- **Cumulative Milestone Rollup since Signed `9.5.0-beta.1`:**
  - Server Posture Pillars 111–135 (25 new pillars: NetBox DCIM, SAM Licenses, ISO 20000-1/ITIL v4, Path-Trace SPOF/HA, Infra Patch Plan, API Write-Gate Toggles, Asset Property Custody, POA&M & DR Currency, IPAM DHCP/DNS, Background Job Reliability, Crosswalk Attestations, NIST CSF 2.0 Profile Gap, NetFlow/IPFIX Exporters, IPsec Crypto, Vendor Diag Bundles, Cisco DNAC, Juniper Mist, Cisco Meraki, FW Retrieval Freshness, FW Firmware Upgrade Execution).
  - Enterprise & Federal Cloud Exit-Strategy, DORA Art. 28/30 ICT Portability & Egress Cost-Shock Auditor (`k_cloud_exit_portability_plans`).
  - 12 Enterprise Firewall & Network Auditors across PKI/TGW/5G/GraphQL, SAN/iSCSI/NVMe-oF/Webhook/JA4+/GSLB-BGP, and SSH CA Bastion/Smart-Building BMS/ICAP-DLP Proxy/Cloud NAT Reputation.

## 9.9.0-beta.1 (2026-12-25)

### Highlights (230 Combined Posture Domains & Pillars — 100 Network + 130 Server)
- **130-Pillar Enterprise Server Posture Milestone (`v970-server-posture-130p-milestone`, Pillars 126–130):**
  - Pillar 126 — Control Classification Hygiene (`GET /api/v1/compliance/control-classification-hygiene-audit`).
  - Pillar 127 — Automation Orchestration Hygiene (`GET /api/v1/compliance/automation-orchestration-hygiene-audit`).
  - Pillar 128 — NETCONF / Junos Hardening & Backup Hygiene (`GET /api/v1/compliance/netconf-hardening-backup-audit`).
  - Pillar 129 — Major Incident Report Custody (`GET /api/v1/compliance/mir-version-custody-audit`).
  - Pillar 130 — Legal & Policy Ack Compliance (`GET /api/v1/compliance/legal-ack-compliance-audit`).

## 9.8.0-beta.1 (2026-12-25)

### Highlights (225 Combined Posture Domains & Pillars — 100 Network + 125 Server)
- **125-Pillar Enterprise Server Posture Milestone (`v960-server-posture-125p-milestone`, Pillars 121–125):**
  - Pillar 121 — Crosswalk Attestation Currency (`GET /api/v1/compliance/crosswalk-attestation-currency-audit`).
  - Pillar 122 — NIST CSF 2.0 Profile Gap (`GET /api/v1/compliance/nist-csf-profile-gap-audit`).
  - Pillar 123 — NetFlow/IPFIX Exporter Hygiene (`GET /api/v1/compliance/flow-exporter-hygiene-audit`).
  - Pillar 124 — IPsec Tunnel Crypto Hygiene (`GET /api/v1/compliance/ipsec-tunnel-hygiene-audit`).
  - Pillar 125 — Vendor Diagnostic Bundle Hygiene (`GET /api/v1/compliance/vendor-diag-bundle-hygiene-audit`).
- **Firewall & Network Enterprise Suite (`v980-fw-ssh-bms-icap-nat-suite`):**
  - SSH Certificate Authority & Bastion Perimeter Auditor (`POST /api/v1/network/ssh-certificate-ca-bastion-portfwd/audit` + `.md`).
  - Smart-Building BMS/BACnet/HVAC & Badge VLAN Isolation Auditor (`POST /api/v1/network/building-bms-bacnet-hvac-badge-vlan/audit` + `.md`).
  - ICAP/DLP Web Proxy File-Inspection Auditor (`POST /api/v1/network/icap-dlp-web-proxy-file-inspection/audit` + `.md`).
  - Cloud NAT Gateway Egress & Static IP Reputation Auditor (`POST /api/v1/network/cloud-nat-egress-static-ip-reputation/audit` + `.md`).

## 9.7.0-beta.1 (2026-12-25)
- **DORA / Cloud Smart Third-Party Cloud Exit-Strategy & Portability Auditor (`v940-cloud-exit-portability-audit`):** Added cloud exit-strategy, data portability, and egress cost-shock auditor with live SQLite table and seeded demo data.
- **120-Pillar Enterprise Server Posture Milestone (`v950-server-posture-120p-milestone`):** Expanded `GET /api/v1/compliance/enterprise-server-posture` to 120 pillars (**220 Combined Posture Domains & Pillars: 100 Network + 120 Server**) with 5 new standalone `/api/v1/compliance/*` auditors.

## 9.6.0-beta.1 (2026-12-25)
- **PKI Auto-Enrollment, Cloud Transit Gateway Inspection, Private 5G/CBRS APN & GraphQL/gRPC Schema WAF Suite (`v950-fw-pki-tgw-5g-gql-suite`):** Added 4 enterprise network/API security auditors (`fw_pki_scep_est_acme_enrollment_perimeter_auditor`, `fw_cloud_transit_gateway_peering_inspection_auditor`, `fw_industrial_5g_private_lte_apn_perimeter_auditor`, `fw_api_graphql_grpc_schema_waf_enforcement_auditor`).

## 9.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone
- **NARA M-23-07 / SEC 17a-4 WORM Electronic Records & FOIA/DSR SLA Auditor (`v920-nara-foia-records-governance-audit`):** Added `GET /api/v1/contracts/nara-foia-records-governance-audit` (+ `?format=md`), `k_nara_foia_record_schedules`, and seeded demo data.
- **Software Supply-Chain Registry Egress, Cloud IMDSv2/SSRF Guard, Mainframe TN3270E/MQ Enclave & Zero-Trust Micro-Perimeter Drift Suite (`v940-fw-milestone-950-mega-suite`):** Added 4 flagship enterprise network/security auditors.
- **Ed25519-Signed GitHub Prerelease (`mmit-v9.5.0-beta.1`):** Consolidates all `9.1.0-beta.1` through `9.5.0-beta.1` additions (including the **200+ Combined Posture Domains & Pillars** milestone, Section 508/VPAT, GSA MAS PRC/MFC, NARA/FOIA, and 20 new enterprise network/security auditors) into a signed CycloneDX SBOM + tarball/wheel/installer prerelease.

## 9.4.0-beta.1 (2026-12-25)
- **Secrets Vault/KMS Perimeter, ERP Financial Enclave, OTel/Prometheus Observability & IPv6 RA-Guard Suite (`v930-fw-vault-erp-otel-v6ra-suite`):** Added 4 enterprise network/security auditors (`fw_secrets_vault_kms_network_perimeter_auditor`, `fw_erp_sap_oracle_financial_enclave_auditor`, `fw_observability_otel_prometheus_telemetry_auditor`, `fw_ipv6_ndp_ra_guard_slaac_hardening_auditor`).

## 9.3.0-beta.1 (2026-12-25)
- **GSA MAS PRC / MFC & IFF/TDR Pricing Compliance Auditor (`v910-gsa-prc-mfc-pricing-audit`):** Added `GET /api/v1/contracts/gsa-prc-mfc-pricing-audit` (+ `?format=md`), `k_gsa_prc_pricing_schedules`, and seeded demo data.
- **Cache TLS/ACL, IdP/SSO/RADIUS Proxy, AI/ML GPU Egress Isolation & Retail/Kiosk CDE Suite (`v920-fw-redis-idp-aigpu-kiosk-suite`):** Added 4 enterprise network auditors (`fw_redis_memcached_cache_tls_auth_auditor`, `fw_idp_sso_federation_radius_proxy_auditor`, `fw_ai_inference_gpu_cluster_egress_isolation_auditor`, `fw_branch_retail_kiosk_pos_pci_vlan_auditor`).

## 9.2.0-beta.1 (2026-12-25)
- **Database Wire TLS, Kafka mTLS, CI/CD Ephemeral Runner Egress & Print/MFP VLAN Isolation Suite (`v910-fw-db-kafka-cicd-mfp-suite`):** Added 4 enterprise network/workload isolation auditors (`fw_database_wire_tls_private_subnet_auditor`, `fw_kafka_event_bus_mtls_network_isolation_auditor`, `fw_cicd_runner_ephemeral_egress_firewall_auditor`, `fw_enterprise_print_mfp_iot_vlan_isolation_auditor`).

## 9.1.0-beta.1 (2026-12-25)
- **Section 508 / WCAG 2.2 AA & VPAT 2.5 Accessibility Procurement Auditor (`v880-section508-vpat-accessibility-audit`):** Added `GET /api/v1/contracts/section508-vpat-accessibility-audit` (+ `?format=md`), `k_section508_vpat_products`, and seeded demo data.
- **Multi-Cloud Parity, Tier-0 AD Perimeter, Immutable Backup Cyber-Vault & CNSA 2.0 Quantum-Safe Suite (`v900-fw-milestone-900-mega-suite`):** Added 4 enterprise network/security auditors (`fw_multi_cloud_firewall_policy_parity_auditor`, `fw_active_directory_ldaps_kerberos_perimeter_auditor`, `fw_backup_immutable_airgap_network_vault_auditor`, `fw_quantum_safe_bgp_macsec_ipsec_roadmap_auditor`).

## 9.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone
- **95-Pillar Enterprise Server Posture Milestone (`v880-server-posture-95p-milestone`):** Expanded `GET /api/v1/compliance/enterprise-server-posture` to 95 pillars (**195 Combined Posture Domains & Pillars: 100 Network + 95 Server**) with 5 new standalone `/api/v1/compliance/*` auditors: Cryptographic Audit Log Anchoring & Chain Integrity (Pillar 91), Automated Certificate Lifecycle & Push Hygiene (Pillar 92), Container Runtime Workload & Finding Security (Pillar 93), Data Center PDU Telemetry & Power Capacity Hygiene (Pillar 94), and Enterprise EDR/Ansible/Cloud Connector Health (Pillar 95).
- **Ed25519-Signed GitHub Prerelease (`mmit-v9.0.0-beta.1`):** Consolidates all `8.6.0-beta.1` through `9.0.0-beta.1` enterprise additions (Enterprise Cert Pack v7, 16 new network/perimeter/FinOps/IoMT/SaaS/H2 auditors, and Server Posture Pillars 86–95) into a signed CycloneDX SBOM + tarball/wheel/installer prerelease.

## 8.9.0-beta.1 (2026-12-25)
- **Enterprise Certification Pack v7 & GTM Docs Refresh (`v820-cert-pack-v7-gtm-refresh`):** Upgraded `GET /api/v1/exec/enterprise-certification-pack` with `v7_milestone` and live rollups for SCRM Flow-Down, Sovereign Cloud IL4-IL6, FITARA Tech-Debt, DoD 8140 Workforce, and Zero Trust M-22-09 Governance; refreshed GovCon, Executive Overview, Competitive Battlecard, and Testing Matrix docs to 190+ Combined Posture Domains & Pillars.
- **MFT/SFTP/AS2, Serverless VPC Egress, Branch Physical-Security VLAN & Synthetic BGP Probe Suite (`v880-fw-mft-svls-psec-synp-suite`):** Added 4 enterprise network/perimeter auditors (`fw_managed_file_transfer_sftp_as2_gateway_auditor`, `fw_cloud_serverless_vpc_connector_egress_auditor`, `fw_branch_sd_branch_poe_cam_physsec_auditor`, `fw_network_synthetic_probe_bgp_looking_glass_auditor`).

## 8.8.0-beta.1 (2026-12-25)
- **EDR Containment, K8s Cilium FQDN Egress, VDI/DaaS Zero-Trust & B2B Extranet VPN Suite (`v860-fw-edr-k8seg-vdi-b2b-suite`):** Added 4 enterprise perimeter/workload auditors (`fw_edr_xdr_network_containment_auditor`, `fw_cloud_k8s_egress_fqdn_cilium_auditor`, `fw_vdi_daas_zero_trust_egress_auditor`, `fw_third_party_vendor_b2b_extranet_vpn_auditor`).

## 8.7.0-beta.1 (2026-12-25)
- **90-Pillar Enterprise Server Posture Milestone (`v860-server-posture-90p-milestone` — 190 Combined Network + Server Posture Domains & Pillars):** Wired Pillars 86–90 into `GET /api/v1/compliance/enterprise-server-posture` (Automated Compliance Evidence Freshness, Off-Box Config Replication & Immutability, CIS Manual Attestation & Dual-Control Hygiene, Workload Segmentation Matrix Governance, Infrastructure Topology & Graph Integrity).

## 8.6.0-beta.1 (2026-12-25)
- **CDN Edge/Bot WAF, GitOps Drift, Guest/BYOD Isolation & 5G/Starlink Failover Suite (`v850-fw-cdn-gitops-guest-5g-suite`):** Added 4 enterprise edge & branch resilience auditors (`fw_cdn_edge_bot_ddos_waf_auditor`, `fw_network_automation_gitops_drift_auditor`, `fw_guest_byod_captive_portal_isolation_auditor`, `fw_branch_cellular_5g_starlink_failover_auditor`).

## 8.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone
- **Zero Trust, Protective DNS, Packet Broker/NDR & Firewall Change Governance Suite (`v840-fw-zerotrust-netops-milestone850-suite`):** Added ZTNA/IAP Per-App Authorization, DNS Tunneling/DGA/NRD Guard, Packet Broker/TAP/NDR Visibility, and Firewall Rule Change Governance/CAB/SoD Auditors.
- **Signed Milestone Rollup (`8.1.0-beta.1` → `8.5.0-beta.1`):** Consolidates the 85-Pillar Enterprise Server Posture Milestone (185 combined Network + Server domains & pillars), DoD 8140 / NICE Cyber-Workforce Key-Personnel Bench Auditor, OMB M-22-09 / CISA ZTMM 2.0 Zero Trust Executive Governance Auditor, and 16 new enterprise network/firewall security auditors.

## 8.4.0-beta.1 (2026-12-25)
- **85-Pillar Enterprise Server Posture Milestone (`v830-server-posture-85p-milestone` — 185 Combined Network + Server Posture Domains & Pillars):** Wired Pillars 81–85 into `GET /api/v1/compliance/enterprise-server-posture` (Enterprise Backup Job SLA & Run-Health, Config Change Integrity & Drift-Check, Server TLS Cert Watch & Expiry Hygiene, Critical Server Service Availability Watchlist, Server Syslog Ingestion & Alert-Rule Hygiene).

## 8.3.0-beta.1 (2026-12-25)
- **Enterprise Comms, Edge & Fabric Security Suite (`v830-fw-comms-edge-fabric-suite`):** Added Email Gateway SMTP TLS/DMARC (`fw_email_gateway_smtp_tls_dmarc_auditor`), VoIP SIP-TLS/SRTP SBC (`fw_voip_sip_tls_srtp_sbc_auditor`), Bastion/Jumpbox PAM Session (`fw_bastion_jumpbox_pam_session_auditor`), and WAN MPLS/MACsec Link Encryption (`fw_wan_mpls_macsec_link_encryption_auditor`).

## 8.2.0-beta.1 (2026-12-25)
- **Firewall IPS/IDS, DHCP Snooping/DAI/SAVI, Core Routing Auth/BFD & Shadow IoT Discovery Suite (`v820-fw-ips-dai-routing-iot-suite`):** Added NGFW IPS/IDS Signature Currency, DHCP Snooping/DAI/IPv6 SAVI, Core Routing Protocol Auth/GTSM/Prefix-Limit/BFD, and Unmanaged Asset / Shadow IoT Discovery Auditors.

## 8.1.0-beta.1 (2026-12-25)
- **80-Pillar Enterprise Server Posture Milestone (`v810-server-posture-80p-milestone` — 180 Combined Network + Server Posture Domains & Pillars):** Wired Pillars 76–80 into `GET /api/v1/compliance/enterprise-server-posture` (AI Eval Guardrails & Golden-Set, Server Catalog Provisioning & Access-Grant, SNMPv3 Trap Security & Drop-Rate, Change Freeze/CAB Model & Rollback-Incident, CIS Controls v8 IG1–IG3 Rollup & Mapping Coverage).
- **DoD 8140 / NICE Cyber-Workforce Certification & Contract Key-Personnel Bench Auditor (`v790-workforce-8140-key-personnel-audit`):** Added `GET /api/v1/contracts/workforce-8140-key-personnel-audit` (JSON + `?format=md`), key-personnel bench coverage, and seeded demo data.
- **Firewall Mgmt-Plane, SSL/TLS Decryption Privacy, L2 Switch & Multi-Cloud Security Group Suite (`v810-fw-mgmt-tls-l2-cloud-suite`):** Added 4 enterprise network/firewall auditors with full OpenAPI v1 schemas.

## 8.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone
- **Enterprise & Federal Technical Debt, EoS Legacy Retirement & FITARA / OMB A-11 Modernization Auditor (`v770-tech-debt-fitara-modernization-audit`):** Added `GET /api/v1/contracts/tech-debt-fitara-modernization-audit` (JSON + `?format=md`), `k_tech_debt_modernization_apps`, and 6 seeded enterprise/federal legacy apps.
- **Signed Milestone Rollup (`7.6.0-beta.1` → `8.0.0-beta.1`):** Consolidates the 75-Pillar Enterprise Server Posture Milestone (175 combined Network + Server domains & pillars), Sovereign Cloud IL4–IL6 / ITAR Geo-Fencing Auditor, K8s CNI / Enterprise Wi-Fi 802.1X / SOC OMB M-21-31 Telemetry, SASE/SSE/CASB / API WAF OWASP / NSA CNSA 2.0 PQC Crypto-Agility, Campus NAC 802.1X / SD-WAN Overlay / OOB BMC Air-Gap, and IPv6 Dual-Stack / Service Mesh mTLS / Firewall HA Firmware-CVE / Network DR Tabletop Scorer.

## 7.9.0-beta.1 (2026-12-25)
- **Enterprise Network Milestone 4-Module Suite (`v780-fw-milestone-800-mega-suite`):** Added IPv6 Dual-Stack Parity (`fw_ipv6_dual_stack_parity_auditor.py`), Service Mesh mTLS East-West (`fw_service_mesh_mtls_east_west_auditor.py`), Firewall HA Firmware & CVE Lifecycle (`fw_firewall_ha_firmware_cve_lifecycle_auditor.py`), and Network Resilience DR Tabletop Scorer (`fw_network_resilience_dr_tabletop_scorer.py`).

## 7.8.0-beta.1 (2026-12-25)
- **Sovereign Cloud Data-Residency, FedRAMP High / DoD IL4–IL6 Boundary & ITAR Geo-Fencing Auditor (`v750-sovereign-cloud-il5-boundary-audit`):** Added `GET /api/v1/contracts/sovereign-cloud-il5-boundary-audit` (JSON + `?format=md`), `k_sovereign_cloud_enclaves`, BYOK/FIPS HSM & ITAR geo-fencing posture checks, and 6 seeded sovereign enclaves.

## 7.7.0-beta.1 (2026-12-25)
- **SASE/SSE/CASB/SWG, API Gateway WAF OWASP & PQC Crypto-Agility Auditors (`v760-fw-sase-api-pqc-suite`):** Added `fw_sase_sse_casb_swg_auditor.py` (per-app ZTNA, SWG TLS inspection, CASB tenant restrictions, SaaS DLP, RBI, split-tunnel bypass), `fw_api_gateway_waf_owasp_auditor.py` (OWASP API Security Top 10 2023 & PCI-DSS 4.0 Req 6.4.2 WAF blocking, mTLS/OAuth2, OpenAPI schema validation, shadow APIs), and `fw_pqc_crypto_agility_inventory_auditor.py` (NSA CNSA 2.0 & NIST FIPS 203/204 TLS 1.3, hybrid ML-KEM, IKEv2 RFC 8784 PPK, >=3072b transition keys, ACME agility).

## 7.6.0-beta.1 (2026-12-25)
- **K8s CNI NetworkPolicy, Enterprise Wi-Fi 802.1X/WIPS & SOC NetFlow/SIEM OMB M-21-31 Auditors (`v750-fw-k8s-wifi-telemetry-suite`):** Added `fw_k8s_cni_networkpolicy_auditor.py` (NSA/CISA K8s NetworkPolicy, default-deny, IMDS blocking, kube-system isolation), `fw_enterprise_wifi_8021x_wips_auditor.py` (NIST 800-153 / PCI-DSS 4.0 WPA3-Enterprise, 802.1X EAP-TLS, 802.11w PMF, WIPS rogue AP), and `fw_soc_netflow_siem_coverage_auditor.py` (Syslog-over-TLS, NetFlow/IPFIX, authenticated NTP, 365-day retention, OMB M-21-31 EL0–EL3 tiering).

## 7.5.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone
- **Perimeter DDoS Scrubbing, Protective DNS/DNSSEC/RPZ & 3PAO/C3PAO Network Evidence Packager (`v740-fw-milestone-750-suite`):** Added `fw_ddos_rate_limit_scrubbing_auditor.py` (NIST SC-5 SYN-cookie, UDP amplification, FlowSpec/RTBH, 3x scrubbing capacity), `fw_dns_security_dnssec_rpz_auditor.py` (NIST SP 800-81r2 / CISA Protective DNS, DNSSEC, RPZ, TSIG AXFR, QNAME minimization), and `fw_net_compliance_evidence_packager.py` (SHA-256-fingerprinted FedRAMP/CMMC/PCI-DSS 3PAO/C3PAO/QSA evidence packager combining 100-domain posture + CISA ZTMM 2.0 maturity).
- **Cumulative Signed Milestone since `7.0.0-beta.1`:** Includes 70-Pillar Enterprise Server Posture Milestone (**170 Combined Posture Domains & Pillars: 100 Network + 70 Server**), Enterprise Certification Pack v6 (`137`-endpoint attestation manifest + 4 refreshed GTM/Testing docs), Attack-Path & Lateral-Movement Graph Analyzer, TLS/IPsec Cert Fleet Expiry Radar, Multi-Site VPN Mesh & HA Failover Auditor, Firewall Rulebase & NAT Optimization Engine, 8-Vendor Migration Readiness, BGP RPKI/MANRS Guard, CISA ZTMM 2.0 Network Maturity Assessor, Cloud Transit Peering Auditor, Egress DLP/C2 Beaconing Auditor, and OT/ICS Purdue Zone Auditor.

## 7.4.0-beta.1 (2026-12-25)
- **Cloud Transit Peering, Egress DLP/C2 Beaconing & OT/ICS Purdue Zone Auditors (`v730-fw-cloud-ot-egress-suite`):** Added `fw_cloud_transit_peering_auditor.py`, `fw_egress_dlp_c2_beaconing_auditor.py`, and `fw_ot_ics_purdue_zone_auditor.py` with full JSON + Markdown reporting.
- **Enterprise Certification Pack v6 & Buyer GTM/Testing Matrix Refresh (`v660-cert-pack-v6-refresh`):** Upgraded `GET /api/v1/exec/enterprise-certification-pack` to Certification Pack v6 (`137`-endpoint attestation manifest, live M&A/ESG/SAM/Cyber-Insurance/SBOM/NISPOM/Insider-Threat rollups, dynamic 170+ combined posture counts) and refreshed `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, `docs/EXECUTIVE-OVERVIEW.md`, `docs/COMPETITIVE-BATTLECARD.md`, and `docs/TESTING-MATRIX.md`.

## 7.3.0-beta.1 (2026-12-25)
- **70-Pillar Enterprise Server Posture Milestone (170 Combined Posture Domains & Pillars: 100 Network + 70 Server):** Expanded `/api/v1/compliance/enterprise-server-posture` with Pillars 67–70: Agency Custom Benchmark & Checklist Compliance (`agency-checklist-audit`), CMDB Discovery Reconciliation & Sync Integrity (`cmdb-sync-integrity-audit`), ChatOps & ITSM Alert Delivery Reliability (`chatops-itsm-delivery-audit`), and Third-Party Vendor Risk & Attestation Freshness (`vendor-risk-attestation-audit`).

## 7.2.0-beta.1 (2026-12-25)
- **Multi-Site IPsec/WireGuard VPN Mesh & HA Failover Resilience Auditor (`fw_vpn_mesh_ha_failover_auditor.py`):** Added `POST /api/v1/network/vpn-mesh-ha-failover/audit` (JSON + `?format=md`) flagging SPOF tunnels, legacy IKEv1/weak PFS, missing DPD/BFD, >90d stale failover drills, and down tunnels.
- **Firewall Rulebase & NAT Policy Optimization Engine (`fw_nat_policy_optimization_engine.py`):** Added `POST /api/v1/network/nat-policy-optimization/analyze` (JSON + `?format=md`) identifying zero-hit/stale >90d rules, expired temporary exceptions, shadowed duplicates, undocumented CAB-less rules, and a prioritized Safe Decommission Queue.

## 7.1.0-beta.1 (2026-12-25)
- **Firewall Zone-to-Zone Attack Path & Lateral-Movement Graph Analyzer (`fw_attack_path_lateral_analyzer.py`):** Added `POST /api/v1/network/attack-path-lateral/analyze` (JSON + `?format=md`) with BFS transitive attack-path discovery (untrusted/DMZ/guest -> Tier-0/AD/DB/OT crown jewels), lateral-port risk scoring, and Mermaid graph output.
- **Firewall/Network TLS & IPsec Certificate Fleet Expiry Radar (`fw_cert_tls_fleet_expiry_radar.py`):** Added `POST /api/v1/network/cert-tls-fleet-radar/analyze` (JSON + `?format=md`) detecting expiring certs, weak keys/SHA-1, legacy TLS, and manual-only renewals with prioritized 1-click rotation queues.

## 7.0.0-beta.1 (2026-12-25) — Ed25519-Signed Milestone
- **66-Pillar Enterprise Server Posture Index (166 Combined Posture Domains & Pillars: 100 Network + 66 Server):** Expanded `/api/v1/compliance/enterprise-server-posture` with 6 new auditors: 21 CFR Part 11 Electronic Signature Integrity (`esign-approval-audit`), Audit Bundle Signing & Export Freshness (`audit-bundle-freshness-audit`), External Auditor Window & PBC Readiness (`audit-pbc-readiness-audit`), Evidence Vault Chain-of-Custody & Class-C Captures (`evidence-vault-custody-audit`), Host Listening Port Exposure (`host-port-exposure-audit`), and Certificate Transparency Radar & Renewal Milestones (`cert-ct-radar-audit`).
- **Cumulative Signed Milestone since `6.5.0-beta.1`:** Includes 100-Domain Network & Firewall Posture Milestone (Domains 85–100), 8-Platform Firewall Remediation CLI Synthesizer (`PAN-OS`, `FortiOS`, `IOS-XE`, `FTD`, `BIG-IP`, `pfSense`, `Junos`, `VyOS`), 100-Domain 6-Framework Compliance & FedRAMP/CMMC POA&M Crosswalk, NISPOM (32 CFR Part 117) FCL / ICD 705 SCIF / Physical Badge-Access Auditor, and Enterprise & GovCon Insider Threat / Trusted Workforce 2.0 Continuous Vetting (SEAD 3/4) Auditor.

## 6.9.0-beta.1 (2026-12-25)
- **8-Platform Firewall Remediation CLI Synthesizer (`fw_remediation_cli_synthesizer.py`):** Added `POST /api/v1/network/remediation-cli-synthesizer/generate` (JSON + `?format=md`) synthesizing vendor-native Apply CLI, Rollback CLI, Pre/Post Verify CLI, and CAB Risk/Maintenance-Window packs across PAN-OS, FortiOS, IOS-XE, FTD, BIG-IP, pfSense, Junos, and VyOS from 100-Domain posture findings or raw configs.
- **100-Domain Network Compliance & FedRAMP/CMMC POA&M Crosswalk (`fw_compliance_poam_crosswalk.py`):** Added `POST /api/v1/network/compliance-poam-crosswalk/generate` (JSON + `?format=md`) mapping all 100 network posture domains across NIST 800-53r5, CMMC 2.0 L2, FedRAMP High, PCI-DSS 4.0, CISA ZTMM 2.0, and NSA CNSA 2.0 with SLA-prioritized 15d/30d/90d/180d POA&M schedules.

## 6.8.0-beta.1 (2026-12-25)
- **100-Domain Enterprise Network & Firewall Security Posture Milestone (160 Combined Posture Domains & Pillars: 100 Network + 60 Server):** Added Domains 91–100 — Clientless ZTNA RDP/SSH Bastion, Enterprise WAF/OpenAPI/GraphQL/Bot Defense, Cloud Egress FQDN NAT Gateway, SD-WAN App-Aware Overlay Crypto, BGP FlowSpec/RTBH DDoS Scrubbing, Enterprise NAC 802.1X/MAB/Quarantine, East-West Microsegmentation & Host Firewall, Post-Quantum (PQC) Hybrid TLS/IPsec Readiness, OOB Console & BMC/iDRAC/iLO Isolation, and Firewall SOAR Automated Containment/EDL.

## 6.7.0-beta.1 (2026-12-25)
- **Enterprise & GovCon Insider Threat Program, Trusted Workforce 2.0 Continuous Vetting (SEAD 3/4) & Privileged Offboarding Auditor:** Added `GET /api/v1/contracts/insider-threat-vetting-audit` (JSON & `?format=md`, `k_insider_threat_programs`, 6 seeded units), plus any newly landed network/server posture expansions.

## 6.6.0-beta.1 (2026-12-25)
- **150 Combined Posture Domains & Pillars (90 Network + 60 Server) + NISPOM/FCL/ICD 705 SCIF Physical Security:**
  - **90-Domain Network Posture Milestone:** Added NAT Pool & Session-Table DoS (`fw_nat_pool_session_dos_security`), L7 App-ID & User-ID Identity Firewall (`fw_appid_l7_identity_firewall`), DNS Firewall RPZ & Tunneling Defense (`fw_dns_rpz_tunneling_defense`), K8s Gateway API & Ingress Edge (`fw_k8s_gateway_api_ingress_security`), WebRTC TURN/STUN Media Perimeter (`fw_webrtc_turn_media_perimeter`), and Network DR / Commit-Confirmed Rollback / Golden-Baseline Attestation (`fw_net_dr_golden_rollback_security`).
  - **NISPOM (32 CFR Part 117) FCL, ICD 705 SCIF & Physical Badge-Access Auditor:** Added `GET /api/v1/contracts/nispom-fcl-physical-audit` (JSON & `?format=md`, `k_nispom_fcl_facilities`).

## 6.5.0-beta.1 (2026-12-25)
- **Ed25519-Signed Milestone `6.5.0-beta.1` — 144+ Combined Posture Domains & Pillars (84+ Network + 60 Server):** Upgraded `/api/v1/compliance/enterprise-server-posture` to **60 pillars** (`quarterly_access_review_sod`, `config_baseline_drift`, `security_awareness_training`, `risk_waiver_expiry_sod`, plus `pia_sorn_privacy`, `dr_tabletop_cadence`, `ssp_ato_freshness`, `mcp_tool_governance`), joining **84+ Network Posture Domains**, **SAM/License True-Up**, **Cyber Insurance/Liability Cap**, and **SBOM/EO 14028/OMB M-22-18 Software Assurance**.

## 6.4.0-beta.1 (2026-12-25)
- **Enterprise & GovCon Supply-Chain SBOM, EO 14028 / OMB M-22-18 / M-23-16 Self-Attestation & NIST SSDF Software Assurance Auditor:** Added `GET /api/v1/contracts/sbom-eo14028-assurance-audit` (JSON & `?format=md`, `k_sbom_software_attestations`).

## 6.3.0-beta.1 (2026-12-25)
- **Enterprise & GovCon Cyber Insurance, Contractual Liability Cap & Indemnification Auditor:** Folded `v600-cyber-insurance-liability-audit` (JSON & `?format=md` audit endpoint, schema migration, and demo seed records).

## 6.2.0-beta.1 (2026-12-25)
- **80-Domain Network Posture Milestone + 52-Pillar Server Posture Index (132 Combined Posture Domains & Pillars):** Folded `v610-fw-posture-80d-milestone` (80-Domain Network Posture Index) and `v610-server-posture-52p-conmon-stig` (52-Pillar Server Posture Index with ConMon & STIG auditors).

## 6.1.0-beta.1 (2026-12-25)
- **124 Combined Posture Domains & Pillars (74 Network + 50 Server) + Enterprise SAM/License True-Up Auditor:**
  - **50-Pillar Server Posture Milestone:** Upgraded `/api/v1/compliance/enterprise-server-posture` from 46 to **50 pillars** with **Agent Script Guard (`agent_script_guard`)**, **CISA BOD 26-02 End-of-Support Edge Decommission (`bod2602_edge_eos`)**, **32 CFR Part 170 CMMC 2.0 / SPRS Readiness (`cmmc_sprs_readiness`)**, and **CISA BOD 26-04 SSVC Remediation SLA (`bod2604_ssvc_sla`)**.
  - **74-Domain Network Posture Index:** Added **RFC 8572 SZTP Secure Zero-Touch Bootstrap Security Auditor** (`fw_ztp_secure_bootstrap_security.py`) and **RFC 6242/8040/8341 gNMI & NETCONF Telemetry Security Auditor** (`fw_gnmi_netconf_telemetry_security.py`).
  - **Enterprise & GovCon SAM / License True-Up / Shelfware & Open-Source Copyleft Risk Auditor:** Added `GET /api/v1/contracts/sam-license-trueup-audit` (JSON & `?format=md`, `k_sam_license_entitlements`).

## 6.0.0-beta.1 (2026-12-25)
- **Ed25519-Signed Milestone `6.0.0-beta.1`:** Added **Enterprise & Federal Sustainability, GHG Scope 1/2/3, CSRD/ISSB & FAR Part 23 EPEAT Green-IT Procurement Auditor** (`GET /api/v1/contracts/esg-sustainability-audit` JSON & `?format=md`, `k_esg_sustainability_records`), joining **72-Domain Network Posture**, **46-Pillar Server Posture**, **Enterprise Certification Pack v5**, and **M&A / FAR 42.1204 Novation & FRCP 37(e) Legal Hold Auditor**.

## 5.9.0-beta.1 (2026-12-25)
- Added **CGNAT / NAT64 Carrier-Grade Translation Security Auditor** (`fw_cgnat_nat64_carrier_security.py`), **VPN Split-Tunnel & Local Internet Breakout Security Auditor** (`fw_split_tunnel_local_breakout.py`), and upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **72 domains**.

## 5.8.0-beta.1 (2026-12-25)
- Added **Enterprise & GovCon M&A / FAR 42.1204 Novation, Divestiture, FRCP 37(e) Legal Hold & Litigation ePreservation Auditor** (`GET /api/v1/contracts/ma-novation-legal-hold-audit` JSON & `?format=md`, `k_ma_novation_legal_holds` table).

## 5.7.0-beta.1 (2026-12-25)
- **70-Domain Network Posture Milestone:** Added **Precision Time Protocol (PTP / IEEE 1588v2) & PNT Timing Security Auditor** (`POST /api/v1/network/ptp-ieee1588-timing/audit` & `.md`), **Cloud-Native eBPF / Cilium Host-Firewall & Tetragon Runtime Network Security Auditor** (`POST /api/v1/network/ebpf-cilium-runtime/audit` & `.md`), and upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **70 domains**.
- **Enterprise Certification Pack v5 & Buyer GTM/Testing Matrix Refresh:** Updated `execsummary` certification pack (130 attestation endpoints, dynamic 70 Network / 46 Server / 116 combined posture + live FinOps/AI/Privacy/BCP metrics) and refreshed `GOVCON-CAPTURE-TO-DELIVERY.md`, `EXECUTIVE-OVERVIEW.md`, `COMPETITIVE-BATTLECARD.md`, and `TESTING-MATRIX.md`.

## 5.6.0-beta.1 (2026-12-25)
- Added **Threat-Intel IOC Hygiene Auditor** (`GET /api/v1/compliance/threat-intel-ioc-audit`, NIST SI-4/SI-5/IR-4 / CISA AIS / MITRE ATT&CK), **DFARS 252.204-7012 CUI Incident Reporting Auditor** (`GET /api/v1/compliance/dfars-cui-reporting-audit`, 72-hr DIBNet / 90-day forensic holds / DC3 / FedRAMP Moderate Equivalency), and upgraded **Unified Enterprise Server & Infrastructure Posture Index** to **46 pillars**.

## 5.5.0-beta.1 (2026-12-25)
- **Ed25519-Signed Milestone `5.5.0-beta.1`:** Added **HTTP/3, QUIC (UDP/443) & Encrypted Transport Inspection Security Auditor** (`POST /api/v1/network/quic-http3-transport/audit` & `.md`), **Smart-Building BMS, PACS/CCTV & PoE Campus Network Isolation Auditor** (`POST /api/v1/network/bms-pacs-poe-isolation/audit` & `.md`), and upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **68 domains** (plus **44-Pillar Server Posture Index** including AI Egress Governance, PII/DLP Guardrail, ITAR/EAR Export Control & Service Restarter SoD).

## 5.4.0-beta.1 (2026-12-25)
- Added **Network-Attached HSM & KMS Transport Security Auditor** (`POST /api/v1/network/hsm-kms-transport/audit` & `.md`, FIPS 140-3 L3 / NIST SP 800-57 / KMIP), **AI / HPC Data-Center RDMA (RoCEv2) & InfiniBand Fabric Security Auditor** (`POST /api/v1/network/ai-rdma-rocev2-fabric/audit` & `.md`), and upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **66 domains**.

## 5.3.0-beta.1 (2026-12-25)
- Added **AI Egress Governance Auditor** (`GET /api/v1/compliance/ai-egress-governance-audit`, NIST AI RMF 1.0 / ISO 42001 / OMB M-24-10), **PII / DLP Guardrail Auditor** (`GET /api/v1/compliance/pii-dlp-guardrail-audit`, NIST PT-2/SI-10/SI-12 / GDPR Art. 32), and upgraded **Unified Enterprise Server & Infrastructure Posture Index** to **42 pillars**.

## 5.2.0-beta.1 (2026-12-25)
- Added **Cross-Domain Solution (CDS), Unidirectional Data Diode & Air-Gap Security Auditor** (`POST /api/v1/network/cross-domain-data-diode/audit` & `.md`), **Encrypted DNS (DoH/DoT/DoQ) & TLS ECH Egress Control Auditor** (`POST /api/v1/network/encrypted-dns-doh-ech/audit` & `.md`), and upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **64 domains**.

## 5.1.0-beta.1 (2026-12-25)
- Added **Optical DWDM / OTN Layer-1 Transport Encryption & Fiber-Tap Security Auditor** (`POST /api/v1/network/optical-dwdm-layer1/audit` & `.md`), **NGFW External Dynamic Lists (EDL) & Threat-Intel Feed Security Auditor** (`POST /api/v1/network/threat-intel-edl-security/audit` & `.md`), and upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **62 domains**.

## 5.0.0-beta.1 (2026-12-25)
- **Ed25519-Signed Milestone `5.0.0-beta.1` — 100 Combined Enterprise Security Posture Domains & Pillars (60 Network/Firewall + 40 Server/Infrastructure):**
  - Added **SSO Federation Security Auditor** (`GET /api/v1/compliance/sso-federation-security-audit`, NIST IA-2/IA-8/AC-6/SC-8, FedRAMP IA-2, OWASP Auth), **End-of-Life (EoL) Lifecycle Risk Auditor** (`GET /api/v1/compliance/eol-lifecycle-risk-audit`, NIST SA-22/CM-8/SI-2, CIS v8, CISA Unsupported System Guidance), and upgraded **Unified Enterprise Server & Infrastructure Posture Index** to **40 pillars**.
  - Includes **60-Domain Unified Enterprise Network & Firewall Security Posture Index** (GSLB/Anycast, SDN Fabric Controller, Deception/Honeypot, LEO Satellite/Hybrid WAN) and **AD Directory Hygiene Auditor**.

## 4.7.0-beta.1 (2026-12-25)
- **60-Domain Network Posture Milestone:** Added **Network Deception, Canary Tokens & Internal Honeypot Containment Auditor** (`POST /api/v1/network/deception-honeypot/audit` & `.md`), **LEO Satellite / Starlink, Cellular Failover & Hybrid Remote WAN Security Auditor** (`POST /api/v1/network/satellite-wan-security/audit` & `.md`), and upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **60 domains**.

## 4.6.0-beta.1 (2026-12-25)
- Added **GSLB & Anycast BGP/DNS Multi-Region Resilience Auditor** (`POST /api/v1/network/anycast-gslb-resilience/audit` & `.md`), **SDN Fabric Controller Security Auditor** (`POST /api/v1/network/sdn-fabric-controller/audit` & `.md`), and upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **58 domains**.

## 4.5.0-beta.1 (2026-12-25)
- **Ed25519-Signed Milestone `4.5.0-beta.1` (`mmit-v4.5.0-beta.1`):**
- Upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **56 domains** (folding `multicast_pim_igmp`, `netdevops_gitops`, `mpls_vrf_l3vpn`, and `private_5g_gtp`).
- Milestone rollup includes **36-Pillar Enterprise Server Posture Index** (Agent Update Integrity, Self-Backup Resilience, CISA BOD 22-01 KEV Patch-SLA, Inbound HMAC Webhook Security), **Enterprise & GovCon Privacy/PIA/SORN/Data Residency Auditor**, **BCP/COOP/Tabletop/MEF Resilience Auditor**, **MPLS L3VPN Isolation**, **Private 5G/LTE APN & GTP/PFCP Firewall**, **Multicast PIM/IGMP**, and **NetDevOps GitOps Security**.

## 4.4.0-beta.1 (2026-12-25)
- Added **Inbound HMAC Webhook Security & Secret Hygiene Auditor** (`GET /api/v1/compliance/inbound-webhook-security-audit`) and upgraded **Unified Enterprise Server & Infrastructure Posture Index** to **36 pillars**.

## 4.3.0-beta.1 (2026-12-25)
- Hit the **35-Pillar Unified Enterprise Server & Infrastructure Posture Index** milestone (`feat(server): 35-Pillar Enterprise Server Posture Milestone (Agent Update + Self-Backup + CISA KEV Patch-SLA)`).

## 4.2.0-beta.1 (2026-12-25)
- Added **Enterprise & GovCon Business Continuity, COOP, Tabletop Exercise & MEF Resilience Auditor** (`GET /api/v1/contracts/bcp-coop-resilience-audit` JSON + MD, `k_bcp_coop_plans`).
- Added **Multicast PIM/IGMP Security Auditor** (`fw_multicast_pim_igmp_security.py`), **Network Automation GitOps Drift Auditor** (`fw_net_automation_gitops_drift.py`), and upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **52 domains**.
- Added **Agent Update Integrity Auditor** and **Self-Backup Resilience Auditor**, upgrading **Unified Enterprise Server & Infrastructure Posture Index** to **34 pillars**.

## 4.1.0-beta.1 (2026-12-25)
- Added **Enterprise & GovCon Privacy, Data Governance, PIA/SORN, GDPR/CCPA/HIPAA & Cross-Border Data Residency Auditor** (`GET /api/v1/contracts/privacy-data-governance-audit` JSON + MD, `k_privacy_data_systems`).

## 4.0.0-beta.1 (2026-12-25)
- **Ed25519-Signed Milestone `4.0.0-beta.1` (`mmit-v4.0.0-beta.1`):**
- Added **NTP / Chrony Time-Sync Integrity Auditor** and upgraded **Unified Enterprise Server & Infrastructure Posture Index** to **32 pillars**.
- Milestone rollup includes **50-Domain Unified Enterprise Network & Firewall Security Posture Index**, **FinOps FOCUS 1.0 Cloud-Cost & GovCon CLIN Chargeback Auditor**, **NIST AI RMF 1.0 / OMB M-24-10 / Shadow-AI Governance Auditor**, **Post-Quantum TLS/VPN (CNSA 2.0)**, **Zero-Trust Segmentation Policy-as-Code**, **SASE/CASB/DLP**, **SSL-VPN CISA ED 24-01**, **SIEM/Syslog Forwarding**, and **Encryption-at-Rest Custody**.

## 3.9.0-beta.1 (2026-12-25)
- Added **Encryption-at-Rest Custody Auditor** (`app/p4/atrest.py`, `GET /api/v1/compliance/encryption-at-rest-audit`) and upgraded **Unified Enterprise Server & Infrastructure Posture Index** to **31 pillars**.

## 3.8.0-beta.1 (2026-12-25)
- Hit the **50-Domain Unified Enterprise Network & Firewall Security Posture Index** milestone (`fw_enterprise_posture_v2.py`, folding `post_quantum_tls_vpn` & `zero_trust_segmentation_policy` alongside `ssl_vpn_edge`).

## 3.7.0-beta.1 (2026-12-25)
- Added **NIST AI RMF 1.0 / OMB M-24-10 / ISO 42001 & Shadow-AI Governance Auditor** (`GET /api/v1/contracts/ai-governance-rmf-audit` JSON + MD).
- Added **SIEM / Syslog Forwarding Auditor** and hit the **30-Pillar Unified Enterprise Server Posture Index** milestone.
- Added **Post-Quantum TLS/VPN Readiness Auditor** (`fw_post_quantum_tls_vpn.py`), **Zero-Trust Segmentation Policy Auditor** (`fw_zero_trust_segmentation_policy.py`), and **SSL-VPN Edge Hardening Auditor** (`POST /api/v1/network/ssl-vpn-edge/audit` & `.md`, CISA ED 24-01 / NIST SP 800-113).
- Upgraded **Unified Enterprise Network & Firewall Security Posture Index** to **48 domains** (folding `sase_casb_dlp` & `ssl_vpn_edge`).

## 3.6.0-beta.1 (2026-12-25)
- Added FinOps FOCUS 1.0 Cloud-Cost Allocation, Tagging Hygiene, RI/SP Commitment Utilization, Idle-Waste Savings & GovCon CLIN Chargeback Auditor (`GET /api/v1/contracts/finops-cloud-cost-audit`, `k_finops_cloud_budgets`).
- Added SASE, SSE, CASB & Inline Cloud-DLP Security Auditor (`POST /api/v1/network/sase-casb-dlp/audit` & `.md`, NIST SC-7 / CISA ZTMM) and upgraded Unified Enterprise Network & Firewall Security Posture Index to **46 domains**.

## 3.5.0-beta.1 (2026-12-25)
- **Ed25519-signed Milestone Release (`mmit-v3.5.0-beta.1`)**.
- Added BGP RPKI Route Origin Validation (ROV) & MANRS Peering Security Auditor (`POST /api/v1/network/bgp-rpki-manrs/audit` & `.md`, RFC 6811 / NIST SP 800-189) and upgraded Unified Enterprise Network & Firewall Security Posture Index to **45 domains**.
- Folded any concurrent Admin FinOps FOCUS / Server posture updates.

## 3.4.0-beta.1 (2026-12-25)
- Upgraded Enterprise Certification Pack v3 (`GET /api/v1/exec/enterprise-certification-pack`) from 67 to **89 live endpoints** + `milestone_suite_metrics` and refreshed `GOVCON-CAPTURE-TO-DELIVERY.md`, `EXECUTIVE-OVERVIEW.md`, `COMPETITIVE-BATTLECARD.md`, and `TESTING-MATRIX.md`.
- Added Incident Response Runbook Readiness Auditor (`GET /api/v1/compliance/ir-runbook-readiness-audit`, NIST IR-3/IR-4/IR-6/IR-8, DFARS 72h, SOC 2 CC7.4) and upgraded Unified Enterprise Server Posture Index to **28 pillars**.
- Upgraded Unified Enterprise Network & Firewall Security Posture Index (`POST /api/v1/network/enterprise-posture/audit` & `.md`) to **43 domains**.

## 3.3.0-beta.1 (2026-12-25)
- Added IEEE 802.1AE MACsec Link Encryption & MKA `must-secure` Auditor (`POST /api/v1/network/macsec-link-encryption/audit` & `.md`, NIST SC-8 / NSA CSfC) and upgraded Unified Enterprise Network & Firewall Security Posture Index to **42 domains**.

## 3.2.0-beta.1 (2026-12-25)
- Added DHCP Snooping, DAI, IPSG, IPv6 RA-Guard, DHCP HA & IPAM Governance Auditor (`POST /api/v1/network/dhcp-ipam-security/audit` & `.md`, NIST SC-7 / RFC 6105).
- Added Privileged/User MFA, FIDO2 Passkey Phishing-Resistance, Tenant MFA Policy & Active Session Lifetime Auditor (`GET /api/v1/compliance/mfa-passkey-session-audit`, NIST SP 800-63B AAL3, EO 14028, CMMC IA.L2-3.5.3).
- Upgraded Unified Enterprise Server Posture Index (`GET /api/v1/compliance/enterprise-server-posture`) to **26 pillars** (adding `backup_restore_resilience`).

## 3.1.0-beta.1 (2026-12-25)
- Added Enterprise & GovCon Vendor TPRM, SOC 2 Type II / Bridge-Letter, FedRAMP/ISO, Cyber Insurance & Fourth-Party SPOF Auditor (`GET /api/v1/contracts/vendor-tprm-soc2-audit`, `k_vendor_tprm_assessments`).
- Added CDN, Edge WAF, Bot-Management & Origin-Shield Auditor (`POST /api/v1/network/cdn-edge-bot-shield/audit` & `.md`, NIST SC-5/SC-7) and Secure Email Gateway, DMARC/SPF/DKIM, MTA-STS & DANE Auditor (`POST /api/v1/network/email-gateway-dmarc/audit` & `.md`, CISA BOD 18-01).
- Upgraded Unified Enterprise Network & Firewall Security Posture Index (`POST /api/v1/network/enterprise-posture/audit` & `.md`) to **40 domains**.

## 3.0.0-beta.1 (2026-12-25)
- **Ed25519-signed Milestone Release (`mmit-v3.0.0-beta.1`)**.
- Added IoT, BMS & Medical-Device Profiling & NAC Security Auditor (`POST /api/v1/network/iot-nac-profiling/audit` & `.md`, NIST SP 800-213) and upgraded Unified Enterprise Network Posture Index to **37 domains**.
- Added Data Center Storage Network (SAN, iSCSI, Fibre Channel & NVMe-oF) Security Auditor (`POST /api/v1/network/san-storage-network/audit` & `.md`, NIST SP 800-209).
- Added Backup Transport TLS, Job Freshness, Restore Integrity, Audit Hash-Chain Parity & Automated Drill Schedule Auditor (`GET /api/v1/compliance/backup-restore-resilience-audit`, NIST CP-9/CP-10/AU-9, ISO 27001 A.8.13, SOC 2 A1.2).

## 2.9.0-beta.1 (2026-12-25)
- Upgraded Unified Enterprise Server Posture Index (`GET /api/v1/compliance/enterprise-server-posture`) to 24 pillars (adding `tenancy_rbac_isolation`) plus any concurrent Admin/Firewall lane updates.

## 2.8.0-beta.1 (2026-12-25)
- Added OOB Console Server, BMC/IPMI VLAN & SSH Bastion Network Security Auditor (`POST /api/v1/network/oob-bastion-console/audit` & `.md`, NIST AC-17 / DISA STIG).

## 2.7.0-beta.1 (2026-12-25)
- Added Firewall Rule Hit-Count, Recertification & Stale-Policy Decommission Auditor (`POST /api/v1/network/rule-decommission/audit` & `.md`, PCI-DSS 4.0 Req 1.2.7 / NIST CM-7).
- Added NTP, NTS & Network Time-Synchronization Security Auditor (`POST /api/v1/network/ntp-time-security/audit` & `.md`, NIST AU-8 / RFC 8915).
- Added DCAA Timekeeping, Labor Distribution, Floor-Check & Uncompensated Overtime (FAR 52.237-10) Compliance Auditor (`GET /api/v1/contracts/dcaa-timekeeping-audit`, JSON & Markdown).

## 2.6.0-beta.1 (2026-12-25)
- Added Cloud Direct Connect, ExpressRoute, Interconnect & MPLS WAN Peering Security Auditor (`POST /api/v1/network/wan-cloud-interconnect/audit` & `.md`, NIST SC-7/SC-8 & CISA TIC 3.0).
- Added NIST SC-12/SC-17 & CA/B Forum 47-Day TLS ACR Certificate Automation Readiness Auditor (`GET /api/v1/sbom/acr-cert-automation-audit`, JSON & Markdown).
- Added NIST RA-5/SI-2/SC-13, CISA BOD 22-01 (KEV), FIRST EPSS & CIS SSH Host-Key Hygiene Auditor (`GET /api/v1/compliance/vuln-scan-hostkey-audit`, JSON & Markdown).

## 2.5.0-beta.1 (2026-12-25)
- Upgraded Enterprise Certification Pack (`GET /api/v1/exec/enterprise-certification-pack`) attestation manifest from 26 to 67 live endpoints with live GovCon metrics, and refreshed `docs/GOVCON-CAPTURE-TO-DELIVERY.md`, `docs/EXECUTIVE-OVERVIEW.md`, `docs/COMPETITIVE-BATTLECARD.md`, and `docs/TESTING-MATRIX.md`.
- Signed milestone release consolidating `2.1.0-beta.1` through `2.5.0-beta.1` (32-domain network posture & auditors, 20-pillar server posture & cloud/token/endpoint hygiene auditors, and DFARS/CIRCIA/SEC 8-K cyber incident SLA auditor).

## 2.4.0-beta.1 (2026-12-25)
- Added VoIP, SIP, SRTP & Session Border Controller (SBC) Security Auditor (`v230-fw-voip-sip-sbc-auditor`).
- Added 20-Pillar Enterprise Server & Governance Posture Index (`v230-server-enterprise-posture-20p`).

## 2.3.0-beta.1 (2026-12-25)
- Added Firewall & Network Pre-Change Blast-Radius, Regression & CAB Risk Gate (`POST /api/v1/network/change-blast-radius/audit` & `.md`, NIST CM-3/CM-4 & PCI-DSS 4.0).
- Added Network Config Backup, Golden-Baseline Drift & Ransomware Recovery Auditor (`POST /api/v1/network/config-backup-dr/audit` & `.md`, NIST CP-9/CM-2).
- Added NIST CA-7/CM-6/RA-5/AU-9, CIS Cloud & FedRAMP ConMon Cloud Posture & Evidence Vault Integrity Auditor (`GET /api/v1/sbom/cloud-posture-evidence-audit`, JSON & Markdown).

## 2.2.0-beta.1 (2026-12-25)
- Upgraded Unified Enterprise Network & Firewall Posture Index (`POST /api/v1/network/enterprise-posture/audit` & `.md`) to 27 domains (adds Network PKI/ACME/CNSA 2.0 PQC and NGFW IDS/IPS Threat Prevention).
- Added Data Center Spine-Leaf, EVPN-VXLAN & Overlay Fabric Security Auditor (`POST /api/v1/network/evpn-vxlan-fabric/audit` & `.md`, NIST SC-7/SC-8 / RFC 7432).
- Added NIST IA-5/AC-6/SC-8/SC-23/AU-6, SOC 2 & OWASP API Top 10 API Token & Webhook Security Auditor (`GET /api/v1/compliance/api-token-webhook-audit`, JSON & Markdown).

## 2.1.0-beta.1 (2026-12-24)
- Upgraded Unified Enterprise Network & Firewall Posture Index (`POST /api/v1/network/enterprise-posture/audit` & `.md`) from 19 to 25 domains (adds K8s NetworkPolicy/Mesh, ADC/Load Balancer, NetFlow/IPFIX/NDR, SWG Egress Proxy, East-West Microsegmentation, and Network AAA/TACACS+/RadSec).
- Added DFARS 252.204-7012, CIRCIA/CISA, SEC Form 8-K Item 1.05 & Subcontractor Flowdown Cyber Incident Reporting SLA Auditor (`GET /api/v1/contracts/cyber-incident-sla-audit`, JSON & Markdown).

## 2.0.0-beta.1 (2026-12-24)
- Added Network PKI, TLS Certificate Lifecycle, ACME/EST Automation & PQC Readiness Auditor (`POST /api/v1/network/pki-cert-lifecycle/audit` & `.md`, NIST SP 800-52r2 / CNSA 2.0).
- Added NIST AT-2/AT-3/PT-2/CA-6, E-Gov Act Sec 208, GDPR Art 35 & SOC 2 CC1.4 Privacy Impact Assessment, Security Awareness Training & ATO System Readiness Auditor (`GET /api/v1/compliance/privacy-training-ato-audit`, JSON & Markdown).

## 1.9.0-beta.1 (2026-12-24)
- Added East-West Microsegmentation & Zero-Trust Lateral-Movement Auditor (`POST /api/v1/network/microseg-east-west/audit` & `.md`, NIST SP 800-207 / CISA ZTMM).

## 1.8.0-beta.1 (2026-12-24)
- Added Buy American Act (FAR 52.225-1), Trade Agreements Act (TAA FAR 52.225-5), NDAA Section 889 Parts A & B (FAR 52.204-25) & Specialty Metals (DFARS 252.225-7009) Supply-Chain Origin Auditor (`GET /api/v1/contracts/supply-origin-889-audit`, JSON & Markdown, `seed_150_supply_origin_889_demo`).
- Added Network Telemetry, NetFlow/IPFIX, sFlow, SPAN/TAP & NDR Readiness Auditor (`POST /api/v1/network/netflow-ndr/audit` & `.md`, OMB M-21-31 / NIST SI-4).

## 1.7.0-beta.1 (2026-12-24)
- Added Load Balancer, ADC & Reverse-Proxy Security Auditor (`POST /api/v1/network/adc-loadbalancer/audit` & `.md`, NIST SP 800-52r2 / OWASP / PCI-DSS 4.0 across F5 BIG-IP LTM, Citrix NetScaler, HAProxy, NGINX Plus & AWS ALB/NLB).
- Added NIST AC-6(2)/CA-5/RA-3, FedRAMP ConMon & SOC 2 PAM Checkout, Risk Waiver Expiry & POA&M / Cloud Posture SLA Auditor (`GET /api/v1/sbom/pam-waiver-poam-audit`, JSON & Markdown).

## 1.6.0-beta.1 (2026-12-24)
- Added Unified 19-Domain Enterprise Network & Firewall Security Posture Index (`POST /api/v1/network/enterprise-posture/audit` & `.md`, aggregating all 19 multi-vendor firewall, cloud VPC, OT/ICS, Wi-Fi, IPv6, and management-plane auditors).
- Added FAR 52.227 / DFARS 252.227-7013, 7014, 7017, 7018 & 7037 Intellectual Property, Technical Data Rights (GPR/LR/RR), Pre-Award Assertions & SBIR Protection Auditor (`GET /api/v1/contracts/data-rights-ip-audit`, JSON & Markdown, `seed_130_data_rights_ip_demo`).
- Added NIST SI-4/AU-6/CA-7/CP-9, SOC 2 CC7.2/A1.2 & ISO 27001 Enterprise Monitoring, Watched Service Availability, Alert Routing/Suppression Governance & Backup RPO Resilience Auditor (`GET /api/v1/compliance/monitoring-availability-audit`, JSON & Markdown).

## 1.5.0-beta.1 (2026-12-24)
- Added Kubernetes NetworkPolicy, Ingress TLS & Service-Mesh mTLS Auditor (`POST /api/v1/network/k8s-netpol-mesh/audit` & `.md`, NSA/CISA K8s Hardening Guide / NIST SP 800-190 & 800-204 across K8s NetworkPolicy, Istio, Cilium, Calico & Linkerd).
- Added FAR 52.203-13 Contractor Code of Business Ethics, OIG Mandatory Disclosure, Anti-Kickback, Byrd Anti-Lobbying & FAR 52.209-6 SAM Suspension/Debarment Screening Auditor (`GET /api/v1/contracts/ethics-mandatory-disclosure-audit`, JSON & Markdown, `seed_120_ethics_compliance_demo`).
- Added NIST SI-2/SI-7/SC-7(12), PCI-DSS 4.0 & CIS v8 File Integrity Monitoring (FIM), Host Firewall & Enterprise Patch Compliance Auditor (`GET /api/v1/sbom/fim-hostfw-patching-audit`, JSON & Markdown).

## 1.4.0-beta.1 (2026-12-24)
- Added Network Management-Plane, SNMPv3, NTP Auth & OOB Hardening Auditor (`POST /api/v1/network/mgmt-plane/audit` & `.md`, DISA STIG / NIST CM-7 & AU-8 across PAN-OS, FortiGate, Cisco, Junos, MikroTik & VyOS).
- Added NIST PE-2/PE-3/PE-9/PE-10/PE-14, SOC 2 CC6.4/A1.2, ISO 27001 A.7.11 & Uptime Tier III/IV DCIM Physical Infrastructure, Rack Power Redundancy & Thermal Readiness Auditor (`GET /api/v1/compliance/dcim-physical-power-audit`, JSON & Markdown).

## 1.3.0-beta.1 (2026-12-24)
- Added IPv6 & Dual-Stack Firewall Security Auditor (`POST /api/v1/network/ipv6-dualstack/audit` & `.md`, OMB M-21-07 / USGv6 / NIST SP 800-119 / RFC 4890 across PAN-OS, FortiGate, Cisco, pfSense & VyOS).
- Added FAR Part 30 Cost Accounting Standards (CAS 401–420), Disclosure Statement (DS-1) & FAR 52.216-7 DCAA Incurred Cost Submission (ICS) Readiness Auditor (`GET /api/v1/contracts/cas-ics-audit`, JSON & Markdown, `seed_111_cas_ics_demo`).

## 1.2.0-beta.1 (2026-12-24)
- Added ITAR (22 CFR 120–130), EAR (15 CFR 730–774), DFARS CUI/SPRS & DCSA FOCI Compliance Auditor (`GET /api/v1/contracts/export-foci-audit`, JSON & Markdown, `seed_110_export_foci_demo`).

## 1.1.0-beta.1 (2026-12-24)
- Added Enterprise Certification & 1.0 Milestone Buyer Release Pack (`v100-govcon-1.0-milestone-release-pack`).
- Added Software License & CMDB Entitlement Compliance Auditor (`v101-server-software-license-cmdb-audit`).
- Added Enterprise Wi-Fi & WPA3-Enterprise Security Auditor (NIST SP 800-153 / PCI-DSS 4.0: `POST /api/v1/network/wifi-wpa3/audit` and `/network/wifi-wpa3/audit.md`).
- Added GovCon Labor-Category, Key Personnel & Security Clearance Compliance Auditor (`v098-govcon-labor-clearance-audit`, demo-seeded).

## 1.0.0-beta.1 (2026-12-24)
- Milestone Public Beta release (Ed25519-signed GitHub Prerelease + CycloneDX SBOM).
- Added OT / ICS / SCADA Purdue-Model & IEC 62443-3-3 / NIST SP 800-82r3 Firewall Segmentation Auditor (`POST /api/v1/network/ot-ics-purdue/audit` and `/network/ot-ics-purdue/audit.md`).

## 0.99.0-beta.1 (2026-12-24)
- Added Multi-Cloud VPC / Security-Group & Cloud Firewall Auditor (`app/p4/fw_cloud_vpc_sg.py`, JSON & Markdown).
- Added FAR 52.219-9 Small Business Subcontracting Plan & eSRS Goals Auditor (JSON & Markdown, demo-seeded).
- Added NIST AC-2 / SOC 2 CC6.2 Access Review & Policy Governance Auditor (JSON & Markdown).

## 0.98.0-beta.1 (2026-12-24)
- Added DFARS 252.245-7003 / FAR Part 45 GFP & CAP Accountability, IUID & DCMA PMSA Readiness Auditor (`GET /api/v1/contracts/gfp-property-audit`, `k_gfp_property` table, `seed_096_gfp_property_demo`).
- Added Multi-Vendor ZTNA, GlobalProtect & Remote-Access VPN Security Auditor (CISA ZTMM / NIST SP 800-46r2 / OMB M-22-09: `POST /api/v1/network/ztna-remote-access/audit` and `/network/ztna-remote-access/audit.md`).
- Added NIST CM-2/CM-6/CM-7 & CIS v8 #4 Server OS Hardening & Exposed Risky Listeners Baseline Auditor (`GET /api/v1/sbom/os-hardening-baseline-audit`, JSON & Markdown).

## 0.97.0-beta.1 (2026-12-24)
- Added Multi-Vendor WAF, Reverse-Proxy & OWASP API Security Auditor (PCI-DSS 4.0 Req 6.4.2 / NIST SI-10: `POST /api/v1/network/waf-api/audit` and `/network/waf-api/audit.md`).
- Added NIST CP-2/CP-4/CP-10, ISO 22301 & SOC 2 A1.3 DR Service Targets, Live Exercises & RTO/RPO Readiness Auditor (`GET /api/v1/compliance/dr-readiness-audit`, JSON & Markdown).

## 0.96.0-beta.1 (2026-12-24)
- Added Multi-Vendor SD-WAN, SASE & Cloud-Edge Security Auditor (NIST SP 800-207 / CISA Cloud TRA: `POST /api/v1/network/sdwan-edge/audit` and `/network/sdwan-edge/audit.md`).
- Added Unified Cross-Domain Enterprise & GovCon Board Risk Register (`GET /api/v1/exec/board-risk-register`, JSON & Markdown) and refreshed Buyer GTM docs.
- Added NIST SC-12/SC-13/SC-28, FIPS 140-3 & CMMC 2.0 Cryptographic & Encryption-at-Rest Posture Auditor (`GET /api/v1/sbom/crypto-posture-audit`, JSON & Markdown).

## 0.95.0-beta.1 (2026-12-24)
- Added Multi-Vendor Firewall DDoS, Zone-Protection & Flood Rate-Limiting Auditor (NIST SC-5 / CISA: `POST /api/v1/network/ddos-protection/audit` and `/network/ddos-protection/audit.md`).
- Added DCAA Indirect Wrap-Rate, Labor Margin & FAR 15.403-4 TINA Pricing Sanity Auditor (`GET /api/v1/contracts/wrap-rate-pricing-audit`, JSON & Markdown).
- Added NIST AU-2/AU-11, OMB M-21-31 & IRS Pub 1075 Audit-Log Integrity & Retention Auditor (`GET /api/v1/compliance/audit-log-retention-audit`, JSON & Markdown).

## 0.94.0-beta.1 (2026-12-24)
- Added Multi-Vendor L2 Switch, 802.1X NAC & VLAN Security Auditor (DISA STIG L2S / NIST SP 800-207: `POST /api/v1/network/l2-nac/audit` and `/network/l2-nac/audit.md`).
- Added DCAA Monthly CLIN Burn-Rate, Funding Runway & FAR 52.232-22 LoF Forecaster (`GET /api/v1/contracts/burn-runway-forecast`, JSON & Markdown).
- Added NIST SP 800-161 Rev 1 / SR-3 / SR-6 & SOC 2 CC9.2 Third-Party Vendor SCRM Auditor (`GET /api/v1/sbom/vendor-scrm-audit`, JSON & Markdown).

## 0.93.0-beta.1 (2026-12-24)
- Added RFP Section L/M Compliance Matrix, Pricing BOE Check & GAO Bid-Protest Risk Auditor (`GET /api/v1/proposals/compliance-matrix-audit`, JSON & Markdown).

## 0.92.0-beta.1 (2026-12-24)
- Added Multi-Vendor Firewall TLS/SSL Inspection & NIST SP 800-52r2 Cipher Compliance Auditor (`POST /api/v1/network/tls-inspect/audit` and `/network/tls-inspect/audit.md`).

## 0.91.0-beta.1 (2026-12-24)
- Added Multi-Vendor DNS Security, DoT/DoH & Egress Filtering Auditor (CISA Protective DNS / NIST SP 800-81-2: `POST /api/v1/network/dns-egress/audit` and `/network/dns-egress/audit.md`).

## 0.90.0-beta.1 (2026-12-24)
- Added Multi-Vendor BGP & Routing Security Auditor (RFC 7454 / NIST SP 800-189 / MANRS: `POST /api/v1/network/bgp-routing/audit` and `/network/bgp-routing/audit.md`).
- Added Unified 5-Pillar Server Audit Readiness Bundle (`GET /api/v1/compliance/server-readiness-bundle`, JSON & Markdown).
- Added Unified 1-Click 5-Pillar Executive Buyer & Audit Readiness Dossier (`GET /api/v1/exec/buyer-readiness-dossier`, JSON & Markdown) and refreshed Buyer GTM documentation (`EXECUTIVE-OVERVIEW`, `GOVCON-CAPTURE-TO-DELIVERY`, `COMPETITIVE-BATTLECARD`).

## 0.89.1-beta.1 (2026-12-24)
- Added CISO Multi-Vendor Firewall & Network Security Scorecard (`GET /api/v1/network/ciso-scorecard`).
- Added NIST AC-2/AC-6/IA-2(1) & CISA ZTMM Identity Zero-Trust Auditor (`GET /api/v1/compliance/identity-zero-trust-audit`).
- Added GWAC/IDIQ/GSA Vehicle Ceiling & Option-Window Auditor (`GET /api/v1/contracts/vehicle-ceiling-audit`) and Enterprise Tool-Consolidation TCO/ROI Proof-Pack Exporter (`GET /api/v1/exec/enterprise-tco-pack`).

## 0.89.0-beta.1 (2026-12-24)
- Added NIST SP 800-190 Container & Image Compliance Auditor (`GET /api/v1/sbom/container-compliance-audit`) and 0.89 wave updates.

## 0.88.0-beta.1 (2026-12-24)
- Added PKI / TLS Certificate Lifecycle Compliance Auditor (`origin/v086-pki-tls-lifecycle-audit`).
- Added Multi-Vendor SIEM & Firewall Logging Compliance Auditor (`origin/v087-fw-siem-logging-auditor`).
- Added Enterprise Bid/No-Bid Gate Scorecard, Win-Rate & B&P Capture ROI Analytics (`GET /api/v1/proposals/capture-roi-audit`).

## 0.87.0-beta.1 (2026-12-24)
- Added Teaming Agreement, FAR 52.219-14 Workshare & FAR 9.5 OCI Compliance Auditor (`GET /api/v1/contracts/teaming-oci-audit`, JSON & Markdown) and refreshed Buyer GTM docs through 0.87.

## 0.86.0-beta.1 (2026-12-24)
- Added Multi-Vendor Unused, Duplicate & Broad Firewall Object Hygiene Auditor (`POST /api/v1/network/object-hygiene/audit`, `POST /network/object-hygiene/audit.md`).

## 0.85.0-beta.1 (2026-12-24)
- Added Multi-Vendor NAT/VIP & CISA BOD 23-02 Exposure Auditor (`POST /api/v1/network/nat-exposure/audit`, `POST /network/nat-exposure/audit.md`).

## 0.84.0-beta.1 (2026-12-24)
- Added DCAA Provisional Indirect Rate, EIA-748 EVM Variance & FAR 52.232-22 CLIN Funding Auditor (`GET /api/v1/contracts/evm-dcaa-audit`, JSON & Markdown).

## 0.83.0-beta.1 (2026-12-24)
- Added automated NIST SP 800-53 CP-9/CP-10 Backup Restore-Test Compliance & RTO Verifier (`POST/GET /api/v1/compliance/backup-restore-tests`).

## 0.82.0-beta.1 (2026-12-24)
- Added Contract-Cliff & Renewal Risk Radar (`GET /api/v1/contracts/renewal-cliff`) and Unified CISO / CFO / Capture Executive Scorecard (`GET /api/v1/exec/govcon-scorecard`, JSON & Markdown board brief).
- Added Zero-Trust Network Segmentation Audit & Markdown report (`GET /network/segmentation/audit.md`).
- Added NVD + CISA ICS advisories and automated patch SLA tracking.

## 0.81.0-beta.1 (2026-12-24)
- Added automated CMMC L2 & FedRAMP Network/Firewall Evidence Bundle & POA&M Generator (`/api/v1/network/compliance/evidence-bundle` and `/network/compliance/evidence-bundle.md`).
- Added live Federal Register FAR/DFARS/CMMC regulatory watch (`GET /api/v1/contracts/federal-register`) and 1-Click Red-Team/DCAA Proposal & BOE Evidence Pack Exporter (`GET /api/v1/contracts/proposal-boe-pack`).

## 0.65.0-beta.1 - 2026-12-23 (Public Beta)
- **Agent Script Runner (`/agent-scripts`):** Added Top-20 built-in Linux Bash & Windows PowerShell IT troubleshooting/maintenance scripts plus custom script authoring (64 KB cap) and multi-host targeting, with off-by-default per-host opt-in, SHA-256 content pinning, HMAC-SHA256 job signatures, 1-click built-in read-only execution vs. two-person approval for maintenance/custom scripts, and hash-chained audit logging.
- **Vendor Support Case One-Click Diagnostics (`/cases/{cid}`):** Added bounded (`10 MiB`) `.tar.gz` diagnostics & tech-support bundle pull with `MANIFEST.json` SHA-256 checksums, automatic secret redaction (keys, passwords, PSKs, API keys, SNMP communities), and live read-only collectors (live-verified on PAN-OS, FortiGate FIPS-CC, and F5 BIG-IP).
- **DCIM Redfish & SSH PDU Power/Thermal Polling (`/dcim/pdus`):** Added DMTF Redfish REST API (auto-discovering RackPDUs and BMC Chassis Power/Thermal) and pinned-host-key SSH CLI polling alongside SNMPv3, with `40 C` / `45 C` thermal alerts (live-verified against DMTF Redfish mockup server).
- **Live Integration & Off-Box Backup Verification:** Live-verified S3 (`VersityGW` SigV4), Azure Blob (`Azurite` SharedKey, fixing path-style canonicalized-resource prepending), SFTP (`atmoz/sftp` pinned ED25519), Auth0 OIDC (`PKCE S256` + JWKS), Slack Block Kit webhooks, and PagerDuty Events API v2 (`trigger` + `resolve`), and synced the B-11 Assessor Security Pack (`docs/security/`).

## 0.64.0-beta.1 - 2026-12-23 (Public Beta)

- **1-Click Certificate Rotation & Atomic Rollback (Internal AD CS + External Let's Encrypt):** Wired real CSR-only signing via Let's Encrypt DNS-01 (AWS Route 53, Cloudflare, RFC 2136, acme-dns) and Microsoft AD CS over pinned WinRM TLS + JEA (`app/certauto/signing.py`), plus 1-click rotation, live TLS SHA-256 readback, and atomic rollback across F5 BIG-IP, FortiGate, pfSense, `nginx`, `apache`, and `ssh-files` (`docs/CERT-ROTATION-SECURITY.md`).
- **Agent 2.5.0 Full Telemetry + CMDB Live Panel:** Added bounded, zero-secret host hygiene, local TLS cert discovery, and hourly-cached SBOM package inventory to `agent/mmit_agent.py` (with hardened systemd `ProtectSystem=strict` fix) plus the Live Telemetry panel on `/assets/{aid}`.
- **Unified External Backup Destinations (S3 / MinIO / GCS + Azure Blob + Off-Box Self-Backup Mirror):** Added pure-Python AWS SigV4 (`s3`) and Azure Blob (`SharedKey` + `SAS`) destinations to `/netcfg/exports` (zero new dependencies, SSRF metadata host guard) and wired off-box mirroring into `/settings/backup` (`selfbackup.py`) for both device configs and MMIT self-backups.
- **Universal Table Filtering, Sorting & Formula-Safe CSV Export:** Enhanced `app/static/mmit.js` so every non-paginated data table across MMIT automatically provides per-column filtering, click-to-sort headers, and Excel formula-safe CSV export alongside `/reports/builder`.
- **Enterprise Performance & Quality Hardening:** Eliminated N+1 SQL bottlenecks in On-Call (`1,397 -> <60` queries), Key Vault (`4,837 -> ~580` queries), and SNTP health checks; fixed strict-CSP inline styles; added permanent 174-route crawl regression suite (`tests/test_route_crawl_quality.py`).
- **Live Verification & Buyer Readiness:** Live-verified `B-23` AI Compliance Evaluator (`app/p4/aiprov.py`), GSA CALC+ v3 ceiling-rate benchmarking (`ceilingrates/`), PA-440/FortiGate/pfSense/F5/vSRX/C8kv parsers, and published `docs/BUYER-DEPLOYMENT-GUIDE.md`.

## 0.63.0-beta.1 - 2026-12-23 (Public Beta)

### Added
- **Opportunity Radar & Watchlist (`/business/opportunity-radar`, `GET/POST /api/v1/opportunity-radar`, `/api/v1/opportunity-radar/watchlists`, `/api/v1/opportunity-radar/{item_id}/promote`):** Federal (SAM.gov Opportunities API + USAspending incumbent/recompete lookup) and SLED (open-data/RSS/JSON/CSV feed ingest + BYOK aggregator adapter) RFP/RFI tracker with saved NAICS/PSC/keyword/state watchlists, org-scoped deduplication, deterministic fit scoring, deadline alert buckets, human-in-UI bid/no-bid governance, formula-safe `.csv` and SHA-256 `.json` exports, and 1-click **Promote to Capture** into RFP Shred, Proposal Library, and Pricing/BOE.
- **BYO MCP Connector & Optional Inbound MMIT MCP Server (`/integrations/mcp`, `/api/v1/integrations/mcp`, `GET/POST /api/v1/mcp`):** Outbound opt-in (`enabled=0` offline-first default) SSRF-guarded Streamable-HTTP JSON-RPC 2.0 MCP client with encrypted/redacted secrets, tool discovery, configurable field mapping, 5 MiB offline JSON import, and live Opportunity Radar bridge; plus an opt-in per-org, token-scoped, read-only-by-default inbound MMIT MCP endpoint exposing 6 allowlisted tools (`mmit_list_assets`, `mmit_compliance_posture`, `mmit_list_rfp_matrices`, `mmit_list_proposals`, `mmit_list_pricing_sheets`, `mmit_list_mcp_records`) with full audit logging.
- **Firewall Ports Guide (`docs/FIREWALL-PORTS.md`):** Documented opt-in outbound HTTPS (TCP 443) destinations for Opportunity Radar and BYO MCP Connector plus the inbound `/api/v1/mcp` endpoint riding on the existing TLS reverse proxy.

### Fixed
- **Compliance Workspace & Crosswalks Performance:** Eliminated N+1 `fw_controls` query fan-out on `/compliance/workspace` and crosswalk views to prevent request timeouts on large control catalogs.

### Notes
- **FIPS:** Tested on Rocky 9 FIPS; Rocky 10 untested.
- **Release channel:** Public Beta (`RELEASE_CHANNEL = "Public Beta"`).

## 0.62.0-beta.1 - 2026-12-20 (Public Beta)

### Added
- **Configuration Baseline Drift & Golden-Image Attestation (NIST CM-2 / CM-6, `/compliance/config-baselines`, `GET/POST /api/v1/compliance/config-baselines`):** Org-scoped Golden Baseline & Drift Register (`config_baselines`, `config_baseline_checks`) pinning strict 64-hex SHA-256 baseline snapshots for servers, containers, network devices, and golden images, correlating live `cfg_versions` hashes and host telemetry/FIM checks into `aligned`, `drifted`, `acknowledged`, `stale_attestation`, and `unchecked`, with justification-gated drift acknowledgement, 1-click idempotent POA&M promotion via ConMon SLA, canonical SHA-256 `CM-2`/`CM-6` evidence emission into `evidence_vault_artifacts`, and formula-safe `.csv`, `.json`, and offline ReportLab `.pdf` exports.
- **Routing-Protocol & Control-Plane Hardening Auditor (N-13, NIST SC-5 / SC-7, `/network/routing-audit`, `GET /api/v1/network/routing-audit`):** Deterministic auditor across Cisco IOS-XE, Juniper Junos, PAN-OS, FortiGate, VyOS, and MikroTik RouterOS checking BGP TTL security (GTSM), `maximum-prefix` limits, prefix-list/RPKI filtering, BGP peer auth, OSPF `passive-interface default` + area auth, Control Plane Policing (CoPP), and edge uRPF, with DTD/XXE rejection and formula-safe `.csv` and SHA-256 `.json` exports.
- **Privacy Impact Assessment (PIA) & PII/CUI Data Inventory Register (NIST PT-2 / RA-8, `/compliance/pia-register`, `GET/POST /api/v1/compliance/pia-register`):** Org-scoped privacy and data-classification register (`pia_records`, `pia_review_events`) mapping systems/services to regulated data classes (`CUI`/`FTI`/`PCI`/`PHI`/`PII`), retention and encryption posture with automatic encryption gap detection, annual review expiry alerts (`overdue`/`due_30d`/`due_90d`/`current`), strict separation of duties (requester cannot self-approve), 1-click idempotent POA&M promotion, canonical SHA-256 `PT-2`/`RA-8` evidence emission into `evidence_vault_artifacts`, and formula-safe `.csv`, `.json`, and offline ReportLab `.pdf` exports.

### Notes
- **FIPS:** Tested on Rocky 9 FIPS; Rocky 10 untested.
- **Release channel:** Public Beta (`RELEASE_CHANNEL = "Public Beta"`).

## 0.61.0-beta.1 - 2026-12-20 (Public Beta)

### Added
- **Security Awareness & Role-Based Training Tracker (NIST AT-2 / AT-3, `/compliance/security-training`, `GET/POST /api/v1/compliance/security-training`):** Org-scoped training compliance module (`training_courses`, `training_completions`, `training_import_runs`) tracking annual awareness (`AT-2`) and role-based privileged/admin training (`AT-3`) across `overdue`, `due_30d`, `due_90d`, and `current` expiry buckets, bounded 5 MiB CSV roster import with SHA-256 provenance, 1-click idempotent POA&M promotion via ConMon SLA, canonical SHA-256 `AT-2`/`AT-3` evidence emission into `evidence_vault_artifacts`, and formula-safe `.csv`, `.json`, and offline ReportLab `.pdf` exports.
- **Cross-Vendor VPN / IPsec & Remote-Access Posture Auditor (N-12, NIST SC-8 / AC-17, `/network/vpn-audit`, `GET /api/v1/network/vpn-audit`):** Deterministic auditor across PAN-OS (GlobalProtect + IKE/IPsec), FortiGate (IPsec + SSL-VPN), Juniper Junos (IKE/IPsec), pfSense (IPsec/OpenVPN/WireGuard), and Cisco IOS-XE/FTD detecting IKEv1/aggressive mode, weak DH groups (`1`/`2`/`5`), weak ciphers/hashes (`DES`/`3DES`/`RC4`/`MD5`/`SHA-1`), missing PFS, PSK vs. certificate posture, and MFA-less/split-tunnel remote access, with DTD/XXE rejection and formula-safe `.csv` and SHA-256 `.json` exports.
- **System Security Plan (SSP) Control Narrative & Inheritance Workbench (NIST PL-2 / FedRAMP, `/compliance/ssp-workbench`, `GET/POST /api/v1/compliance/ssp-workbench`):** Org-scoped SSP workbench for versioned control implementation statements (`Implemented`, `Partially Implemented`, `Planned`, `Inherited`, `N/A`), responsible roles, inherited provider references, live evidence/finding linkage, canonical SHA-256 `PL-2` evidence emission into `evidence_vault_artifacts`, and offline OSCAL 1.2.3 `system-security-plan` JSON plus Markdown and ReportLab PDF narrative exports with SHA-256 stamps.

### Notes
- **FIPS:** Tested on Rocky 9 FIPS; Rocky 10 untested.
- **Release channel:** Public Beta (`RELEASE_CHANNEL = "Public Beta"`).

## 0.60.0-beta.1 - 2026-12-20 (Public Beta)

### Added
- **Business Continuity & DR Exercise / RTO-RPO Tracker (NIST CP-4 / ISO 22301, `/compliance/dr-exercises`, `GET/POST /api/v1/compliance/dr-exercises`):** Org-scoped DR service targets and exercise log (`dr_service_targets`, `dr_exercises`) evaluating actual vs. target RTO/RPO SLAs (`met`, `rto_breach`, `rpo_breach`, `both_breach`, `failed`, plus overdue cadence detection), linking CP-9 `backup_restore_tests`, 1-click idempotent POA&M promotion via ConMon SLA, canonical SHA-256 `CP-4`/`CP-9` evidence emission into `evidence_vault_artifacts`, and formula-safe `.csv`, `.json`, and offline ReportLab `.pdf` exports.
- **Cross-Vendor NAT, Static Route & Asymmetric Routing Audit (N-11, `/network/nat-route-audit`, `GET /api/v1/network/nat-route-audit`):** Deterministic routing and DNAT hygiene analyzer across PAN-OS, FortiGate, Juniper Junos, pfSense, and Cisco IOS-XE/FTD detecting conflicting and overlapping static routes, default-route leakage, broad `0.0.0.0/0` DNAT exposing RFC1918 hosts or sensitive admin/DB ports (`22`/`23`/`445`/`3306`/`3389`/`5432`), and asymmetric/missing return routes, with DTD/XXE rejection and formula-safe `.csv` and SHA-256 `.json` exports.
- **Policy Exception, Risk Waiver & Compensating Control Register (NIST PM-9 / CA-5, `/compliance/risk-waivers`, `GET/POST /api/v1/compliance/risk-waivers`):** Org-scoped risk waiver workflow (`risk_waivers`) with separation of duties (blocking requester self-approval), mandatory compensating control documentation, hard expiration alerts (`expired`, `expiring_14d`, `expiring_30d`, `active`), links to controls/findings/POA&Ms, canonical SHA-256 `PM-9`/`CA-5` decision evidence in `evidence_vault_artifacts`, and formula-safe `.csv`, `.json`, and offline ReportLab `.pdf` exports.

### Notes
- **FIPS:** Tested on Rocky 9 FIPS; Rocky 10 untested.
- **Release channel:** Public Beta (`RELEASE_CHANNEL = "Public Beta"`).

## 0.59.0-beta.1 - 2026-12-20 (Public Beta)

### Added
- **Third-Party Vendor Risk & TPRM Assessment Tracker (NIST SR-6 / SA-9, `/compliance/vendor-risk`, `GET/POST /api/v1/compliance/vendor-risk`):** Org-scoped vendor security register (`vendor_risk_profiles`, `vendor_attestations`, `vendor_risk_reviews`) tracking criticality tiers, data sensitivity (`PII`/`PHI`/`CUI`/`FTI`), SOC 2 / ISO 27001 / FedRAMP / HECVAT attestation expiry alerts (`expired`, `<= 30d`, `<= 90d`, `missing_attestation`), 1-click idempotent finding promotion into `poam_items` via ConMon SLA, canonical SHA-256 `SR-6`/`SA-9` evidence emission into `evidence_vault_artifacts`, and formula-safe `.csv`/`.json` exports.
- **Network Segmentation & Zero-Trust Matrix (N-10, NIST SC-7, `/network/segmentation-matrix`, `GET/POST /api/v1/network/segmentation-matrix`):** Org-scoped zone-pair segmentation policies (`allow`, `forbid`, `restrict` with port allow-lists and 1-click Zero-Trust starter templates) audited automatically against collected PAN-OS, FortiGate, Juniper Junos, pfSense, and Cisco FTD rulebases to flag violations with exact offending rule IDs, positions, zones, and services, emitting SHA-256 `SC-7` evidence into `evidence_vault_artifacts`, with formula-safe `.csv`/`.json` exports.
- **Privileged Access Review & Entitlement Campaigns (NIST AC-2(3) / AC-6, `/security/access-reviews`, `GET/POST /api/v1/security/access-reviews`):** Periodic org-scoped access review campaigns covering MMIT users, API PATs, and directory/SSO role rosters with per-account `Approve`/`Revoke`/`Flag` decisions, separation of duties (blocking self-approval), canonical SHA-256 `AC-2`/`AC-6` campaign completion evidence in `evidence_vault_artifacts`, and formula-safe `.csv`, `.json`, and offline ReportLab `.pdf` exports.

### Notes
- **FIPS:** Tested on Rocky 9 FIPS; Rocky 10 untested.
- **Release channel:** Public Beta (`RELEASE_CHANNEL = "Public Beta"`).

## 0.58.0-beta.1 - 2026-12-20 (Public Beta)

### Added
- **Incident Response Runbooks & Tabletop Exercise Tracker (NIST IR-3 / IR-4, `/security/ir-runbooks`, `GET/POST /api/v1/security/ir-runbooks`):** Org-scoped IR playbooks (ransomware, credential compromise, firewall misconfiguration, DDoS, linked to the DFARS 72-hour reporting clock), step-by-step execution checklists with owners and timestamps, and tabletop After-Action Reports emitting SHA-256 `IR-3`/`IR-4` evidence into `evidence_vault_artifacts`, with formula-safe `.csv`, `.json`, and offline ReportLab `.pdf` AAR exports.
- **End-of-Life (EoL) & OS/Firmware Lifecycle Risk Radar (`/assets/eol-radar`, `GET /api/v1/assets/eol-radar`):** Offline-first EoL catalog JSON importer (multi-product and raw single-product `endoflife.date` upload, 10 MiB bounded upload cap, SHA-256 provenance, idempotent upserts) plus an optional SSRF-safe `endoflife.date` live sync (strictly disabled by default, HTTPS-only allowlist), deterministic correlation across org-scoped `assets` (OS/firmware) and `sbom_comps` into `already_eol` (`P0-EoL`), `eol_90d` (`P1-90d`), `eol_180d` (`P2-180d`), and `supported`, 1-click idempotent promotion into `poam_items` via the ConMon SLA engine, and formula-safe `.csv`/`.json` exports.
- **Certificate & TLS Lifecycle / Weak-Cipher Monitor (N-09, `/security/cert-radar`, `GET /api/v1/security/cert-radar`):** Correlates org-scoped `certs`, offline X.509 PEM (`cryptography.x509`), and stored `cfg_versions` across PAN-OS, FortiGate, Juniper Junos PKI, and F5 BIG-IP (`client-ssl`/`server-ssl`) to flag expired, expiring (`<= 14d`/`30d`/`90d`), weak key/signature (`RSA < 2048`, `EC < 256`, `DSA`, `SHA-1`/`MD5`), legacy TLS/weak ciphers (SSLv3/TLS 1.0/1.1, RC4/3DES/DES/EXPORT/NULL/MD5), and self-signed certificates with org-scoped renewal milestone hooks and formula-safe `.csv`/`.json` exports.

### Notes
- **FIPS:** Tested on Rocky 9 FIPS; Rocky 10 untested.
- **Release channel:** Public Beta (`RELEASE_CHANNEL = "Public Beta"`).

## 0.57.0-beta.1 - 2026-12-20 (Public Beta)

### Added
- **Multi-Org MSP / Executive Portfolio Rollup (`/portfolio`, `GET /api/v1/portfolio/summary`):** Strict platform-admin and executive rollup aggregating per-tenant ConMon readiness scores, overdue POA&Ms & SLA breaches, open High/Critical findings, CP-9 backup restore health, and expiring contracts/licenses strictly across `apiq.allowed_orgs` (zero cross-tenant leakage to single-org users), with formula-safe `.csv`, `.json`, and offline ReportLab `.pdf` exports.
- **CISA KEV Risk-Based Vulnerability Prioritization (`/security/kev-priority`, `GET /api/v1/security/kev-priority`):** Offline-first CISA KEV JSON catalog importer (10 MiB bounded upload, SHA-256 provenance, idempotent upserts) plus an optional SSRF-safe live feed (disabled by default, allowlisted HTTPS only), deterministic org-scoped correlation across `vs_findings`, `asset_cves`, and SBOM inventory (`P0-Overdue` through `P3-Scheduled`), 1-click promotion into `poam_items` via the ConMon SLA engine (`min(kev_due_date, sla_due_date)`), and formula-safe `.csv`/`.json` exports.
- **Firewall Policy Diff & Pre-Flight Change Impact Simulator (N-08, `/network/policy-diff`, `GET/POST /api/v1/network/policy-diff`):** Deterministic baseline-vs-candidate rule diff (`added`/`removed`/`modified` with field-level before/after diffs) across PAN-OS, FortiGate, Juniper Junos, pfSense, and Cisco FTD (pasted configs or stored `cfg_versions`), reporting newly exposed internet/admin ports (`22`/`23`/`80`/`3389`, `any -> any`), newly introduced and resolved N-07 rule-hygiene regressions, deterministic risk score delta, and pre-flight verdict (`pass`/`warn`/`block`), with formula-safe `.csv`/`.json` exports.

### Notes
- **FIPS:** Tested on Rocky 9 FIPS; Rocky 10 untested.
- **Release channel:** Public Beta (`RELEASE_CHANNEL = "Public Beta"`).

## 0.56.0-beta.1 - 2026-12-20 (Public Beta)

### Added
- **One-Click Assessor Audit Bundle Builder (`/compliance/audit-bundle`, `GET/POST /api/v1/compliance/audit-bundle`):** Packages org-scoped assessor artifacts (ConMon readiness PDF/JSON, Crypto & At-Rest Inventory JSON, OSCAL assessment-results, POA&M CSV/XLSX, ITIL/ISO 20000-1 crosswalk XLSX, CP-9 restore-test log, and Auto-Evidence index) into a single verifiable offline ZIP with `SHA256SUMS` and an optional Ed25519 manifest signature, with download history, zero secrets, and formula-safe exports.
- **Cross-Vendor Firewall Rule Hygiene Analyzer (N-07, `/network/rule-hygiene`, `GET /api/v1/network/rule-hygiene`):** Deterministic rule-hygiene checks across PAN-OS, FortiGate, Juniper Junos, pfSense, and Cisco FTD detecting shadowed, redundant/duplicate, disabled/stale, overly permissive `any -> any`, exposed admin-port (22/23/80/3389), missing logging, and missing description rules, with formula-safe `.csv`/`.json` exports.
- **ConMon Action Loop — Finding-to-POA&M Auto-Promotion & SLA Tracker (`/compliance/conmon`, `POST /api/v1/compliance/conmon/promote-poam`, `GET /api/v1/compliance/conmon/sla`):** Opt-in, idempotent promotion of open High/Critical compliance, cloud, and network findings into `poam_items` (deduped by `(org_id, source_key)`), configurable org SLA windows (defaults Critical 15d, High 30d, Medium 90d), SLA breach/approaching-due tracking, and auto-closure suggestions when findings clear.

### Notes
- **FIPS:** Tested on Rocky 9 FIPS; Rocky 10 untested.
- **Release channel:** Public Beta (`RELEASE_CHANNEL = "Public Beta"`).

## 0.55.0-beta.1 - 2026-12-20 (Public Beta)

### Added
- **Unified Integrations Hub (`/integrations/hub`, `GET /api/v1/integrations/health`):** Single health and configuration status surface unifying status, last success/error, scope, owner, and 1-click connectivity testing across all 12 connectors (ServiceNow, Jira, PagerDuty, Slack/Teams, Okta, Meraki, Splunk, SMTP, CrowdStrike, Ansible, Cloud, and Itential — all off by default). Promoted Jira Cloud Free and PagerDuty Developer REST API v2 to **Live** in `docs/TESTING-MATRIX.md` after live sandbox verification.
- **Scheduled CP-9 Backup Restore Verification & Automatic SHA-256 Compliance Evidence Pipeline (`/compliance/auto-evidence`, `GET /api/v1/compliance/auto-evidence`):** Org-scoped weekly/monthly scheduled non-destructive backup restore verification (disabled by default) wired into MMIT's periodic scheduler with failure alerts and CP-9 Evidence Vault emission; automatic SHA-256 canonical compliance evidence emission (`CM-3` / `SI-2`) into `evidence_vault_artifacts` + `evidence_vault_links` on approved change completion, host firewall pushes, service restarts, and Ansible runs, with formula-safe CSV/JSON exports.
- **FedRAMP / NIST CA-7 Continuous Monitoring (ConMon) Readiness (`/compliance/conmon`, `GET /api/v1/compliance/conmon`):** Deterministic org-scoped monthly ConMon readiness rollup and score across overdue POA&Ms, expiring/stale evidence artifacts, scheduled CP-9 backup restore health, and open High/Critical compliance/cloud findings, with formula-safe `.csv`, `.json`, and offline ReportLab `.pdf` exports.
- **Per-Block Network STIG Parsing Across All 8 Network/Firewall Vendors (N-05, N-06):** Extended `app/compliance/block_parser.py` to Juniper Junos (`JUN-21`–`JUN-23` per-zone `host-inbound-traffic`, per-policy logging, per-gateway IKE/IPsec strength), pfSense (`PFS-11`–`PFS-13` per-interface WAN bogon/private blocking and per-rulebase checks), Cisco FTD (`FTD-09`–`FTD-11` per-rule logging, per-interface posture, per-rulebase `TRUST`/unrestricted `PERMIT`), MikroTik RouterOS (`ROS-01`–`ROS-05`, `ROS-14`, `ROS-16`, `ROS-17`), and VyOS (`VYOS-03`, `VYOS-04`, `VYOS-06`, `VYOS-07`, `VYOS-09`, `VYOS-11`).

### Notes
- **FIPS:** Tested on Rocky 9 FIPS; Rocky 10 untested.
- **Release channel:** Public Beta (`RELEASE_CHANNEL = "Public Beta"`).

## 0.54.0-beta.1 - 2026-12-20 (Public Beta)

- **Enterprise Connectors — CrowdStrike Falcon, Ansible Runner & Multi-Cloud Inventory (B-38):** Added `/integrations/enterprise` and `/api/v1/connectors/*` (all off by default): read-only CrowdStrike Falcon inventory (commercial & GovCloud allowlist, SSRF-hardened, paginated devices + Spotlight summary), double-gated opt-in Ansible runner (`MMIT_ANSIBLE_ENABLED=1` + per-org toggle, `--check` default, canonicalized playbook root, `shell=False`, secret masking), and opt-in AWS/Azure/GCP live inventory hooks with graceful optional-SDK fallback (simulated / automated tests).
- **ChatOps Alerting & ITSM Live Sync — Slack, Microsoft Teams, Jira & PagerDuty (B-38):** Added off-by-default Slack Block Kit & Microsoft Teams Adaptive Card webhook alerting with severity/event routing and delivery audit logs, plus opt-in Jira Cloud/Server issue sync and PagerDuty REST API v2 / Events API v2 + HMAC-verified inbound webhook under `/integrations/jira-pagerduty` and `/api/v1/integrations/chatops-itsm/*` (Jira & PagerDuty REST verified live against free developer sandboxes; Slack/Teams & PagerDuty Events/webhooks verified via automated tests).
- **Itential Automation Integration (B-37):** Added off-by-default `/integrations/itential` and `/api/v1/integrations/itential/*` supporting SSRF-safe HMAC-SHA256 outbound triggers on approved changes (`change.approved`) and failed compliance checks (`compliance.failed`), plus an HMAC-verified, replay-protected inbound callback attaching redacted execution evidence to change records (simulated / automated tests).
- **Deterministic Multi-Cloud Posture Evaluator (B-65):** Added offline, read-only rule engine over ingested AWS, Azure, and GCP inventory (`/compliance/cloud-posture`, `GET /api/v1/compliance/cloud-posture`) covering IAM/MFA (`IA-2`, `AC-6`), Audit Logging (`AU-2`, `AU-12`), Encryption at Rest (`SC-28`), and Public Exposure (`SC-7`, `AC-3`) with SHA-256 Evidence Vault emission and formula-safe CSV/JSON exports (simulated / automated tests).
- **Automated Non-Destructive Backup Restore Verification — NIST CP-9 (B-78):** Added `/backups/restore-tests` and `GET /api/v1/backups/restore-tests` to restore local SQLite and encrypted `MMITBK2` backups into an isolated scratch directory, run `PRAGMA integrity_check`, table/row parity, and audit hash-chain verification, emit CP-9/CP-9(1) Evidence Vault artifacts, and guarantee scratch cleanup without touching the live database (simulated / automated tests).
- **ITIL 4 Practice Mapping & ISO/IEC 20000-1 Crosswalk (B-56):** Added `/compliance/itil-iso20k` and `GET /api/v1/compliance/itil-iso20k` with IDs-and-crosswalks-only clause drill-downs (zero copyrighted prose bundled), org-scoped auditor notes, and formula-safe XLSX/PDF/CSV exports (simulated / automated tests).
- **Encryption At-Rest Posture & WCAG/UX Polish (B-51 + B-57):** Surfaced read-only three-layer at-rest posture (dm-crypt/LUKS host mount inspection, `PRAGMA cipher_version` SQLCipher probe, and key-vault field encryption) on `/compliance/crypto-inventory` and `/api/v1/compliance/crypto-inventory` with `docs/ENCRYPTION-AT-REST.md`; added `@media (prefers-reduced-motion: reduce)`, semantic `autocomplete` tokens across auth/profile/admin forms, and alphabetical static option-list checks (simulated / automated tests).
- **Admin Component Gallery & Light/Dark Visual Regression Suite (B-52):** Added admin-gated strict-CSP `/admin/ui-gallery` showcasing core UI primitives with live light/dark/system theme switching and automated CSS token & WCAG 2.1 AA contrast checks (simulated / automated tests).
- **Network STIG Profile-Aware & Per-Block Parsers (N-01, N-02, N-04):** Added profile-aware DoD/DoW login banner normalization and password/lockout/NTP/idle threshold enforcement across PAN-OS, FortiGate, and Junos, plus per-block STIG parsers eliminating whole-config regex false-passes on Cisco IOS-XE (`line con`/`line vty`/interfaces/routing), F5 BIG-IP TMOS (per-virtual/profile blocks), FortiGate interfaces, and PAN-OS multi-vsys/per-zone configs (simulated / automated tests).
- **Assessor Security Pack Update (B-59):** Added `docs/security/MMIT-AI-RMF-MODEL-CARD.md` (NIST AI RMF model card for MMIT's optional local/BYO AI evaluator) and updated `docs/FIREWALL-PORTS.md` and `docs/TESTING-MATRIX.md`. FIPS status remains: tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.53.0-beta.1 - 2026-12-20 (Public Beta)

- **Proposal Suite — RFP Shred, Compliance Matrix & Content Library (E-03 + E-04):** End-to-end RFP document shredder, requirement-to-response compliance matrix, proposal workflow, and searchable Proposal Content Library (Past Performance, Resumes, Key Personnel) with zero-dependency DOCX/XLSX/CSV/JSON exports and scoped `/api/v1/` endpoints (simulated / automated tests).
- **Labor Pricing, BOE & Teaming + GSA CALC+ (E-05):** Org-scoped rate sets, LCAT catalog, exact `Decimal` wrap-rate and multi-year escalation math, hardware BOM and PTW rollups, FAR 52.219-14 prime workshare & teaming tracker, opt-in/SSRF-safe GSA CALC+ rate benchmarking (off by default), strict pricing RBAC, and formula-safe 5-sheet XLSX Price Volume + CSV exports (simulated / automated tests).
- **Unified Report Registry, Formula-Safe Exports & Shared List Query Grammar (B-12 + B-13):** Unified report registry and export bar with CSV/XLSX formula-injection neutralization and upgraded offline PDF templates (header, footer, page numbers, active filters, marking, timezone, version), plus shared server-side list query grammar with column/operator allowlists, multi-column sort, pagination, and saved filter round-trips (simulated / automated tests).
- **FIPS Mode Runtime Switch & Crypto Inventory (B-20):** Added `MMIT_FIPS=1` runtime switch enforcing FIPS-approved algorithms across password hashing, `MMITBK2` backups, keyvault, outbound TLS/SSH, and SNMPv3; audited transparent PBKDF2-HMAC-SHA256 password re-hash on sign-in; and `/compliance/crypto-inventory` + `GET /api/v1/compliance/crypto-inventory` with CSV/JSON assessor exports and nginx `fips`/`cnsa` TLS profiles (simulated / automated tests; FIPS: tested on Rocky 9 FIPS; Rocky 10 untested).
- **Import-Only SCSEM & Custom Agency Checklist Importer (B-30):** Strictly import-only checklist importer supporting CSV, JSON, CKLB v3, and XXE-hardened XCCDF XML (5 MiB / 5,000-item caps, SHA-256 provenance, zero bundled licensed text), mapped into MMIT's compliance engine with NIST 800-53 crosswalks, formula-safe exports, and `/api/v1/compliance/checklists/*` endpoints (simulated / automated tests).
- **Optional Local / BYO AI Compliance Evaluator (B-23):** Off-by-default AI compliance evaluator supporting local Ollama or admin-configured OpenAI-compatible endpoints, with an admin kill switch, pre-egress redaction preview, verbatim-quote citation verification, human-in-UI attestation guard, content-hash caching, golden-set harness, and `/api/v1/ai/*` endpoints (simulated / automated tests).
- **WCAG 2.1 AA / Section 508 Accessibility Pass (B-14 + B-35):** Added `lang="en"` across standalone HTML responses and templates, single-key shortcuts disable toggle, global and per-page auto-refresh pause toggles, `scope="col"` on all table headers with stacked-table ARIA semantics, chart/SVG text alternatives, light/dark AA contrast pass, dialog focus entry/trap/restore, and automated accessibility test coverage (simulated / automated tests).
- **API Quality & Developer Polish (B-36):** Standardized `/api/v1/*` JSON error envelope (`detail`, `error.{code,message,status,request_id}`), `X-API-Version: 1` and sanitized `X-Request-Id` headers, `405` with `Allow` on wrong methods, `ErrorEnvelope`/`ErrorDetail` OpenAPI 3.1 schemas, `docs/api/VERSIONING.md` compatibility/deprecation policy, and release-time OpenAPI drift check & signed `mmit-openapi-v1` bundle (simulated / automated tests).
- **Strict CSP, Upload Bounds & SAST Hygiene (B-50):** Removed remaining `style-src-attr 'unsafe-inline'` relaxations (`style-src-attr 'none'`, 0 inline `style=`), enforced bounded upload and request-body reads returning HTTP `413`, and tightened SAST/dependency hygiene checks (simulated / automated tests).
- **Docs & Security:** Updated `README.md`, `docs/TESTING-MATRIX.md`, `docs/FIREWALL-PORTS.md`, and `docs/security/MMIT-PPSM.md`. Hosted demo mode and held-back modules are stripped from public builds. FIPS: tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.52.0-beta.1 - 2026-12-20 (Public Beta)

- **Executive & Persona Dashboards + Quarterly Board Pack:** Role-tailored executive overview (`/exec`), persona workspaces (`/persona`), and printable/exportable Quarterly Board Pack (`/exec/board-pack`) aggregating KPIs, SLA/ticket trends, risk & compliance posture, and spend/renewal rollups, with scoped `/api/v1/exec/*` endpoints (simulated / automated tests).
- **Session Hardening & NIST 800-63B-4 MFA Policy:** Added concurrent-session `reject` policy, per-role idle and absolute session timeouts, `/session/lock` screen-lock flow, and opt-out NIST SP 800-63B-4 MFA enforcement controls with `/api/v1/` parity (simulated / automated tests).
- **Hardened Host Installer Profile:** Added `install/hardened-install.sh` / `install/install.sh --hardened` (systemd sandboxing drop-in, sysctl STIG baseline, auditd rules, hardened nginx reverse-proxy template) and `scripts/hardened_host_evidence.py` for OpenSCAP/permission evidence bundles (`docs/HARDENED-INSTALL.md`; dry-run & automated tests).
- **Parser, Route & RBAC Fixes:** Registered OSCAL diff `.json`/`.csv` export routes ahead of `{did:int}`; fixed UTF-8 BOM PAN-OS XML parsing, pfSense config auto-detection, and dict `fw_analyses` unpacking in exposure cross-check and path tracing; aligned projects CSV BOM handling and RBAC matrix checks.
- **Docs & Security:** Updated `README.md`, `docs/TESTING-MATRIX.md`, `docs/FIREWALL-PORTS.md`, and `docs/security/MMIT-PPSM.md`. Hosted demo mode and held-back modules are stripped from public builds. FIPS: tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.51.0-beta.1 - 2026-12-19 (Public Beta)

- **Audit Evidence Automation:** Evidence Vault (`/evidence/vault`) with SHA-256 integrity hashing and offline OCR/text indexing, Guided Manual-Control Capture workflows (`/evidence/capture`) for procedural and interview controls, OSCAL `assessment-results` diffing (`/evidence/oscal-diff`), and scoped `/api/v1/evidence/*` endpoints (simulated / automated tests).
- **Juniper Junos Round 2:** added Juniper Junos (`st0.x` route-based and policy-based) to the IPSec VPN generator alongside X.509 certificate-based IKE (`auth_method=certificate`, CA profile, local cert, peer subject DN) across Junos, PAN-OS, FortiGate, pfSense, and Cisco IOS-XE; added Junos NETCONF PKI certificate inventory, expiry classification (`valid`/`expiring_soon`/`expired`), and `commit confirmed 5` CA-profile/cert push with automatic rollback (`POST /netcfg/{aid}/junos/certs/collect|push`, `GET /api/v1/network/junos/certs`); expanded Junos hardening to 20 DISA Junos SRX STIG checks (`JUN-01`..`JUN-20`, zero management-interface ACLs); and added structured Junos SIEM log parsing and conversion to CEF, RFC 5424 syslog, JSON, and formula-safe CSV (`/netcfg/{aid}/junos/logs/{id}/export`, `GET /api/v1/network/junos/logs/convert`). Read-only NETCONF PKI inventory, 20-check DISA STIG audit, and SIEM log conversion live-verified on lab Junos 23.2R2.21 vSRX; IPSec cert-IKE and `commit confirmed 5` apply/push verified via automated tests.
- **Market & Competitor Intelligence:** Recompete Radar (`/intel/recompetes` with 6/12/18/24+ month horizons, watchlists, offline CSV/JSON import, user-initiated USAspending.gov fetch, formula-safe CSV export), Agency Spend Profile (`/intel/agency/{code}`), Entity Profile (`/intel/entity/{uei}` with optional 7-day cached SAM.gov registration/exclusion check), one-click Watch creation with an Incumbent Intelligence panel on the Capture tab, and scoped `/api/v1/intel/*` endpoints (live `api.usaspending.gov` smoke fetch + automated tests).
- **Custom Report Builder:** strict allowlist-only query compiler with safe joins, parameterized filters, sorting, row caps, calculated columns, PII/sensitive column gating, tenant/role-scoped saved report views with scheduling hook, formula-safe CSV/XLSX/PDF/JSON exports, and full `/api/v1/` parity (simulated / automated tests).
- **Firewall & Network Port Requirements:** updated [docs/FIREWALL-PORTS.md](docs/FIREWALL-PORTS.md) and [docs/security/MMIT-PPSM.md](docs/security/MMIT-PPSM.md) for optional, user-initiated outbound HTTPS TCP 443 to `api.usaspending.gov` and `api.sam.gov`.
- **FIPS:** tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.50.0-beta.1 - 2026-12-19 (Public Beta)

- **End-to-End Application Path Tracing & SPOF Change Impact (B-95):** offline hop solver (`app/p4/pathtrace.py`) tracing DNS -> perimeter router/firewall (DNAT + first-match policy across PAN-OS, FortiGate, Junos, pfSense, and Cisco) -> F5 BIG-IP VIP/pool/members -> target host (`host_fw_rules`/`host_fw_hosts` + `agent_nics`/`agent_routes`/`agent_listeners` with graceful fallback), scoring HA vs. SPOF hops. Includes `/pathtrace` UI, formula-safe CSV hop export, offline SVG boundary diagram, "Link to Service Map" wiring into `app/p4/servicedep.py` and change blast-radius (`High Outage Risk (Single-Threaded Hop)` vs. `Reduced Redundancy (HA Available)`), and `/api/v1/pathtrace*` endpoints (simulated / automated tests).
- **Container & Kubernetes Agent — Node DaemonSet & Sidecar (B-96):** monitor-only stdlib Python agent (`agent/mmit_container_agent.py`) supporting `node` mode (read-only Docker/Podman socket or in-cluster Kubernetes API) and `sidecar` mode (`/proc/net` listeners + loopback-only TLS/health probes, outbound TCP 443 only), server ingestion (`POST /api/v1/containers/checkin` with server-side secret/env/PEM scrubbing and automatic security-context & TLS findings), `/containers` and `/containers/{cid}` UI, tenant-scoped `GET /api/v1/containers` & `GET /api/v1/containers/{cid}` (`ETag`/`304`), plus least-privilege read-only `Dockerfile.agent`, `docker-compose.node.yml`, `k8s-daemonset.yaml`, `k8s-sidecar-example.yaml`, and Helm chart under `install/container/` (simulated / automated tests + live `--mode sidecar --dry-run`).
- **Firewall & Network Port Requirements:** updated [docs/FIREWALL-PORTS.md](docs/FIREWALL-PORTS.md) and [docs/security/MMIT-PPSM.md](docs/security/MMIT-PPSM.md) for B-95 (offline read-only hop correlation requiring zero new network ports) and B-96 (outbound-only HTTPS TCP 443 from container nodes/pods to `POST /api/v1/containers/checkin`, zero inbound ports).
- **FIPS:** tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.49.0-beta.1 - 2026-12-19 (Public Beta)

- **Host-Based Firewall Controller (B-91):** approval-gated desired-state host firewall management for Linux (`nftables` atomic `nft -f -` transaction with top-of-chain loopback + `ct state established,related accept` baseline, `ufw`, `firewalld`) and Windows (Windows Defender Firewall with HMAC-SHA256 signed desired-state verification and outbound `-RemotePort`), `monitor_only` vs. `managed` host modes, `/host-firewall` UI, and `/api/v1/host-firewall*` endpoints (simulated / automated tests).
- **Agent Telemetry Suite (B-92):** tenant-scoped outbound-only agent ingestion (`/api/agent/telemetry`, `/agent-telemetry`) for listening sockets (`agent_listeners`), NICs (`agent_nics`), routing tables (`agent_routes`), host hygiene (`agent_hygiene` with private-key scrubbing and weak SSH key escalation), local certificates (`agent_local_certs`), and SBOM snapshots (`agent_sbom_snapshots`), plus `agent/mmit-agent.sh` (Linux collector) and Windows PowerShell / Python agent telemetry support.
- **Perimeter vs. Host Exposure Cross-Check (B-93):** correlates enabled PAN-OS, FortiGate, and Junos perimeter allow rules against host listening ports (`agent_listeners` / `host_listening_ports` / `asset_ports`) and B-91 host firewall policy (`managed` vs. `monitor_only`), classifying `stale_perimeter_allow`, `broad_perimeter_exposure`, `east_west_exposure`, and `verified_exposure`, with `/firewall/exposure-audit`, formula-safe CSV export (`/firewall/exposure-audit.csv`), and read-only `GET /api/v1/firewall/exposure-audit` (simulated / automated tests).
- **Approval-Gated Service Restarter (B-94):** per-host service restart allowlist, strict service-name validation and critical-service denylist (`sshd`, `systemd-journald`, `mmit-agent`, `WinDefend`, etc.), two-person approval workflow (self-approval blocked with HTTP 403), HMAC-SHA256 signed job dispatch (`/api/agent/service-restart/pending`, `/report`), full audit trail, and `/service-restarter` UI (simulated / automated tests).
- **Firewall & Network Port Requirements:** updated [docs/FIREWALL-PORTS.md](docs/FIREWALL-PORTS.md) and [docs/security/MMIT-PPSM.md](docs/security/MMIT-PPSM.md) for B-91, B-92, B-93, and B-94 (B-91/B-92/B-94 ride over the existing outbound agent HTTPS channel on TCP 443/8443 with zero new inbound agent ports; B-93 is read-only correlation with zero new ports).
- **FIPS:** tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.48.1-beta.1 - 2026-12-19 (Public Beta)

- **Mobile & PWA polish:** installable web app manifest (`/static/manifest.webmanifest`) with self-hosted 180/192/512 PNG icons and Apple touch icon, `viewport-fit=cover` and `theme-color` metadata; phone-width layout adds a top-bar search button that opens quick jump, a dimmed backdrop and Escape-to-close for the slide-out navigation, swipeable hub tabs, touch-scrollable wide tables, and prevents horizontal page overflow.
- **Fixed:** `/integrations/jira-pagerduty` rendered a blank page (template used the wrong base block).
- **Fixed:** Timesheet "Code (optional)" and other form dropdowns showed raw option data instead of clean labels.
- **Fixed:** `/sysadmin/ad` returned HTTP 500 when the configured LDAPS directory was unreachable; it now shows "Directory unreachable" with the connection error.
- **Fixed:** `install/server/install.sh` aborted on a fresh install under `set -euo pipefail` when `/etc/nginx/mmit-tls.conf` did not exist yet.
- **Release staging:** the hosted public demo mode (its module, its test, and the full demo seeder) is held back from public releases and flagged by the public-tree check.
- **FIPS:** tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.48.0-beta.1 - 2026-12-18 (Public Beta)

- **Service Dependency Map & Change Blast-Radius (B-34):** tenant-scoped asset/service dependency tracking, cycle-safe multi-hop blast-radius calculation, an offline SVG dependency map (`/service-map`), a blast-radius preview on Change Requests, and `/api/v1/dependencies*` plus `/api/v1/changes/{cid}/blast-radius` (simulated / automated tests).
- **Multi-Cloud Posture for Azure & GCP (B-65):** opt-in, read-only posture targets with 14 Azure checks (Commercial and Azure Government endpoints) and 15 GCP checks across IAM/MFA, storage, logging, encryption, and network, mapped to NIST 800-53 Rev 5 and CIS IDs, with `/cloud/azure/posture`, `/cloud/gcp/posture`, and read-only `/api/v1/cloud/{azure,gcp}/{posture,findings}` (simulated / automated tests with mocked cloud APIs).
- **Service Catalog UX:** each catalog item opens its own request page (`/catalog/{id}`) instead of an inline expanding tile; the Server / OS Action target list shows the device hostname and IP as `hostname (IP)`; DNS Change Request offers a grouped domain picker (Private / AD domains, Public domains from Cloudflare / Route 53, or manual entry); the linked Change Request shows the planned commands/diff and the automation/device output.
- **Junos:** read-only NETCONF verified live against a Junos vSRX with zero mutations (B-62); the Junos branch end-of-life catalog is wired into Lifecycle and `GET /api/v1/lifecycle`; NETCONF connections honor a custom per-asset port instead of always using 830; fixed the Paramiko NETCONF channel setup. Junos write apply/rollback (B-61) remains simulated / automated only.
- **Encrypted Database Backends Live Proof (B-90):** live SQLCipher end-to-end proof with SQLCipher-safe backup, restore, download, key vault, and key rotation; PostgreSQL-over-TLS schema translation proof; the B-84 CI security check runs as a release gate; new [upgrade guide](docs/UPGRADE-GUIDE.md).
- **Firewall & Network Port Requirements:** new [docs/FIREWALL-PORTS.md](docs/FIREWALL-PORTS.md) lists direction, protocol, and TCP/UDP port for every listener, agent, SNMP/syslog flow, supported device, and integration, using industry-standard ports (custom per-asset ports are supported).
- **Release Staging:** release archives built from the private repo now also remove held-back module names (such as `iosxe`) from `MODULES` in `app/p4/__init__.py`, and the public-tree check fails when a listed module file is missing and can run an `app.main` import + `POST /login` smoke test.
- **FIPS:** tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.47.0-beta.1 - 2026-12-18 (Public Beta)

- **Junos Round 2: NETCONF Client, Firmware/EoL, Log Collection & STIG Apply-Path (B-61, B-62):** added `app/p4/junos_netconf.py`, a Paramiko NETCONF-subsystem client with pinned host-key checking, RFC 6242 end-of-message and chunked framing, strict timeouts, and DOCTYPE/XXE rejection before XML parsing. Adds an offline Junos branch end-of-life catalog (`21.2`-`26.2`), allow-listed and redacted log collection (`messages`, `interactive-commands`, `chassisd`, `kmd`, `security`; bounded to 1,000 lines), and a backup + rollback STIG hardening apply-path on `/netcfg/{aid}/junos`: an encrypted pre-flight running-config backup with SHA-256, dry-run diff and `commit check` without changes, safe apply using `commit confirmed 5` with automatic discard on `commit check` failure and automatic `rollback 1` on post-commit failure, explicit rollback, and hash-chained audit events. Management-interface ACLs and unfilled placeholders are never applied automatically. Adds read-only `GET /api/v1/network/junos/eol` and `GET /api/v1/network/junos/logs` (`inventory:read`, no secrets); the `/api/v1` contract snapshot now covers 80 operations on 70 paths (additive only). Verified offline against a mock NETCONF server (simulated / automated tests); not yet live-tested against a Junos device.
- **Release Archive Hygiene & Parity Gate (B-88):** `scripts/build_beta_release.sh` and `scripts/release.sh` can build the `.tar.gz`, `.zip`, and `mmit-src-<version>.tar.gz` archives directly from the scrubbed public tree (`MMIT_PUBLIC_TREE`); builds from the private tree strip held-back, handoff, and private-only files and set `RELEASE_CHANNEL = "Public Beta"`. `scripts/check_release_archives.py` fails the build if any archive contains held-back files or differs from the public tree (exact SHA-256 parity).
- **Live Ubuntu 24.04.5 OS Verification (B-89):** the hardened `deploy/systemd/mmit.service` scored **1.3 OK** with `systemd-analyze security --offline=true` on two Ubuntu 24.04.5 LTS hosts; `e2e_upgrade_backup_restore.py` passed 29/29 and `e2e_soak_concurrency.py` passed 9/9 with 0 lock errors on both. `tests/test_b83_hardened_deploy.py` no longer fails when `systemd-analyze verify` cannot read an unrelated unit. Rocky Linux 9 live runs of these harnesses: not yet done.
- **Security Docs:** added `docs/security/MMIT-DATA-FLOW.md` (formal data-flow and trust-boundary diagram), closing OWASP ASVS L2 V1 to **Met** in `docs/security/MMIT-OWASP-ASVS-L2.md`.
- **FIPS:** tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.46.0-beta.1 - 2026-12-18 (Public Beta)

- **Hardened Deploy (B-83):** added `deploy/systemd/mmit.service` (non-root, sandboxed unit), a hardened `Containerfile` (non-root, read-only root filesystem), `compose.hardened.yml`, and TLS 1.3 Nginx/Caddy reverse-proxy templates.
- **CI AppSec Gates (B-84):** Bandit baseline with documented suppressions, Semgrep ERROR gate, `pip-audit`, Trivy SBOM scan with OpenVEX statements (`docs/security/vex.json`), OWASP ZAP baseline scan, and workflow templates parked under `docs/security/workflows/` for operators to enable in their own CI. Static regression coverage in `tests/test_b84_ci_security.py`.
- **Enterprise Auth (B-85):** OIDC SSO with PKCE (`S256`) and JWKS signature verification, plus a break-glass local admin path; optional mTLS/PIV client-certificate header auth that fails closed unless the request comes from a proxy listed in `MMIT_TRUSTED_PROXY_CIDRS`.
- **Upgrade, Backup/Restore, Rollback & Soak Harness (B-86):** `tests/e2e_upgrade_backup_restore.py` covers fresh install, forward migrations from `0.42` and `0.44` database + keyring fixtures (idempotent), backup/restore with key escrow, and rollback to a pre-upgrade snapshot; `tests/e2e_soak_concurrency.py` stresses WAL mode under concurrent UI/API reads, scheduled reports, webhooks, syslog and trap ingestion.
- **Database Backend Abstraction & API v1 Stability Freeze (B-87):** `app/db_backend.py` keeps SQLite as the default, adds opt-in SQLCipher (lab/evaluation only), and prepares PostgreSQL over TLS (`sslmode=verify-full` / `verify-ca`) with a schema validator (`python -m app.db_backend --validate-pg`); PostgreSQL is not yet a supported runtime backend. Backend posture is reported by the encryption-at-rest status. `tests/snapshots/api_v1_contract.json` freezes the `/api/v1` contract against breaking changes while allowing additive ones.
- **NIST SP 800-63B-4 Password Polish & WebAuthn/FIDO2 (B-06):** opt-in `pw_nist_63b4` profile (15-character minimum for single-factor accounts, 8 with MFA, no composition rules or forced periodic rotation, long passphrases allowed), offline breached-password blocklist with admin custom entries, username/email context rejection, configurable password history, and audited changes; opt-in WebAuthn/FIDO2 passkeys and security keys (off by default, offline verification, sign-count clone detection); new read-only `GET /api/v1/auth/mfa/status` (`admin:read`, no secrets).
- **Security Self-Assessment:** added `docs/security/MMIT-OWASP-ASVS-L2.md` (OWASP ASVS 4.0.3 Level 2 baseline) and refreshed `SECURITY.md` disclosure policy.
- **FIPS:** tested on Rocky 9 FIPS; Rocky 10 untested.

## 0.45.0-beta.1 - 2026-12-18 (Public Beta)

- **Hardening — Strict CSP, Upload Bounds & Encryption-at-Rest (B-50, B-51):** replaced `style-src-attr 'unsafe-inline'` with `style-src-attr 'none'` in `build_csp()` and stripped inline `style="..."` attributes across all 213 browser-rendered templates, Python HTML helpers, and `chart.js`; added `safe_filename()` and bounded chunked upload reads across all remaining raw upload endpoints (413 oversize / 400 disallowed extension); added `app/p4/atrest.py` to inspect SQLite header and Linux mount/dm-crypt/LUKS/fscrypt/ZFS encryption-at-rest posture with audited platform-admin cloud-volume attestation and read-only `GET /api/v1/security/encryption-at-rest`.
- **AWS Cloud Posture (B-65):** added opt-in, org-scoped `/cloud/aws/posture` (`app/p4/awsposture.py`, lazy optional `boto3`, credentials never echoed) running 16 read-only checks across **IAM, S3, EC2, Security Groups, CloudTrail, and KMS** mapped to NIST 800-53 / CIS AWS IDs, plus read-only `GET /api/v1/cloud/aws/{posture,findings}` verified end-to-end against Moto.
- **B-38 Connectors — Jira Cloud, PagerDuty & NetBox (beta, off by default):** added opt-in **Jira Cloud** and **PagerDuty** connectors with keyvault-encrypted credentials, SSRF guards, alert escalation + deduplication, and `/api/v1` parity (live-verified against Jira Cloud Free and PagerDuty Free Developer sandboxes); added read-only **NetBox** CMDB/IPAM connector supporting v3 `Token` and v4.5+ `Bearer nbt_` auth with idempotent sync into CMDB/IPAM and `/api/v1/netbox/{sites,devices,prefixes}` (live-verified against public NetBox Demo).
- **ACR 1.0.2 Vendored Re-Sync:** updated vendored Auto-Certificate-Renewal core to **1.0.2** adding the Kubernetes TLS Secret deployment adapter.
- **WCAG 2.1 AA Accessibility Polish (B-35):** added `lang="en"`, `<main tabindex="-1">`, `scope="col"` table headers, accessible chart `role="img"`/`<title>`/`.sr-only` text alternatives, keyboard focus traps on Command Palette / Activity Drawer / Shortcuts modal, AA contrast fixes (light/dark), `:focus-visible`, and `<label for>` associations — verified at **0 rule hits / 0 node violations** in `axe-core` across 13 pages/states.
- **Security Self-Assessment Pack Refresh (B-11):** updated `docs/security/MMIT-ASD-STIG-SELF-ASSESSMENT.cklb` (now **0 Open** findings), refreshed `docs/security/MMIT-VPAT-BASELINE.md` with B-35 `axe-core` evidence, and added `docs/security/MMIT-PPSM.md` (Ports, Protocols, and Services Matrix).

## 0.44.0-beta.1 - 2026-12-18 (Public Beta)

- **Compliance Crosswalks & Federal Overlays (B-58, B-31, Slice 3):** added data-driven crosswalk packs for **SOC 2**, **ISO/IEC 27001:2022**, **HIPAA Security Rule**, and **PCI-DSS 4.0** (IDs and NIST 800-53 mappings only for licensed standards; zero copyrighted text; non-technical controls route honestly to Manual attestation/evidence upload), plus **FedRAMP Rev 5** (Low/Moderate/High) and **DoD IL4/5** OSCAL 1.2.3 overlays (SPRS remains strictly on 800-171). Verified network evidence rollup across PAN-OS, FortiGate, Junos, IOS-XE, pfSense, and F5 and fixed two rollup bugs (dropped non-STIG device evidence and `RA-5` misattribution).
- **IRS Pub 1075 FTI Tenant Mode (B-29):** per-tenant `data_class` (`standard` | `CUI` | `FTI`) with FTI banners, PDF/ZIP/CSV export classification markings, mandatory MFA enforcement, FIPS posture warning, 7-year audit retention floor, and `GET /api/v1/compliance/fti`.
- **Time-Bounded, Read-Only Auditor Assessment View & PBC Checklist (B-82):** scoped assessment windows with start/end auto-expiry, strict live-ops isolation for assigned Auditors, Provided-By-Client (PBC) request checklist with evidence upload and review notes, hash-chained audit logging, window-scoped signed ZIP/PDF packs, and `/api/v1/compliance/audit-windows*` endpoints.
- **Signed CycloneDX 1.5 SBOM & MMIT Security Self-Assessment Pack (B-28, B-11):** added offline CycloneDX 1.5 SBOM generation (`scripts/gen_sbom.py`), Ed25519-signed `mmit-<version>.cdx.json` + `.sig` release assets, `docs/security/security.txt`, VEX template, and MMIT self-assessment docs (`MMIT-SECURITY-ARCHITECTURE.md`, `MMIT-ASD-STIG-SELF-ASSESSMENT.cklb`, `MMIT-VPAT-BASELINE.md`).
- **ServiceNow-Style Ticket & Change Polish:** added visual workflow progress bars on Tickets, Customer Portal, and Changes; separated amber internal **Work Notes** from blue **Customer Comments** (server-filtered from portal views); added linked-record strips, Category/owner fields and 3 shared Standard Change templates, a **Change Calendar** with CI and freeze-window conflict badges, and a one-click **"My Group's Unassigned"** queue with Claim.
- **Ubuntu/Debian Compliance Fixes & All-34 Report Scheduling / Catalog (B-33, B-53):** live-tested against Ubuntu 24.04 (`apt` security updates, deterministic FIPS `off` when `/proc/sys/crypto/fips_enabled` is absent, `ufw`/`nft`/`iptables` and OpenSSL/`sshd` fallbacks); made all 34 reports schedulable with HTTPS webhook delivery, failure alerts, tenant-isolated `/reports/runs` history, searchable/categorized report catalog with Favorites, and `/api/v1/reports/{catalog,schedules,runs}`.
- **Docs:** updated `README.md` to `0.44.0-beta.1` and added `docs/TESTING-MATRIX.md` with explicit verification status tiers for every integration and feature.

## 0.43.0-beta.1 - 2026-12-17 (Public Beta)

- **Service Catalog Automated Fulfillment (B-81):** added honest **Auto-fulfilled (after approval)** vs. **Manual (ticket + change)** badges, per-tenant hide/enable, asset-driven vendor/OS forms, hard **Standalone vs. Controller-Managed** firewall guardrail (MMIT never pushes rules directly to a controller-managed firewall), ITIL 4 / ISO 20000-1 multi-stage approval chain (Engineering, CI Owner, ISSO, Customer, CAB/ECAB, server-side no self-approval), and approval-gated handlers for Firewall Rules, Switch Ports, F5 VIPs, Linux/Windows actions, Account/Access, DNS Changes (Internal, live-verified AWS Route 53, Cloudflare, with optional forward + reverse PTR), and New Certificate Requests (Internal CA, ACME, and WinRM HTTPS PQC CA adapter auto-registering into `/certmon/expiring`).
- **Targeted Write API & HMAC Webhooks (B-15, B-55):** added scoped write endpoints (`tickets:write`, `changes:write`, `assets:write`, `findings:write`) gated by off-by-default per-tenant toggles, `Idempotency-Key`, and write rate limits; added HMAC-SHA256 inbound (`POST /api/v1/events/inbound`) and outbound webhooks with SSRF protections (HTTPS-only, `follow_redirects=False`, private/metadata IP blocking, and pinned-IP delivery with `Host` + TLS SNI).
- **Auditor Evidence ZIP/PDF Export, ISSO 3-Click Flow & Token Audit (B-74, B-54):** added one-click signed Auditor Evidence ZIP/PDF packs, ISSO Home compliance snapshot cutting the "control on host + proof" workflow to 3 clicks, clean device breadcrumbs, maintenance-window timezone labels, and `GET /api/v1/audit/tokens` token-use audit reporting.

## 0.40.0-beta.1 through 0.42.0-beta.1 - 2026-12-15 to 2026-12-17 (Public Beta)

- **API follow-ups (OpenAPI 1.5.0):** answers to API keys return only allow-listed fields per scope (a field added later stays hidden; an undocumented answer returns nothing, 500 `field_policy_missing`), with the per-scope field table generated into docs/api/README.md. Every list (including /finance, /licenses, /audit, compliance, vulns, edge-eos, certs/expiring, configs/changes and compliance/finding-controls) pages at 100 by default and 1000 at most (`X-Page-Limit`); tests/test_api_gate.py now fails a collection route without paging. GET /api/v1/reports/{id} needs reports:read and the report's customer, masks secrets exactly like the screen and includes personal-detail sections only with pii:read. Existing keys no longer get pii:read at upgrade (a dev build's one-time grant is taken back once); the API keys page lists keys and clients without it with an audited one-click grant. Rotation overlap is validated to 0-7 days (default 24 hours). /api/v1/openapi.json needs a signed-in session or a valid key. CMDB sync on GET /api/v1/assets: hostname, serial, MAC, owner team, criticality, last_changed, `changed_since`, and retired / deleted devices kept as `status: retired`, with a ServiceNow example. Idempotency replays go only to the same key (409 `idempotency_key_conflict` for another key). API audit rows store the customer and key (write-once); narrowed keys read only their customers' audit entries. The API e-signature check shows only the caller's customer view. The e2e syslog suite waits for its listener and run_all picks a port free for both UDP and TCP.
- **Start here on every Home (B-73):** each role's Home has a Start here card with five or six plain steps for that role (18 role lists), each linking to the page by its menu label. Steps tick themselves when MMIT can see them done (first device, first scan, more than one user, this week's timesheet), others are ticked by hand. Only steps the person can open and whose page exists in this build are shown. Hide this list hides it; a Show button on Home brings it back. For global admins it replaces the separate set-up card.
- **Check for updates never goes backwards:** About > Check for updates, Download and verify, Install, the root install helper, `python -m app.updates --from` and the server `upgrade.sh` all refuse a release that is older than or the same as the installed version (the lab found an admin could install public 0.40.0-beta.1 over a 0.41.0-beta.1 build). When the newest published release is older, About says the install is ahead and offers nothing. A build that is not a published release shows a Private build warning. A deliberate downgrade needs `MMIT_ALLOW_DOWNGRADE=yes` as root.
- **ISSO roll-up on /compliance/hub (B-72):** the Overview of Security & Compliance now shows score cards, a Top 5 to fix list and a worst-first table by device type (Linux servers and Windows servers split by the asset's OS), with a Show by framework toggle and drill-down to each device's checks. ISSO works from it, Auditor reads it, other roles get 403. Executive can now read /sprs (read-only). The SBOM page is labelled Software & vendor risk.
- **Windows config-evidence extractor (beta, B-64 Windows side, B-69):** /windows-evidence is a tab in one shared "Config evidence" tab bar with Linux servers and Network devices (no new menu item), with plain-language labels (Passed, Failed, Needs your sign-off). First read-only check against a real Windows Server 2025 domain controller fixed six parser/collector bugs (collection time, remote registry list, unset per-user values, Server 2025 detection, built-in group names, self-signed WinRM certificates). `app/compliance/wincfg` parses secedit, auditpol, gpresult, registry exports, firewall, BitLocker, Defender, features, services, TPM, local accounts, local group members and the LAPS policy from a bundle (directory, zip or tar) or a read-only live pull (one PowerShell script, local or over WinRM / PowerShell remoting) and returns one deterministic record per control (value found, pass / fail / needs-review, cited file and line, input SHA-256) for the DISA STIGs for Windows 11 (255 controls), Windows 10 (265), Server 2022 (275) and Server 2019 (281), plus the Defender Firewall and Defender Antivirus STIGs, and CIS section ids and levels (no CIS text). Results are stored as e-sign proposals on the new /windows-evidence page; no AI, works offline, error input never passes. Fixtures only; not yet run against a real host. See docs/handoff/WINDOWS-CONFIG-EVIDENCE-B64-STATUS.md.
- **SNMP trap receiver (beta, B-71; off by default):** with ITOPS_TRAPS=1 MMIT listens for SNMPv3 traps and informs on UDP 162 (or the non-root fallback 1162) using the SNMPv3 users it already holds for polling. SNMPv1/v2c is refused unless a global administrator opts a site in, which raises its own finding. Traps from unknown senders are dropped, counted and rate limited. Link up/down, reboot, authentication failure, HA failover, IPsec tunnel and power/UPS traps (standard, Fortinet, PAN-OS, Junos, Cisco, net-snmp) become de-duplicated alerts that clear on the matching recovery trap; unknown OIDs are logged only. Monitoring > SNMP traps shows the log. The HTTP relay accepts traps too. See docs/TRAPS.md.
- **Navigation cleanup (beta, B-70, Firewall part):** business roles now pass the business-only gate to the contractor-security and supply-chain pages, and each page's own role list still decides (Contracts and FSO open supply-chain screening, Executive opens CMMC assessments). Internal build IDs are gone from user-visible text. Network and security menu labels use plain English (Addresses, Racks, Log search, Traffic, Wall display, Patch status, Fix queue, Security plans and others) and the page titles match. Network & Servers and Security & Compliance tab bars are added on the existing hub mechanism, pending the nav registry.
- **Business access groups (beta, E-00):** seven provider-side staff groups are added: BD, Contracts, Executive, FSO, Pricing, Proposal and TimeApprover. They appear (alphabetically) in the official role list, the Settings user editor and the extra roles on Admin > Users, and common spellings are recognised as aliases. A user whose only group is one of these is treated as provider staff, not as a portal customer. They grant no page permissions of their own yet; later business pages gate on them. Existing groups keep their permissions. For business-only users the CMDB is read-only and shows only business fields (name, type, owner, project, cost, PR/PO, warranty, lifecycle dates) on the asset list, asset detail, search, quick search and CSV/XLSX/JSON exports; asset changes and asset sub-pages are refused. The business-role routes planned for E-01, E-06, E-07 and E-11 are allowed. Business-only users get a narrower "MSP Business" scope: no admin, settings or user management, no IT, security or compliance pages, and only their own tenant's records. See docs/handoff/ROLES-E00-STATUS.md.
- **Capture pipeline v2 and SAM.gov opportunity feed (beta, E-01; feed off by default):** New Business gains /proposals/capture (weighted pipeline by fiscal quarter with NAICS, agency, set-aside, due-date and gate filters), saved searches, a SAM.gov feed with Watch / Dismiss, contract vehicles, agency forecast import (CSV / XLSX with a column mapper) and a per-opportunity capture page (capture fields, e-signed gates G0-G4, weighted Pwin factors with audited overrides, capture plan). The SAM.gov pull is one scheduled daily batch (05:00 local by default), one request per saved search, with a request budget hard-capped at 10 a day for personal keys; every response is cached (raw artifact with SHA-256 plus the sam_opportunities table) so the feed works offline, and a SAM.gov JSON or CSV export can be imported instead. Executive signs G2 and G4 (an ISSO until the Executive group exists) and the capture manager can't sign their own G2. The API key is read from a key file or the environment and is never stored or shown.
- **Contracts, funding and clauses (beta, E-06):** Contracts gains CLINs, modifications (funding moves only by mod, enforced in the database), options with 90/60/30-day exercise alerts, subcontracts with a flowdown check, a FAR/DFARS clause library with eCFR text as of a date (cached, works offline, deviations override), CPARS with a 14-day rebuttal reminder, and CLIN burn with run-out projection (labor from timekeeping and POs from procurement when present). Provider staff only; a PM sees only their own contracts.
- **Timekeeping, labor distribution and utilization (beta, E-07):** /time gives every staff member a daily timesheet on direct and indirect charge codes (valid dates and allow-lists enforced, late entries need a reason), employee certification and supervisor approval by e-signature, and append-only entries where a correction is a reversing row plus a replacement with its reason (an approved sheet reopens). Reports cover labor distribution by code, CLIN, contract or person, utilization, missing and late timesheets, and a corrections log for auditors (CSV / XLSX). Old project time entries are kept as history and deleting a task or project no longer deletes its time.
- **Procure-to-pay core (beta, E-11):** purchase requests gain direct / indirect charging (contract and CLIN with a funded-balance check, or a cost center), budget lines with owners, quote and document attachments (SHA-256), a supply-chain screen on every submit (stored on the request; if the screen is unavailable the request is marked not_screened and gets a review step), an optional rule-based approval chain (manager, budget owner, IT review, Contracts, FSO, Finance, Executive; off by default so existing routing is unchanged) with a simulator, approval delegations signed on behalf of the delegator, received hardware linked to its request and PO with warranty and support-end dates (reminders) and a Procurement card on the asset page, and a budget vs committed vs actual page.
- **Old report email schedules moved to the new engine (beta, B-33 follow-up):** saved-view schedules from the report viewer are migrated to Scheduled reports as paused, needs-review schedules (no owner permission check, tenant or allow-list existed before). Nothing sends until the owner reviews, saves and resumes each one; recipients are limited to the owner and the allow-list, runs stay in the owner's organisation, and every step is audited. The old sender and its Send now route are retired. Also fixes the error page when a schedule edit has a validation error.
- **Scheduled reports (beta, B-33):** Reports > Scheduled reports (and Download > Schedule this report) runs any registered report with its saved list filter as CSV, XLSX, JSON or PDF on a simple or cron schedule, and delivers it by email (SMTP from Settings), into an in-app archive with SHA-256 and row count, or both. Each run is done as the schedule's owner with their permissions at that moment (tenant scope, report access, the same export rate limit), through the B-12 export code. Email goes only to the owner or to an allow-listed address or domain for the organisation (checked on save and at send). Retention by days and run count, failure alerts, automatic pause after repeated failures, pause and resume, and an audit line per run. No external service. Stacked on reports-lists-b12-b13. See docs/help/scheduled-reports.md and docs/handoff/REPORT-SCHEDULING-STATUS.md.
- B-17: Compliance workspace at /compliance/workspace (menu entry "Compliance workspace", also a Compliance tab). Framework tiles (CIS, CSF, FedRAMP, FIPS, ISO/ITIL, NIST 800-53 and RMF, 800-171 and SPRS, STIG, MMIT itself) with a deterministic status word, up to four numbers each and links that the viewer's menu would open. Numbers come from the owning modules (Compliance Hub KPIs, CIS roll-up, CSF crosswalk, control-class coverage when present); JSON at /compliance/workspace.json; CIS roll-up snapshots saved to cis_rollup_runs with the change since the last one.

- B-22: NIST CSF 2.0 crosswalk at /compliance/csf. An administrator imports NIST's informative-reference file (JSON, CSV, XLSX or ZIP; columns matched by header name, preview before commit, Library upload option "csf"); SP 800-53 results roll up into Functions, Categories and Subcategories (exact then base-control matching, findings and POA&M items count), with current and target profiles and gap view, CSV/XLSX/JSON export and an imported-crosswalk download. Only the Function and Category structure is bundled.

- B-21: CIS Controls v8.1 roll-up at /compliance/cis-controls. Reads the "CIS Controls" mapping of the CIS benchmarks you imported (ids only), rolls device checklist status up per safeguard and Control with pass percentages, Implementation Group filter when you upload an identifier file, drill-down to recommendations and assets, CSV/XLSX/JSON export. MMIT ships no CIS text.

- **Linux config-evidence extractor (beta, B-64 Linux side):** `app/compliance/linuxcfg` parses sshd_config, sysctl, PAM, pwquality/faillock, auditd, login.defs, fstab, SELinux, crypto-policies and systemd enablement from a live pull, a backup tarball or a directory and returns one deterministic record per control (value found, pass / fail / needs-review, cited file and lines, input SHA-256) for DISA STIG RHEL 9 (223 controls) and CIS RHEL 9 L1 (102) / L2 (175). Results are stored as e-sign proposals; no AI, works offline. See docs/handoff/LINUX-CONFIG-EVIDENCE-B64-STATUS.md.
- **Reports and lists (beta, B-12 and B-13):** one query grammar (`app/listquery.py`) now drives list pages, report exports and the JSON API, so a filtered page and its CSV, XLSX, JSON and PDF contain the same rows in the same order. Filters: contains, `=`, `!=`, `=a|b`, `^`/`$`, `>`/`<`/`n..m`, `:null`, relative dates (`:-7d`), `:me`; keyword search with quotes and `-exclude`; up to three sort keys; 20/50/100/200 rows per page. Reports are a registry with categories and a searchable catalogue that lists only what you may open. Exports: CSV with a UTF-8 BOM, XLSX with typed dates and an About sheet, a JSON envelope, and a PDF template (title, filters, marking, "Page X of Y", digest) using a bundled DejaVu font. Exports are limited to 10 a minute per user, carry X-Export-SHA256 and X-Export-Rows headers and write an audit line. Assets, Tickets and Changes use the new list component (aria-sort headers, typed filters, help, export bar with copy link). See `docs/handoff/REPORTS-LISTS-STATUS.md`.
- **API quality (beta, B-36):** the integrator API (`/api/v1`) is documented and predictable. OpenAPI 3.1 is generated from the real routes (`/api/v1/openapi.json`, offline `/apidocs`, a static copy in `docs/api/`), with examples. Errors keep `detail` and add `error.code`, a message and a request id; every answer has `X-API-Version`, rate-limit headers (429 with `Retry-After`) and an `ETag` (304 on `If-None-Match`). Lists share one envelope with `total`, `next_after_id` and `next_page`, filter and sort with the same grammar as the web lists (`q`, `f_<column>`, `sort`; unknown columns are a 400), and page with `limit` + `after_id` or `page`. New `POST /api/v1/tickets` and `POST /api/v1/assets` (scopes `tickets:write`, `assets:write`) require an `Idempotency-Key`, plus `GET /api/v1/tickets/{id}`, `/assets/{id}` and `/api/v1/token`. New API tokens page: personal access tokens with chosen scopes, expiry, an optional address list, revoke, and a log of every request. A contract test fails on any undocumented `/api` or `/oauth` route. Older clients keep working: old fields, `status` and `since`, and no-limit lists stay.
- **Screenshot and PDF evidence is read by local OCR (beta, B-24):** evidence uploads (sign-off attachments, capture page, STIG viewer artifacts) have their text extracted with Tesseract if it is installed (optional, detected at runtime, never downloaded) and with a PDF text reader otherwise; without an engine the upload still works and is marked as waiting for one. The redacted text is stored as a hashed derived artifact linked to its source, searchable at /ocr, matched against per-control expectations, and shown next to the image with a suggested note, the optional AI proposal and the existing e-signed sign-off. Nothing is signed or failed automatically. Stacked on evidence-ai-stack. See docs/handoff/OCR-EVIDENCE-STATUS.md.
- **Compliance: B-64 round 2, 26 more deterministic network rules (beta):** FortiGate (9, with a FortiOS config parser; FGFW-ND-000185 backup freshness reads MMIT's own capture records and the new backup_max_age_days limit), Junos SRX ALG (7; JUSX-AG-000127 stays human-only) and VPN (4), IOS-XE Switch L2S (2) and the Router/Switch NDM logging rule, and PAN-OS NDM (2). 97 of the 98 AI-assisted rows now have code; new organization lists: authorized full-access admins, authorized maintenance roles and access downlink ports. Rules without their list stay at needs-review. See docs/handoff/CONFIG-EVIDENCE-B64-STATUS.md.
- **Compliance: supply-chain and security review (E-08, E-09, E-11 rules, beta):** CMMC / NIST 800-171 assessments with SPRS score, Level 2 conditional POA&M eligibility, 3-year expiry and an annual e-signed affirmation (`/cmmc`); evidence suggestions from B-10 and B-64 network results that a person confirms; DFARS 7012 incident clock and FedRAMP checks for vendors that hold CUI (`/dfars/incidents`, `/dfars/fedramp`); export-control items with FSO-only encrypted US-person records and local Consolidated Screening List screening (`/export-control`); and supply-chain rules (`/supply-chain`): a prohibited-source list seeded from the FAR clauses, TAA countries, vendor security reviews, SBOM records with SHA-256, Contracts-signed waivers and a screening gate Finance can call. Lists such as FedRAMP, screening, FASCSA and TAA are imported, never bundled; all checks run offline. See docs/handoff/SUPPLY-CHAIN-STATUS.md.
- **Compliance: deterministic config evidence for the AI-assisted network STIG rules (B-64, beta):** stored backups and live pulls are parsed with plain code (PAN-OS XML, Junos, IOS-XE/ASA, F5 tmsh) into facts with source line numbers; each converted rule gives pass, fail, needs-review or n/a with the found values, the cited redacted lines and the backup's SHA-256, stored as a proposal that a person e-signs on /network-evidence (pre-selected); any past backup can be re-audited offline; organization lists (approved services, authorized flows, rosters) are set by a platform admin and keep the rule at needs-review until set. Rules so far: PAN-OS ALG (14), Junos SRX NDM (13) and IOS-XE RTR (12; the Switch RTR rows share them) Cisco ASA (11) and F5 BIG-IP (12, two of them needing a show command stay needs-review). A newer backup asks for a new signature only when the decision changes. No AI is used or imported.
- **Cisco IOS XE connector and the read-only parser view (beta):** show running-config is now the only config command and the more system:running-config fallback is removed; an empty, denied or short answer still gives "config not readable at this privilege" and the IOSXE-CFG-READ finding. Every captured running and startup config is redacted before it is stored or kept as evidence; redaction now also covers SNMP communities with an encryption type, the indented key line of named TACACS/RADIUS server blocks and IOS certificate hex blocks. New High checks: IOSXE-RO-VIEW-BINDING (the connector account is privilege 15 with no parser view, or bound to a view other than C8KV_VIEW; without the view a privilege-15 account is full admin) and IOSXE-SNMP-COMMUNITY (any plain-text SNMP community, B-10 network evidence, DISA IOS XE NDM CISC-ND-001130/001140, NIST IA-5, SC-8, CM-6).
- **Evidence follows compliance profiles and the audit package gains profiles/ and coverage/ (beta, B-26 with B-05 and B-08):** the three evidence maximum-age settings (high, medium, low severity) are now live profile settings, so applying or reverting a profile changes how long evidence counts as fresh. The signed audit package now includes `coverage/coverage.csv` (class and state of every control in scope) next to `profiles/`.
- **Network proofs follow compliance profiles (beta, B-10 with B-05):** the eight network limits (management and VPN sessions, SSH connection limit, IKE lifetime, log buffer and file size, Junos rollbacks, F5 client limit) are now registered profile parameters. An explicit organisation setting still wins; otherwise the profile in force for the device decides, and with no profile assigned the values are MMIT's defaults, so results do not change until an administrator assigns one.
- **FIPS: ECDSA P-384 fallback for Ed25519 signatures (beta):** in FIPS-strict mode, or when the crypto provider has no Ed25519 (OpenSSL FIPS providers), new e-signatures (including compliance profile apply and deviation signatures), audit anchors and evidence-package manifests use ECDSA P-384 with SHA-384. Each signature records its algorithm (`esign.alg`, `audit_anchors.alg`, manifest `signature.alg`). Old Ed25519 signatures still verify where the provider allows it; otherwise they show "unverifiable in FIPS mode" instead of failing, while their hash links are still checked. `/approvals/pubkey.pem?alg=` and `ledger.json` `public_keys` publish both keys. FIPS-strict refuses Ed25519 SSH client keys with a clear message, the self-test adds a P-384 check, and the release signature check no longer crashes on a provider without Ed25519. Not yet run on a real FIPS-mode Rocky 9 host.
- **FIPS: tested live on Rocky 9.9 in FIPS mode:** P-384 e-signatures, chains, PBKDF2 sign-in re-hash, MMITBK2 backup and restore, the SHA-256 session signer, the nginx `fips` TLS profile and the self-test all pass; Rocky 9.9's FIPS provider offers Ed25519. Fixed: restoring an old MMITBK1 backup on a FIPS host now says scrypt is unavailable there (it said "wrong passphrase"), and a FIPS host always writes MMITBK2 backups even with the legacy format selected.
- **Security: WebAuthn / FIDO2 security keys and passkeys as a second sign-in factor (B-06, second item):** register and remove keys at /me/security-keys (password re-check, CSRF), sign in with password then key at /login/mfa; a key counts as MFA for the profile and organization requirement, the shorter MFA minimum length and forced enrollment. Platform admins set the RP ID, origins, attestation (none, or direct with an AAGUID allow-list and optional PEM roots) and user verification at /settings/webauthn; ES256, ES384 and RS256 only (EdDSA also refused in FIPS strict mode); a genuine assertion with a lower sign count blocks the key; Reset MFA on the user page clears keys. Verified offline with the `webauthn` library (new in install/requirements.txt); static `webauthn.js`, no inline script.
- **Security: master-key rotation and keys out of backups (beta, CR-02):** stored secrets now use a key ring (`keyring.json`, 0600, in `MMIT_KEY_DIR` or the data directory). The existing `secrets.key` is adopted on first start. Admin > Crypto & keys rotates the master key and re-encrypts every stored secret (resumable, audited, password re-entry), purges retired keys only when nothing still needs them, and exports / imports a passphrase-encrypted key escrow. Self-backups no longer contain the master keys (the manifest lists the key ids they need); restore refuses a backup this server cannot decrypt until the escrow is imported. The HA snapshot still carries the keys for the standby.
- **Security: AES-256-GCM for secrets at rest (beta, CR-03):** new `mmit2:<key id>:` tokens use AES-256-GCM (FIPS-approved). Written automatically in FIPS-strict mode or on a FIPS host, or when the vault cipher is set to AES-256-GCM; a migration converts existing Fernet secrets. Fernet tokens keep decrypting.
- **FIPS status, FIPS-strict and self-test (beta, B-07):** Admin > Crypto & keys shows whether the kernel, Python's OpenSSL and cryptography's OpenSSL are in FIPS mode, runs known-answer self-tests, and lists the algorithm inventory. FIPS-strict (off by default) makes MMIT refuse MD5/SHA-1 for security uses (SNMPv3 SHA-1, legacy PKCS#12), TLS below 1.2 and non-approved suites on its outbound connections, and non-approved SSH algorithms (curve25519, ChaCha20, ML-KEM hybrids, Ed25519 host keys). Sign-in is never blocked; PBKDF2 password hashing and the full FIPS build are B-20. See docs/security/FIPS-AND-KEYS.md.
- **Password and MFA alignment (beta, B-06):** minimum length, composition, history, maximum age, blocklist and MFA now come from one policy read in the order explicit setting, then compliance-profile parameter (new acct_* parameters with bounds), then built-in default; the defaults equal the old rules (12 characters, a letter and a digit), so nothing changes until someone chooses. Enforced when a password is set, changed or reset and again at sign-in (a password that fails an explicit rule or is past its maximum age forces a change; a profile that requires MFA sends people to enrollment; nobody is blocked). Break-glass accounts and the last active administrator are never forced. Shipped plus uploadable offline blocklist, short minimum with MFA (63B-4), password history, Settings > Password policy, profile preview shows the effect on existing accounts. The first-run administrator now requires MFA unless the installer ticks an acknowledgment box. The profile lockout parameters apply when no lockout setting is saved. WebAuthn/FIDO2 is not part of this item.
- **Session controls (beta, B-27):** concurrent-session limit (global and per role class: platform administrator, tenant administrator, everyone else; the oldest sessions end first, audited), a server-side session registry with My sessions (end your other sessions) and Settings > Session controls (administrators end any session), last sign-in time, address and failed attempts since, shown after sign-in and on My sessions, and an idle lock that is not a logout: after the configured idle minutes the session asks for the password (and the authenticator code when MFA is on) and keeps the page and the sign-in, while the idle sign-out still applies. Fixed: the signed session cookie expired after 8 hours regardless of the longer session settings; it now lasts as long as the largest absolute-lifetime setting (72 hours) and the configured limits do the ending. All off by default (limit 0, lock 0).
- **Upgrade note (unreleased):** export a key escrow after upgrading and keep it apart from the backups: backups made from now on cannot be restored on another server without it. A rollback to an earlier version still works while no rotation has run and the vault cipher is Fernet (the default on a non-FIPS host).
- **Compliance profiles, preview first (beta):** Settings > Compliance profiles adds six named bundles (baseline, identity-63b4, stig-legacy, fti-pub1075, fips-strict and a fedramp-moderate stub) where every value carries its source and a "verify against the source" chip until it has been read. Where frameworks disagree (22 documented conflicts) the profile page shows each position and how MMIT handles it, and nothing is chosen silently. Preview shows exactly what would change; apply is e-signed and re-checks your password, writes only through the existing settings code (sign-in limits, MFA for admins, log retention, the sign-in banner, org MFA), records settings MMIT cannot change yet as pending, and can be reverted unless someone changed a value since. System and asset scopes assess only. Documented deviations (at most 365 days, signed by a second person) and a daily drift report with CSV/JSON export are included, expired deviations raise one alert, and the evidence package gains a profiles/ folder. Device checks can read thresholds from the assigned profile (Junos idle timeout first); with no profile the result is unchanged.
- **Cisco IOS XE (Catalyst 8000V) read-only connector (beta):** collects version, inventory, interfaces, IP interface brief, routes and the running config over SSH (show commands only, host key pinned); operational state is stored as evidence, the config goes to the backup versions and the IOS XE checks. At a low privilege level an empty or short show running-config falls back to more system:running-config (secrets masked before storage); if that is denied too, the device shows "config not readable at this privilege" and a finding instead of an empty pass. New Test connection and Collect operational state buttons on the device backup page.
- **Evidence stack, pass 2 (beta):** config redaction now masks Cisco IOS/ASA password, secret, key 7, SNMP, pre-shared-key, TACACS/RADIUS, crypto isakmp, FortiOS ENC and PAN-OS phash forms on every evidence and AI path (also without the master key, and on AI answers); a sign-off with a wrong password no longer leaves its attachment stored; the audit package gains OSCAL assessment results (schema-checked on build and on verify), a package diff (route and diff.json), "hashes only" and "compare with" build options; new guided evidence capture at /capture: an ISSO requests evidence from a named person, who ticks the required items and uploads, and the ISSO signs it off with an e-signature (the person who supplied it cannot), with renewal tasks and daily reminders.
- **Evidence custody and optional AI review (beta):** every collected or uploaded evidence artifact (Linux and network) now records how, when and by what it was collected, and keeps an append-only, hash-chained custody timeline (created, viewed, exported, superseded, legal hold, verified, sent to AI, packaged) mirrored into the signed audit log. A new collection supersedes the old one without deleting it. Freshness is tracked per control (30/90/180 days by severity, overridable), with a stale-evidence list, CSV and a daily alert. Evidence sign-off now needs an e-signature, expires after the control's maximum age (the control goes back to needing review) and cannot be approved by whoever asked for an AI proposal. Optional AI review is off by default and works only with a local or customer-chosen OpenAI-compatible endpoint (local-only egress by default, pinned DNS, no redirects, licensed text withheld from outside hosts). It respects the per-control AI switch, customer opt-in, a synthetic golden-set gate and a daily budget. Answers must match a strict schema and quote the evidence verbatim, they never override a rule result, and they are only proposals until a person signs. Audit packages gain the artifacts, their custody chain and the AI runs, and verification checks all three.
- **Control classification and coverage dashboard (beta):** every control is labelled A (a rule decides), B (AI may propose, a person signs) or C (manual, guided capture), with a state showing whether MMIT decides it today. Bundled seed labels, an offline classifier and a platform-admin override feed a new **Compliance > Control coverage** page (tiles, per-framework table, chart, CSV, XLSX, JSON and a build worklist). The checklist and control library show the class and can filter by it.
- **Manual-to-automatic network hardening proofs (beta, read-only):** 151 manual-style network STIG rules now get evidence from the stored or scanned config (ASA, F5, FortiGate, IOS XE, Junos, PAN-OS). 40 of the 48 automatable rules have deterministic checks that set the STIG checklist and findings; the 98 AI-assisted and 5 manual rules get evidence, an optional AI proposal (off by default) and a signed-off review at **/network-evidence**. Evidence files carry SHA-256 hashes, sign-offs are audited, and limits are set by a global admin. Builds on the Linux evidence model.
- **Security: exports and API now match what the list shows, and are safe in Excel (beta):** the Export menu on list pages passes the active filters (f_<column>, q, sort, cols) to /export/<report>, /api/<report> and the Jira / MS Project variants; a filter on a column the report does not have is refused instead of exporting everything. Every XLSX any module builds now stores text starting with = + - @ as text (it was a live formula before). Tickets and changes reports gained number, ticket_type, updated, group_name and approval columns.
- **Security: /api/<report> and the report viewer enforce the same access rule as /export (beta):** the audit log is global-admin only everywhere (a tenant user could read it through /api/audit before) and portal accounts cannot read reports.
- **Security: device config backups are redacted by default (beta):** viewing, downloading, diffing and off-box exporting a stored config hides password hashes, SNMP communities, pre-shared keys and private keys (Cisco, Junos, FortiGate, PAN-OS, RouterOS, VyOS, pfSense, F5). Raw view and download need an administrator role and are audited; a Git/FTP/SFTP export destination can opt in to secrets (off by default, audited). Stored backups are unchanged.
- **Security: SSH host keys are pinned on first use (beta):** every device SSH connection (agentless polling, compliance collection, config backup, topology, firewall retrieval, scans and the F5 adapter) refuses a changed host key, raises a High alert and an audit record, and shows both fingerprints on the device's backup page where an administrator can accept or forget the pin.
- **Security: TLS verification defaults and key files (beta):** Splunk HEC forwarding and new config-backup / API monitoring devices verify certificates by default (labeled, audited opt-out; existing devices keep their setting). Remote scans no longer leave a decrypted SSH key on disk: one random 0600 file per run, removed when the run ends, stale files swept.
- **Upgrade note (unreleased):** because certificate verification is now on by default for new forwarders and devices, a self-signed lab target now needs the labeled verify opt-out (audited) to connect.
- **Sign-in consent banner (B-03, beta):** Admin > Sign-in security can turn on a notice shown before anyone signs in: Off, the Standard DoD notice, the DoW variant, or custom text. It covers the local login, the multi-factor step, the SSO and CAC entry points and the customer portal's sign-in. The visitor must tick a box and continue; a direct sign-in POST without it is refused. Acknowledgements are audited with time and source IP, and again with the user after a successful sign-in. A sign-in that skipped the banner (for example identity-provider initiated SSO) sees it right after sign-in, and an option shows it again after every sign-in. Global administrator only, CSRF-protected, audited.
- **Audit records v2 (beta, B-04):** every audit row now records event type, outcome, source address, session reference and target object; failed sign-ins, MFA rejections, lockouts and sign-outs are audited; the hash chain moves to v2 for new rows while older rows keep verifying (marker plus tamper and downgrade detection); /audit filters and the CSV and new Excel export respect each user's customer scope and neutralise formulas; optional forwarding of the audit stream to a syslog or SIEM collector in CEF or RFC 5424 (UDP, TCP, TLS); an AUDIT_STORAGE alert and a spool file cover failing audit storage, low disk, unsealed rows and a failing collector.
- **Manual-to-automatic network hardening proofs (beta, read-only):** 151 manual-style network STIG rules now get evidence from the stored or scanned config (ASA, F5, FortiGate, IOS XE, Junos, PAN-OS). 40 of the 48 automatable rules have deterministic checks that set the STIG checklist and findings; the 98 AI-assisted and 5 manual rules get evidence, an optional AI proposal (off by default) and a signed-off review at **/network-evidence**. Evidence files carry SHA-256 hashes, sign-offs are audited, and limits are set by a global admin. Builds on the Linux evidence model.
- **Juniper Junos config backup over SSH exec (beta):** the Config backup for Junos now runs one read-only exec command, `show configuration | display set | no-more`, instead of an interactive session, so stored versions are clean set-form text (one statement per line) that diffs well and feeds the hardening checks. Error text is refused and never stored.
- **Junos hardening checks (beta, read-only):** the Hardening page for a Juniper asset checks the newest stored backup against ten public-guidance checks (SSH root login, SSH protocol v2, strong SSH ciphers, login retry limits and lockout, authenticated NTP, remote syslog, login banner, idle timeout per login class, web-management HTTP, SNMPv3 only) and lists suggested `set` / `delete` commands to copy. MMIT never applies them. Deactivated statements are ignored, and encrypted values and SNMP community strings are never shown.
- **Juniper Junos IPsec status (beta):** the read-only tunnel check now supports Juniper SRX / vSRX over SSH. It reads the IKE and IPsec security associations (XML, the same reply NETCONF returns, with a plain-text fallback) and the configured IKE gateways: **Up** = IKE SA up and an IPsec SA installed for the peer (a duplicate IKE SA still counts as one tunnel), **Down** = the SA lists were read and the peer has no usable SA, **Unknown** = unreadable output or no gateway to that peer. Topology collection also reads the Junos ARP table and interface addresses. Rule retrieval is not extended to Junos. Unit tests only so far; live-tested read-only on a Junos 23.2 vSRX.
- **ServiceNow integration (beta, off by default)** (Admin > ServiceNow, `/integrations/servicenow`): one connection per customer, set up by that customer's tenant admin or a global admin. Basic auth (OAuth client credentials optional), password encrypted at rest and never shown again, Test connection, CSRF on every change, audit-logged.
  - **Incidents from urgent alerts:** one ServiceNow incident per open alert condition. Repeats become work notes, and the incident is resolved when the MMIT alert clears. The incident number and state show in the Alerts view, and state is read back on a schedule or with Sync now.
  - **Change requests:** MMIT changes from every workflow are filed once they leave Draft, or sent from the change page. ServiceNow approval and state are read back.
  - **CMDB:** one-way push of a customer's assets to `cmdb_ci` (or a configured class). It is idempotent on a stable correlation ID and always runs after a dry-run preview.
  - **Resilience:** timeouts, retry with backoff on 429 / 5xx, a growing pause after failures, idempotent creates (looked up by correlation ID first), no secrets in logs, https only. Migration is idempotent.
  - **Tests:** unit tests against a local ServiceNow Table API mock (`tests/test_servicenow.py`, `tests/sn_mock.py`), E2E for RBAC, tenant isolation and CSRF (`tests/e2e_servicenow.py`), and an opt-in live test (`tests/live_servicenow.py`). Testing status: ServiceNow mocked, live pending ([docs/test-cases/servicenow-integration.md](docs/test-cases/servicenow-integration.md)).
- **Junos idle timeout (JUN-08):** the Junos hardening check now requires an idle timeout of **10 minutes or less** (DISA STIG) instead of 15.
- **Network STIG thresholds and fix advice (N-01, beta):**
  - Palo Alto NTP fix now sets **two** NTP servers (primary and secondary). A single server is a STIG finding (PANW-NM-000100). The public default is gone: enter two different servers of your own (one field with both, or a second field). With fewer than two different servers the run is **Refused** before anything is written or locked. Check PAN-06 now requires both a primary and a secondary NTP server address.
  - FortiGate admin lockout fix now sets the threshold to 3 **and** the lockout duration to 900 seconds (FGFW-ND-000045). Check FGT-08 now requires both; the FortiGate default duration of 60 s no longer passes.
  - Cisco IOS-04 exec timeout now requires **5 minutes or less** (CISC-ND-000720) instead of 10; a timeout of 0 0 (never) fails, and 0 seconds plus some seconds under a minute passes. It is still a whole-config match: one compliant line satisfies it.
  - PAN-11 minimum password length now requires **15** (PANW-NM-000053, STIG value) instead of 12 (CIS PAN-OS value). MMIT has no compliance-profile setting yet, so the stricter STIG value is used; a device set to 12 to 14 now shows as a finding.
  - Banner title matching for imported STIGs accepts both the **DoD** and the **DoW** wording of the Standard Mandatory Notice and Consent Banner (PAN-03, FGT-02, IOS-03, VYOS-02, ROS-13, F5-01, F5-02).
  - Not changed: the default login banner text stays the neutral default (the DoD/DoW wording is entered by the operator until compliance profiles exist). Junos idle timeout is not in this branch because the Junos checks live on juniper-live, which is not merged yet.
  - Tests: tests/test_network_stig_n01.py.

- **pfSense IPsec status through sudo:** when the SSH account cannot read strongSwan's control socket, the read-only check retries `swanctl --list-sas` with non-interactive `sudo -n`, now also found at `/usr/local/bin/sudo` (where the pfSense sudo package installs it). With the sudo package and a sudoers rule that allows only `/usr/local/sbin/swanctl --list-sas`, a non-root account reports real Up / Down. If sudo is missing or refuses, the result stays **Unknown** with the reason, never Down.
- **pfSense Down detection:** when the SA list was read successfully but the peer has no IKE SA, the side is **Down** (it was Unknown before). An empty or unreadable list is still Unknown.
- **Docs and tests:** the user guide lists the pfSense prerequisite; unit tests (`tests/test_pfsense_ipsec_status.py`) and an E2E suite (`tests/e2e_pfsense_ipsec.py`) cover Up, Down and Unknown.

## 0.39.0-beta.1 - 2026-12-14 (Public Beta)

- **Renewal & EOL reminders** (Operate > Renewal & EOL reminders, /reminders): one schedule engine for asset end of life, certificate expiry, contract renewals and license entitlement end dates. Default schedule: 365, 270 and 180 days; 120, 90, 60 and 30 days; weekly at 23, 16 and 9 days; daily for the last 7 days and on the day; then daily after the date has passed. Global administrators edit the days, the after-due mode (daily, weekly or off) and the digest hour per type, or reset to the defaults; every change is audit-logged with the before and after values.
  - **One digest, not a flood:** notices are non-urgent, so each customer gets one digest alert per day (at or after the digest hour) listing its new notices; urgent alerts (P1, device down, tunnel down) are unchanged and stay immediate.
  - **Never sent twice:** each milestone is recorded once (database-enforced), across scheduler ticks, restarts and multiple workers. A digest is claimed before it is raised and reconciled after a crash, so it is raised at most once. An item added late (for example 200 days out) gets the current milestone only, not every missed one. A renewed contract or re-dated asset starts a fresh series and its stale pending notice is dropped.
  - **Tenancy and access:** notices and digests belong to the item's customer; users see only their customers' items; the schedule editor and Check now are for global administrators; CSRF on every change.
  - While a type is on the schedule, its old once-a-day reminder alert (EOL, RENEWAL, LICENSE expiry) stays quiet. Certificates are off by default because the certificate monitor already raises tiered expiry alerts that close themselves on renewal; turn the type on to also list certificates in the digest.
  - Idempotent migration (ms_schedules, ms_notices, ms_digests); existing schedule edits are never overwritten.
- **Fixed: pfSense IPsec tunnel status.** The read-only check now runs `swanctl` through `/bin/sh` with its full path, so a pfSense account whose login shell is tcsh no longer hides a permission error. An empty or unreadable SA list is reported as **Unknown**, never as Down, so tunnel monitoring no longer raises a false tunnel-down alert; the message says when the pfSense sudo package is missing.
- **Testing:** see [docs/test-cases/release-0.39.0-beta.1.md](docs/test-cases/release-0.39.0-beta.1.md) (full unit + E2E run, installers on 7 platforms, live SNMPv3 polling and 95th percentile, live nginx sign-in throttle, live pfSense IPsec status, signed upgrade on the lab server).

## 0.38.0-beta.1 - 2026-12-13 (Public Beta)
