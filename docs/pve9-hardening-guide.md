# Proxmox VE 9.x Hardening Guide

### Version 0.10.1 - December 15, 2026

### Author: [HomeSecExplorer](https://github.com/HomeSecExplorer)

![HomeSecExplorer_Banner](https://github.com/HomeSecExplorer/HomeSecExplorer/blob/main/assets/banner.png?raw=true)

---

## Terms of Use

This guide is provided **“as is,” without warranty of any kind**, whether express or implied.
The author(s) and the [HomeSecExplorer Proxmox Hardening Guide](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide) project make
**no guarantees** regarding completeness, accuracy, or fitness for any particular purpose. By using this guide, you agree that:

1. **Responsibility**\
   You remain solely responsible for evaluating, testing, and validating every recommendation in your environment.
   Any security control that introduces operational risk **must** be reviewed, adjusted, or rejected by you.
2. **No Liability**\
   The author(s) and contributors are **not liable** for direct, indirect, incidental, or consequential damages arising from the use of this guide, even if advised of the possibility of such damages.
3. **Attribution & Licensing**\
   This guide is released under the **CC BY 4.0 License** (see [../LICENSE](../LICENSE)). You may copy, modify, and distribute the content provided you retain
   attribution to the original author(s) **and** link back to the project repository.
4. **No Endorsement**\
   References to third-party products or services do **not** imply an endorsement. All trademarks belong to their respective owners.
5. **Community Contributions**\
   Improvements are welcome! Please open an **issue** on the [Proxmox Hardening Guide repository](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide) to discuss changes. After consensus is reached, submit a **pull request** for review.
6. **Community Techniques**\
   Some procedures in this guide are **community best-effort methods** and **not officially supported** by Proxmox GmbH.
   Evaluate, test, and maintain these at your own risk; do not expect vendor support for issues arising from their use.

By continuing to use this document you acknowledge that you have read, understood, and agreed to these terms.

---

## Table of Contents

1. [Terms of Use](#terms-of-use)
2. [Overview](#overview)
   - [Usage Information](#usage-information)
   - [Safe Remediation Workflow](#safe-remediation-workflow)
   - [Target Technology Details](#target-technology-details)
   - [Assumptions](#assumptions)
   - [Installation Note](#installation-note)
   - [Pre-deployment Checklist](#pre-deployment-checklist)
   - [Typographical Conventions](#typographical-conventions)
   - [References](#references)
   - [Definitions & Abbreviations](#definitions--abbreviations)
   - [System Inventory Template](#system-inventory-template)
   - [Hardening Level Selection](#hardening-level-selection)
   - [Design principles](#design-principles)
3. [Recommendations](#recommendations)
   - [1 Initial Setup](#1-initial-setup)
      - [1.1 Base OS](#11-base-os)
         - [1.1.1 Apply Debian 13 CIS Level 1](#111-apply-debian-13-cis-level-1)
         - [1.1.2 Apply Debian 13 CIS Level 2](#112-apply-debian-13-cis-level-2)
         - [1.1.3 Configure Automatic Security Updates](#113-configure-automatic-security-updates)
         - [1.1.4 Apply ssh-audit Hardening Profile](#114-apply-ssh-audit-hardening-profile)
         - [1.1.5 Encrypt Storage at Rest](#115-encrypt-storage-at-rest)
         - [1.1.6 Dedicated Filesystem for /var/lib/vz](#116-dedicated-filesystem-for-varlibvz)
         - [1.1.7 Enable Debian “non-free-firmware” Repositories](#117-enable-debian-non-free-firmware-repositories)
         - [1.1.8 Install CPU microcode](#118-install-cpu-microcode)
         - [1.1.9 Maintain Device Firmware](#119-maintain-device-firmware)
      - [1.2 Base PVE](#12-base-pve)
         - [1.2.1 Secure Boot](#121-secure-boot)
            - [1.2.1.1 Enable UEFI Secure Boot](#1211-enable-uefi-secure-boot)
            - [1.2.1.2 Kernel Lockdown (Integrity Mode)](#1212-kernel-lockdown-integrity-mode)
         - [1.2.2 Network Separation](#122-network-separation)
         - [1.2.3 Maintain an Appropriate Update Repository](#123-maintain-an-appropriate-update-repository)
         - [1.2.4 Enable the PVE Firewall](#124-enable-the-pve-firewall)
         - [1.2.5 PVE Firewall - Default FORWARD Policy “DROP”](#125-pve-firewall---default-forward-policy-drop)
         - [1.2.6 Review/Configure Kernel Samepage Merging (KSM)](#126-reviewconfigure-kernel-samepage-merging-ksm)
         - [1.2.7 Avoid LXC/OCI - Run Container Platforms Inside VMs](#127-avoid-lxcoci---run-container-platforms-inside-vms)
         - [1.2.8 Unprivileged Containers by Default](#128-unprivileged-containers-by-default)
      - [1.3 SDN Hardening](#13-sdn-hardening)
         - [1.3.1 SDN Baseline (Zones, VNets, Isolation)](#131-sdn-baseline-zones-vnets-isolation)
         - [1.3.2 SDN Firewall Defaults (VNet‑level)](#132-sdn-firewall-defaults-vnetlevel)
         - [1.3.3 DHCP/RA Guard on VNets](#133-dhcpra-guard-on-vnets)
         - [1.3.4 SDN Overlay Transport Hardening (VXLAN)](#134-sdn-overlay-transport-hardening-vxlan)
         - [1.3.5 EVPN/BGP Controller Hardening](#135-evpnbgp-controller-hardening)
         - [1.3.6 Bridge & Kernel Settings for SDN](#136-bridge--kernel-settings-for-sdn)
   - [2 Users, API and GUI](#2-users-api-and-gui)
      - [2.1 Users](#21-users)
         - [2.1.1 Use Personalized Accounts](#211-use-personalized-accounts)
         - [2.1.2 Grant Least Privilege](#212-grant-least-privilege)
         - [2.1.3 Enable 2FA](#213-enable-2fa)
         - [2.1.4 Break-glass (Emergency) Access](#214-break-glass-emergency-access)
         - [2.1.5 Privileged Access Model](#215-privileged-access-model-root-sudo-and-shell-access)
      - [2.2 API Tokens](#22-api-tokens)
         - [2.2.1 Use Scoped API Tokens](#221-use-scoped-api-tokens)
         - [2.2.2 Grant Least Privilege to Tokens](#222-grant-least-privilege-to-tokens)
         - [2.2.3 Store Tokens Securely](#223-store-tokens-securely)
         - [2.2.4 Rotate Tokens Regularly](#224-rotate-tokens-regularly)
         - [2.2.5 Enforce API Token Security Policies](#225-enforce-api-token-security-policies)
      - [2.3 GUI](#23-gui)
         - [2.3.1 Install Trusted Certificates](#231-install-trusted-certificates)
         - [2.3.2 Automate Certificate Renewal](#232-automate-certificate-renewal)
         - [2.3.3 Protect the GUI with Fail2Ban](#233-protect-the-gui-with-fail2ban)
         - [2.3.4 Disable HTTP Response Compression](#234-disable-http-response-compression)
         - [2.3.5 Restrict TLS Protocols and Cipher Suites](#235-restrict-tls-protocols-and-cipher-suites)
         - [2.3.6 Restrict pveproxy Access](#236-restrict-pveproxy-access)
         - [2.3.7 Secure Reverse Proxy Integration](#237-secure-reverse-proxy-integration)
   - [3 Cluster Protections](#3-cluster-protections)
      - [3.1 Provide Redundant Corosync Links](#31-provide-redundant-corosync-links)
      - [3.2 Secure Inter-Node Communication](#32-secure-inter-node-communication)
      - [3.3 Ceph pool sizing and failure domains](#33-ceph-pool-sizing-and-failure-domains)
      - [3.4 Ceph OSD Encryption](#34-ceph-osd-encryption)
      - [3.5 Ceph Messenger Encryption (In-Flight)](#35-ceph-messenger-encryption-in-flight)
      - [3.6 Secure Live Migration](#36-secure-live-migration)
      - [3.7 Enforce CephX Authentication and Least Privilege](#37-enforce-cephx-authentication-and-least-privilege)
      - [3.8 Protect Cluster Quorum and HA Fencing](#38-protect-cluster-quorum-and-ha-fencing)
   - [4 Backup & Disaster Recovery](#4-backup--disaster-recovery)
      - [4.1 Enforce 3-2-1 Backup Strategy](#41-enforce-3-2-1-backup-strategy)
      - [4.2 Backup Host Configuration](#42-backup-host-configuration)
         - [4.2.1 Backup Host Configuration](#421-backup-host-configuration)
         - [4.2.2 Encrypt Host Configuration Backups](#422-encrypt-host-configuration-backups)
      - [4.3 Automate Backups](#43-automate-backups)
      - [4.4 Encrypt Backups](#44-encrypt-backups)
      - [4.5 Notify on Failed Backup](#45-notify-on-failed-backup)
      - [4.6 Document and Test Restores](#46-document-and-test-restores)
   - [5 Logging, Monitoring, Auditing & Documentation](#5-logging-monitoring-auditing--documentation)
      - [5.1 Logging](#51-logging)
         - [5.1.1 Centralized Logging](#511-centralized-logging)
         - [5.1.2 Auditd for /etc/pve](#512-auditd-for-etcpve)
      - [5.2 Monitoring](#52-monitoring)
         - [5.2.1 Centralized Metrics](#521-centralized-metrics)
         - [5.2.2 Alerting](#522-alerting)
      - [5.3 Auditing](#53-auditing)
         - [5.3.1 System Audits](#531-system-audits)
         - [5.3.2 Rootkit Detection](#532-rootkit-detection)
      - [5.4 Documentation](#54-documentation)
   - [6 Operational Security](#6-operational-security)
      - [6.1 Vulnerability and Patch Management](#61-vulnerability-and-patch-management)
         - [6.1.1 Maintain Supported Product Versions](#611-maintain-supported-product-versions)
         - [6.1.2 Secure APT Repository Configuration](#612-secure-apt-repository-configuration)
         - [6.1.3 Monitor Security Advisories](#613-monitor-security-advisories)
         - [6.1.4 Verify CPU Vulnerability Mitigations](#614-verify-cpu-vulnerability-mitigations)
      - [6.2 Infrastructure Access Protection](#62-infrastructure-access-protection)
         - [6.2.1 Restrict Management Interface Exposure](#621-restrict-management-interface-exposure)
         - [6.2.2 Restrict Unnecessary Outgoing Traffic](#622-restrict-unnecessary-outgoing-traffic)
         - [6.2.3 Secure IPv6 Communication](#623-secure-ipv6-communication)
         - [6.2.4 Secure Out-of-Band Management](#624-secure-out-of-band-management)
         - [6.2.5 Secure DNS and Time Synchronization](#625-secure-dns-and-time-synchronization)
      - [6.3 System Attack Surface](#63-system-attack-surface)
         - [6.3.1 Minimize Installed Packages and Services](#631-minimize-installed-packages-and-services)
         - [6.3.2 Restrict Unused Hardware Interfaces](#632-restrict-unused-hardware-interfaces)
         - [6.3.3 Implement File Integrity Monitoring](#633-implement-file-integrity-monitoring)
      - [6.4 Administrative and Automation Security](#64-administrative-and-automation-security)
         - [6.4.1 Secure External Identity Providers](#641-secure-external-identity-providers)
         - [6.4.2 Secure Automation Infrastructure](#642-secure-automation-infrastructure)
      - [6.5 Security Operations and Recovery](#65-security-operations-and-recovery)
         - [6.5.1 Perform Vulnerability Assessments](#651-perform-vulnerability-assessments)
         - [6.5.2 Maintain an Incident Response Procedure](#652-maintain-an-incident-response-procedure)
         - [6.5.3 Protect Physical Access and Boot Configuration](#653-protect-physical-access-and-boot-configuration)
         - [6.5.4 Secure Decommissioning and Media Sanitization](#654-secure-decommissioning-and-media-sanitization)
   - [7 Guest and Workload Isolation](#7-guest-and-workload-isolation)
      - [7.1 Network Isolation](#71-network-isolation)
         - [7.1.1 Restrict Guest Network Identity Spoofing](#711-restrict-guest-network-identity-spoofing)
         - [7.1.2 Restrict Unauthorized VLAN Access](#712-restrict-unauthorized-vlan-access)
         - [7.1.3 Enforce Guest Firewall Policies](#713-enforce-guest-firewall-policies)
      - [7.2 Container Isolation](#72-container-isolation)
         - [7.2.1 Preserve AppArmor Protection](#721-preserve-apparmor-protection)
         - [7.2.2 Restrict Privileged Containers and Nesting](#722-restrict-privileged-containers-and-nesting)
         - [7.2.3 Restrict Container Bind Mounts and Device Access](#723-restrict-container-bind-mounts-and-device-access)
      - [7.3 Virtual Machine Isolation](#73-virtual-machine-isolation)
         - [7.3.1 Restrict Hardware Passthrough](#731-restrict-hardware-passthrough)
         - [7.3.2 Restrict Advanced QEMU Configuration](#732-restrict-advanced-qemu-configuration)
         - [7.3.3 Enable Guest Secure Boot and Virtual TPM](#733-enable-guest-secure-boot-and-virtual-tpm)
         - [7.3.4 Secure Cloud-Init and Guest Provisioning](#734-secure-cloud-init-and-guest-provisioning)
         - [7.3.5 Restrict Guest Agent Functionality](#735-restrict-guest-agent-functionality)
      - [7.4 Host-Execution-Sensitive Functionality](#74-host-execution-sensitive-functionality)
         - [7.4.1 Restrict Hookscripts and Snippet Management](#741-restrict-hookscripts-and-snippet-management)
         - [7.4.2 Restrict Third-Party Storage Plugins](#742-restrict-third-party-storage-plugins)
         - [7.4.3 Use Trusted Installation Images and Templates](#743-use-trusted-installation-images-and-templates)
      - [7.5 Resource and Storage Isolation](#75-resource-and-storage-isolation)
         - [7.5.1 Restrict Guest Resource Consumption](#751-restrict-guest-resource-consumption)
         - [7.5.2 Assess Cross-Workload Side-Channel Risks](#752-assess-cross-workload-side-channel-risks)
         - [7.5.3 Secure External Storage Access](#753-secure-external-storage-access)
      - [7.6 Centralized Infrastructure Management](#76-centralized-infrastructure-management)
         - [7.6.1 Secure Datacenter Manager Integration](#761-secure-datacenter-manager-integration)
4. [Exception Handling](#exception-handling)
5. [Appendices](#appendices)
   - [A. CIS Benchmark](#a-cis-benchmark)
   - [B. Example Ansible Snippets](#b-example-ansible-snippets)
   - [C. Recovery-Drill Checklist](#c-recovery-drill-checklist)
   - [D. Installation Checklist](#d-installation-checklists-host-and-guest)
6. [Change Notes](#change-notes)

---

## Overview

- **Scope:** All single-node and clustered Proxmox VE installations.
- **Audience:** System administrators, security engineers, and compliance auditors responsible for Proxmox VE deployments.

### Usage Information

This guide provides **prescriptive hardening guidance** for Proxmox VE 9.
It does **not** guarantee absolute security;
integrate it into a comprehensive cybersecurity program. Always approach changes with caution and follow a structured test-and-release process.

#### Safe Remediation Workflow

1. **Never** deploy changes directly to production.
2. Include the following gates:
   - **Inventory & Analysis** - Document the current configuration and dependencies.
   - **Impact Review** - Read the *Impact* subsection of each recommendation to identify side-effects.
   - **Lab Testing** - Apply changes to representative, non-production systems.
   - **Phased Deployment**
      1. Deploy to a limited pilot group.
      2. Monitor for at least one full business cycle.
      3. Resolve issues before a wider rollout.
   - **Gradual Rollout** - Expand in stages while continuously monitoring.

> [!NOTE]
> No single guide can cover every environment. If you discover conflicts or unexpected impacts, please open an issue on the project repository and share details.

### Target Technology Details

This guidance targets **Proxmox VE 9** running on **Debian 13 “trixie”** (x86-64), including standalone and
clustered installations.

Individual control applicability depends on the installed product
version, hardware, storage backend, and network architecture.

#### Assumptions

- Commands are executed as **root** in the default shell.
- When using `sudo` or a different shell, confirm command syntax and environmental differences.

#### Installation Note

Proxmox can be installed using the official installation ISO or on top
of a supported Debian installation.

The official Proxmox installation ISO is recommended for standard
deployments.

Installing Proxmox on Debian may be appropriate when additional
partitioning, storage encryption, or organizational requirements cannot
be achieved using the standard installer.

When installing on Debian:

- Use the Debian release supported by the corresponding Proxmox version.
- Follow the official Proxmox installation documentation.
- Ensure all required Proxmox packages and dependencies remain installed.
- Adapt CIS controls to the intended Proxmox architecture.
- Do not apply generic operating system hardening profiles without
  reviewing their impact on Proxmox services.

Partitioning and encryption requirements must be evaluated separately
for LVM, ZFS, and other supported storage technologies.

A successful Debian installation or CIS compliance scan does not
demonstrate that Proxmox functionality has been preserved.

#### Pre-deployment Checklist

- Update system firmware and BIOS.
- Patch BMC / iDRAC / iLO management interfaces to the latest stable versions.

### Typographical Conventions

| Convention            | Meaning / Example Usage                                    |
| --------------------- | ---------------------------------------------------------- |
| `Multiline monospace` | Multi-line shell commands, scripts, or configuration files |
| `Inline monospace`    | Single commands, file paths, or UI menu items              |
| `<<placeholder>>`     | Text that **must** be replaced with an actual value        |
| *Italic text*         | Cross-references or external document titles               |
| **Bold text**         | **Warnings**, **Notes**, or emphasized terms               |

### References

- *CIS Debian Linux 13 Benchmark* - [CIS Debian](https://www.cisecurity.org/benchmark/debian_linux)
- *Proxmox VE Administration Guide* - [PVE admin guide](https://pve.proxmox.com/pve-docs/pve-admin-guide.html)
- *Debian Security Hardening Manual* - [Debian hardening](https://www.debian.org/doc/manuals/securing-debian-manual/index.en.html)

### Definitions & Abbreviations

| Term    | Definition                   |
| ------- | ---------------------------- |
| **PVE** | Proxmox Virtual Environment  |
| **CIS** | Center for Internet Security |
| **PBS** | Proxmox Backup Server        |
| **ACL** | Access Control List          |
| **2FA** | Two-Factor Authentication    |
| **OSD** | Object Storage Daemon (Ceph) |
| **ACME** | Automated Certificate Management Environment; protocol used by Let’s Encrypt |

### System Inventory Template

| Component | Configuration |
| --- | --- |
| Hostname | |
| Product and version | |
| Debian release | |
| Installed Proxmox package versions | |
| Running kernel version | |
| CPU model and microcode revision | |
| BIOS/UEFI version | |
| BMC firmware version | |
| Bootloader | |
| Secure Boot status | |
| Kernel lockdown status | |
| Storage backend | |
| Storage encryption | |
| Filesystem and mount options | |
| Firewall implementation | |
| Management network | |
| Backup network | |
| Administrative authentication realms | |
| Configured API tokens | |
| Backup destination | |
| Recovery key location | |
| Centralized logging destination | |
| Monitoring system | |
| Last security update | |
| Last successful recovery test | |
| Applied CIS benchmark version | |
| Hardening level | |
| Approved security exceptions | |

For Proxmox VE, additionally document:

- Cluster membership and quorum configuration.
- Corosync links.
- Migration network.
- Ceph version and storage configuration.
- SDN zones and VNets.
- Guest isolation requirements.

For Proxmox Backup Server, additionally document:

- Datastores and namespaces.
- Backup group ownership.
- Retention policies.
- Verification and garbage collection schedules.
- Remote synchronization configuration.
- Offline and offsite backup locations.

Do not store passwords, API token secrets, private keys, or recovery
passphrases directly in the inventory.

### Hardening Level Selection

| Level | Summary | When to Use |
| --- | --- | --- |
| **1 - Baseline** | Essential security controls with generally limited operational impact. | All applicable installations |
| **2 - Enhanced** | Additional defense-in-depth controls requiring an applicability and impact assessment. | Environments with increased security requirements |
| **3 - Advanced** | Specialized security controls that may introduce significant complexity, performance impact, or operational restrictions. | Where justified by the threat model |

### Design principles

These principles define the intent behind the checklist items below. They guide the most important design decisions and set boundaries for what this guide assumes.

- **PVE is a hypervisor, nothing else.** Keep the host dedicated to virtualization and cluster management. Avoid running additional roles on the host unless you have a specific, well-tested requirement. Extra roles increase attack surface and operational complexity.
- **Separate the planes: management, cluster, storage, and guest traffic.** Treat network separation as a first security boundary. This limits blast radius and makes failures and compromises easier to contain (see [1.2.2](#122-network-separation)).
- **Default-deny mindset for host reachability and egress.** Expose only what is required, and allow outbound connectivity only where required (updates, NTP, logging, monitoring). Hypervisors are high-value targets, so reduce reachable services and permitted paths.
- **Prefer UI/API workflows; restrict shell and treat root as break-glass.** Perform daily operations via supported interfaces (UI/API) using named accounts and RBAC. Use interactive shell only when necessaire and keep `root@pam` for emergency recovery only.

---

## Recommendations

### 1 Initial Setup

Apply these controls during or immediately after installation. Retrofitting them later can be disruptive.

#### 1.1 Base OS

---

##### 1.1.1 Apply Debian 13 CIS Level 1

**Level 1**

**Description**\
Establishes a **minimum** operating system security baseline based on the
CIS Debian 13 Level 1 Server profile while preserving the functionality
of the installed Proxmox platform.

**Measures**

- Review each applicable control in the *CIS Debian 13 Level 1 Server*
  profile.
- Evaluate each remediation against the installed Proxmox components,
  storage technologies, and network architecture.
- Apply controls that have been determined to be compatible.
- Document modified, excluded, and not applicable controls.
- Review the applicable Proxmox-specific deviations below.
- Test automated remediation roles in a representative lab environment
  before production deployment.

> [!CAUTION]
> Do not apply the complete CIS remediation profile without reviewing
> Proxmox-specific compatibility requirements.
>
> Generic hardening roles may remove required packages, disable required
> kernel modules, modify firewall behavior, or restrict SSH operations
> required by Proxmox.

> [!CAUTION]
> **CIS deviation:** Skip *CIS Debian 13 Benchmark* control § 5.1.21 (**Disable SSH root login**) on PVE clusters and apply the mitigations below instead.
> **PVE clusters rely on `root@<node>` SSH for internal operations such as file replication and migrations.**
> Proxmox configures `PermitRootLogin yes` by default to support these workflows. Do **not** set `PermitRootLogin no`.
>
> **Safer alternatives:**
> - **Option A:**
>    - Set `PermitRootLogin prohibit-password` (allows root over SSH **keys** only).
>    - Or keep `PermitRootLogin yes` **and** set `PasswordAuthentication no`.
>    - Ensure `PubkeyAuthentication yes`.
> - **Option B (recommended):** restrict root SSH to management subnets using a Match block:
>
> ```ini
> PermitRootLogin no
> Match Address <<10.0.10.0/24,10.0.20.0/24>>
>   PermitRootLogin yes
> Match all
> ```
>

> [!CAUTION]
> **CIS deviation:** Do not remove the `rsync` package when applying *CIS Debian 13 Benchmark* § 2.1.13 (**Ensure rsync services are not in use**).
> Proxmox VE requires the `rsync` package for internal operations. Removing it may also remove essential Proxmox VE packages, including `pve-manager` and `proxmox-ve`.
> Retain the package and disable the standalone rsync daemon if it is not required.
> Before applying the remediation, review the installed package dependencies:
>
> ```bash
> apt-cache rdepends --installed rsync
> apt-get -s remove rsync
> ```
>
> To disable the standalone rsync daemon, if present and not required:
>
> ```bash
> systemctl disable --now rsync.service
> systemctl mask rsync.service
> ```
>
> This does not prevent Proxmox VE or administrators from using the `rsync` executable directly.

> [!CAUTION]
> **Do not** disable `fuse` filesystem when applying CIS Debian 13 Benchmark § 1.1.1.11 *Ensure unused filesystems kernel modules are not available*
> `fuse` is needed by PVE

> [!NOTE]
> **Do not** disable filesystem that will be used (like `ceph`) when applying CIS Debian 13 Benchmark § 1.1.1.11 *Ensure unused filesystems kernel modules are not available*

> [!NOTE]
> Skip CIS Debian 13 Benchmark § 4 *Host-Based Firewall* **if** you enable the PVE Firewall in control [1.2.4](#124-enable-the-pve-firewall) of this guide.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.1.2 Apply Debian 13 CIS Level 2

**Level 2**

**Description**\
Introduces additional operating system security measures for environments
with increased security or regulatory requirements.

> [!NOTE]
> Level 2 controls may introduce compatibility restrictions, performance
> overhead, or operational limitations.

**Measures**

- Complete the applicable Level 1 controls first.
- Review each additional *CIS Debian 13 Level 2 Server* control.
- Validate compatibility with all required Proxmox functionality.
- Apply only controls appropriate to the deployment architecture.
- Document all deviations and accepted operational risks.
- Validate storage, networking, authentication, backup, and recovery
  functionality after remediation.

> [!CAUTION]
> Do not apply Level 2 remediation automatically without reviewing
> kernel, filesystem, SSH, networking, and audit restrictions.

> [!CAUTION]
> **CIS deviation:** Skip *CIS Debian 13 Benchmark* § 5.1.8 (**DisableForwarding**) on PVE clusters and apply the mitigation below instead.
> On PVE clusters this **breaks secure live migration** (SSH‑tunneled QEMU migration) and other internal workflows that rely on TCP port forwarding.
> Do **not** enable `DisableForwarding yes` globally.
>
> **Safer alternative:** allow TCP forwarding **only** for cluster‑internal root sessions
>
> ```ini
> DisableForwarding yes
> Match User root Address <<10.0.10.0/24,10.0.20.0/24>>
>   DisableForwarding no
>   AllowTcpForwarding yes
>   X11Forwarding no
>   AllowAgentForwarding no
>   PermitTunnel no
> ```
>

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.1.3 Configure Automatic Security Updates

**Level 1**

**Description**\
Reduces exposure to known vulnerabilities by ensuring that applicable
Debian security updates and Proxmox security updates are identified
and installed within an appropriate maintenance schedule.

**Measures**

- Monitor Debian and Proxmox security advisories.
- Define remediation deadlines according to vulnerability severity
  and system exposure.
- Review available package updates and dependencies.
- Perform Proxmox package updates during controlled maintenance windows.
- Monitor installed kernel updates and pending reboot requirements.

Automatic Debian security updates may be configured after
compatibility testing.

Install the required packages:

```bash
apt update
apt install unattended-upgrades apt-listchanges
```

Configure `/etc/apt/apt.conf.d/20auto-upgrades`:

```ini
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
```

Create `/etc/apt/apt.conf.d/52proxmox-hardening`:

```ini
#clear Unattended-Upgrade::Allowed-Origins;
#clear Unattended-Upgrade::Origins-Pattern;

Unattended-Upgrade::Origins-Pattern {
    "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
    "origin=Debian,codename=${distro_codename},label=Debian-Security";
};

Unattended-Upgrade::Remove-Unused-Dependencies "false";
Unattended-Upgrade::Remove-New-Unused-Dependencies "false";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "false";
Unattended-Upgrade::Automatic-Reboot "false";
```

Review the effective configuration:

```bash
apt-config dump
unattended-upgrade --dry-run --debug
```

Verify the APT timers:

```bash
systemctl list-timers apt-daily.timer apt-daily-upgrade.timer
```

- Monitor `/var/log/unattended-upgrades/` for failures.
- Configure appropriate failure notifications.
- Review unused packages and old kernels manually.
- Retain a known-good fallback kernel.

> [!IMPORTANT]
> This configuration only permits updates from the specified Debian
> security repositories.
>
> It does not automatically install security updates published
> through Proxmox repositories.
>
> Maintain a separate Proxmox update process and review
> [6.1.3 Monitor Security Advisories](#613-monitor-security-advisories).

> [!CAUTION]
> Automatic package updates may restart system services.
> Evaluate their operational impact before enabling unattended
> installation on production systems.

> [!TIP]
> For Ansible automation, check out the *HomeSecExplorer* role for
> autoupdate:
> [autoupdate Role](https://github.com/HomeSecExplorer/ansible-role-autoupdate).
>
> Verify that the role configuration matches the update policy
> defined in this control.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.1.4 Apply ssh-audit Hardening Profile

**Level 2**

**Description**\
Apply the recommended server and client-side hardening settings from the ssh-audit Debian 13 guides.
These settings remove legacy ciphers, MACs, and key-exchange algorithms that baseline CIS controls still permit.

**Measures**

1. Follow the *ssh-audit* Debian 13 **server** guide.
2. Follow the *ssh-audit* Debian 13 **client** guide.

> [!CAUTION]
> **Set root’s and other users SSH client to prefer RSA for cluster peers (to avoid host-key warnings).**
> Proxmox stores RSA host keys in `/etc/pve/nodes/*/ssh_known_hosts`.
> To keep PVE’s internal SSH stable while still using Ed25519 for external/admin access, configure `/root/.ssh/config` and `~/.ssh/config` on every node and for every relevant user as follows:
> ```sshconfig
> # === Cluster peers - use RSA host keys ===
> Host <<hse-pvecn* pve* *.cluster.local 10.0.10.* 10.0.20.*>>
>  HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256
>  PubkeyAcceptedAlgorithms rsa-sha2-512,rsa-sha2-256
> # --- Everything else ---
> ```

> [!CAUTION]
> Review the recommended SSH algorithms against the installed OpenSSH
> version and required Proxmox functionality before applying changes.
>
> Do not regenerate or remove Proxmox-managed SSH keys.
>
> Validate SSH configuration changes before reloading the service.
> On clustered PVE installations, additionally verify migration,
> replication, and inter-node SSH communication.

> [!TIP]
> For Ansible automation, check out the *HomeSecExplorer* role for ssh-audit.
> See [Appendix B](#b-example-ansible-snippets) for examples.
> [sshaudit Role](https://github.com/HomeSecExplorer/ansible-role-sshaudit)

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.1.5 Encrypt Storage at Rest

**Level 3**

**Description**\
Protects sensitive data against unauthorized access to physical
storage devices, including lost, stolen, or decommissioned disks.

**Measures**

- Select an encryption implementation appropriate to the
  configured storage architecture.
- For encrypted LVM installations, configure LUKS2 during
  Debian installation before installing Proxmox.
- For ZFS, evaluate native dataset and zvol encryption.
- Document which filesystems, partitions, datasets, and storage
  devices are encrypted.
- Account for unencrypted boot partitions and EFI System Partitions.
- Store recovery keys independently of the protected system.
- Document the unlock procedure following an unexpected reboot.
- Evaluate the impact on unattended boot, high availability,
  and disaster recovery.
- Benchmark encryption performance using representative workloads.

> [!NOTE]
> Storage encryption primarily protects data at rest.
>
> It does not prevent an attacker with sufficient access to a
> running, unlocked system from accessing decrypted data.
>
> ZFS native encryption does not necessarily encrypt every
> dataset or all pool metadata.

Verification:

- Verify that sensitive storage is encrypted as intended.
- Verify that recovery keys are independently available.
- Test normal boot and recovery after an unexpected shutdown.
- Test recovery using the documented encryption credentials.

> [!WARNING]
> Encryption configurations must be validated for the specific
> storage architecture and recovery requirements.

> [!WARNING]
> Controls have **not** yet been validated. Test thoroughly.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.1.6 Dedicated Filesystem for /var/lib/vz

**Level 1**

**Description**\
Separates local directory-based guest storage from the host
operating system to reduce the risk of guest images, ISO files,
templates, or backup files exhausting the root filesystem.

Applicability:
Applies where `/var/lib/vz` is used for significant local storage.
Other storage architectures may already provide appropriate
capacity isolation.

**Measures**

- Use a dedicated filesystem, dataset, or logical volume
  where appropriate.
- Apply filesystem permissions and mount options compatible
  with the intended storage content.
- Monitor filesystem capacity and inode utilization.

Example for a new installation using LVM and XFS:

```bash
lvcreate -L <<SIZE>> -n vz <<VG>>
mkfs.xfs /dev/<<VG>>/vz
mkdir -p /var/lib/vz
```

Add to `/etc/fstab`:

```fstab
/dev/<<VG>>/vz  /var/lib/vz  xfs  defaults,nodev,nosuid  0 2
```

Apply and verify:

```bash
systemctl daemon-reload
mount /var/lib/vz
findmnt --mountpoint /var/lib/vz
```

Where supported, enable periodic TRIM:

```bash
systemctl enable --now fstrim.timer
```

> [!NOTE]
> Continuous discard is not required for security.
> Select an appropriate discard or TRIM policy according to
> the underlying storage architecture.
>
> Do not apply `noexec` where host-executable hookscripts or
> other required content must be executed from this filesystem.

> [!CAUTION]
> The filesystem creation example is intended for new,
> unallocated storage.
>
> Do not format existing storage devices or mount a new filesystem
> over a populated `/var/lib/vz` directory without a documented
> migration procedure and independently verified backups.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.1.7 Enable Debian “non-free-firmware” Repositories

**Level 1**

**Description**\
Provides access to firmware and CPU microcode packages required
by the installed system hardware.

**Measures**

- Review the existing Debian repository configuration.
- Ensure all Debian repositories match the installed release.
- Add `non-free-firmware` to the required repository components.

For traditional `/etc/apt/sources.list` configurations:

```ini
deb https://deb.debian.org/debian trixie main contrib non-free-firmware
deb https://deb.debian.org/debian trixie-updates main contrib non-free-firmware
deb https://security.debian.org/debian-security trixie-security main contrib non-free-firmware
```

For deb822 repository configurations, modify the `Components`
field in the appropriate `.sources` files:

```ini
Components: main contrib non-free-firmware
```

Preserve existing repository definitions and signing-key settings.

Do not create duplicate repository entries.

Refresh the package metadata and verify package availability:

```bash
apt update
apt-cache policy intel-microcode amd64-microcode
```

Install only the firmware packages required by the system hardware.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.1.8 Install CPU microcode

**Level 1**

**Description**\
Ensures the latest vendor microcode mitigations and stability fixes are applied at boot. Addresses CPU errata and security vulnerabilities that cannot be fully fixed by system firmware alone.

**Measures**

- Install CPU microcode updates:
   - Intel: `apt install intel-microcode`
   - AMD: `apt install amd64-microcode`
   - Reboot to apply (microcode is loaded at boot).

Verification:

```bash
grep -m1 microcode /proc/cpuinfo
journalctl -k -b | grep -i microcode
grep . /sys/devices/system/cpu/vulnerabilities/*
```

Verify that the expected microcode revision is active and review
the reported CPU vulnerability mitigation status.

> [!NOTE]
> Installing a microcode package does not demonstrate that
> the expected microcode revision has been loaded.
>
> See [6.1.4 Verify CPU Vulnerability Mitigations](#614-verify-cpu-vulnerability-mitigations)
> for additional verification requirements.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.1.9 Maintain Device Firmware

**Level 2**

**Description**\
Establishes an ongoing process for maintaining secure and
supported device firmware.

Firmware updates may address security vulnerabilities,
hardware defects, and stability issues that cannot be
resolved through operating system updates alone.

**Measures**

Applies to bare-metal Proxmox VE installations.
Firmware management for passed-through devices must be
coordinated with the corresponding guest workloads.

**Measures**

- Maintain an inventory of hardware devices and firmware versions.
- Monitor vendor security advisories and firmware releases.
- Identify supported firmware update mechanisms for each device.
- Obtain firmware exclusively from trusted vendor or
  distribution sources.
- Verify firmware authenticity and signatures where supported.
- Review firmware release notes, compatibility requirements,
  dependencies, and known issues before deployment.

Include applicable firmware for:

- BIOS/UEFI.
- BMC/IPMI, iDRAC, and iLO.
- Network adapters.
- Storage controllers and HBAs.
- SSD, NVMe, and HDD devices.
- Other security-relevant hardware components.

Supported update mechanisms may include:

- Vendor management suites, such as Dell Lifecycle Controller
  or HPE Service Pack for ProLiant.
- Vendor-specific Linux firmware update utilities.
- Linux Vendor Firmware Service (LVFS) through `fwupd`.

Runtime Firmware:

Maintain the `pve-firmware` package through the configured
Proxmox package repositories.

Review available hardware-specific firmware packages as
described in
[1.1.7](#117-enable-debian-non-free-firmware-repositories).

```bash
apt-cache policy pve-firmware fwupd
```

> [!IMPORTANT]
> Runtime firmware packages do not replace persistent
> firmware updates for BIOS/UEFI, BMC, storage controllers,
> or other devices requiring dedicated update procedures.
>
> Do not remove required Proxmox packages to resolve
> conflicting firmware package dependencies.

Firmware Updates Using fwupd:

Where supported by the installed hardware, install `fwupd`
from the configured package repositories.

```bash
apt update
apt install fwupd
```

Review configured firmware sources and available devices:

```bash
fwupdmgr get-remotes
fwupdmgr refresh
fwupdmgr get-devices
fwupdmgr get-updates
```

Review the available firmware updates before installation.

Apply approved updates to individual devices:

```bash
fwupdmgr update <<DEVICE_ID>>
```

Replace the example device identifier with the actual
identifier reported by `fwupdmgr`.

> [!NOTE]
> Proxmox provides its own fwupd package to support
> Secure Boot using the Proxmox signing key.
>
> The Proxmox package does not recommend `udisks2`
> due to observed issues on hypervisors.
>
> Do not install unnecessary additional storage-management
> packages solely to enable optional fwupd functionality.

Host Firmware Security:

Where supported, review the firmware-level security
attributes using:

```bash
fwupdmgr security
```

Review the reported Host Security ID (HSI) and individual
security attributes.

- Investigate failed security checks.
- Review applicable firmware configuration options.
- Evaluate vendor-recommended security improvements.
- Document unsupported or non-applicable checks.
- Document approved security exceptions.

> [!NOTE]
> HSI results depend on the hardware platform and available
> security measurements.
>
> Use HSI as an additional security assessment mechanism,
> not as a universal compliance requirement.

Maintenance and Recovery:

Before applying firmware updates:

- Back up relevant device and host configuration.
- Review vendor-supported firmware recovery procedures.
- Verify independent console access.
- Ensure stable power throughout the update procedure.
- Verify recent, independently recoverable backups.
- Schedule an appropriate maintenance window.
- Migrate or shut down affected virtual machines and containers.

For clustered installations:

- Maintain one node at a time unless the vendor-supported
  procedure explicitly requires a different approach.
- Use HA maintenance mode where applicable.
- Account for guests not managed by HA.
- Verify cluster quorum and remaining resource capacity.
- Verify Ceph health and storage redundancy where applicable.

See
[3.8 Protect Cluster Quorum and HA Fencing](#38-protect-cluster-quorum-and-ha-fencing).

> [!CAUTION]
> Firmware updates may reset device configuration, interrupt
> network or storage connectivity, change boot behavior,
> or require a complete power cycle.
>
> Firmware downgrades may be unsupported or prevented
> by anti-rollback mechanisms.
>
> Follow the vendor-supported update and recovery procedures.

Verification:

Where fwupd is used:

```bash
fwupdmgr get-devices
fwupdmgr get-history
fwupdmgr get-updates
fwupdmgr security
```

Review firmware-related kernel messages:

```bash
journalctl -k -b | grep -i firmware
```

Additionally:

- Verify that updated devices report the expected firmware revisions.
- Review vendor advisories for devices not covered by LVFS.
- Verify BIOS/UEFI and Secure Boot configuration.
- Verify network and storage functionality.
- Verify cluster communication and quorum.
- Verify Ceph health where applicable.
- Verify guest startup, migration, and backup functionality.
- Record firmware versions and update results in the system inventory.
- Document deferred updates and their associated risks.

See
[1.1.8 Install CPU microcode](#118-install-cpu-microcode)
and
[6.1.4 Verify CPU Vulnerability Mitigations](#614-verify-cpu-vulnerability-mitigations)
for CPU microcode requirements.

> [!WARNING]
> Firmware update procedures require validation against
> the specific hardware and firmware configuration.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 1.2 Base PVE

**At this point, PVE is installed.**

---

##### 1.2.1 Secure Boot

###### 1.2.1.1 Enable UEFI Secure Boot

**Level 3**

**Description**\
Protects the boot chain by verifying signatures of supported
boot components before execution.

On supported Proxmox installations, Secure Boot also enables
additional kernel integrity protections.

**Measures**

- Verify that the system uses a supported UEFI boot configuration.
- Follow the official Proxmox Secure Boot documentation.
- Verify compatibility with required storage drivers and kernel modules.
- Stage kernel and bootloader updates on a non-critical system.
- Maintain independent console access and recovery media.

Verification:

```bash
mokutil --sb-state
proxmox-boot-tool status
```

Verify that the system boots successfully and that all required
storage, network, and virtualization functionality remains available.

> [!WARNING]
> Secure Boot changes must be tested against the actual bootloader,
> firmware configuration, and required kernel modules.

> [!WARNING]
> Controls have **not** yet been validated. Test thoroughly.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

###### 1.2.1.2 Kernel Lockdown (Integrity Mode)

**Level 3**

**Description**\
Restricts kernel interfaces that could otherwise be used to
modify the running kernel or bypass kernel integrity protections.

**Measures**

Review the existing Secure Boot and kernel lockdown status:

```bash
mokutil --sb-state
cat /sys/kernel/security/lockdown
cat /proc/cmdline
```

Secure Boot may already activate kernel lockdown.

If the required lockdown mode is already active, no additional
kernel parameter is necessary.

Where explicitly required, append `lockdown=integrity` to the
existing kernel command line without removing other parameters.

For GRUB:

- Modify the appropriate setting in `/etc/default/grub`.
- Apply the configuration:

```bash
update-grub
```

For systemd-boot managed through proxmox-boot-tool:

- Modify `/etc/kernel/cmdline`.
- Apply the configuration:

```bash
proxmox-boot-tool refresh
```

Reboot during a maintenance window.

Verification:

```bash
cat /sys/kernel/security/lockdown
```

The integrity mode should be indicated by:

```text
none [integrity] confidentiality
```

Validate storage access, device drivers, required kernel modules,
and product functionality.

> [!CAUTION]
> Kernel lockdown may interfere with unsigned kernel modules,
> debugging tools, and hardware-specific functionality.
>
> Maintain independent console access and a known-good boot option.

Rollback:

Restore the original kernel command-line configuration and apply
the corresponding bootloader update procedure.

Kernel lockdown activated by Secure Boot may remain active even
after removing the additional kernel parameter.

> [!WARNING]
> This control requires validation on the specific bootloader,
> firmware, kernel, and hardware configuration.

> [!WARNING]
> Controls have **not** yet been validated. Test thoroughly.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.2.2 Network Separation

**Level 1**

**Description**\
Separates administrative, cluster, storage, backup, migration,
and guest traffic into dedicated security zones.

This reduces lateral movement opportunities and shared
network failure risks.

**Measures**

Establish separate networks where applicable:

| Network | Purpose |
| --- | --- |
| OoB Management | IPMI, BMC, iDRAC, and iLO |
| Management | Proxmox GUI, API, and administrative SSH |
| Corosync | Cluster communication |
| Storage | Ceph, NFS, iSCSI, and other storage protocols |
| Migration | VM and CT migration |
| Backup | Communication with backup infrastructure |
| Frontend | Guest services exposed to external clients |
| Backend | Internal guest and application communication |

- Use dedicated physical interfaces or VLANs where appropriate.
- Restrict management networks to authorized administrative sources.
- Separate Corosync traffic from high-volume storage traffic
  where possible.
- Use independent physical network paths for redundant
  Corosync links.
- Enforce inter-network communication restrictions through
  firewalls and ACLs.
- Avoid assigning management IP addresses to guest-only bridges.
- Preserve host IP addresses required by routed SDN networks,
  gateways, or other explicitly configured functionality.
- Configure appropriate MTU sizes.
- Apply equivalent security restrictions to IPv4 and IPv6.

> [!NOTE]
> VLAN separation alone does not provide complete network isolation.
>
> Communication between security zones must be controlled through
> appropriate routing and firewall policies.

Verification:

- Verify that unauthorized guest networks cannot access
  management interfaces.
- Verify that cluster and storage services are accessible
  only from authorized sources.
- Verify required communication following an individual
  network or uplink failure.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.2.3 Maintain an Appropriate Update Repository

**Level 1**

**Description**\
Ensures access to authenticated and supported package repositories
required for ongoing platform maintenance and security updates.

**Measures**

- Configure the official Proxmox repositories appropriate to
  the installed product and release.
- Prefer the enterprise repository for production environments
  where additional package validation and vendor support
  are required.
- Maintain an appropriate Proxmox subscription where required
  by organizational or contractual requirements.
- For installations without a subscription, configure the
  official no-subscription repository.
- Do not use test repositories on production systems unless
  explicitly approved.
- Verify repository availability and package signature validation.

> [!NOTE]
> A Proxmox subscription provides access to the enterprise
> repository and support benefits according to the subscription tier.
>
> A subscription is not a security hardening control on its own.
> Systems using the no-subscription repository must also receive
> applicable security updates.

See [6.1.2 Secure APT Repository Configuration](#612-secure-apt-repository-configuration)
for additional requirements.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.2.4 Enable the PVE Firewall

**Level 1**

**Description**\
Restricts unauthorized access to Proxmox VE hosts, management
services, and virtual workloads using the integrated Proxmox
VE firewall.

**Measures**

1. Review the existing network and firewall configuration.
2. Identify authorized administrative networks and cluster peers.
3. Create required allow rules before enabling restrictive policies.
4. Enable the firewall at `Datacenter --> Firewall --> Options`.
5. Enable applicable node-level firewall settings.
6. Enable guest and network-interface firewall settings where
   guest-level enforcement is required.
7. Prefer a default-deny incoming policy.
8. Restrict outgoing traffic according to operational requirements.

Review the following service ports:

| Service | Protocol | Port |
| --- | --- | --- |
| PVE GUI/API | TCP | 8006 |
| SSH | TCP | 22 |
| Corosync | UDP | 5405-5412 |
| Live migration | TCP | 60000-60050 |
| SPICE proxy | TCP | 3128 |
| VNC console, where required | TCP | 5900-5999 |
| PBS | TCP | 8007 |
| Ceph Messenger v2 monitors | TCP | 3300 |
| Ceph Messenger v1 monitors | TCP | 6789 |
| Ceph daemons | TCP | 6800-7568 by default |
| VXLAN | UDP | 4789 by default |
| BGP | TCP | 179 |

Additional communication may be required for DNS, NTP, LDAP,
ACME, storage protocols, monitoring, and other configured services.

Restrict each service to the required source and destination networks.

> [!IMPORTANT]
> This table is a service inventory, not a universal allowlist.
>
> Permit only the communication required by the actual architecture.
> Review built-in Proxmox firewall allowances and automatically
> generated rules.

> [!CAUTION]
> Maintain independent console access before applying
> restrictive firewall policies.
>
> Do not deploy default-deny policies before allowing
> required administrative and cluster communication.

Verification:

For the legacy firewall implementation:

```bash
pve-firewall status
iptables-save
ip6tables-save
```

For the nftables firewall implementation:

```bash
systemctl status proxmox-firewall
nft list ruleset
```

Verify:

- Authorized and unauthorized GUI and SSH access.
- IPv4 and IPv6 communication.
- Cluster communication and quorum.
- Guest network access.
- Migration and replication.
- Backup and storage connectivity.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.2.5 PVE Firewall - Default FORWARD Policy “DROP”

**Level 2**

**Description**\
Restricts forwarded network traffic where the Proxmox VE host
or SDN architecture performs forwarding between network interfaces.

**Applicability**\
Requires a supported firewall implementation providing the
intended forwarding functionality.

**Measures**

1. Complete [1.2.4 Enable the PVE Firewall](#124-enable-the-pve-firewall).
2. Identify the installed Proxmox VE version and firewall backend.
3. Identify required host-level and VNet-level communication paths.
4. Configure required forwarding allow rules.
5. Where appropriate, enable the nftables backend under
   `Node --> Firewall --> Options --> nftables`.
6. Restart affected guests during a maintenance window when
   changing the firewall implementation.
7. Apply a default-deny forwarding policy where required
   and supported by the installed version.
8. Configure guest-level and VNet-level firewall policies
   independently where required.

> [!CAUTION]
> Older Proxmox VE releases may classify the nftables firewall
> as a technology preview.
>
> Verify the support status of the installed release before
> deploying it in production.
>
> FORWARD rules are not enforced by the legacy PVE firewall.

> [!IMPORTANT]
> Switching between firewall implementations requires
> restarting affected running virtual machines and containers.
>
> Host forwarding policies do not replace guest-level or
> VNet-level isolation controls.

Verification:

```bash
systemctl status proxmox-firewall
nft list ruleset
```

Verify authorized and unauthorized communication across
all applicable forwarding boundaries.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.2.6 Review/Configure Kernel Samepage Merging (KSM)

**Level 2**

**Description**\
Kernel Samepage Merging deduplicates eligible memory pages
to reduce physical memory usage.

Memory deduplication may introduce cross-workload side-channel risks,
particularly in multi-tenant or mixed-trust environments.

**Measures**

Review the current KSM configuration:

```bash
systemctl status ksmtuned
cat /sys/kernel/mm/ksm/run
cat /sys/kernel/mm/ksm/pages_shared
cat /sys/kernel/mm/ksm/pages_sharing
```

Review available memory:

```bash
free -h
grep -E 'MemTotal|MemAvailable' /proc/meminfo
getconf PAGESIZE
```

Estimate the approximate memory currently saved through KSM:

```bash
echo "$(( $(cat /sys/kernel/mm/ksm/pages_sharing) * $(getconf PAGESIZE) / 1024 / 1024 )) MiB"
```

Where supported, disable KSM for sensitive virtual machines:

```bash
qm set <<VMID>> --allow-ksm 0
```

For host-wide KSM disablement:

- Disable installed services that automatically enable KSM.
- Confirm that sufficient physical memory is available.
- Stop KSM scanning.
- Unmerge previously merged pages only where sufficient
  memory capacity exists.

Stop KSM scanning:

```bash
echo 0 > /sys/kernel/mm/ksm/run
```

Stop scanning and unmerge existing pages:

```bash
echo 2 > /sys/kernel/mm/ksm/run
```

After successful unmerging, leave scanning disabled:

```bash
echo 0 > /sys/kernel/mm/ksm/run
```

Verification:

- Verify that the intended KSM settings are active.
- Review physical memory utilization.
- Verify per-VM KSM configuration where applicable.
- Verify that the configuration persists following reboot.

> [!CAUTION]
> Unmerging previously merged pages may significantly increase
> physical memory consumption.
>
> Do not perform this operation on memory-constrained hosts
> without assessing the expected impact.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.2.7 Avoid LXC/OCI - Run Container Platforms Inside VMs

**Level 1**

**Description**\
Do **not** use LXC/OCI containers on the Proxmox host. Instead, run container platforms (e.g., Docker, Kubernetes) inside a fully virtualized VM.
This ensures proper isolation and keeps the hypervisor dedicated to virtualization only.

**Measures**

- Provision a dedicated VM for your container runtime.
- Apply the guest OS and container runtime hardening baseline inside that VM.
- Expose only the necessary ports from the *VM* to *FRONTEND* networks.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.2.8 Unprivileged Containers by Default

**Level 1**

**Description**\
Prefer control **1.2.7 Avoid LXC/OCI - Run Container Platforms Inside VMs**. If that is not an option in your environment, run LXC/OCI containers unprivileged so that the container's root user is mapped to an unprivileged host UID/GID via user namespaces.
This reduces the impact of container escapes and enables safer device and mount handling. Use privileged containers only when a specific, justified need exists.

**Measures**

- **Default for new containers**
   - **GUI**: `Create CT --> General` tick **Unprivileged container**.
   - **CLI**: `pct create <<CTID>> <<TEMPLATE>> --unprivileged 1 ...`
- **Storage and mounts**
   - Prefer bind mounts of directories owned by the CT's mapped IDs.
   - Avoid device passthrough to unprivileged CTs unless strictly required.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 1.3 SDN Hardening

**Apply this section only if you enable PVE’s Software‑Defined Networking (SDN) features (Zones/VNets/EVPN). If you do not use SDN, you can skip 1.3 entirely.**

> [!WARNING]
> Controls in section *1.3* have **not** yet been validated. Test thoroughly.

---

##### 1.3.1 SDN Baseline (Zones, VNets, Isolation)

**Level 1**

**Description**\
Establishes clear separation between management, storage,
and tenant networks when using Proxmox SDN.

**Measures**

- Create appropriate SDN zones according to the required
  network architecture.
- Assign tenants and workloads to dedicated VNets.
- Maintain documented address plans, VLAN assignments,
  and VNI assignments.
- Avoid overlapping subnets unless the architecture explicitly
  supports and requires them.
- Restrict access to host management interfaces.
- Preserve host IP addresses required for routed VNets
  and configured gateways.
- Enable the applicable firewall and isolation controls.
- Verify communication boundaries within and between VNets.

> [!IMPORTANT]
> Dedicated VNets do not automatically guarantee complete
> tenant isolation.
>
> Security depends on the configured forwarding, routing,
> firewall, and guest network policies.

> [!NOTE]
> Simple, VLAN, QinQ, VXLAN, and EVPN zones may require
> different security and forwarding configurations.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.3.2 SDN Firewall Defaults (VNet‑level)

**Level 1**

**Description**\
Restricts traffic passing through SDN VNets to explicitly
authorized communication.

**Measures**

- Enable a supported firewall implementation providing
  VNet-level forwarding functionality.
- Identify required communication paths for each VNet.
- Configure explicit allow rules for required traffic.
- Apply a default-deny forwarding policy where appropriate.
- Account for both directions of communication and the
  applicable connection-tracking behavior.
- Use security groups and IP sets where supported.

VNet-level firewall rules use the `FORWARD` direction.

Separate VNet-level `IN` and `OUT` rules are not supported.

> [!CAUTION]
> VNet-level forwarding rules require the nftables-based
> Proxmox firewall implementation.
>
> Do not assume that these rules are enforced when the
> legacy firewall is active.

Verification:

Test authorized and unauthorized communication between:

- Guests on the same node.
- Guests on different nodes.
- Guests within the same VNet.
- Guests in different VNets.
- Guests and configured gateways.
- Guests and external networks.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.3.3 DHCP/RA Guard on VNets

**Level 1**

**Description**\
Reduces unauthorized DHCP services, rogue IPv6 routers,
and guest network identity spoofing.

**Measures**

- Identify authorized DHCPv4 and DHCPv6 servers.
- Restrict DHCP server responses to approved infrastructure.
- Restrict IPv6 Router Advertisements to authorized routers.
- Preserve legitimate IPv6 Neighbor Discovery functionality.
- Enable supported guest MAC and IP filtering where appropriate.
- Restrict DNS communication to approved resolvers where required.

Use supported guest firewall controls, VNet firewall rules,
or physical switch security features according to the
network architecture.

> [!NOTE]
> Restricting conventional DNS traffic on TCP/UDP port 53
> does not prevent encrypted DNS protocols such as DoH,
> DoT, or DoQ.

Verification:

- Verify legitimate address assignment and gateway discovery.
- Verify that unauthorized DHCP services and Router
  Advertisements are blocked.
- Verify guest MAC and IP spoofing protection where configured.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.3.4 SDN Overlay Transport Hardening (VXLAN)

**Level 2**

**Description**\
Limits exposure of the SDN overlay transport. VXLAN uses UDP 4789 between nodes; restrict it to the SDN transport network only.

**Measures**

- Place VXLAN endpoints on a **dedicated transport VLAN/VRF** that is not Internet‑routed.
- On upstream firewalls/ACLs, **allow UDP 4789 only between cluster nodes**; block from untrusted networks.
- Set consistent **MTU** across transport and VNet bridges to avoid fragmentation.
- Monitor overlay health; alert on encapsulation errors or MTU drops.

> [!IMPORTANT]
> VXLAN provides encapsulation and network segmentation but
> does not inherently provide encryption.
>
> Where confidentiality or cryptographic integrity protection
> is required, use a supported encrypted underlay or another
> appropriate transport security mechanism.

Restrict VXLAN traffic to all explicitly authorized VTEPs,
including approved external endpoints where applicable.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.3.5 EVPN/BGP Controller Hardening

**Level 2**

**Description**\
Secures EVPN control plane peering when using the integrated BGP/EVPN controller.

**Measures**

- Restrict BGP neighbors to **management/transport** subnets only; block from guest VNets.
- Configure BGP **neighbor authentication** (e.g., TCP MD5/TCP‑AO where supported). Store secrets in a root‑only file.
- Apply **prefix‑lists/route‑maps** to limit advertised and accepted routes.
- Prefer **GTSM/TTL security** where possible; avoid unnecessary `ebgp-multihop`.
- Centralize FRR logs and monitor BGP session flaps.

- Configure maximum-prefix limits where supported and appropriate.
- Review route-import and route-export policies for unintended
  route propagation.
- Verify that authentication settings are supported by the
  installed FRRouting version and Proxmox SDN integration.

> [!CAUTION]
> Manual changes to generated FRRouting configuration may be
> overwritten when Proxmox regenerates the SDN configuration.
>
> Use supported configuration mechanisms and verify that
> security-related settings persist after applying SDN changes.

Verification:

- Verify BGP peer status and accepted routes.
- Verify that unauthorized peers cannot establish sessions.
- Verify expected route propagation and tenant isolation.
- Repeat validation after applying SDN configuration changes.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.3.6 Bridge & Kernel Settings for SDN

**Level 1**

**Description**\
Reduces unintended host routing and network forwarding while
preserving functionality required by the configured SDN architecture.

**Measures**

Review existing forwarding settings:

```bash
sysctl net.ipv4.ip_forward
sysctl net.ipv6.conf.all.forwarding
sysctl net.ipv4.conf.all.proxy_arp
ip route
ip -6 route
```

Review the actual per-interface forwarding and neighbor
discovery configuration where applicable.

Determine whether the host provides:

- Guest gateways.
- Routed SDN networks.
- Network Address Translation.
- EVPN routing.
- Proxy ARP or other required neighbor discovery functionality.

For hosts that must not perform IP routing, disable
unnecessary forwarding only after validating that it
is not operationally required.

For routed SDN environments, preserve the forwarding
and neighbor discovery settings required by the architecture.

Enforce communication restrictions through supported
Proxmox firewall mechanisms and upstream network ACLs.

> [!CAUTION]
> Do not globally disable IPv4 forwarding, IPv6 forwarding,
> or proxy ARP on systems requiring these functions.
>
> Disabling required forwarding may interrupt routed SDN,
> NAT, and gateway functionality.
>
> Do not apply legacy bridge-netfilter sysctls universally
> across different firewall implementations.

Verification:

- Verify that unauthorized forwarding is prevented.
- Verify required routing, NAT, migration, and SDN functionality.
- Verify the effective firewall rules.
- Repeat testing following reboot and SDN configuration changes.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

### 2 Users, API and GUI

#### 2.1 Users

##### 2.1.1 Use Personalized Accounts

**Level 1**

**Description**\
Improves auditing and accountability by assigning each administrator
a unique identity.

**Measures**

- Assign a unique account to each administrator.
- Select an appropriate supported authentication realm.
- Prefer centrally managed identities where appropriate.
- Do not use shared accounts for routine administration.
- Use dedicated service identities for automation.
- Disable or remove accounts when access is no longer required.

Example using the Proxmox VE authentication realm:

```bash
pveum user add <<alice@pve>> --comment "<<Alice - PVE Admin>>"
pveum passwd <<alice@pve>>
```

For PAM authentication, create the corresponding Linux account
using the appropriate operating system procedure before adding
the Proxmox user.

Assign permissions according to
[2.1.2 Grant Least Privilege](#212-grant-least-privilege).

> [!NOTE]
> Creating a Proxmox user in the PAM realm does not automatically
> create the corresponding Linux account.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.1.2 Grant Least Privilege

**Level 1**

**Description**\
Limits the impact of compromised administrative accounts
by assigning only the permissions required for the intended
operational tasks.

**Measures**

- Map each operational task to the minimum required privileges.
- Assign permissions at the smallest applicable resource path.
- Review ACL inheritance and propagation.
- Use groups for consistent access management where supported.
- Separate administrative, monitoring, backup, and automation identities.
- Avoid unrestricted administrative roles where a narrower
  role is sufficient.
- Review effective permissions.
- Remove unused permissions and obsolete role assignments.
- Review administrative access at regular intervals.

Example role assignments:

| Role | Example Use |
| --- | --- |
| `PVEAuditor` | Read-only access to approved resources |
| `PVEVMUser` | Limited access to assigned virtual machines |
| `PVEVMAdmin` | Administration of assigned virtual machines |
| `PVEAdmin` | Broader infrastructure administration |
| `Administrator` | Unrestricted administration |

Review the privileges included in each role before assignment.

Create custom roles where built-in roles grant unnecessary privileges.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.1.3 Enable 2FA

**Level 1**

**Description**\
Protects interactive administrative access against compromise
of a single authentication factor.

**Measures**

- Enable multi-factor authentication for privileged interactive accounts.
- Prefer phishing-resistant WebAuthn security keys where supported.
- Use TOTP where WebAuthn is unavailable or unsuitable.
- Enforce MFA through the authentication realm or external
  identity provider where supported.
- Store recovery codes securely and independently of the
  protected system.
- Review MFA enrollment and recovery procedures periodically.

Verification:

- Verify that administrative authentication requires the
  configured second factor.
- Verify that recovery factors remain available.
- Test the approved emergency-access procedure.

> [!IMPORTANT]
> Enrolling a second factor and enforcing its use are separate
> security requirements.
>
> Proxmox application-level MFA does not automatically protect
> operating system SSH access, physical consoles, or BMC interfaces.

See [2.1.4 Break-glass (Emergency) Access](#214-break-glass-emergency-access)
for emergency-access requirements.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.1.4 Break-glass (Emergency) Access

**Level 1**

**Description**\
Maintains independently recoverable privileged access for
emergencies, including authentication failures, identity provider
outages, and network configuration errors.

**Measures**

- Use personalized accounts with MFA for routine administration.
- Maintain a dedicated emergency-access procedure.
- Generate a long, unique, randomly generated root password.
- A minimum of 24 random characters is recommended for
  manually managed emergency credentials.
- Store emergency credentials offline or in an independently
  accessible emergency credential vault.
- Maintain independently recoverable MFA factors or recovery codes
  where applicable.
- Maintain access through an authorized physical or
  out-of-band console.
- Restrict emergency credentials to authorized personnel.
- Log and investigate every use of emergency access.
- Rotate exposed emergency credentials after use.
- Test emergency access periodically.

> [!IMPORTANT]
> Emergency GUI access and emergency operating system access
> are separate access paths.
>
> Do not universally exempt privileged GUI accounts from MFA.
>
> Where an MFA exemption is necessary to satisfy documented
> recovery requirements, implement appropriate compensating
> controls, including strict network access restrictions,
> independent credential storage, and monitoring.

> [!NOTE]
> Emergency interactive root access must be distinguished from
> product-managed root SSH communication required by PVE clusters.
>
> Preserve required key-based cluster communication.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.1.5 Privileged Access Model (Root, Sudo, and Shell Access)

**Level 1**

**Description**\
Routine administration should be performed through named user accounts with least-privilege access. Keep `root@pam` for emergencies only and ensure actions are attributable to an individual user.
Proxmox VE adds an additional layer through PVE RBAC (roles + paths) and API tokens. This section defines what “normal” administration looks like on a hardened system.

**Measures**

- Use the PVE UI/API for day-to-day administration with named accounts and least-privilege RBAC.
- Treat interactive OS shell access as the exception, not the norm.
- Treat `root@pam` as break-glass only (see [2.1.4](#214-break-glass-emergency-access)). Do not use it for daily operations.

- Define access tiers (lower tier number = higher privilege and higher risk):
   - Tier 0: `root@pam` break-glass only
   - Tier 1: named `@pam` users with shell access, optionally SSH and/or sudo (small, documented group)
   - Tier 2: named users with PVE RBAC (GUI/API, no shell)

- Root account and SSH handling:
   - Disable root SSH password authentication. Prefer key-based access only.
   - If you run a cluster, restrict root SSH to required cluster networks (see [1.1.1 CIS deviation](#111-apply-debian-13-cis-level-1)).

- Sudoers design patterns:
   - Grant sudo only when needed and only to Tier 1 OS shell admins.
   - Document who has sudo rights and review it regularly.
   - Optionally define fine-grained sudo roles (for example, read-only diagnostics vs OS maintenance).

- Decide when OS shell access is allowed:
   - If the task can be done via GUI/API, use Tier 2 RBAC and do not use SSH.
   - If the task requires host OS changes (packages, kernel, drivers, filesystem repair), use SSH as Tier 1 and elevate via sudo when needed.
   - If the task is emergency recovery, use Tier 1/0 break-glass access.

- Audit and logging:
   - Forward GUI/API access logs (for example `/var/log/pveproxy/access.log`) to centralized logging (see [5.1.1](#511-centralized-logging)).
   - Enforce sudo logging and forward sudo logs to centralized logging.
   - Keep `/etc/pve` auditd coverage (see [5.1.2](#512-auditd-for-etcpve)).

- API tokens:
   - Use dedicated service users and API tokens for automation (no shared credentials).
   - Scope ACLs to the minimum required paths and permissions.
   - Set expiration and rotate tokens regularly.
   - Never use `root@pam` API tokens for automation.
   - **See [2.2 API Tokens](#22-api-tokens) for details.**

> [!IMPORTANT]
> Proxmox application RBAC and Linux operating system permissions
> are separate authorization mechanisms.
>
> Application-level administrative permissions do not automatically
> grant Linux root privileges.
>
> Linux accounts with unrestricted sudo access must be treated
> as equivalent to root.
>
> Review sudo permissions for commands that allow arbitrary
> command execution, privileged file modification, or access
> to interpreters.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 2.2 API Tokens

##### 2.2.1 Use Scoped API Tokens

**Level 1**

**Description**\
Replaces password-based automation authentication with dedicated,
revocable API credentials having appropriately scoped permissions
and expiration times.

**Measures**

Create a dedicated service identity:

```bash
pveum user add <<svc-monitor@pve>>
```

Create a privilege-separated API token:

```bash
pveum user token add <<svc-monitor@pve>> <<monitoring>> \
  --privsep 1 \
  --expire "$(date -d '+90 days' +%s)"
```

Example ACL assignments for read-only access to VM 100:

```bash
pveum acl modify /vms/100 \
  --users <<svc-monitor@pve>> \
  --roles PVEAuditor

pveum acl modify /vms/100 \
  --tokens '<<svc-monitor@pve!monitoring>>' \
  --roles PVEAuditor
```

Adapt the resource path and role to the actual automation requirements.

Store the generated token secret securely.

Verification:

```bash
pveum user permissions <<svc-monitor@pve>>

pveum user token permissions <<svc-monitor@pve>> <<monitoring>>
```

Verify that required API operations succeed and unauthorized
operations are rejected.

> [!NOTE]
> With privilege separation enabled, the token's effective
> permissions are restricted by both the associated user
> permissions and the token permissions.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.2.2 Grant Least Privilege to Tokens

**Level 1**

**Description**\
Minimizes the impact of compromised API tokens by restricting
their effective permissions.

**Measures**

- Enable privilege separation.
- Use dedicated identities for different automation systems.
- Assign only the privileges required by the actual API operations.
- Scope ACLs to the smallest applicable resource path.
- Prefer custom roles where built-in roles grant unnecessary privileges.
- Avoid tokens associated with `root@pam`.
- Review inherited and effective permissions.
- Remove unused tokens and obsolete ACL assignments.
- Review token permissions at regular intervals.

Verification:

- Verify that required API operations succeed.
- Verify that unauthorized administrative operations are rejected.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.2.3 Store Tokens Securely

**Level 1**

**Description**\
Prevents unauthorized disclosure of API credentials.

**Measures**

- Store secrets in HashiCorp Vault, CyberArk, Bitwarden,
  or an appropriate equivalent secret-management solution.
- Use restricted credential files or supported systemd credentials
  for unattended services where appropriate.
- Do not store API secrets directly in scripts.
- Do not expose secrets through command-line arguments,
  shell history, debugging output, or CI logs.
- Never commit tokens to Git or other version-control systems.
- Restrict secret access to the service identities that require it.
- Revoke exposed or compromised tokens immediately.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.2.4 Rotate Tokens Regularly

**Level 1**

**Description**\
Limits the lifetime and potential impact of compromised API credentials.

**Measures**

- Define token lifetimes according to their privileges and exposure.
- Configure expiration when creating API tokens.
- Prefer shorter lifetimes where automated rotation is available.
- Monitor upcoming token expiration.
- Generate replacement tokens before existing tokens expire.
- Update dependent applications and verify functionality.
- Revoke superseded tokens after successful replacement.
- Immediately revoke tokens suspected of compromise.
- Remove unused service identities and credentials.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.2.5 Enforce API Token Security Policies

**Level 2**

**Description**\
Enforces consistent security requirements for newly created
and modified API tokens.

**Measures**

- Review the available API token policy settings in the
  datacenter configuration.
- Configure an appropriate maximum token lifetime.
- Require privilege separation where supported.
- Restrict inappropriate extensions of token validity.
- Configure expiration defaults according to the organizational policy.
- Audit existing API tokens and remediate noncompliant credentials.
- Validate compatibility with external automation, monitoring,
  and centralized management tools.

> [!NOTE]
> Introducing an API token policy does not necessarily
> invalidate or remediate existing noncompliant tokens.
>
> Perform a separate review of existing credentials.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 2.3 GUI

##### 2.3.1 Install Trusted Certificates

**Level 1**

**Description**\
Provides authenticated and encrypted communication with the
Proxmox VE web interface and API using a trusted certificate
authority and validated server identities.

**Measures**

- Use certificates issued by an organizational CA or trusted
  public certificate authority.
- Ensure certificate subject alternative names match the
  node hostnames.
- Protect certificate private keys.
- Ensure administrative clients trust the issuing CA.

Install a custom certificate through:

`Datacenter --> <<node>> --> System --> Certificates`

Alternatively:

```bash
pvenode cert set /root/fullchain.pem /root/privkey.pem --restart 1
```

When replacing an existing custom or ACME certificate, review
the supported `--force` option before applying the change.

> [!CAUTION]
> Do not manually replace the Proxmox-managed cluster CA or
> automatically generated node certificates:
>
> - `/etc/pve/pve-root-ca.pem`
> - `/etc/pve/priv/pve-root-ca.key`
> - `/etc/pve/local/pve-ssl.pem`
> - `/etc/pve/local/pve-ssl.key`
>
> Use supported Proxmox certificate-management procedures.

Verification:

```bash
openssl s_client \
  -connect <<pve01.example.com>>:8006 \
  -servername <<pve01.example.com>> \
  -verify_hostname <<pve01.example.com>> \
  -verify_return_error </dev/null
```

Verify the certificate chain, hostname, validity period, and
application connectivity.

For internal certificate authorities, ensure the issuing CA
is trusted by the verification client.

> [!NOTE]
> Prefer ACME/Let’s Encrypt for automated issuance, see [2.3.2 Automate Certificate Renewal](#232-automate-certificate-renewal).

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.3.2 Automate Certificate Renewal

**Level 1**

**Description**\
Automates certificate issuance and renewal using ACME to reduce
the risk of expired certificates and manual configuration errors.

**Measures**

1. Register an ACME account under `Datacenter --> ACME`.

   ```bash
   pvenode acme account register <<default>> <<admin@example.com>>
   ```

2. Select the appropriate challenge method.

   - HTTP-01 requires the ACME server to reach the challenge endpoint.
   - DNS-01 is recommended where inbound HTTP access is undesirable.

3. When using DNS-01, configure the required challenge plugin.

   Example using Cloudflare:

   ```bash
   pvenode acme plugin add dns <<cloudflare>> \
     --api cf \
     --data /root/cloudflare-acme.env
   ```

   The credential file must contain the parameters required
   by the selected DNS provider.

4. Configure the node certificate:

   ```bash
   pvenode config set \
     --acme 'account=<<default>>' \
     --acmedomain0 'domain=<<pve01.example.com>>,plugin=<<cloudflare>>'
   ```

5. Request the certificate:

   ```bash
   pvenode acme cert order
   ```

6. Monitor certificate expiration and automatic renewal.

> [!NOTE]
> ACME accounts and challenge plugins are configured cluster-wide.
> Certificates are issued and stored per node.

> [!IMPORTANT]
> Use HTTPS endpoints for external ACME directory services.
>
> Restrict DNS provider credentials to the minimum required
> permissions and DNS zones.
>
> Protect temporary and persistent DNS credential files.

> [!TIP]
> See the PVE wiki: [Certificate Management](https://pve.proxmox.com/wiki/Certificate_Management)

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.3.3 Protect the GUI with Fail2Ban

**Level 1**

**Description**\
Provides supplementary protection against repeated authentication
failures by temporarily restricting access from offending sources.

**Measures**

Install Fail2Ban:

```bash
apt update
apt install fail2ban
```

- Add to `/etc/fail2ban/jail.local` (or another **appropriate** *.local* file):

   ```ini
   [sshd]
   backend=systemd
   enabled = true
   port = ssh
   filter = sshd
   maxretry = 3
   findtime = 2h
   bantime = 1h
   [proxmox]
   enabled = true
   port = 8006
   filter = proxmox
   backend = systemd
   maxretry = 3
   findtime = 2h
   bantime = 1h
   ```

- Create `/etc/fail2ban/filter.d/proxmox.conf` (or another appropriate file):

   ```ini
   [Definition]
   failregex = pvedaemon\[.*authentication failure; rhost=<HOST> user=.* msg=.*
   ignoreregex =
   ```

- Restart fail2ban `systemctl restart fail2ban`
- Check fail2ban status:
   - `fail2ban-client status`
   - `fail2ban-client status sshd`
   - `fail2ban-client status proxmox`

> [!NOTE]
> The retry, detection, and ban durations represent example values.
> Adjust them according to the environment and administrative
> access requirements.
>
> Verify that the configured ban action is compatible with the
> active firewall implementation.

Verification:

```bash
fail2ban-client -t
fail2ban-regex systemd-journal \
  /etc/fail2ban/filter.d/proxmox.conf
```

Validate the product-specific filter against representative
authentication failure events.

Generate controlled authentication failures from an authorized
test system and verify:

- Invalid usernames and passwords are detected.
- The intended source address is identified.
- The configured ban threshold is enforced.
- Banned connections are blocked by the active firewall.
- Legitimate administrative and cluster operations remain available.

> [!CAUTION]
> Authentication log formats may change between product versions.
>
> When using a reverse proxy, verify that the detected source
> address is trustworthy and that the ban action does not
> unintentionally block the proxy itself.
>
> An active Fail2Ban service does not demonstrate that the
> configured filters and ban actions work correctly.

> [!WARNING]
> Product-specific filters require validation against the installed
> product version before production use.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.3.4 Disable HTTP Response Compression

**Level 2**

**Description**\
Disables HTTP response compression in the `pveproxy` daemon to mitigate
BREACH-class compression side-channel attacks against authenticated web
sessions.

This control provides additional protection against HTTP compression
side-channel attacks. Such attacks may remain possible even when
the connection is protected by correctly configured TLS.

> [!NOTE]
> Impact:
> Disabling HTTP response compression may increase the bandwidth required
> by the web interface. Restarting `pveproxy` may interrupt active GUI
> sessions, guest consoles, shells, and long-running API requests.

**Measures**

- Back up the existing `/etc/default/pveproxy` configuration.
- Add or update the following setting in `/etc/default/pveproxy`:

```ini
COMPRESSION=0
```

- Apply the change during a maintenance window:

```bash
systemctl restart pveproxy.service spiceproxy.service
```

Verification

- Verify that both services are running:

```bash
systemctl is-active pveproxy.service spiceproxy.service
```

- Request a compressible resource from the web interface:

```bash
curl -sS -D - -o /dev/null \
  -H 'Accept-Encoding: gzip' \
  https://<<pve01.example.com>>:8006/pve2/js/pvemanagerlib.js
```

Replace the hostname with the actual node hostname and ensure that the
certificate is trusted by the client.

- Confirm that the resource is returned successfully.
- Confirm that the response does not contain a `Content-Encoding: gzip`
  header.
- Compare the result against the same request before applying the control.
- Verify GUI access, API access, noVNC, and SPICE where applicable.

> [!NOTE]
> OpenSSL TLS compression information does not verify HTTP response
> compression. If a reverse proxy is used, verify that it does not
> reintroduce compression for affected responses.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---
##### 2.3.5 Restrict TLS Protocols and Cipher Suites

**Level 2**

**Description**\
Restricts the TLS protocols and cipher suites supported by the Proxmox VE
web interface and API according to organizational security requirements.

Proxmox VE already provides default cipher suites. Modify these defaults
only when required by the applicable security policy or threat model.

> [!NOTE]
> Disabling TLS 1.2 may prevent older browsers, API clients, monitoring
> systems, backup integrations, and other management tools from connecting.

**Measures**

- Review the TLS configuration supported by the installed Proxmox VE version:

```bash
man pveproxy
```

- Back up the existing `/etc/default/pveproxy` configuration.
- Where TLS 1.3-only operation is required and all clients support it,
  add or update the following setting:

```ini
DISABLE_TLS_1_2=1
```

- Ensure that TLS 1.3 has not been disabled.
- Retain the default cipher suites unless an alternative configuration
  is explicitly required.

If explicit TLS 1.3 cipher suite configuration is required, the following
represents the documented Proxmox default at the time of writing:

```ini
CIPHERSUITES="TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
```

- Apply changes during a maintenance window:

```bash
systemctl restart pveproxy.service spiceproxy.service
```

Verification:

Verify that TLS 1.3 connections succeed:

```bash
openssl s_client \
  -connect <<pve01.example.com>>:8006 \
  -servername <<pve01.example.com>> \
  -tls1_3 -brief </dev/null
```

Verify TLS 1.2 behavior:

```bash
openssl s_client \
  -connect <<pve01.example.com>>:8006 \
  -servername <<pve01.example.com>> \
  -tls1_2 -brief </dev/null
```

If TLS 1.2 has intentionally been disabled, the second handshake must fail.
A successful TLS 1.3 handshake must still be possible.

Verify all required GUI, API, monitoring, cluster-management, and console
operations after applying the configuration.

> [!NOTE]
> The `CIPHERSUITES` setting controls TLS 1.3 cipher suites.
> The `CIPHERS` setting controls cipher suites for TLS 1.2 and earlier.
> Configuring `CIPHERSUITES` alone does not disable TLS 1.2.

> [!CAUTION]
> Do not disable both TLS 1.2 and TLS 1.3.
> Proxmox does not recommend manually restricting supported TLS versions
> without a specific requirement.

> [!NOTE]
> Successful TLS protocol negotiation does not independently verify
> certificate trust or hostname validation. Certificate verification
> must be performed separately, as described in
> [2.3.1 Install Trusted Certificates](#231-install-trusted-certificates).

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.3.6 Restrict pveproxy Access

**Level 2**

**Description**\
Provides application-level source restrictions for the Proxmox VE
web interface and API as an additional security layer.

**Measures**

- Identify authorized administrative networks.
- Identify all required cluster peer addresses and management clients.
- Back up `/etc/default/pveproxy`.

Example configuration:

```ini
ALLOW_FROM="<<10.0.10.0/24,10.0.20.11,10.0.20.12,10.0.20.13>>"
DENY_FROM="all"
POLICY="allow"
```

Replace the example addresses with the actual required sources.

Apply the configuration during a maintenance window:

```bash
systemctl restart pveproxy.service spiceproxy.service
```

> [!CAUTION]
> Cluster nodes require access to pveproxy for inter-node API
> communication.
>
> Do not restrict access to administrative client addresses alone.
>
> Binding pveproxy to a specific `LISTEN_IP` is generally not
> recommended on clustered systems.

Verification:

- Verify access from authorized sources.
- Verify rejection of unauthorized sources.
- Verify communication between all cluster nodes.
- Verify GUI navigation, API operations, noVNC, and SPICE.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.3.7 Secure Reverse Proxy Integration

**Level 2**

**Applicability**\
Applies when the Proxmox VE web interface or API is accessed through
a reverse proxy.

**Description**\
Preserves trustworthy client IP logging and prevents unauthorized
clients from supplying trusted proxy headers.

**Measures**

- Restrict backend access to authorized reverse proxies and
  administrative networks.
- Use TLS between the reverse proxy and Proxmox VE.
- Configure the proxy to overwrite or sanitize incoming client-IP headers.
- Preserve required WebSocket functionality.
- Restrict trusted client-IP headers to explicitly authorized proxies.

Where supported by the installed PVE version, configure
`/etc/default/pveproxy`:

```ini
PROXY_REAL_IP_HEADER="X-Forwarded-For"
PROXY_REAL_IP_ALLOW_FROM="<<10.0.10.50>>"
```

Replace the address with the actual trusted reverse proxy.

Apply the configuration during a maintenance window:

```bash
systemctl restart pveproxy.service spiceproxy.service
```

> [!CAUTION]
> Restarting the proxy services may interrupt active GUI sessions,
> guest consoles, shells, and long-running API requests.

Verification:

- Verify that logs contain the expected client address.
- Verify that untrusted sources cannot override logged client addresses.
- Verify API and WebSocket functionality.
- Verify that the backend certificate is validated by the reverse proxy.

> [!NOTE]
> Real-client-IP logging does not automatically change all firewall,
> authentication, or Fail2Ban source-address handling.
> Test these mechanisms separately.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

### 3 Cluster Protections

##### 3.1 Provide Redundant Corosync Links

**Level 1**

**Description**\
Reduces the risk of cluster communication loss caused by failure
of an individual network interface, switch, or communication path.

**Measures**

- Configure multiple Corosync links where supported by the
  available infrastructure.
- Use independent physical network paths where possible.
- Restrict Corosync communication to authorized cluster members.
- Avoid sharing Corosync links with high-volume storage traffic.
- Monitor latency, packet loss, and link availability.

Review the existing configuration:

```bash
pvecm status
corosync-cfgtool -s
cat /etc/pve/corosync.conf
```

Follow the official Proxmox procedure when adding or modifying
Corosync links.

Account for:

- Existing cluster membership.
- Link address assignments.
- Configuration versioning.
- Cluster-wide configuration consistency.
- Current quorum and HA status.

> [!CAUTION]
> Incorrect manual changes to `corosync.conf` may cause
> cluster communication failures or loss of quorum.
>
> Do not restart Corosync unnecessarily.
>
> Separate VLANs using the same physical uplink do not
> provide independent physical failure paths.

Verification:

- Verify all configured Corosync links.
- Test individual link failures during a controlled
  maintenance window.
- Verify that quorum and required services remain available.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.2 Secure Inter-Node Communication

**Level 1**

**Description**\
Protects cluster communication using the authentication and
encryption mechanisms provided by Corosync and Kronosnet.

**Measures**

- Verify that the cluster uses supported Corosync authentication
  and encryption settings.
- Review the existing `secauth`, `crypto_cipher`, and `crypto_hash`
  configuration where applicable.
- Restrict access to cluster authentication keys.
- Restrict Corosync communication to authorized cluster members.
- Preserve product-managed authentication configuration.

Review the configured security parameters:

```bash
grep -E 'secauth|crypto_cipher|crypto_hash' \
  /etc/pve/corosync.conf
```

Review effective runtime configuration:

```bash
corosync-cmapctl | grep -E 'crypto|secauth'
```

Interpret the results according to the installed Corosync version
and transport configuration.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.3 Ceph Pool Sizing and Failure Domains

**Level 1**

**Description**\
Reduces the risk of data loss and storage unavailability by aligning
Ceph redundancy settings with the physical failure domains.

**Measures**

For replicated pools requiring tolerance of an individual host failure:

- Configure a replication size of 3 where sufficient independent
  hosts and storage resources are available.
- Configure `min_size=2` where appropriate.
- Use a CRUSH rule with a host-level failure domain.
- Ensure that sufficient capacity remains available following
  the failure of an individual host.

Review pool and CRUSH configuration:

```bash
ceph osd pool ls detail
ceph osd crush rule dump
ceph osd tree
ceph health detail
```

For erasure-coded pools, evaluate the configured data and coding
chunks, minimum availability requirements, and failure-domain
placement separately.

> [!IMPORTANT]
> Replication size alone does not determine host-level fault tolerance.
>
> Replica placement, monitor quorum, network availability, and
> remaining storage capacity must also be considered.

> [!CAUTION]
> Changing pool replication or CRUSH configuration can trigger
> substantial data movement.
>
> Evaluate available capacity and cluster health before modification.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.4 Ceph OSD Encryption

**Level 2**

**Description**\
Protects Ceph data at rest using encrypted OSD storage devices.

**Measures**

- Enable supported OSD encryption when creating new OSDs.
- Document encryption-key management and recovery requirements.
- Protect Ceph administrative credentials and monitor configuration.
- Ensure that encryption keys remain recoverable after a
  host or cluster failure.
- Evaluate the performance impact using representative workloads.

For an existing unencrypted OSD, use a planned replacement or
recreation procedure where conversion is required.

Before any OSD replacement:

- Verify cluster health and available capacity.
- Verify that the OSD can be removed safely.
- Confirm that data redundancy remains within the required policy.

Verification:

Review the OSD and block-device configuration:

```bash
ceph-volume lvm list
lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS
```

Verify the presence and correct use of the expected encrypted
device mappings.

> [!CAUTION]
> OSD recreation is a potentially destructive operation.
> Do not recreate multiple OSDs without validating cluster health
> and redundancy between operations.

> [!NOTE]
> OSD encryption does not protect decrypted data from an attacker
> with sufficient privileges on a running Ceph host.
> It does not replace network encryption or CephX authentication.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.5 Ceph Messenger Encryption (In-Flight)

**Level 2**

**Applicability**\
Applies to Proxmox VE installations using Ceph storage.

**Description**\
Protects Ceph network communication using the secure connection
mode of Ceph Messenger v2.

Messenger v2 supports `crc` and `secure` connection modes.
The secure mode provides confidentiality and cryptographic
integrity protection for network traffic.

**Measures**

Review the installed Ceph versions and configuration:

```bash
ceph versions
ceph config dump
ceph mon dump
ceph health detail
```

Verify that all required Ceph daemons and storage clients
support Messenger v2 secure mode.

Review the following configuration options:

| Option | Purpose |
| --- | --- |
| `ms_cluster_mode` | Communication between Ceph daemons |
| `ms_service_mode` | Accepted client connection modes |
| `ms_client_mode` | Client connection-mode preferences |
| `ms_mon_cluster_mode` | Communication between monitors |
| `ms_mon_service_mode` | Accepted monitor connection modes |
| `ms_mon_client_mode` | Client-to-monitor connection modes |

Where secure-only operation is required, the intended target
configuration for compatible userspace components is:

```ini
[global]
ms_cluster_mode = secure
ms_service_mode = secure
ms_client_mode = secure
ms_mon_cluster_mode = secure
ms_mon_service_mode = secure
ms_mon_client_mode = secure
```

> [!IMPORTANT]
> The example represents an intended security policy,
> not a universally safe migration procedure.
>
> The Messenger v2 mode settings do not independently
> prevent Messenger v1 communication.

- Review Messenger v1 availability and prevent unencrypted
  fallback where encryption is mandatory.
- Account for the Proxmox-managed configuration stored in
  `/etc/pve/ceph.conf`.
- Use the Ceph monitor configuration database or supported
  configuration mechanisms as appropriate.
- Validate compatibility with all required clients.

Account for:

- Ceph monitors and managers.
- OSDs and metadata servers.
- Userspace RBD clients.
- Kernel RBD clients.
- CephFS clients.
- External storage clients.

Kernel clients may require separate Messenger mode configuration.

Apply changes through a controlled rolling maintenance procedure.

> [!CAUTION]
> Restricting Messenger connection modes may prevent incompatible
> clients and daemons from connecting.
>
> Do not restart all Ceph services simultaneously.
>
> Validate cluster health and storage availability between
> maintenance steps.

Verification:

- Verify cluster health.
- Verify connectivity from every required storage client.
- Verify actual negotiated Messenger connection modes.
- Verify that unencrypted fallback is rejected where required.
- Benchmark storage performance.

> [!WARNING]
> The complete encryption rollout must be validated for the
> specific Ceph release and client architecture before
> production use.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.6 Secure Live Migration

**Level 1**

**Description**\
Protects virtual machine memory and other migration data
transferred between Proxmox VE cluster nodes.

**Measures**

- Retain secure migration as the default migration type.
- Use a dedicated migration network where practical.
- Restrict migration traffic to authorized cluster members.
- Preserve required cluster SSH authentication and forwarding.
- Review migration transport behavior for each configured
  storage backend.
- Permit insecure migration only where equivalent transport
  protection exists and the exception is documented.

Verification:

- Review the configured datacenter migration settings.
- Perform a controlled live migration.
- Verify the intended migration network and secure transport.
- Verify that unauthorized systems cannot access migration services.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.7 Enforce CephX Authentication and Least Privilege

**Level 1**

**Description**\
Restricts Ceph access using authenticated identities and
appropriately scoped capabilities.

**Measures**

- Retain CephX authentication for client, cluster,
  and service communication.
- Use dedicated identities for external Ceph clients.
- Restrict client capabilities to required pools and namespaces.
- Avoid distributing unrestricted Ceph administrative keyrings.
- Protect keyring files against unauthorized access.
- Restrict Ceph dashboard and management interfaces.
- Revoke credentials belonging to decommissioned clients.
- Preserve product-managed credentials required by Proxmox.

> [!NOTE]
> CephX authentication does not independently provide
> confidentiality for all Ceph network traffic.
>
> Use Messenger v2 secure mode where transport encryption
> is required.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---
##### 3.8 Protect Cluster Quorum and HA Fencing

**Level 1**

**Description**\
Preserves cluster consistency and reduces the risk of conflicting
access to shared resources during node or network failures.

**Measures**

- Design the cluster with an appropriate voting configuration.
- Use an independently placed QDevice where appropriate.
- Monitor cluster quorum and Corosync connectivity.
- Preserve supported HA watchdog and fencing functionality.
- Use supported maintenance procedures when restarting
  or decommissioning cluster nodes.
- Do not routinely override expected votes to force quorum.
- Verify that removed nodes cannot continue accessing
  protected shared storage or cluster resources.

Verification:

- Verify cluster quorum and voting configuration.
- Verify HA and watchdog status.
- Perform controlled failure and recovery tests.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

### 4 Backup & Disaster Recovery

##### 4.1 Enforce 3-2-1 Backup Strategy

**Level 1**

**Description**\
Reduces the risk of data loss by maintaining multiple
independent and recoverable copies of critical data.

**Measures**

Implement the 3-2-1 backup strategy:

- Maintain at least three copies of critical data:
   - One production copy.
   - Two independent backup copies.
- Use at least two different storage types.
- Maintain at least one offsite backup copy.
- Separate administrative credentials between production
  and backup infrastructure.
- Define recovery requirements and perform regular restore tests.
- Monitor backup failures and missing recovery points.

> [!NOTE]
> An offsite backup is not necessarily offline or immutable.
>
> Object versioning, replication, and protected snapshots
> do not automatically provide immutability.
>
> A backup strategy reduces risk but does not guarantee
> successful recovery.

For enhanced protection, extend the strategy to 3-2-1-1-0:

- Maintain at least one offline or immutable recovery copy.
- Resolve backup integrity errors and validate practical
  recoverability through regular restore testing.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.2 Backup Host Configuration

##### 4.2.1 Backup Host Configuration

**Level 1**

**Description**\
Preserves configuration and inventory information required
to reconstruct a Proxmox VE host following hardware failure,
corruption, or accidental configuration changes.

Host configuration backups supplement VM and CT backups.
They do not automatically provide a complete bare-metal
recovery image.

**Measures**

1. Verify that the Proxmox Backup Client is installed:

   ```bash
   proxmox-backup-client version
   ```

   If required:

   ```bash
   apt update
   apt install proxmox-backup-client
   ```

2. Create a dedicated PBS service identity and API token
   with `DatastoreBackup` permissions.

   Assign the required permissions to both the PBS user
   and API token.

   Use a dedicated datastore or namespace for host configuration
   backups where appropriate.

3. Create a protected directory for backup configuration
   and credentials:

   ```bash
   install -d -o root -g root -m 0700 <</etc/backup>>
   ```

   Create the following credential file if it does not already exist:

   ```bash
   umask 077
   test -e <</etc/backup/token>> || touch <</etc/backup/token>>
   chmod 600 <</etc/backup/token>>
   ```

   Store the API token secret in `<</etc/backup/token>>`
   using a secure administrative procedure.

4. Create `<</etc/backup/client.env>>`:

   ```ini
   PBS_REPOSITORY=<<hostbackup@pbs!pve01@backup.example.com:host-configs>>
   PBS_PASSWORD_FILE=<</etc/backup/token>>
   ```

   Where CA-based certificate validation is unavailable,
   additionally configure the independently verified
   certificate fingerprint:

   ```ini
   PBS_FINGERPRINT=<<PBS_FINGERPRINT>>
   ```

   Restrict access:

   ```bash
   chown root:root <</etc/backup/client.env>>
   chmod 600 <</etc/backup/client.env>>
   ```

5. Configure client-side encryption as described in
   [4.2.2 Encrypt Host Configuration Backups](#422-encrypt-host-configuration-backups).

6. Create `/usr/local/sbin/pbs-host-backup`:

   ```bash
   #!/usr/bin/env bash
   set -euo pipefail

   umask 077

   inventory_dir=/var/lib/backup/inventory

   install -d -m 0700 "$inventory_dir"

   pveversion -v > "$inventory_dir/pveversion.txt"
   dpkg-query -W > "$inventory_dir/packages.txt"
   lsblk -f > "$inventory_dir/storage.txt"
   findmnt > "$inventory_dir/mounts.txt"
   ip address > "$inventory_dir/ip-addresses.txt"
   ip route > "$inventory_dir/ip-routes.txt"
   ip -6 route > "$inventory_dir/ip6-routes.txt"

   if ! mountpoint -q /etc/pve; then
       echo "ERROR: pmxcfs is not mounted" >&2
       exit 1
   fi

   proxmox-backup-client backup \
       etc.pxar:/etc \
       pve-config.pxar:/etc/pve \
       inventory.pxar:"$inventory_dir" \
       --crypt-mode encrypt \
       --keyfile /root/.pbs-enc-key.json
   ```

   Restrict script permissions:

   ```bash
   chown root:root /usr/local/sbin/pbs-host-backup
   chmod 700 /usr/local/sbin/pbs-host-backup
   ```

7. Create `/etc/systemd/system/pbs-host-backup.service`:

   ```ini
   [Unit]
   Description=Proxmox VE Host Configuration Backup
   Wants=network-online.target
   After=network-online.target pve-cluster.service
   Requires=pve-cluster.service

   [Service]
   Type=oneshot
   User=root
   UMask=0077
   EnvironmentFile=<</etc/backup/client.env>>
   ExecStart=/usr/local/sbin/pbs-host-backup
   Nice=10
   IOSchedulingClass=best-effort
   IOSchedulingPriority=7
   ```

8. Create `/etc/systemd/system/pbs-host-backup.timer`:

   ```ini
   [Unit]
   Description=Daily Proxmox VE Host Configuration Backup

   [Timer]
   OnCalendar=*-*-* 06:00:00
   Persistent=true
   RandomizedDelaySec=300

   [Install]
   WantedBy=timers.target
   ```

9. Validate the systemd configuration:

   ```bash
   systemd-analyze verify \
       /etc/systemd/system/pbs-host-backup.service \
       /etc/systemd/system/pbs-host-backup.timer
   ```

10. Test the backup manually:

    ```bash
    systemctl daemon-reload
    systemctl start pbs-host-backup.service
    journalctl -u pbs-host-backup.service
    ```

11. Enable the timer following a successful backup and restore test:

    ```bash
    systemctl enable --now pbs-host-backup.timer
    systemctl list-timers pbs-host-backup.timer
    ```

12. Configure monitoring for backup service failures and backup age.

Additional Recovery Requirements:

Depending on the deployment, maintain additional recovery
information for:

- Boot partitions and EFI System Partitions.
- Storage pool configuration.
- Custom scripts and automation.
- Root SSH configuration and required keys.
- Encryption recovery credentials.
- The pmxcfs configuration database.

Where database-level recovery is required, maintain a
consistent and independently tested backup of:

`/var/lib/pve-cluster/config.db`

> [!IMPORTANT]
> `/etc/pve` is a separate FUSE-based filesystem.
> Backing up `/etc` alone does not guarantee that its
> contents are included.
>
> Do not blindly copy a live cluster database or restore
> it into an active cluster.

> [!CAUTION]
> Host configuration backups contain highly sensitive
> information, including private keys and stored credentials.
>
> Encrypt the archives and restrict access.
>
> Do not indiscriminately archive mounted datastores,
> guest disks, or the complete root filesystem.

Verification:

- Verify the existence of the expected backup archives.
- Verify successful client-side encryption.
- Restore representative configuration files.
- Verify that independently stored recovery credentials
  are sufficient to access the backups.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.2.2 Encrypt Host Configuration Backups

**Level 1**

**Description**\
Protects sensitive host configuration data using client-side
encryption before it is transferred to the backup server.

**Measures**

1. Create a client-side encryption key:

   ```bash
   umask 077
   proxmox-backup-client key create /root/.pbs-enc-key.json --kdf scrypt
   chmod 600 /root/.pbs-enc-key.json
   ```

   Enter a strong encryption passphrase when prompted.

2. Create a restricted passphrase file if it does not already exist:

   ```bash
   umask 077
   test -e <</etc/backup/encryption-password>> || \
     touch <</etc/backup/encryption-password>>

   chmod 600 <</etc/backup/encryption-password>>
   ```

   Store the encryption passphrase using a secure
   administrative procedure.

3. Add the following setting to `<</etc/backup/client.env>>`:

   ```ini
   PBS_ENCRYPTION_PASSWORD_FILE=<</etc/backup/encryption-password>>
   ```

4. Ensure the backup command explicitly references
   the encryption key:

   ```bash
   --crypt-mode encrypt \
   --keyfile /root/.pbs-enc-key.json
   ```

5. Maintain independently recoverable copies of:

   - The encryption key.
   - The encryption passphrase.
   - Backup repository information.
   - Authorized restore credentials.

6. Evaluate the supported master-key recovery mechanism
   where appropriate.

Verification:

- Verify that new backup snapshots are encrypted.
- Restore an encrypted configuration archive.
- Verify recovery using independently stored key material.

> [!CAUTION]
> Loss of the required encryption key and passphrase may
> make encrypted backups unrecoverable.
>
> Do not store recovery credentials exclusively inside the
> encrypted backups.

> [!NOTE]
> Generating a new encryption key does not automatically
> re-encrypt historical backups.
>
> Retain the keys required to recover existing backup
> snapshots until those snapshots expire.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.3 Automate Backups

**Level 1**

**Description**\
Ensures that required virtual machines and containers are
backed up according to defined recovery requirements.

**Measures**

- Configure scheduled backup jobs for all required guests.
- Define backup frequency according to the required
  Recovery Point Objective (RPO).
- Verify guest inclusion in backup jobs.
- Review virtual disks excluded from VM backups.
- Review container bind mounts and excluded mount points.
- Protect externally stored application data independently.
- Use application-consistent backup procedures where required.
- Monitor failed, skipped, and overdue backup jobs.

Verification:

- Compare guest inventory against backup coverage.
- Verify that required guests have recent successful backups.
- Review excluded guest storage and documented exceptions.
- Perform representative restore tests.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.4 Encrypt Backups

**Level 2**

**Description**\
Protects backups stored off-site or in object storage from unauthorized access.

**Measures**

- Use PBS client-side encryption (`Datacenter --> Storage` PBS options **Encryption**).
- Store an **offline** copy of the key (Vault/HSM or encrypted offline media).
- Protect backup transport using authenticated TLS.
- Encrypt physical backup storage where required.
- Maintain independent encryption-key recovery procedures.
- Retain historical encryption keys for as long as
  corresponding backups remain available.

> [!NOTE]
> Transport encryption, datastore encryption, and client-side
> encryption address different security threats.
>
> Datastore encryption protects physical storage but does
> not independently prevent a compromised running PBS
> server from accessing backup contents.
>
> PBS client-side encryption provides additional confidentiality
> when the encryption keys remain protected independently
> of the backup server.

Verification:

- Verify that the intended backup encryption is active.
- Perform an encrypted guest restore.
- Verify independently stored encryption recovery credentials.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.5 Notify on Failed Backup

**Level 1**

**Description**\
Ensures that unsuccessful and missing backup operations
are detected before recovery points are required.

**Measures**

- Configure notification targets using the Proxmox
  notification framework.
- Configure notification matchers for backup failures
  and other relevant backup events.
- Use the notification-system mode for applicable backup jobs.
- Use an independently available notification destination.
- Monitor the age of the latest successful backup for
  every required workload.
- Monitor failures of custom host configuration backup services.
- Escalate unresolved backup failures according to the
  documented incident-response process.

Verification:

- Test the configured notification target.
- Generate a controlled backup failure in a test environment.
- Verify delivery of an actionable notification.
- Verify detection of missing or overdue backups.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.6 Document and Test Restores

**Level 1**

**Description**\
Validates the availability, integrity, and practical
recoverability of backup data.

**Measures**

- Define Recovery Point Objectives (RPO) and Recovery
  Time Objectives (RTO).
- Perform recovery exercises at regular intervals and
  following significant infrastructure changes.
- Use isolated recovery networks to prevent conflicts
  with production systems.

Test recovery of applicable resources:

- Individual files.
- Complete virtual machines.
- Complete containers.
- Host configuration.
- Failed standalone hosts.
- Failed cluster members.
- PBS configuration and datastore access.
- Encrypted backups using independently stored keys.
- Offsite and offline backup copies.

For host configuration restoration, identify the available
snapshots using the appropriate repository and restore credentials:

```bash
proxmox-backup-client snapshot list
```

Restore the required archive to an isolated directory:

```bash
proxmox-backup-client restore \
  <<host/pve01/2026-12-08T06:00:00Z>> \
  pve-config.pxar \
  /tmp/pve-restore \
  --keyfile /root/.pbs-enc-key.json
```

Replace the example snapshot with an actual available
snapshot identifier.

> [!CAUTION]
> Do not blindly restore `/etc/pve`, cluster databases,
> or authentication configuration into an active cluster.
>
> Standalone host recovery and clustered node recovery
> require different procedures.

Verification:

Document:

- Selected recovery point.
- Actual recovery duration.
- Recovered functionality.
- Data integrity results.
- Identified dependencies.
- Deviations from recovery objectives.
- Required corrective actions.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

### 5 Logging, Monitoring, Auditing & Documentation

#### 5.1 Logging

##### 5.1.1 Centralized Logging

**Level 1**

**Description**\
Provides independent log retention and supports correlation
of security-relevant events across infrastructure components.

**Measures**

In addition to the applicable CIS Debian 13 logging controls:

- Forward operating system and application logs to an
  independent centralized logging system.
- Use authenticated and encrypted log transport where supported.
- Restrict access to stored log data.
- Configure local buffering for temporary logging-server outages.
- Monitor log-forwarding failures.
- Configure retention according to security and operational requirements.
- Maintain accurate time synchronization.

Collect relevant events from:

- Systemd journal.
- SSH and operating system authentication.
- Sudo and privileged access.
- Auditd.
- GUI and API access.
- Firewall services.
- Package installation and updates.
- Backup and recovery operations.

Additionally collect relevant Proxmox VE events from:

- `/var/log/pveproxy/access.log`.
- pveproxy.
- pvedaemon.
- pve-cluster.
- Corosync.
- HA services.
- Ceph services.
- Guest management and migration tasks.

> [!NOTE]
> Centralized logging alone does not provide tamper-evident
> or immutable log storage.
>
> Additional access restrictions and retention protections
> are required where log integrity is a security requirement.

Verification:

- Generate representative administrative and authentication events.
- Verify delivery to the centralized logging system.
- Verify accurate source identification and timestamps.
- Verify detection of interrupted log forwarding.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 5.1.2 Auditd for /etc/pve

**Level 2**

**Description**\
Supports investigation of unauthorized or unexpected
modifications to Proxmox VE configuration.

**Measures**

Create applicable persistent audit rules in:

`/etc/audit/rules.d/90-pve.rules`

```text
-w /etc/pve -p wa -k pve-config
-w /etc/default/pveproxy -p wa -k pve-proxy
-w /etc/network -p wa -k network-config
-w /etc/ssh -p wa -k ssh-config
```

Only configure watches for existing and applicable paths.

Load the audit configuration:

```bash
augenrules --load
```

Review active audit rules:

```bash
auditctl -l
```

Review matching events:

```bash
ausearch -k pve-config
```

> [!IMPORTANT]
> `/etc/pve` is a distributed FUSE-based filesystem.
>
> Validate whether audit rules capture the expected local
> and remote configuration changes.
>
> Do not assume that a filesystem watch on one cluster node
> records every configuration change performed through
> another node.

> [!NOTE]
> Immutable audit configurations may require a reboot
> before modified rules can be applied.

Verification:

Perform controlled configuration changes through:

- The local command line.
- The web interface.
- The API.
- Another cluster node.

Verify whether the expected actor and configuration change
can be identified through audit and application logs.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 5.2 Monitoring

##### 5.2.1 Centralized Metrics

**Level 1**

**Description**\
Provides independent monitoring of infrastructure availability,
capacity, and security-relevant operating conditions.

**Measures**

- Use an appropriate centralized monitoring solution.
- Prefer supported APIs and native metric integrations.
- Use dedicated monitoring identities.
- Restrict monitoring API tokens to the minimum required
  read-only permissions.
- Use authenticated and encrypted monitoring connections.
- Avoid installing unnecessary exporters or additional
  services directly on virtualization and backup hosts.
- Monitor the availability of the monitoring infrastructure.

Suitable monitoring solutions may include:

- Zabbix.
- Prometheus and appropriate product-specific exporters.
- Grafana.
- Other equivalent monitoring platforms.

Verification:

- Verify successful collection of required metrics.
- Verify that monitoring credentials cannot perform
  unauthorized configuration changes.
- Verify detection of interrupted metric collection.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 5.2.2 Alerting

**Level 1**

**Description**\
Detects security-relevant events and operating conditions
that may compromise infrastructure availability, integrity,
or recoverability.

**Measures**

Configure alerts for applicable events:

| Event | PVE | PBS |
| --- | --- | --- |
| Repeated authentication failures | Yes | Yes |
| Emergency administrative access | Yes | Yes |
| Administrative account changes | Yes | Yes |
| ACL modifications | Yes | Yes |
| API token modifications | Yes | Yes |
| API token expiration | Yes | Yes |
| Firewall configuration changes | Yes | Yes |
| Unexpected repository changes | Yes | Yes |
| Available security updates | Yes | Yes |
| Outdated running kernel | Yes | Yes |
| Certificate expiration | Yes | Yes |
| Logging interruptions | Yes | Yes |
| Time synchronization failures | Yes | Yes |
| Secure Boot status changes | Yes | Yes |
| Resource exhaustion | Yes | Yes |
| Storage hardware degradation | Yes | Yes |
| Cluster quorum loss | Yes | N/A |
| Corosync link failure | Yes | N/A |
| Ceph health degradation | Yes | N/A |
| Failed or overdue backups | Yes | Yes |
| Failed verification | N/A | Yes |
| Unexpected backup deletion | N/A | Yes |
| Failed garbage collection | N/A | Yes |
| Missing datastore mounts | N/A | Yes |
| Failed remote synchronization | N/A | Yes |

Define resource thresholds according to workload, storage
architecture, and expected operating conditions.

Monitor missing expected events in addition to explicit
failure events.

Verification:

- Generate representative test events.
- Verify alert delivery.
- Verify escalation procedures for unresolved critical alerts.
- Review alert thresholds and false-positive rates regularly.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 5.3 Auditing

##### 5.3.1 System Audits

**Level 2**

**Description**\
Identifies deviations from the approved security baseline
and supports ongoing compliance assessment.

**Measures**

- Maintain an approved system configuration baseline.
- Perform regular configuration and security compliance audits.
- Use appropriate assessment tools supporting the installed
  operating system and product versions.
- Include Proxmox-specific controls not covered by generic
  Debian assessment tools.
- Review security exceptions and accepted residual risks.
- Repeat assessments after significant infrastructure changes.
- Investigate unexpected configuration drift.
- Store assessment results independently of the assessed host.

> [!NOTE]
> A generic Debian compliance scan does not demonstrate
> compliance with all Proxmox-specific security controls.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 5.3.2 Rootkit Detection

**Level 2**

**Description**\
Provides supplementary detection of known compromise indicators
and unexpected system modifications.

**Measures**

- Evaluate appropriate compromise-detection tools.
- Use rkhunter or equivalent tools where appropriate.
- Establish a known-good baseline before enabling integrity monitoring.
- Configure regular security checks.
- Review detection results and investigate unexpected findings.
- Maintain independent incident-response and recovery procedures.

See [6.3.3 Implement File Integrity Monitoring](#633-implement-file-integrity-monitoring)
for additional integrity monitoring requirements.

> [!IMPORTANT]
> A clean rootkit scan does not establish that a system
> is uncompromised.
>
> Detection tools running on a potentially compromised host
> cannot provide an independent guarantee of system integrity.

> [!WARNING]
> Controls have **not** yet been validated. Test thoroughly.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 5.4 Documentation

**Level 1**

**Description**\
Maintains institutional knowledge and supports security
operations, recovery, and compliance assessments.

**Measures**

- Update network diagrams, inventory, and change logs
  after every significant change.
- Document security control ownership.
- Document approved security exceptions and compensating controls.
- Record tested product and package versions.
- Maintain recovery and emergency-access procedures.
- Define recurring security review intervals.
- Store critical documentation independently of the
  protected infrastructure.
- Protect documentation containing sensitive configuration
  and infrastructure information.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

### 6 Operational Security

#### 6.1 Vulnerability and Patch Management

##### 6.1.1 Maintain Supported Product Versions

**Level 1**

**Description**\
Ensures that the operating system and Proxmox platform remain
eligible for vendor security updates.

**Measures**

- Use supported Proxmox and Debian releases.
- Monitor product end-of-life announcements.
- Plan major-version upgrades before vendor support ends.
- Review compatibility and recovery requirements before upgrading.
- Document temporary exceptions and migration deadlines.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.1.2 Secure APT Repository Configuration

**Level 1**

**Description**\
Reduces software supply-chain risks by restricting package
installation to approved and authenticated repositories.

**Measures**

- Use official Debian and Proxmox package repositories.
- Use repository configurations matching the installed release.
- Verify repository signing keys and trust configuration.
- Use repository-specific signing keys where supported.
- Avoid repositories configured with `trusted=yes`.
- Do not disable package signature verification.
- Review third-party repositories and remove unnecessary entries.
- Monitor unexpected repository configuration changes.
- Review package origin and priority before installing updates.

Verification:

```bash
apt update
apt-cache policy
```

Review the configured repository files and investigate
signature or repository-validation failures.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.1.3 Monitor Security Advisories

**Level 1**

**Description**\
Identifies applicable vulnerabilities affecting installed
Proxmox and Debian packages.

**Measures**

- Monitor official Proxmox Security Advisories (PSAs).
- Monitor Debian security advisories.
- Maintain an inventory of installed package versions.
- Compare installed package versions against documented fixed versions.
- Account for Debian and Proxmox package backports.
- Monitor the running kernel separately from installed kernel packages.
- Define remediation deadlines according to vulnerability severity
  and actual exposure.
- Document vulnerabilities for which applicability cannot be determined.
- Monitor hardware vendor security advisories.
- Review applicable firmware vulnerabilities and updates.
- Track firmware remediation independently of operating
  system package updates.

For Debian package comparisons, use:

```bash
dpkg --compare-versions "$installed" lt "$fixed"
```

Where `installed` and `fixed` contain complete package versions.

For Proxmox VE inventory:

```bash
pveversion -v
uname -r
```

For Proxmox Backup Server inventory:

```bash
proxmox-backup-manager versions
uname -r
```

> [!NOTE]
> Upstream software version numbers alone may not accurately
> identify vulnerabilities in distribution-maintained packages.
>
> Consult the applicable vendor advisory and fixed package version.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.1.4 Verify CPU Vulnerability Mitigations

**Level 1**

**Description**\
Verifies that relevant processor and kernel security mitigations
are active.

**Measures**

Review the CPU vulnerability status:

```bash
grep . /sys/devices/system/cpu/vulnerabilities/*
```

Review the running kernel configuration:

```bash
uname -r
cat /proc/cmdline
```

- Install applicable CPU microcode and kernel security updates.
- Do not disable security mitigations without documented justification.
- Review simultaneous multithreading risks for mixed-trust workloads.
- Apply additional mitigations according to the hardware,
  workload isolation requirements, and threat model.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 6.2 Infrastructure Access Protection

##### 6.2.1 Restrict Management Interface Exposure

**Level 1**

**Description**\
Reduces exposure of privileged management interfaces.

**Measures**

- Do not expose Proxmox administrative interfaces directly
  to the public Internet.
- Require authorized management networks, VPN access, or
  an appropriately secured access gateway.
- Restrict management traffic using firewalls and ACLs.
- Use MFA for interactive administrative access.
- Monitor administrative access from unexpected sources.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.2.2 Restrict Unnecessary Outgoing Traffic

**Level 2**

**Description**\
Reduces unauthorized outbound communication and limits
the impact of compromised infrastructure components.

**Measures**

- Identify required outbound communication.
- Permit approved DNS, NTP, package repositories, certificate
  services, storage, backup, monitoring, and notification destinations.
- Restrict unnecessary outbound access.
- Account for dynamic service endpoints and legitimate dependencies.
- Apply equivalent IPv4 and IPv6 restrictions.
- Monitor unexpected outbound connections.

> [!CAUTION]
> Configure required outbound communication before
> enabling restrictive outgoing firewall policies.
>
> Maintain independent administrative access and
> a documented rollback procedure.

Verification:

- Verify package repository access.
- Verify DNS and time synchronization.
- Verify certificate renewal.
- Verify monitoring and notification delivery.
- Verify backup and storage connectivity.
- Verify that unauthorized outbound communication is blocked.
- Verify Cluster operations and migration

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.2.3 Secure IPv6 Communication

**Level 1**

**Description**\
Prevents IPv6 connectivity from bypassing the intended
network security policy.

**Measures**

- Inventory enabled IPv6 interfaces and addresses.
- Apply equivalent IPv4 and IPv6 firewall restrictions.
- Preserve required IPv6 Neighbor Discovery functionality.
- Restrict unauthorized Router Advertisements.
- Review IPv6 DNS and routing behavior.
- Disable unused IPv6 functionality only after compatibility testing.

> [!IMPORTANT]
> Do not indiscriminately block ICMPv6.
>
> IPv6 requires specific ICMPv6 messages for Neighbor
> Discovery, path MTU discovery, error reporting,
> and other essential network functions.
>
> Restrict unnecessary traffic while preserving
> required protocol functionality.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.2.4 Secure Out-of-Band Management

**Level 1**

**Description**\
Protects independent privileged management interfaces,
including BMC, IPMI, iDRAC, and iLO.

**Measures**

- Place out-of-band management interfaces on dedicated networks.
- Restrict access to authorized administrative sources.
- Replace default credentials.
- Disable unused management protocols and services.
- Maintain supported firmware versions.
- Use trusted certificates where supported.
- Restrict remote console and virtual-media access.
- Configure MFA where supported.
- Monitor authentication and configuration changes.
- Maintain independent emergency-access procedures.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.2.5 Secure DNS and Time Synchronization

**Level 1**

**Description**\
Preserves trustworthy name resolution and accurate timestamps
for authentication, certificate validation, and event correlation.

**Measures**

- Use approved DNS resolvers.
- Restrict unauthorized DNS configuration changes.
- Use reliable and appropriately secured time sources.
- Monitor DNS resolution failures and clock synchronization.
- Ensure consistent time across cluster and backup infrastructure.

Verification:

Review configured name resolution:

```bash
cat /etc/resolv.conf
getent ahosts <<trusted-hostname>>
```

Review system time synchronization:

```bash
timedatectl status
```

Where chrony is used:

```bash
chronyc tracking
chronyc sources -v
```

Verify that configured time sources are reachable
and that the system clock remains synchronized.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 6.3 System Attack Surface

##### 6.3.1 Minimize Installed Packages and Services

**Level 1**

**Description**\
Reduces the host attack surface by limiting additional software
and network-accessible services.

**Measures**

Review installed packages and active services:

```bash
apt-mark showmanual
systemctl list-unit-files --state=enabled
ss -lntup
```

- Remove unnecessary third-party software.
- Disable unnecessary services.
- Preserve required Proxmox packages and dependencies.
- Simulate package removal before applying changes.
- Do not install unrelated application workloads directly on
  virtualization or backup hosts.

> [!CAUTION]
> Do not remove required Proxmox packages or dependencies
> solely to satisfy a generic operating system baseline.
>
> Review the Proxmox-specific deviations documented in
> [1.1.1 Apply Debian 13 CIS Level 1](#111-apply-debian-13-cis-level-1)
> before applying package-removal recommendations.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.3.2 Restrict Unused Hardware Interfaces

**Level 2**

**Description**\
Reduces unnecessary access paths through unused physical
interfaces and devices.

**Measures**

- Review unused network interfaces.
- Review USB, Thunderbolt, and other external device access.
- Disable unnecessary firmware and hardware features where appropriate.
- Preserve required administrative and recovery functionality.
- Validate compatibility after firmware configuration changes.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.3.3 Implement File Integrity Monitoring

**Level 2**

**Description**\
Detects unexpected modifications to security-relevant files
and system configuration.

**Measures**

- Establish a known-good integrity baseline.
- Monitor privileged executables and configuration.
- Monitor service definitions, scheduled tasks, and SSH configuration.
- Monitor repository and authentication configuration.
- Protect integrity baselines independently of the monitored host.
- Investigate unexpected changes.
- Update the baseline following approved maintenance.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 6.4 Administrative and Automation Security

##### 6.4.1 Secure External Identity Providers

**Level 2**

**Description**\
Protects authentication integrations with external identity
providers and directory services.

**Measures**

- Use supported authentication integrations.
- Require authenticated and encrypted directory communication.
- Validate server certificates.
- Restrict directory service credentials.
- Scope group-to-role mappings to required users.
- Review synchronization and account removal behavior.
- Enforce appropriate MFA policies.
- Maintain independent emergency access.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.4.2 Secure Automation Infrastructure

**Level 1**

**Description**\
Reduces risks introduced by configuration management,
CI/CD systems, and privileged automation.

**Measures**

- Use dedicated automation identities.
- Restrict API and SSH credentials to required operations.
- Store secrets in an appropriate secret-management system.
- Protect automation repositories and runners.
- Review privileged automation changes before deployment.
- Pin and review external automation dependencies.
- Test hardening changes before applying them to production.
- Maintain rollback and recovery procedures.
- Do not execute unreviewed scripts as root.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 6.5 Security Operations and Recovery

##### 6.5.1 Perform Vulnerability Assessments

**Level 2**

**Description**\
Identifies exposed services, insecure configurations,
and known software vulnerabilities.

**Measures**

- Perform regular authenticated vulnerability assessments.
- Use assessment tools appropriate to the installed product.
- Review vendor advisories and distribution package backports.
- Avoid disruptive scanning of production cluster and storage services.
- Investigate findings and document applicability.
- Validate remediation results.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.5.2 Maintain an Incident Response Procedure

**Level 1**

**Description**\
Establishes a controlled response to suspected infrastructure
compromise.

**Measures**

Maintain documented procedures for:

- Restricting access to affected systems.
- Preserving relevant logs and evidence.
- Identifying affected workloads and credentials.
- Revoking compromised API tokens and administrative credentials.
- Protecting independent backup copies.
- Rebuilding compromised hosts from trusted installation media.
- Restoring required services and data.
- Reviewing the cause of compromise.
- Validating the recovered environment.

Do not assume that removing detected malicious files establishes
that a compromised host is trustworthy.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.5.3 Protect Physical Access and Boot Configuration

**Level 2**

**Description**\
Restricts unauthorized physical access and modification of
the system boot environment.

**Measures**

- Restrict physical access to infrastructure equipment.
- Protect BIOS and UEFI configuration.
- Restrict unauthorized boot devices.
- Maintain appropriate Secure Boot configuration.
- Protect physical recovery media and encryption credentials.
- Document authorized emergency-access procedures.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 6.5.4 Secure Decommissioning and Media Sanitization

**Level 2**

**Description**\
Prevents unauthorized recovery of sensitive information or
reuse of obsolete infrastructure credentials.

**Measures**

- Revoke credentials associated with decommissioned systems.
- Remove obsolete API tokens and administrative identities.
- Remove decommissioned systems from monitoring and automation.
- Revoke obsolete storage access.
- Sanitize storage media using methods appropriate to the
  storage technology and data sensitivity.
- Document disposal and sanitization results.
- Remove cluster members using supported Proxmox procedures.
- Revoke obsolete cluster and shared storage access.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

### 7 Guest and Workload Isolation

#### 7.1 Network Isolation

##### 7.1.1 Restrict Guest Network Identity Spoofing

**Level 2**

**Description**\
Reduces unauthorized use of network identities by virtual workloads.

**Measures**

- Enable supported MAC filtering.
- Enable appropriate guest IP filtering.
- Define authorized IP addresses for guest interfaces.
- Account for DHCP and legitimate IPv6 address assignment.
- Restrict unauthorized DHCP services and Router Advertisements.
- Verify anti-spoofing enforcement across cluster nodes.

Verification:

- Review guest firewall configuration.
- Verify MAC filtering and applicable IP filtering.
- Review the corresponding per-interface IP filter sets.
- Verify legitimate DHCP and IPv6 address assignment.
- Test that unauthorized source MAC and IP addresses are blocked.
- Repeat verification following guest migration.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.1.2 Restrict Unauthorized VLAN Access

**Level 1**

**Description**\
Prevents virtual workloads from accessing unauthorized
network security zones.

**Measures**

- Assign guests only to approved bridges and VNets.
- Restrict VLAN assignments.
- Avoid unnecessary VLAN trunk access inside guests.
- Review permitted VLAN ranges on physical switches and host bridges.
- Restrict guest network configuration privileges.
- Verify management-network isolation.

Verification:

```bash
bridge vlan show
qm config <<VMID>>
pct config <<CTID>>
```

Review bridge assignments, VLAN tags, trunk configuration,
and authorized guest network access.

Verify that guests cannot access unauthorized management,
storage, or tenant networks.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.1.3 Enforce Guest Firewall Policies

**Level 1**

**Description**\
Restricts communication to explicitly required workload services.

**Measures**

- Enable applicable datacenter and guest firewall settings.
- Enable firewall enforcement on required guest network interfaces.
- Define workload-specific network policies.
- Prefer reusable security groups where appropriate.
- Apply equivalent IPv4 and IPv6 restrictions.
- Review firewall enforcement after migrations and configuration changes.

Verification:

- Verify the required datacenter and guest firewall settings.
- Verify firewall activation on applicable guest interfaces.
- Test authorized and unauthorized IPv4 and IPv6 traffic.
- Repeat verification following guest migration.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 7.2 Container Isolation

##### 7.2.1 Preserve AppArmor Protection

**Level 1**

**Description**\
Preserves mandatory access control restrictions applied to
container workloads.

**Measures**

- Retain supported Proxmox-provided AppArmor profiles.
- Do not disable AppArmor globally.
- Avoid unconfined container profiles.
- Review and approve custom AppArmor exceptions.
- Validate container functionality after security profile changes.

Verification:

```bash
aa-status
pct config <<CTID>>
```

Review the active AppArmor configuration and container-specific
profile overrides.

Verify that required containers are not configured with
unconfined profiles unless an approved exception exists.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.2.2 Restrict Privileged Containers and Nesting

**Level 2**

**Description**\
Reduces exposure introduced by containers requiring additional
host kernel functionality.

**Measures**

- Prefer unprivileged containers.
- Restrict privileged containers to approved exceptions.
- Enable nesting only where required.
- Restrict additional capabilities and filesystem features.
- Prefer virtual machines for workloads requiring extensive
  host kernel access.

Verification:

```bash
pct config <<CTID>>
```

Review:

- `unprivileged`.
- Enabled container features.
- Nesting configuration.
- Additional LXC capabilities.
- AppArmor profile overrides.

Document and approve configurations requiring elevated privileges.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.2.3 Restrict Container Bind Mounts and Device Access

**Level 1**

**Description**\
Prevents unnecessary exposure of host filesystems and devices
to container workloads.

**Measures**

- Restrict bind mounts to explicitly required directories.
- Do not expose sensitive host configuration directories.
- Prefer read-only bind mounts where appropriate.
- Review mapped user and group ownership.
- Restrict device passthrough to approved devices.
- Review container mount points and their backup coverage.

Verification:

```bash
pct config <<CTID>>
```

Review container mount points, bind mounts, device assignments,
and user namespace mappings.

Verify that sensitive host directories are not exposed
and that required data is covered by an appropriate backup strategy.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 7.3 Virtual Machine Isolation

##### 7.3.1 Restrict Hardware Passthrough

**Level 2**

**Description**\
Reduces security risks associated with direct guest access
to physical hardware.

**Measures**

- Restrict PCI and USB passthrough to approved workloads.
- Verify IOMMU availability and isolation.
- Review IOMMU groups before assigning PCI devices.
- Avoid unsafe isolation overrides in mixed-trust environments.
- Restrict access to hardware-resource mappings.
- Document effects on migration and high availability.

Verification:

```bash
find /sys/kernel/iommu_groups/ -type l
qm config <<VMID>>
```

Review assigned devices and their IOMMU group membership.

Verify that assigned hardware does not unintentionally
expose other host devices.

> [!CAUTION]
> Do not use unsafe IOMMU isolation overrides in mixed-trust
> environments without an explicit security assessment.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.3.2 Restrict Advanced QEMU Configuration

**Level 1**

**Description**\
Restricts guest configuration features capable of influencing
host-level execution and resource access.

**Measures**

- Restrict modification of custom QEMU arguments.
- Restrict configuration of arbitrary host-device access.
- Restrict modification of advanced guest configuration to
  explicitly authorized administrators.
- Review guest configurations for undocumented overrides.
- Do not grant advanced configuration permissions solely because
  a user requires routine guest administration.

Verification:

```bash
qm config <<VMID>>
```

Review custom `args`, hardware assignments, hookscripts,
and other privileged configuration settings.

Verify that only explicitly authorized administrators
can modify host-execution-sensitive functionality.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.3.3 Enable Guest Secure Boot and Virtual TPM

**Level 2**

**Description**\
Provides supported virtual platform security mechanisms
for compatible guest operating systems.

**Measures**

- Use UEFI firmware and guest Secure Boot where appropriate.
- Configure virtual TPM devices for workloads requiring them.
- Protect guest disk-encryption recovery credentials.
- Verify backup coverage of EFI and TPM state.
- Test recovery and migration of protected workloads.

Verification:

- Verify Secure Boot from within the guest operating system.
- Verify the availability and configuration of the virtual TPM.
- Verify backup coverage of EFI and TPM state.
- Perform a controlled restore of an encrypted guest.
- Verify independently stored guest recovery credentials.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.3.4 Secure Cloud-Init and Guest Provisioning

**Level 1**

**Description**\
Reduces credential exposure and insecure default configuration
during automated guest provisioning.

**Measures**

- Use approved guest templates.
- Prefer SSH public-key authentication.
- Avoid reusable plaintext credentials in provisioning data.
- Restrict access to Cloud-Init configuration and generated images.
- Remove temporary provisioning credentials after deployment.
- Apply the appropriate guest operating system security baseline.

Verification:

```bash
qm config <<VMID>>
qm cloudinit pending <<VMID>>
```

Review provisioning configuration, assigned SSH keys,
custom Cloud-Init snippets, and credential handling.

> [!NOTE]
> Provisioning configuration may contain sensitive information.
>
> Do not include unredacted configuration output in public
> issue reports or documentation.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.3.5 Restrict Guest Agent Functionality

**Level 2**

**Description**\
Reduces unnecessary privileged interaction between the
virtualization platform and guest operating systems.

**Measures**

- Enable guest agents only where required.
- Maintain supported guest-agent versions.
- Review enabled agent functionality.
- Restrict management permissions for guest-agent operations.
- Account for the privileged execution context of guest-agent commands.

Verification:

- Verify whether the guest agent is required.
- Review the installed guest-agent version.
- Verify the permissions granted for guest-agent operations.
- Test required functionality without granting unrelated
  administrative permissions.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 7.4 Host-Execution-Sensitive Functionality

##### 7.4.1 Restrict Hookscripts and Snippet Management

**Level 1**

**Description**\
Protects host-executable scripts and sensitive provisioning
configuration from unauthorized modification.

**Measures**

- Restrict access to storage locations containing hookscripts
  and snippets.
- Treat host-executable hookscripts as privileged code.
- Review scripts before deployment.
- Restrict modification to approved administrators.
- Monitor unexpected script and configuration changes.
- Protect script repositories and distribution mechanisms.

Verification:

- Inventory configured guest hookscripts and custom snippets.
- Verify script ownership and permissions.
- Review script contents and external dependencies.
- Verify that unauthorized identities cannot modify scripts.
- Monitor unexpected changes to host-executable content.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.4.2 Restrict Third-Party Storage Plugins

**Level 2**

**Description**\
Reduces risks introduced by additional storage integration code
running on Proxmox VE hosts.

**Measures**

- Use supported storage integrations where possible.
- Review third-party plugin code and dependencies.
- Install plugins only from approved sources.
- Restrict plugin configuration privileges.
- Validate plugin compatibility following product upgrades.
- Remove unused plugins.

Verification:

- Inventory installed third-party storage plugins.
- Verify their source, version, and maintenance status.
- Review package dependencies.
- Verify compatibility following Proxmox upgrades.
- Remove unused plugins using supported procedures.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.4.3 Use Trusted Installation Images and Templates

**Level 1**

**Description**\
Reduces supply-chain risks during guest provisioning.

**Measures**

- Obtain ISO images, container templates, and cloud images
  from trusted sources.
- Verify published signatures or checksums where available.
- Maintain an inventory of approved images.
- Restrict uploads to authorized users.
- Remove obsolete or vulnerable templates.
- Apply security updates before exposing newly provisioned workloads.

Verification:

- Review available ISO images and guest templates.
- Verify published signatures or trusted checksums where available.
- Verify that only authorized users can upload installation images.
- Remove obsolete images and vulnerable templates.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 7.5 Resource and Storage Isolation

##### 7.5.1 Restrict Guest Resource Consumption

**Level 2**

**Description**\
Reduces the risk of individual workloads exhausting shared
host resources.

**Measures**

- Define appropriate memory and CPU allocations.
- Configure storage and network limits where required.
- Monitor memory overcommitment.
- Account for cluster failover capacity.
- Monitor excessive guest resource utilization.
- Separate high-risk workloads where appropriate.

Verification:

- Review CPU, memory, storage, and network allocations.
- Verify configured resource limits.
- Assess host and cluster capacity during peak workloads.
- Verify sufficient capacity following the failure of
  an individual cluster node where HA is required.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.5.2 Assess Cross-Workload Side-Channel Risks

**Level 3**

**Description**\
Evaluates shared hardware and memory risks in mixed-trust
virtualization environments.

**Measures**

- Review applicable CPU vulnerability mitigations.
- Evaluate simultaneous multithreading risks.
- Evaluate KSM and memory deduplication exposure.
- Review CPU feature exposure to guests.
- Separate mutually untrusted workloads where required.
- Evaluate dedicated-host placement for sensitive workloads.
- Document security and performance trade-offs.

Verification:

- Review active CPU vulnerability mitigations.
- Review KSM and per-VM memory deduplication settings.
- Review CPU model and feature exposure to guests.
- Verify workload placement against the documented trust boundaries.
- Review approved exceptions affecting hardware isolation.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 7.5.3 Secure External Storage Access

**Level 1**

**Description**\
Protects external storage communication and credentials.

**Measures**

- Restrict storage services to authorized hosts.
- Use dedicated storage networks where appropriate.
- Use scoped storage credentials.
- Restrict NFS exports and access permissions.
- Configure iSCSI authentication where supported.
- Protect storage transport using appropriate encryption
  where confidentiality is required.
- Restrict storage administration privileges.
- Revoke access belonging to decommissioned hosts.

> [!NOTE]
> Authentication mechanisms such as iSCSI CHAP do not
> independently provide transport encryption.

Verification:

- Review storage access restrictions and assigned credentials.
- Verify that unauthorized hosts cannot access external storage.
- Verify the intended authentication and transport protection.
- Verify storage connectivity after credential rotation.
- Confirm removal of obsolete storage permissions.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 7.6 Centralized Infrastructure Management

##### 7.6.1 Secure Datacenter Manager Integration

**Level 2**

**Applicability**\
Applies where Proxmox Datacenter Manager is used.

**Description**\
Protects centralized management access across multiple
Proxmox environments.

**Measures**

- Restrict access to the centralized management interface.
- Use dedicated API credentials for each managed environment.
- Scope permissions according to required management operations.
- Validate certificate trust.
- Enforce appropriate administrative MFA.
- Monitor management activity across connected environments.
- Revoke credentials when environments are disconnected.

Verification:

- Review permissions assigned to each connected environment.
- Verify certificate validation.
- Verify authorized administrative and monitoring operations.
- Verify rejection of unauthorized operations.
- Confirm that removed environments no longer retain
  active management credentials.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

## Exception Handling

Document deviations from this guide with justifications, risk acceptance, and approval signatures.

---

## Appendices

### A. CIS Benchmark

All CIS control references - section numbers (e.g., **1.1.1**), Level tags (**Level 1** / **Level 2**), and remediations map **exclusively** to the **CIS Debian Linux 13 Benchmark v1.0.0 (2025-12-16)**.

### B. Example Ansible Snippets

```yaml
---
- name: Harden PVE
  hosts: pve
  become: true
  tasks:
```

- HomeSecExplorer *ansible-role-sshaudit* role

`ansible-galaxy install HomeSecExplorer.sshaudit`

```yaml
- name: Run HomeSecExplorer ansible-role-sshaudit
  ansible.builtin.include_role:
    name: "HomeSecExplorer.sshaudit"
  vars:
    hsesa_ssh_audit_package_state: absent
    hsesa_ssh_audit_test: false
    hsesa_regenerate_ssh_host_keys: false
```

- HomeSecExplorer *ansible-role-autoupdate* role

`ansible-galaxy install HomeSecExplorer.autoupdate`

```yaml
- name: Run HomeSecExplorer ansible-role-autoupdate
  ansible.builtin.include_role:
    name: "HomeSecExplorer.autoupdate"
```

### C. Recovery-Drill Checklist

1. Start-of-year cold test: Restore the most recent nightly backup to an isolated lab and boot VMs.
2. Quarterly file-level restore test: Restore on a single VM disk.
3. Ceph OSD failure simulation: Mark one OSD out and verify HEALTH_OK returns post-recovery.
4. Corosync link loss: Disable primary ring interface; ensure quorum re-establishes on ring 1.
5. Document outcomes, time-to-recover, and update runbooks.

### D. Installation checklists (Host and Guest)

#### D.1 Host Install Checklist

- [ ] Firmware, IPMI and BIOS updated
- [ ] Prepare Network segmentation
- [ ] Install Debian with correct partitioning
- [ ] Execute Hardening Guide
- [ ] Create/Update documentation

#### D.2 Guest Install Checklist

- [ ] VM type and machine model selected appropriately
- [ ] VirtIO devices (net, disk), qemu-guest-agent installed
- [ ] Baseline OS hardening profile applied
- [ ] Minimal open services; firewall active inside guest

---

## Change Notes

| Version | Date       | Author              | Key Changes                                    | Reviewed By |
|---------|------------|---------------------|------------------------------------------------|-------------|
| 0.9.0   | 2025-12-30 | HomeSecExplorer     | Initial creation.                              |   --------  |
| 0.9.1   | 2026-01-12 | HomeSecExplorer     | added: 2.1.5, Design principles                |   --------  |
| 0.9.2   | 2026-02-09 | 23hp                | fix: 1.1.1, sshd Match 'End'                   | HomeSecExplorer |
| 0.10.0   | 2026-12-09 | HomeSecExplorer & JamesOBenson | Expanded PVE hardening with safer CIS guidance, pveproxy and API controls, cluster protections, operational security, and guest isolation. | HomeSecExplorer |
| 0.10.1 | 2026-12-15 | HomeSecExplorer & JamesOBenson | added: 1.1.9 Maintain Device Firmware; minor improvments. | HomeSecExplorer |
