# Proxmox Backup Server 4.x Hardening Guide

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
         - [1.1.6 Enable Debian “non-free-firmware” repositories](#116-enable-debian-non-free-firmware-repositories)
         - [1.1.7 Install CPU microcode](#117-install-cpu-microcode)
         - [1.1.8 Maintain Device Firmware](#118-maintain-device-firmware)
      - [1.2 Base PBS](#12-base-pbs)
         - [1.2.1 Secure Boot](#121-secure-boot)
            - [1.2.1.1 Enable UEFI Secure Boot](#1211-enable-uefi-secure-boot)
            - [1.2.1.2 Kernel Lockdown (Integrity Mode)](#1212-kernel-lockdown-integrity-mode)
         - [1.2.2 Network Separation](#122-network-separation)
         - [1.2.3 Maintain an Appropriate Update Repository](#123-maintain-an-appropriate-update-repository)
         - [1.2.4 Dedicated Filesystems for Datastores](#124-dedicated-filesystems-for-datastores)
         - [1.2.5 Network-backed Datastores (NFS/SMB)](#125-network-backed-datastores-nfssmb)
         - [1.2.6 Firewall the API/GUI](#126-firewall-the-apigui)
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
      - [2.3 GUI](#23-gui)
         - [2.3.1 Install Trusted Certificates](#231-install-trusted-certificates)
         - [2.3.2 Automate Certificate Renewal](#232-automate-certificate-renewal)
         - [2.3.3 Protect the GUI with Fail2Ban](#233-protect-the-gui-with-fail2ban)
         - [2.3.4 Restrict TLS Cipher Configuration](#234-restrict-tls-cipher-configuration)
   - [3 Datastore Protections](#3-datastore-protections)
      - [3.1 Turn On “verify-new”](#31-turn-on-verify-new)
      - [3.2 Schedule Weekly Verify Job](#32-schedule-weekly-verify-job)
      - [3.3 Set Prune Policy](#33-set-prune-policy)
      - [3.4 Schedule Garbage Collection](#34-schedule-garbage-collection)
      - [3.5 Alert on Verify, Sync, Prune & GC Errors](#35-alert-on-verify-sync-prune--gc-errors)
      - [3.6 Configure Re-Verify After](#36-configure-re-verify-after)
      - [3.7 Remote Sync Jobs](#37-remote-sync-jobs)
      - [3.8 Preserve Datastore Filesystem Semantics](#38-preserve-datastore-filesystem-semantics)
      - [3.9 Isolate Backup Clients Using Namespaces](#39-isolate-backup-clients-using-namespaces)
      - [3.10 Protect Critical Backup Snapshots](#310-protect-critical-backup-snapshots)
      - [3.11 Maintain Offline or Immutable Backup Copies](#311-maintain-offline-or-immutable-backup-copies)
      - [3.12 Secure S3-backed Datastores](#312-secure-s3-backed-datastores)
      - [3.13 Protect Removable Datastores and Tape Media](#313-protect-removable-datastores-and-tape-media)
   - [4 Backup & Disaster Recovery](#4-backup--disaster-recovery)
      - [4.1 Enforce 3-2-1 Backup Strategy](#41-enforce-3-2-1-backup-strategy)
      - [4.2 Backup Host Configuration](#42-backup-host-configuration)
         - [4.2.1 Backup Host Configuration](#421-backup-host-configuration)
         - [4.2.2 Encrypt Host Configuration Backups](#422-encrypt-host-configuration-backups)
      - [4.3 Maintain Independent Backup Recovery Credentials](#43-maintain-independent-backup-recovery-credentials)
      - [4.4 Monitor Backup Freshness](#44-monitor-backup-freshness)
      - [4.5 Protect Datastore Capacity](#45-protect-datastore-capacity)
      - [4.6 Use Controlled Datastore Maintenance](#46-use-controlled-datastore-maintenance)
      - [4.7 Perform Independent Ransomware Recovery Tests](#47-perform-independent-ransomware-recovery-tests)
      - [4.8 Document and Test Restores](#48-document-and-test-restores)
   - [5 Logging, Monitoring, Auditing & Documentation](#5-logging-monitoring-auditing--documentation)
      - [5.1 Logging](#51-logging)
         - [5.1.1 Centralized Logging](#511-centralized-logging)
         - [5.1.2 Auditd for /etc/proxmox-backup](#512-auditd-for-etcproxmox-backup)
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
4. [Exception Handling](#exception-handling)
5. [Appendices](#appendices)
   - [A. CIS Benchmark](#a-cis-benchmark)
   - [B. Example Ansible Snippets](#b-example-ansible-snippets)
   - [C. Recovery-Drill Checklist](#c-recovery-drill-checklist)
   - [D. Installation Checklist](#d-installation-checklists-host)
6. [Change Notes](#change-notes)

---

## Overview

- **Scope:** All Proxmox Backup Server installations.
- **Audience:** System administrators, security engineers, and compliance auditors responsible for Proxmox Backup Server deployments.

### Usage Information

This guide provides **prescriptive hardening guidance** for Proxmox Backup Server 4.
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

This guidance targets **Proxmox Backup Server 4** running on **Debian 13 “trixie”** (x86-64).

Individual control applicability depends on the installed product
version, hardware, datastore configuration, and network architecture.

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
- *Proxmox Backup Server Administration Guide* - [PBS Admin Guide](https://pbs.proxmox.com/docs/index.html)
- *Debian Security Hardening Manual* - [Debian hardening](https://www.debian.org/doc/manuals/securing-debian-manual/index.en.html)

### Definitions & Abbreviations

| Term    | Definition                   |
| ------- | ---------------------------- |
| **PBS** | Proxmox Backup Server        |
| **CIS** | Center for Internet Security |
| **ACL** | Access Control List          |
| **2FA** | Two-Factor Authentication    |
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

- **PBS is a backup vault, not a general-purpose server.** Avoid using PBS as a NAS, Docker host, app server, or anything else. Extra services add risk to your last line of defense.
- **Strong separation of duties and access paths.** Design so one compromised credential does not equal “delete all backups.” Restrict who can modify datastores, retention, prune policies, and permissions. Limit where PBS is reachable from.
- **Retention and destructive actions are security controls.** Use retention and pruning intentionally and monitor destructive operations. Incidents often target recovery options first.
- **Assume the network is hostile; encrypt and restrict.** Encrypt where appropriate, protect encryption keys, and restrict outbound access from PBS. Backups often contain the most sensitive data in the environment.
- **Offsite or offline backups are required for real resilience.** PBS is excellent for fast restores, but you still need a separate recovery source for worst-case scenarios.
- **Restore testing is part of hardening.** Regularly test file restores, VM restores, and “whole host rebuild” assumptions. A backup that was never tested is not a reliable control.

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

> [!NOTE]
> During the *CIS Debian 13 Benchmark § 4 (Host-Based Firewall) remediation*, remember to **allow** Proxmox Backup Server traffic.
> For more details look at [1.2.6](#126-firewall-the-apigui)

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

##### 1.1.6 Enable Debian “non-free-firmware” repositories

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

##### 1.1.7 Install CPU microcode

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

##### 1.1.8 Maintain Device Firmware

**Level 2**

**Description**\
Establishes an ongoing process for maintaining secure and
supported device firmware.

Firmware updates may address security vulnerabilities,
hardware defects, and stability issues that cannot be
resolved through operating system updates alone.

Maintaining reliable storage and controller firmware is
particularly important for backup infrastructure.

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
- Storage enclosures and SAS expanders.
- Tape drives and tape libraries.
- Other security-relevant hardware components.

Supported update mechanisms may include:

- Vendor management suites, such as Dell Lifecycle Controller
  or HPE Service Pack for ProLiant.
- Vendor-specific Linux firmware update utilities.
- Linux Vendor Firmware Service (LVFS) through `fwupd`.

Runtime Firmware:

Review the installed firmware packages and maintain them
through the configured Debian and Proxmox Backup Server
package repositories.

```bash
apt-cache policy pve-firmware fwupd
```

Where installed, maintain the `pve-firmware` package
through regular Proxmox package updates.

Review additional hardware-specific firmware packages as
described in
[1.1.6](#116-enable-debian-non-free-firmware-repositories).

> [!NOTE]
> The `pve-firmware` package is also available for
> Proxmox Backup Server.
>
> Do not add Proxmox VE repositories to PBS solely to
> install firmware packages.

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

Review available firmware updates before installation.

Apply approved updates to individual devices:

```bash
fwupdmgr update <<DEVICE_ID>>
```

Replace the example device identifier with the actual
identifier reported by `fwupdmgr`.

Host Firmware Security:

Where supported, review firmware-level security attributes:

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
- Verify the availability of independent backup copies.
- Review vendor-supported firmware recovery procedures.
- Verify independent console access.
- Ensure stable power throughout the update procedure.
- Schedule an appropriate maintenance window.
- Coordinate maintenance with connected backup clients.
- Prevent new operations on affected datastores.
- Use datastore maintenance mode where appropriate.
- Allow active backup, restore, verification, synchronization,
  garbage collection, and tape operations to finish.
- Verify storage pool and hardware health before maintenance.

Where multiple devices provide storage redundancy,
follow vendor-supported update procedures and preserve
the required redundancy throughout maintenance.

See
[4.6 Use Controlled Datastore Maintenance](#46-use-controlled-datastore-maintenance).

> [!CAUTION]
> Storage controller, HBA, and drive firmware updates may
> temporarily interrupt datastore access.
>
> Firmware updates may reset controller configuration,
> change storage device behavior, or require a complete
> power cycle.
>
> Do not perform disruptive firmware updates while affected
> backup or datastore maintenance operations are active.

> [!IMPORTANT]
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

Review available storage and mounted filesystems:

```bash
lsblk -f
findmnt
```

For ZFS-based storage:

```bash
zpool status -v
```

Additionally:

- Verify that updated devices report the expected firmware revisions.
- Review vendor advisories for devices not covered by LVFS.
- Verify BIOS/UEFI and Secure Boot configuration.
- Verify network connectivity.
- Verify storage controller configuration and drive availability.
- Review SMART and NVMe health information where applicable.
- Verify that all required datastores are correctly mounted.
- Verify storage pool health and redundancy.
- Verify backup and restore functionality.
- Verify remote synchronization and tape functionality where applicable.
- Remove datastore maintenance restrictions after successful validation.
- Verify that scheduled backup and maintenance operations resume.
- Record firmware versions and update results in the system inventory.
- Document deferred updates and their associated risks.

See
[1.1.7 Install CPU microcode](#117-install-cpu-microcode)
and
[6.1.4 Verify CPU Vulnerability Mitigations](#614-verify-cpu-vulnerability-mitigations)
for CPU microcode requirements.

> [!WARNING]
> Firmware update procedures require validation against
> the specific hardware, storage architecture, and firmware
> configuration.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

#### 1.2 Base PBS

**At this point, PBS is installed.**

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
Separates administrative, backup, out-of-band management,
and backend storage traffic to reduce unauthorized access
and lateral movement.

**Measures**

- Place BMC and IPMI interfaces on a dedicated out-of-band
  management network.
- Place PBS administrative interfaces on an authorized
  management network.
- Separate backup-client traffic where practical.
- Place external storage communication on dedicated
  storage networks where appropriate.
- Restrict administrative SSH access independently of
  backup-client connectivity.
- Enforce inter-network restrictions using firewalls and ACLs.
- Apply equivalent IPv4 and IPv6 restrictions.
- Configure appropriate MTU sizes.

> [!NOTE]
> PBS management, API, and backup operations share TCP port 8007.
>
> Network separation must be supplemented by appropriately
> scoped application-level permissions.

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

##### 1.2.4 Dedicated Filesystems for Datastores

**Level 1**

**Description**\
Place every PBS datastore on its **own mount point** or **own ZFS dataset**.
This isolates backup writes from the OS, helps avoid full-disk conditions, and allows stricter mount/ZFS options.

**Measures**

- Create a **separate block device/LV/mount** per datastore (recommended), or a separate ZFS dataset per datastore.
- Use the following mount options and properties:
   - ext4 / XFS
      - mount options: `defaults,nodev,nosuid,noexec`
- **ZFS dataset**
   - properties:

      ```bash
      # example pool/dataset: tank/pbs/ds1
      zfs create -o mountpoint=<</mnt/pbs-ds1>> <<tank/pbs/ds1>>
      zfs set compression=zstd-3   <<tank/pbs/ds1>>
      zfs set xattr=sa             <<tank/pbs/ds1>>
      zfs set acltype=posixacl     <<tank/pbs/ds1>>
      zfs set exec=off             <<tank/pbs/ds1>>
      zfs set setuid=off           <<tank/pbs/ds1>>
      ```

- Configure appropriate filesystem or dataset capacity monitoring.
- Use quotas or reservations where capacity isolation is required.
- Verify that the intended storage is mounted before allowing
  backup operations.
- Evaluate filesystem compression according to the workload.

Verification:

```bash
findmnt --target <<datastore-path>>
df -h <<datastore-path>>
df -i <<datastore-path>>
```

For ZFS:

```bash
zfs get atime,sync,compression,quota,reservation,available <<dataset>>
```

> [!CAUTION]
> Do not mount active PBS datastores with `noatime`.
>
> Do not configure ZFS-backed datastores with `atime=off`.
>
> Preserve filesystem access-time behavior required by garbage
> collection and retain supported filesystem durability guarantees.
>
> Do not disable synchronous write guarantees or garbage
> collection safety checks as a performance optimization.

See [3.8 Preserve Datastore Filesystem Semantics](#38-preserve-datastore-filesystem-semantics)
for additional requirements.

> [!WARNING]
> ZFS datasets have **not** yet been validated. Test thoroughly.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.2.5 Network-backed Datastores (NFS/SMB)

**Level 3**

**Applicability**\
Applies where network-backed datastore configurations have
been explicitly evaluated and approved.

**Description**\
Protects authentication, transport, and filesystem behavior
of network-backed storage used by PBS.

Local storage is preferred for primary PBS datastores.

**Measures**

- Verify vendor support and compatibility for the intended
  network filesystem.
- Place storage communication on restricted networks.
- Restrict storage access to authorized PBS systems.
- Use supported authentication and transport encryption
  where required.
- Preserve filesystem timestamp, ownership, locking,
  atomic operation, and durability semantics.
- Verify the effective permissions of the PBS `backup`
  service account.
- Monitor network storage connectivity and mount availability.
- Prevent backup operations from writing to the underlying
  local directory when the network mount is unavailable.

For NFS:

- Prefer supported NFSv4 configurations.
- Use Kerberos integrity or privacy protection where appropriate.
- Restrict exports and configure appropriate identity mapping.
- Review root squashing and service-account permissions.
- Monitor Kerberos credential expiration and renewal.

For SMB:

- Use supported SMB3 security features.
- Restrict share credentials and access permissions.
- Configure appropriate authentication and credential recovery.
- Validate ownership, locking, access timestamps,
  and durability behavior.

> [!NOTE]
> Dedicated ZFS SLOG devices are not a general security requirement.
>
> Their use depends on synchronous-write performance,
> hardware characteristics, and power-loss protection.

> [!CAUTION]
> Successful mounting of an NFS or SMB share does not
> demonstrate suitability as a PBS datastore.

Verification:

- Test backup creation and restoration.
- Test verification, pruning, and garbage collection.
- Simulate network storage unavailability in a test environment.
- Verify that data is not written to the underlying local filesystem.
- Verify successful recovery following storage reconnection.
- Verify functionality following server reboot.

> [!WARNING]
> Network-backed datastore configurations require independent
> compatibility and recovery testing before production use.

> [!WARNING]
> SMB/CIFS mounts have **not** yet been validated. Test thoroughly.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 1.2.6 Firewall the API/GUI

**Level 1**

**Description**\
Restricts access to PBS administrative and backup services
to explicitly authorized systems and networks.

**Measures**

Define separate access policies:

| Source | Destination Port | Purpose |
| --- | --- | --- |
| Administrative network | TCP 22 | Administrative SSH |
| Administrative network | TCP 8007 | GUI and API |
| Authorized backup clients | TCP 8007 | Backup and restore |
| Authorized remote PBS systems | TCP 8007 | Remote synchronization |

- Restrict SSH to authorized administrative systems.
- Do not allow SSH from backup-client networks unless
  explicitly required.
- Do not expose administrative services directly to the Internet.
- Apply equivalent IPv4 and IPv6 restrictions.
- Restrict outgoing communication according to operational requirements.
- Permit required DNS, NTP, package repositories, storage,
  notification, and certificate services.

Use an appropriate host firewall implementation.

Configure required allow rules before applying a default-deny policy.

> [!NOTE]
> PBS administrative API, GUI, and backup operations share
> TCP port 8007.
>
> Application-level RBAC and scoped API tokens remain essential.

Verification:

```bash
ss -lntup
```

For nftables-based configurations:

```bash
nft list ruleset
```

Verify:

- Administrative access from authorized sources.
- Backup and restore operations from authorized clients.
- Rejection of SSH access from ordinary backup-client networks.
- Rejection of unauthorized GUI and API access.
- Remote synchronization functionality.

> [!CAUTION]
> Maintain independent console access when applying
> restrictive firewall policies.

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
- Do not use shared accounts for routine administration.
- Use dedicated service identities for backup clients and automation.
- Disable or remove accounts when access is no longer required.

Example using the PBS authentication realm:

```bash
proxmox-backup-manager user create <<alice@pbs>> \
  --comment "<<Alice - PBS Admin>>"
```

Configure the account password using the supported password
management procedure.

Assign permissions according to
[2.1.2 Grant Least Privilege](#212-grant-least-privilege).

> [!NOTE]
> Creating a PBS user in the PAM realm does not automatically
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
| `DatastoreAudit` | Read-only datastore auditing |
| `DatastoreBackup` | Backup and restore operations for owned backups |
| `DatastoreReader` | Reading backup contents within the authorized scope |
| `DatastorePowerUser` | Backup, restore, and pruning of owned backups |
| `DatastoreAdmin` | Datastore administration |

> [!IMPORTANT]
> Ordinary backup clients should normally receive `DatastoreBackup`.
>
> Do not grant pruning or datastore administration privileges
> to backup clients unless explicitly required.
>
> Perform retention management using server-side prune jobs.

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
PBS adds an additional layer through PBS RBAC (roles + paths) and API tokens. This section defines what “normal” administration looks like on a hardened system.

**Measures**

- Use the PBS UI/API for day-to-day administration with named accounts and least-privilege RBAC.
- Treat interactive OS shell access as the exception, not the norm.
- Treat `root@pam` as break-glass only (see [2.1.4](#214-break-glass-emergency-access)). Do not use it for daily operations.

- Define access tiers (lower tier number = higher privilege and higher risk):
   - Tier 0: `root@pam` break-glass only
   - Tier 1: named `@pam` users with shell access, optionally SSH and/or sudo (small, documented group)
   - Tier 2: named users with PBS RBAC (GUI/API, no shell)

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
   - Forward GUI/API access logs to centralized logging (see [5.1.1](#511-centralized-logging)).
   - Enforce sudo logging and forward sudo logs to centralized logging.
   - Keep `/etc/proxmox-backup` auditd coverage (see [5.1.2](#512-auditd-for-etcproxmox-backup)).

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

- Root account and SSH handling:
   - Disable root SSH password authentication.
   - Prefer named administrative SSH accounts with controlled sudo access.
   - Disable direct root SSH access where it is not operationally required.
   - Restrict any required root SSH access to explicitly authorized systems
     using public-key authentication.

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
Uses dedicated, revocable API credentials with restricted
permissions and defined expiration times for backup clients
and automation.

**Measures**

Create a dedicated backup service identity:

```bash
proxmox-backup-manager user create <<svc-backup@pbs>>
```

Generate an API token:

```bash
proxmox-backup-manager user generate-token \
  <<svc-backup@pbs>> <<pve01>> \
  --expire "$(date -d '+90 days' +%s)"
```

Assign the required permissions to the user and API token:

```bash
proxmox-backup-manager acl update \
  /datastore/<<store1>> DatastoreBackup \
  --auth-id <<svc-backup@pbs>>

proxmox-backup-manager acl update \
  /datastore/<<store1>> DatastoreBackup \
  --auth-id '<<svc-backup@pbs!pve01>>'
```

Use dedicated namespace-level permissions where appropriate.

Store the generated token secret securely.

Verification:

```bash
proxmox-backup-manager user permissions \
  '<<svc-backup@pbs!pve01>>' \
  --path /datastore/<<store1>>
```

Verify that required backup and restore operations succeed.

> [!NOTE]
> API tokens require their own ACL assignments.
> Their effective permissions cannot exceed the associated
> user's permissions.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 2.2.2 Grant Least Privilege to Tokens

**Level 1**

**Description**\
Reduces the risk of compromised backup clients deleting or
modifying historical recovery points.

**Measures**

- Use `DatastoreBackup` for ordinary backup-client identities.
- Do not grant `Datastore.Prune` or broader administrative
  privileges to ordinary backup clients.
- Avoid `DatastorePowerUser`, `DatastoreAdmin`, and unrestricted
  administrative roles for routine backup operations.
- Perform retention management using server-side prune jobs.
- Separate backup-client identities from datastore administrators.
- Use separate credentials for monitoring and remote synchronization.
- Audit effective permissions and backup-group ownership regularly.

For PVE installations using server-side PBS retention management,
configure the PBS storage in PVE to retain all backups:

```bash
pvesm set <<PBS_STORAGE_ID>> --prune-backups keep-all=1
```

Review individual PVE backup jobs for retention overrides.

> [!IMPORTANT]
> Ensure an appropriate server-side prune policy exists before
> disabling client-side retention management.
>
> Otherwise, backup storage may become exhausted.

Verification:

Using an isolated test datastore or namespace:

- Verify that the client can create backups.
- Verify that required restore operations succeed.
- Verify that the client cannot prune historical snapshots.
- Verify that the client cannot modify datastore configuration.

> [!NOTE]
> `DatastoreBackup` permits backup creation and access to
> owned backups. It is not a completely write-only role.
>
> Restricting backup-client permissions does not protect
> against compromise of the PBS host itself.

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

#### 2.3 GUI

##### 2.3.1 Install Trusted Certificates

**Level 1**

**Description**\
Provides authenticated and encrypted communication with the
Proxmox Backup Server web interface and API using trusted
certificates and validated server identities.

**Measures**

- Use certificates issued by an organizational CA or trusted
  public certificate authority.
- Ensure the certificate matches the server hostname.
- Protect certificate private keys.
- Install the full-chain PEM certificate and private key through
  `Configuration --> Certificates`.
- Prefer automated certificate renewal where appropriate.

Verification:

```bash
openssl s_client \
  -connect <<pbs01.example.com>>:8007 \
  -servername <<pbs01.example.com>> \
  -verify_hostname <<pbs01.example.com>> \
  -verify_return_error </dev/null
```

Verify backup-client and remote synchronization connectivity
following certificate replacement.

> [!CAUTION]
> Replacing the PBS certificate may change its fingerprint.
>
> Clients relying on the previous certificate fingerprint
> may require updated trust configuration.
>
> Verify new fingerprints through an independently trusted channel.
>
> Use supported certificate reload procedures to minimize
> disruption to active backup operations.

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
certificate-related outages.

**Measures**

1. Register an ACME account through
   `Configuration --> Certificates --> ACME Accounts`.

   ```bash
   proxmox-backup-manager acme account register \
     <<default>> <<admin@example.com>>
   ```

2. Select the appropriate HTTP-01 or DNS-01 challenge method.

3. Configure the required challenge plugin through the GUI
   when using DNS-01.

4. Configure the ACME account and certificate domain.

   Example using the default challenge configuration:

   ```bash
   proxmox-backup-manager node update \
     --acme 'account=<<default>>' \
     --acmedomain0 'domain=<<pbs01.example.com>>'
   ```

   For DNS-01, additionally specify the configured plugin
   in the domain property.

5. Request the certificate:

   ```bash
   proxmox-backup-manager acme cert order
   ```

6. Monitor certificate expiration and renewal failures.

> [!IMPORTANT]
> Certificate domain values must contain hostnames, not URLs.
>
> Do not include `https://`, port numbers, or URL paths
> in domain values.
>
> Use HTTPS for external ACME directory endpoints.
> Restrict DNS provider credentials to required permissions.

Verification:

- Verify that the expected certificate is presented.
- Verify backup and restore connectivity.
- Verify remote synchronization connectivity.
- Monitor automatic renewal operations.

> [!TIP]
> See the PBS docs: [Certificate Management](https://pbs.proxmox.com/docs/sysadmin.html#certificate-management)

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
   port = 8007
   filter = proxmox-backup-server
   logpath = /var/log/proxmox-backup/api/auth.log
   maxretry = 3
   findtime = 2h
   bantime = 1h
   ```

- Create `/etc/fail2ban/filter.d/proxmox-backup-server.conf` (or another appropriate file):

   ```ini
   [Definition]
   failregex = authentication failure; rhost=\[<HOST>\]:\d+ user=.* msg=.*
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
fail2ban-regex /var/log/proxmox-backup/api/auth.log \
  /etc/fail2ban/filter.d/proxmox-backup-server.conf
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

##### 2.3.4 Restrict TLS Cipher Configuration

**Level 2**

**Description**\
Restricts TLS cipher configuration according to organizational
security requirements while preserving compatibility with
backup clients and management systems.

**Measures**

- Review the TLS configuration supported by the installed PBS version.
- Retain the default cipher configuration unless an alternative
  is explicitly required.
- Evaluate the compatibility of all backup clients and
  remote synchronization servers.
- Review the supported configuration options:

```bash
proxmox-backup-manager node show
proxmox-backup-manager node update --help
```

The applicable options include:

- `ciphers-tls-1.2`
- `ciphers-tls-1.3`

Configure alternative cipher lists only where required by
the applicable security policy.

> [!CAUTION]
> Do not apply PVE-specific `/etc/default/pveproxy` settings
> to PBS.
>
> TLS cipher configuration changes may prevent existing
> clients and management tools from connecting.
>
> Apply changes during a maintenance window.

Verification:

- Verify the configured TLS cipher behavior.
- Verify certificate trust.
- Verify GUI and API connectivity.
- Verify backup and restore functionality.
- Verify remote synchronization.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

### 3 Datastore Protections

##### 3.1 Turn On “verify-new”

**Level 1**

**Description**\
Automatically verifies newly created backup snapshots to
detect backup integrity problems shortly after creation.

**Measures**

Enable verification of new backups:

`Datastore --> Options --> Verify New Backups = Yes`

Alternatively:

```bash
proxmox-backup-manager datastore update <<datastore>> \
  --verify-new true
```

- Evaluate additional storage and processing requirements.
- Monitor failed verification tasks.
- Investigate and replace corrupted recovery points where possible.

> [!NOTE]
> Verification of new backups is not equivalent to a
> successful full workload restore.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.2 Schedule Weekly Verify Job

**Level 1**

**Description**\
Detects backup integrity failures that may occur after
successful backup creation.

**Measures**

Configure verification jobs through:

`Datastore --> Verify Jobs`

Example weekly schedule:

```bash
proxmox-backup-manager verify-job create <<ID>> \
  --store <<datastore>> \
  --schedule 'sat 18:15'
```

- Select verification frequency according to storage reliability,
  backup volume, and recovery requirements.
- Monitor incomplete and failed verification operations.
- Investigate corrupted snapshots.
- Restore corrupted backup data from independent recovery
  copies where supported.

> [!NOTE]
> Previously verified snapshots may be skipped depending on
> the configured verification and re-verification settings.
>
> A weekly verification job does not necessarily perform
> a complete verification of every stored snapshot each week.

See [3.6 Configure Re-Verify After](#36-configure-re-verify-after).

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.3 Set Prune Policy

**Level 1**

**Description**\
Controls backup retention according to recovery requirements
and available storage capacity.

**Measures**

- Define appropriate retention requirements.
- Perform retention management using server-side prune jobs.
- Restrict pruning privileges to authorized identities.
- Review expected retention results before enabling automatic pruning.

Example retention policy:

`Datastore --> Prune & GC --> Prune Jobs`

- Prune Schedule: `22:30`
- keep-last: `3`
- keep-daily: `7`
- keep-weekly: `4`
- keep-monthly: `3`

Alternatively:

```bash
proxmox-backup-manager prune-job create <<ID>> \
  --store <<datastore>> \
  --schedule '22:30' \
  --keep-last 3 \
  --keep-daily 7 \
  --keep-weekly 4 \
  --keep-monthly 3
```

Adapt the example to the actual recovery requirements.

> [!CAUTION]
> Pruning is a destructive operation.
>
> Review expected retention results using the supported
> prune preview or simulation functionality.

Verification:

- Verify that the expected recovery points remain available.
- Verify that ordinary backup clients cannot prune historical backups.
- Monitor prune job results and unexpected snapshot removal.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.4 Schedule Garbage Collection

**Level 1**

**Description**\
Reclaims storage occupied by backup chunks that are no
longer referenced by retained backup snapshots.

**Measures**

Configure garbage collection through:

`Datastore --> Prune & GC`

Example:

```bash
proxmox-backup-manager datastore update <<datastore>> \
  --gc-schedule '23:00'
```

- Select the schedule according to storage utilization,
  backup volume, and available maintenance time.
- Monitor garbage collection results and datastore capacity.
- Preserve filesystem access-time behavior.
- Retain the default garbage collection safety checks.

> [!NOTE]
> Pruning removes backup snapshot references.
>
> Garbage collection subsequently reclaims unreferenced
> chunks when the applicable safety conditions are satisfied.
>
> Unreferenced chunks may remain temporarily due to the
> garbage collection grace period.
>
> Garbage collection does not need to run immediately
> after every prune operation.

Verification:

- Review garbage collection task results.
- Monitor pending removals and storage utilization.
- Investigate unexpected errors.
- Verify restore functionality following maintenance operations.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.5 Alert on Verify, Sync, Prune & GC Errors

**Level 1**

**Description**\
Ensures that backup and datastore maintenance failures
are detected promptly.

**Measures**

- Configure notification targets using the PBS notification framework.
- Configure notification matchers for relevant failure events.
- Select the notification-system mode for applicable datastores.

Example:

```bash
proxmox-backup-manager datastore update <<datastore>> \
  --notification-mode notification-system
```

Monitor:

- Failed verification jobs.
- Failed synchronization jobs.
- Failed prune jobs.
- Failed garbage collection.
- Datastore availability and capacity.
- Missing or outdated recovery points.
- Storage hardware degradation.

Use notification destinations that remain accessible
independently of the protected infrastructure.

Verification:

- Test configured notification targets.
- Generate representative failure events in a test environment.
- Verify notification delivery.
- Verify detection of missing and overdue jobs.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.6 Configure Re-Verify After

**Level 1**

**Description**\
Ensures that previously verified backup snapshots are
periodically checked again for storage integrity problems.

**Measures**

Configure the verification job's re-verification age:

`Datastore --> Verify Jobs --> Edit`

Example:

```bash
proxmox-backup-manager verify-job update <<ID>> \
  --ignore-verified true \
  --outdated-after 30
```

- Select the re-verification age according to recovery
  requirements and available storage performance.
- Align verification job schedules with the intended
  re-verification interval.
- Monitor overdue and failed verification operations.

> [!NOTE]
> The configured verification age determines when previous
> verification results become outdated.
>
> Actual re-verification depends on successful execution
> of the configured verification jobs.

> [!IMPORTANT]
> Integrity verification does not demonstrate that an entire
> workload can be recovered successfully.
>
> Verification of encrypted backup data does not establish
> that the required decryption keys remain available.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.7 Remote Sync Jobs

**Level 1**

**Description**\
Maintains independent backup copies on a separate Proxmox
Backup Server while reducing the impact of compromised
production or primary backup infrastructure.

**Measures**

Prefer destination-initiated pull synchronization where protection
against compromise of the primary environment is required.

1. Create a dedicated synchronization identity on the source PBS.
2. Assign read permissions to the required source datastores
   and namespaces.
3. Configure a remote on the destination PBS pointing
   to the source PBS.
4. Configure a pull synchronization job on the destination PBS.

Example:

```bash
proxmox-backup-manager sync-job create <<offsite-pull>> \
  --remote <<primary-pbs>> \
  --remote-store <<production>> \
  --store <<offsite>> \
  --schedule '03:00' \
  --remove-vanished false
```

The remote connection and destination datastore must already exist.

- Maintain independent administrative credentials on the destination.
- Configure independent destination-side retention policies.
- Restrict synchronization to required datastores and namespaces.
- Configure appropriate transfer rate limits where required.
- Keep `remove-vanished` disabled unless deletion propagation
  is explicitly required and risk-assessed.

Where supported, evaluate:

- Synchronization of verified backups only.
- Synchronization of encrypted backups only.
- Re-synchronization of corrupted backup data.
- Namespace and backup-group filtering.

> [!IMPORTANT]
> The primary PBS should not require administrative credentials
> for the independent offsite PBS when pull synchronization is used.

> [!CAUTION]
> Enabling `remove-vanished` may propagate deletion of
> source backup data to the destination.
>
> Independent retention and restricted synchronization
> credentials are essential for ransomware-resistant
> backup infrastructure.

Verification:

- Verify successful synchronization.
- Verify restore functionality from the destination.
- Verify that source administrative credentials do not
  provide administrative access to the destination.
- Verify that deleting a test snapshot on the source
  does not remove the corresponding destination recovery point.
- Monitor backup and synchronization age.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.8 Preserve Datastore Filesystem Semantics

**Level 1**

**Description**\
Protects filesystem behavior required for safe PBS datastore
operations, including garbage collection.

**Measures**

- Preserve supported filesystem access-time behavior.
- Do not mount active datastores with `noatime`.
- Do not configure ZFS datastores with `atime=off`.
- Preserve supported filesystem durability guarantees.
- Retain garbage collection access-time safety checks.
- Validate datastore behavior following filesystem changes.

Verification:

```bash
findmnt --target <<datastore-path>> \
  -o TARGET,SOURCE,FSTYPE,OPTIONS
```

For ZFS:

```bash
zfs get atime,relatime,sync <<dataset>>
```

Where supported, verify that the datastore configuration
does not disable `gc-atime-safety-check`.

> [!CAUTION]
> Incorrect filesystem access-time behavior may interfere
> with garbage collection and backup integrity.
>
> Do not disable garbage collection safety checks as
> a workaround for an incompatible filesystem configuration.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.9 Isolate Backup Clients Using Namespaces

**Level 2**

**Description**\
Reduces unauthorized access between backup clients,
tenants, and infrastructure environments.

**Measures**

- Separate backup groups into appropriate namespaces.
- Use dedicated service identities for distinct security boundaries.
- Scope ACLs to the required datastore and namespace.
- Review ACL inheritance and propagation.
- Audit backup-group ownership.
- Restrict namespace administration.
- Review permissions when migrating backup groups between identities.

Verification:

- Verify access to authorized namespaces.
- Verify rejection of unauthorized namespace access.
- Verify that ownership and retention operations remain
  correctly scoped.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.10 Protect Critical Backup Snapshots

**Level 2**

**Description**\
Reduces accidental or unauthorized removal of selected
critical recovery points.

**Measures**

- Identify critical backup snapshots.
- Enable the supported snapshot protection mechanism.
- Restrict identities permitted to remove snapshot protection.
- Review protected snapshots and their retention requirements.
- Monitor changes to snapshot protection settings.

> [!IMPORTANT]
> Protected snapshots are not immutable.
>
> Privileged administrators or a compromised PBS host
> may still remove protection or delete underlying data.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.11 Maintain Offline or Immutable Backup Copies

**Level 2**

**Description**\
Protects recovery data against compromise of online
production and backup infrastructure.

**Measures**

- Maintain independently recoverable offline or immutable
  backup copies.
- Use removable datastores, tape, or compatible independent
  storage mechanisms.
- Protect storage media against unauthorized physical access.
- Encrypt portable and offsite media where required.
- Maintain independent recovery credentials.
- Verify media integrity and practical recovery functionality.
- Document media rotation and retention procedures.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.12 Secure S3-backed Datastores

**Level 2**

**Applicability**\
Applies to PBS releases supporting S3-compatible datastores.

**Description**\
Protects object-storage credentials, backup data, and
local datastore cache information.

**Measures**

- Use dedicated buckets or supported isolated storage locations.
- Use dedicated credentials scoped to required storage operations.
- Restrict bucket access to authorized systems.
- Require authenticated TLS communication.
- Protect the local datastore cache.
- Monitor credential expiration and connectivity.
- Review object versioning and lifecycle policies.
- Validate compatibility with PBS garbage collection.
- Do not configure multiple active PBS instances to use
  the same S3-backed datastore unless explicitly supported.

> [!CAUTION]
> Object Lock, retention policies, and external object
> lifecycle rules may interfere with datastore maintenance.
>
> Do not apply automatic object deletion or immutable
> retention rules to an active datastore without
> compatibility testing.

Verification:

- Verify backup and restore functionality.
- Verify garbage collection and datastore maintenance.
- Verify recovery following connectivity loss.
- Verify the documented server-replacement procedure.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 3.13 Protect Removable Datastores and Tape Media

**Level 2**

**Description**\
Preserves backup integrity and confidentiality when using
physically removable backup storage.

**Measures**

- Use supported datastore mounting and unmounting procedures.
- Verify that active jobs have completed before removing storage.
- Monitor skipped maintenance and synchronization jobs.
- Encrypt removable media where required.
- Store encryption and recovery keys independently.
- Maintain an inventory of removable disks, tape media,
  and their retention periods.
- Restrict physical access.
- Store independent copies outside the primary site.
- Use supported tape encryption and media protection features
  where applicable.
- Verify recovery from media that has been stored offline.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable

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
to reconstruct a Proxmox Backup Server following hardware
failure, corruption, or accidental configuration changes.

Maintain host configuration backups on an independent
backup server or recovery location.

Host configuration backups do not replace datastore
synchronization, backup verification, or offline media.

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
   PBS_REPOSITORY=<<hostbackup@pbs!pbs01@backup.example.com:host-configs>>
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

   proxmox-backup-manager versions > "$inventory_dir/pbs-version.txt"
   dpkg-query -W > "$inventory_dir/packages.txt"
   lsblk -f > "$inventory_dir/storage.txt"
   findmnt > "$inventory_dir/mounts.txt"
   ip address > "$inventory_dir/ip-addresses.txt"
   ip route > "$inventory_dir/ip-routes.txt"
   ip -6 route > "$inventory_dir/ip6-routes.txt"

   proxmox-backup-client backup \
       etc.pxar:/etc \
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
   Description=Proxmox Backup Server Host Configuration Backup
   Wants=network-online.target
   After=network-online.target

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
   Description=Daily PBS Host Configuration Backup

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

Maintain recovery information for:

- `/etc/proxmox-backup`.
- Network and storage configuration.
- Datastores and namespaces.
- Backup-group ownership.
- Encryption and recovery credentials.
- Remote synchronization configuration.
- Custom scripts and automation.
- Boot and storage configuration.

Explicitly include separately mounted configuration directories
where applicable.

> [!IMPORTANT]
> A configuration backup stored exclusively on the PBS server
> being protected may become unavailable during a server failure.
>
> Maintain an independent copy of the PBS host configuration.

> [!CAUTION]
> Do not recursively include datastore contents in host
> configuration backups.
>
> Protect datastore data using supported synchronization,
> backup, or offline media mechanisms.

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

##### 4.3 Maintain Independent Backup Recovery Credentials

**Level 1**

**Description**\
Ensures that backup recovery does not depend exclusively
on infrastructure or credentials that may be affected
by a security incident.

**Measures**

- Maintain independently recoverable PBS administrative credentials.
- Maintain independent copies of encryption keys and passphrases.
- Protect remote synchronization credentials.
- Document datastore and namespace configuration.
- Document backup-group ownership and restore authorization.
- Evaluate master-key recovery where appropriate.
- Verify recovery without relying on the original production hosts.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.4 Monitor Backup Freshness

**Level 1**

**Description**\
Detects missing or outdated recovery points independently
of individual backup task results.

**Measures**

- Define the maximum acceptable age of recovery points.
- Monitor the newest successful backup for each required backup group.
- Monitor remote synchronization freshness.
- Detect backup groups no longer receiving snapshots.
- Investigate missing recovery points.
- Review backup coverage when workloads are added or removed.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.5 Protect Datastore Capacity

**Level 1**

**Description**\
Reduces backup unavailability caused by storage exhaustion.

**Measures**

- Monitor available datastore capacity.
- Monitor inode availability where applicable.
- Maintain sufficient capacity for backup and maintenance operations.
- Define alert thresholds according to expected backup growth.
- Apply supported quotas or reservations where appropriate.
- Investigate abnormal backup growth.
- Restrict unauthorized backup access.
- Document emergency capacity-management procedures.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.6 Use Controlled Datastore Maintenance

**Level 2**

**Description**\
Prevents conflicting datastore operations during planned
maintenance and incident response.

**Measures**

- Use supported datastore maintenance modes.
- Prevent new operations before disruptive maintenance.
- Account for active backup, restore, and synchronization jobs.
- Verify filesystem and datastore availability before
  resuming operations.
- Document maintenance and rollback procedures.
- Monitor maintenance-related backup interruptions.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

---

##### 4.7 Perform Independent Ransomware Recovery Tests

**Level 1**

**Description**\
Validates recovery when production infrastructure or the
primary backup environment is compromised.

**Measures**

Perform recovery exercises assuming:

- Production administrative credentials are compromised.
- The primary PBS server is unavailable.
- The primary site is inaccessible.
- Production encryption-key files are unavailable.
- Original backup-client credentials are unavailable.

Recover required workloads using independent offsite,
offline, or otherwise protected backups.

Verify the availability of recovery credentials and
required infrastructure dependencies.

Document recovery duration, identified weaknesses,
and required corrective actions.

**Execution Status**

- [ ] YES - Control implemented
- [ ] NO  - Control not implemented
- [ ] N/A - Control not applicable
- [ ] EXCEPTION - Approved deviation

##### 4.8 Document and Test Restores

**Level 1**

**Description**\
Validates the availability, integrity, and practical
recoverability of backup data, host configuration, and
backup infrastructure.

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
- PBS host configuration.
- Host hardware and package inventory.
- Datastore configuration and access.
- Backup-group ownership and permissions.
- Remote synchronization configuration.
- Encrypted backups using independently stored keys.
- Offsite, offline, and tape backup copies.

Host Configuration Restore:

Prepare an isolated recovery system with the Proxmox
Backup Client installed.

Obtain the following information independently of the
original PBS host:

- Backup repository and namespace information.
- Authorized restore credentials.
- Trusted CA certificate or independently verified fingerprint.
- Client-side encryption key and passphrase.

Configure the repository and required authentication
information.

Example:

```bash
export PBS_REPOSITORY='<<hostbackup>>@pbs!pbs01@backup.example.com:host-configs>>'
export PBS_PASSWORD_FILE=/root/recovery/token
export PBS_ENCRYPTION_PASSWORD_FILE=/root/recovery/encryption-password
```

Adapt the repository, authentication identity, and
credential file paths to the actual recovery environment.

Where required, configure the corresponding backup namespace
and independently verified server certificate fingerprint.

List the available host backup snapshots:

```bash
proxmox-backup-client snapshot list <<host/pbs01>>
```

Select the required snapshot:

```bash
SNAPSHOT='<<host/pbs01/2026-12-15T06:00:00Z>>'
```

Replace the example snapshot identifier with an actual
available recovery point.

List the files included in the selected snapshot:

```bash
proxmox-backup-client snapshot files "$SNAPSHOT"
```

For the backup procedure documented in
[4.2.1 Backup Host Configuration](#421-backup-host-configuration),
the relevant archives are:

- `etc.pxar` - Host configuration.
- `inventory.pxar` - Hardware, storage, network, and package inventory.

Create a protected recovery directory:

```bash
umask 077
RESTORE_DIR=$(mktemp -d /var/tmp/pbs-restore.XXXXXXXX)
```

Restore the host configuration:

```bash
proxmox-backup-client restore \
  "$SNAPSHOT" \
  etc.pxar \
  "$RESTORE_DIR/etc" \
  --keyfile /root/recovery/pbs-enc-key.json
```

Restore the system inventory:

```bash
proxmox-backup-client restore \
  "$SNAPSHOT" \
  inventory.pxar \
  "$RESTORE_DIR/inventory" \
  --keyfile /root/recovery/pbs-enc-key.json
```

Review the restored files before applying any configuration
to a replacement host.

> [!IMPORTANT]
> The host configuration backup does not contain the
> actual datastore contents.
>
> Datastore data must be recovered independently using
> available storage, remote synchronization, offline
> backups, or tape media.

> [!CAUTION]
> Do not blindly overwrite the configuration of a
> running Proxmox Backup Server.
>
> Review datastore paths, authentication settings, ACLs,
> storage configuration, certificates, and remote
> synchronization settings before restoring them.
>
> Restored configuration files may contain sensitive
> credentials and private keys. Restrict access to
> the recovery directory.

Verification:

- Verify that all expected archives can be restored.
- Verify that the restored configuration is readable.
- Verify the availability of independent recovery credentials.
- Verify that the recovered configuration matches the
  intended datastore and storage architecture.
- Verify datastore access and backup-group ownership.
- Perform representative backup and restore operations.
- Verify synchronization and maintenance jobs where applicable.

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

Additionally collect relevant Proxmox Backup Server events from:

- `/var/log/proxmox-backup/api/access.log`.
- `/var/log/proxmox-backup/api/auth.log`.
- proxmox-backup.
- proxmox-backup-proxy.
- Backup verification tasks.
- Pruning and garbage collection tasks.
- Remote synchronization tasks.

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

##### 5.1.2 Auditd for /etc/proxmox-backup

**Level 2**

**Description**\
Supports investigation of unauthorized or unexpected
modifications to Proxmox Backup Server configuration.

**Measures**

Create applicable persistent audit rules in:

`/etc/audit/rules.d/90-pbs.rules`

```text
-w /etc/proxmox-backup -p wa -k pbs-config
-w /etc/network -p wa -k network-config
-w /etc/ssh -p wa -k ssh-config
-w /etc/fstab -p wa -k storage-config
```

Only configure watches for existing and applicable paths.

Load and review the audit rules:

```bash
augenrules --load
auditctl -l
```

Review matching events:

```bash
ausearch -k pbs-config
```

> [!NOTE]
> Existing immutable audit configurations may require
> a reboot before modified rules can be applied.

Verification:

Generate controlled configuration changes and verify that
the expected audit events are recorded.

Correlate operating system audit records with application
authentication and API access logs.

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
- Verify remote synchronization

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
- name: Harden PBS
  hosts: pbs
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
3. Document outcomes, time-to-recover, and update runbooks.

### D. Installation checklists Host

- [ ] Firmware, IPMI and BIOS updated
- [ ] Prepare Network segmentation
- [ ] Install Debian with correct partitioning
- [ ] Execute Hardening Guide
- [ ] Create/Update documentation

---

## Change Notes

| Version | Date       | Author              | Key Changes                                    | Reviewed By |
|---------|------------|---------------------|------------------------------------------------|-------------|
| 0.9.0   | 2025-12-30 | HomeSecExplorer     | Initial creation.                              |   --------  |
| 0.9.1   | 2026-01-12 | HomeSecExplorer     | added: 2.1.5, Design principles                |   --------  |
| 0.10.0  | 2026-12-09 | HomeSecExplorer | Expanded PBS hardening with safer CIS guidance, TLS configuration, datastore protections, ransomware recovery, and operational security controls. | HomeSecExplorer |
| 0.10.1 | 2026-12-15 | HomeSecExplorer | added: 1.1.8 Maintain Device Firmware; fix: 4.8 host restore procedure. | -------- |