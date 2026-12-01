# System Requirements Specification: RustDesk Out-of-Band (OOB), Zero-Touch Bare-Metal Provisioning, mTLS PKI, and Enterprise Governance

**Document Purpose:** Machine-readable architectural and functional requirements for extending RustDesk (`rustdesk` client and `hbbs`/`hbbr` server) to achieve native parity with MeshCentral regarding Intel vPro/AMT out-of-band management, zero-touch OS-less hardware onboarding, strict mutual TLS (mTLS) PKI security, and enterprise Identity/ACL/Audit capabilities.

---

## 1. Architectural Mandate & Security Invariants

1. **Zero Cleartext Policy (Hard Security Gate):**
   * All cleartext Intel AMT ports and protocols **MUST BE DISABLED** during and immediately after provisioning (`TCP 16992` HTTP WS-Man, `TCP 16994` cleartext Redirection/IDER/SOL, `TCP 5900` unencrypted VNC).
   * Only encrypted TLS/mTLS channels **SHALL** be permitted: `TCP 16993` (HTTPS WS-Man), `TCP 16995` (TLS Redirection/IDER/SOL), and `TCP 4433` (CIRA MPS over TLS 1.2/1.3).
2. **Certificate-Based Identity Only:**
   * Legacy HTTP Digest Authentication and static password-only authentication on Intel AMT endpoints **MUST** be superseded or disabled in favor of mutual TLS (mTLS) X.509 client/server certificate authentication once provisioned.
3. **Pure Rust Implementation Strategy:**
   * All protocol handlers, state machines, and PKI clients **MUST** be implemented in memory-safe Rust without external runtime dependencies on Node.js or MeshCentral.

---

## 2. Priority 1: Zero-Touch Bare-Metal (OS-Less) Provisioning & PKI Service

To onboard bare-metal, OS-less hardware directly from factory/MEBx state without manual USB key touching, RustDesk Server MUST implement an automated provisioning and PKI orchestration service.

### 2.1. External CA & PKI Integration (`rustdesk-pki-broker`)
* **Req 1.1.1 (CA Connectors):** Implement a pluggable PKI broker supporting **EJBCA** (via EJBCA REST API v1/v2 or EST/SCEP), **Step-CA**, and **HashiCorp Vault PKI** using `reqwest`, `rustls`, and `x509-parser`.
* **Req 1.1.2 (Automated Certificate Issuance):** Upon hardware discovery, the PKI broker MUST request and sign distinct X.509 certificates from the upstream CA (e.g., EJBCA):
  1. **AMT Endpoint Device Certificate:** Bound to the hardware's AMT UUID/GUID and FQDN (`ExtendedKeyUsage: clientAuth, serverAuth`).
  2. **MPS Server Certificate:** Bound to the RustDesk CIRA Management Presence Server FQDN (`ExtendedKeyUsage: serverAuth`).
  3. **Admin/Technician mTLS Client Certificate:** Ephemeral short-lived certificates issued per session to authenticate the RustDesk Server/Client against the AMT endpoint's TLS stack.
* **Req 1.1.3 (Certificate Lifecycle & CRL/OCSP):** Support automated renewal before expiration, OCSP stapling, and CRL checking against EJBCA for revoked/decommissioned hardware.

### 2.2. OS-Less Bare-Metal Discovery & Remote Configuration Service (RCS)
* **Req 1.2.1 (Intel AMT Hello Packet Listener):** Implement a UDP/TCP listener on `hbbs` (or a dedicated LAN Provisioning Relay agent) capable of receiving Intel AMT **Remote Configuration (RC) "Hello" packets** broadcast by unprovisioned bare-metal Intel vPro machines upon DHCP lease acquisition (`Option 15` / DNS suffix matching).
* **Req 1.2.2 (Admin Control Mode - ACM Provisioning via PKI):**
  * Support **PKI-based Admin Control Mode (ACM)** provisioning using an EJBCA-issued provisioning certificate whose root CA hash matches the OEM/custom hash burned into the system's MEBx BIOS.
  * Automatically transition the bare-metal target from *In-Provisioning* to *Post-Provisioning* state without requiring physical presence (skipping the 6-digit MEBx user consent code required by Client Control Mode).
* **Req 1.2.3 (Mandatory Lockdown Sequence):** Immediately upon ACM activation, the provisioning state machine MUST execute the following WS-Man sequence over TLS:
  1. Inject the EJBCA Root CA certificate into the AMT Trusted Root Certificate Store (`AMT_PublicKeyManagementService::AddTrustedRootCertificate`).
  2. Generate an onboard RSA-2048/3072 or ECC P-256/P-384 keypair inside the AMT firmware (`AMT_PublicKeyManagementService::GenerateKeyPair`) so the private key never leaves the Intel ME silicon.
  3. Export the CSR from AMT, submit it to EJBCA via `rustdesk-pki-broker`, and inject the signed certificate (`AddCertificate`).
  4. Configure `AMT_TLSSettingData` on ports `16993` and `16995` to `MutualAuthentication = true` and `AcceptNonSecureConnections = false`.
  5. Disable legacy HTTP Digest authentication where firmware permits, enforcing certificate-mapped ACL realms (`AMT_AuthorizationService`).
  6. Configure CIRA (`AMT_ManagementPresenceRemoteSAP` and `AMT_EnvironmentDetectionSettingData`) to initiate persistent outbound mTLS tunnels to the RustDesk MPS server.

---

## 3. Priority 2: Native Intel vPro / AMT & CIRA Out-of-Band (OOB) Stack

### 3.1. New Rust Workspace Crates Required

| Crate Name | Architectural Responsibility | Core Protocol / Standard | Recommended Base Crates |
| :--- | :--- | :--- | :--- |
| **`rustdesk-amt-cira`** | Management Presence Server (MPS) listener & binary tunnel multiplexer inside `hbbs`/`hbbr`. | Intel APF (AMT Port Forwarding over TLS 1.2/1.3) | `tokio`, `tokio-rustls`, `nom`, `bytes` |
| **`rustdesk-amt-wsman`** | Out-of-band hardware control client operating over mTLS (`16993` or CIRA tunnel). | DMTF WS-Management (SOAP/XML over HTTPS) | `hyper`, `rustls`, `quick-xml`, `roxmltree` |
| **`rustdesk-amt-ider`** | Virtual boot disk streaming for OS-less hardware installation and recovery. | Intel IDE Redirection (`IDER` over TLS `16995`) | `tokio`, `binrw`, `bytes` |
| **`rustdesk-amt-kvm`** | Pre-boot BIOS/UEFI video and serial console bridge into RustDesk UI. | Intel RFB/VNC Extensions & Serial-over-LAN (SOL) | `tokio`, `flate2`, `bytes` |
| **`rustdesk-pki-broker`** | Certificate enrollment, renewal, and revocation engine for EJBCA/EST/SCEP. | EJBCA REST API / RFC 7030 (EST) | `reqwest`, `x509-parser`, `rcgen` |

### 3.2. Functional OOB Hardware Capabilities
* **Req 2.2.1 (BIOS/UEFI Visibility & Control):** Stream pre-boot video frames via `rustdesk-amt-kvm` and serial console output via SOL into a native RustDesk viewer tab, allowing full BIOS/UEFI menu navigation before an OS exists.
* **Req 2.2.2 (Out-of-Band Power Management):** Execute hardware-level power transitions via `CIM_PowerManagementService::RequestPowerStateChange`:
  * Cold boot from `S5` (Soft-Off) and wake from `S3`/`S4` (Sleep/Hibernate).
  * Hard power reset, graceful ACPI shutdown, and boot-to-BIOS/boot-to-IDER flags (`CIM_BootConfigSetting`).
* **Req 2.2.3 (Remote Boot Media Mounting - IDER):** Stream raw `.iso` or `.img` installer images from the RustDesk server (or proxied from the technician's client) over encrypted `IDER` (`16995`/CIRA) so OS-less hardware boots directly into an OS installer (Linux/Windows/ESXi) over the network.
* **Req 2.2.4 (In-Band OS Agent MEI/HECI Bridge):** Once an OS is installed, the `rustdesk` client service MUST interface with `/dev/mei0` (Linux) or Intel HECI (Windows) to report hardware health, sync AMT UUID with the OS RustDesk ID, and trigger certificate renewals.

---

## 4. Priority 3: Enterprise Identity, RBAC/ACL, and Audit Logging

To match MeshCentral’s multi-tenant security and governance natively in the open-source RustDesk server:

### 4.1. Identity Provider (IdP) Integration & MFA
* **Req 3.1.1 (OIDC / OAuth 2.0 & SAML 2.0):** Authenticate technicians and admins via external IdPs (Keycloak, Authentik, Entra ID, Okta) using `openidconnect` (Authorization Code + PKCE).
* **Req 3.1.2 (MFA & Hardware Key Enforcement):** Validate `amr` / `acr` JWT claims from the IdP to enforce MFA (WebAuthn/FIDO2 Passkeys, TOTP) before issuing session tokens or short-lived EJBCA technician mTLS certificates. Provide native `webauthn-rs` support for break-glass local admin accounts.
* **Req 3.1.3 (Dynamic Claim-to-Role Mapping & SCIM 2.0):** Dynamically map IdP JWT `groups`/`roles` claims to RustDesk ACL policies on login, and expose `/scim/v2/Users` and `/scim/v2/Groups` for automated offboarding and immediate certificate/session revocation.

### 4.2. Granular Role-Based Access Control (RBAC) & ACLs
* **Req 3.2.1 (Hierarchical Inheritance):** Enforce permissions across `Organization -> Site/Tenant -> Device Group -> Endpoint`.
* **Req 3.2.2 (Granular Capability Flags):** Separate in-band OS permissions from high-risk hardware OOB permissions:
  * `os.desktop.view` / `os.desktop.control` / `os.terminal` / `os.file_transfer`
  * `oob.power.soft` (graceful reboot) vs. `oob.power.hard` (cold boot / hard reset)
  * `oob.kvm.bios` (pre-boot BIOS screen access)
  * `oob.media.mount_iso` (bootable IDER ISO mounting)
  * `pki.provision.approve` (authorize new bare-metal hardware onboarding)

### 4.3. Immutable Audit Logging & SIEM Streaming
* **Req 3.3.1 (Structured Cryptographic Audit Trail):** Emit structured JSON logs (`tracing` + `serde_json`) recording technician identity, IdP token ID, EJBCA certificate serial number, source IP, target AMT UUID/RustDesk ID, timestamp, and exact action (including ISO image SHA-256 hashes mounted via IDER and BIOS power state changes).
* **Req 3.3.2 (SIEM Export):** Support native real-time log forwarding via **Syslog (RFC 5424 over TLS)**, **OpenTelemetry (`opentelemetry-otlp`)**, and **Signed Webhooks**.

---

## 5. End-to-End Bare-Metal Onboarding State Machine (Reference Flow)

```text
[Bare-Metal Intel vPro Hardware (No OS, Factory MEBx)]
       │
       ├── 1. Boots with Ethernet -> Obtains DHCP + DNS Suffix -> Broadcasts AMT "Hello" Packet
       ▼
[RustDesk Provisioning Relay / hbbs]
       │
       ├── 2. Matches Hardware UUID against Pending Inventory Policy
       ├── 3. Authenticates to AMT via PKI Admin Control Mode (ACM) using EJBCA OEM-matched Root Cert
       ├── 4. Instructs AMT Firmware to Generate On-Silicon Keypair & CSR
       ├── 5. Submits CSR to EJBCA -> Receives Signed Device mTLS Cert + EJBCA Root CA
       ├── 6. Injects Certs into AMT -> Enables Mutual TLS (16993/16995) -> Disables Cleartext (16992/16994)
       ├── 7. Configures CIRA -> AMT Establishes Outbound mTLS Tunnel (Port 4433) to RustDesk MPS
       ▼
[Technician via RustDesk Client (Authenticated via IdP + MFA)]
       │
       ├── 8. Connects to AMT BIOS via rustdesk-amt-kvm (over CIRA mTLS)
       ├── 9. Mounts OS Installer ISO via rustdesk-amt-ider (over CIRA mTLS)
       └── 10. Cold-Boots Hardware into Installer -> Installs OS + RustDesk Agent -> Unified Node Ready
```
