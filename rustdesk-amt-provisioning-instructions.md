# Architectural & Implementation Spec: Extending RustDesk with Ephemeral Linux Provisioning & Per-Endpoint Intel AMT Management

## 1. Objective & System Context
You are tasked with extending **RustDesk** (both the Rust core client/daemon and optional server/rendezvous or companion provisioning agent) to support **Zero-Touch / Ephemeral Linux Boot Provisioning** with **unique per-endpoint Intel AMT (Active Management Technology) credentials** and **Out-of-Band (OOB) OS deployment**.

### Target Workflow (Option 1)
1. **Ephemeral Boot:** Bare-metal or unprovisioned target hardware boots via USB (or PXE) into a minimal, read-only Live Linux environment containing a custom Rust provisioning binary and headless RustDesk agent.
2. **Unique AMT Provisioning:** The Rust provisioner interfaces locally with the Intel Management Engine Interface (`/dev/mei0`), generates a cryptographically random, MEBx-compliant password unique to that specific endpoint, activates Intel AMT (Admin Control Mode or Client Control Mode), and configures network/CIRA/KVM settings.
3. **Credential Escrow:** Before leaving the ephemeral environment, the provisioner securely transmits hardware identifiers (UUID, Serial, MAC), AMT connection parameters, the **unique AMT password**, and the **RustDesk Peer ID** over mutual TLS (mTLS) to a central management/inventory API.
4. **Remote OS Assertion via RustDesk + AMT:** An operator connects to the endpoint via RustDesk (or RustDesk's new AMT OOB bridge) to mount the latest OS installer ISO remotely via Intel AMT **IDE-R (Storage Redirection)** or trigger PXE/HTTP boot, monitoring installation via AMT KVM / Serial-over-LAN (SOL) until the persistent OS and permanent RustDesk agent come online.

---

## 2. Core Engineering Requirements

### 2.1 Unique Per-Endpoint AMT Password Generation
* **Strict Uniqueness:** Never use static, hardcoded, or deterministic passwords derived from predictable hardware fields (e.g., do not hash the serial number). Use a CSPRNG (`rand::rngs::OsRng` or `ring::rand::SystemRandom`).
* **Intel MEBx Complexity Enforcement:** Generated passwords MUST satisfy Intel AMT firmware validation rules to avoid silent provisioning failures:
  * Length: **8 to 32 characters** (recommend **16–20 characters**).
  * Character classes: Must include at least **1 uppercase ASCII (`A-Z`)**, **1 lowercase ASCII (`a-z`)**, **1 digit (`0-9`)**, and **1 special character** from `! @ # $ % ^ & * ( ) - _ = + [ ] { } ; ' < > . / ?`.
  * **Forbidden characters:** Strictly exclude `:`, `,`, `"`, whitespace, and non-ASCII characters (these cause WS-Management / Digest auth parsing failures in AMT firmware).
* **Memory Hygiene:** Wrap the generated password in `zeroize::Zeroizing<String>` so secrets are scrubbed from memory immediately after provisioning and escrow.

### 2.2 Local AMT Activation via `/dev/mei0`
The ephemeral Linux environment will include the `mei` and `mei_me` kernel modules (`modprobe mei_me`). Implement an AMT provisioning module in Rust (`src/amt/provisioner.rs`) supporting two integration strategies (prefer native or clean subprocess wrapper):
* **Strategy A (Subprocess Orchestration of `rpc-go`):** Bundle Intel's Device Management Toolkit `rpc` binary in the Live Linux initramfs and invoke it from Rust with sanitized arguments (`std::process::Command`), parsing JSON output (`-json`).
  * **Admin Control Mode (ACM - Recommended for unattended OS deployment):**
    ```bash
    rpc activate -local -acm -password "<UNIQUE_AMT_PASS>" -cert "<ACM_PROVISIONING_CERT_B64>" -key "<ACM_KEY>" -json
    ```
    *Note:* ACM enables unattended KVM, IDE-R remote ISO mounting, and power control without requiring a local user to read a 6-digit OSD consent code.
  * **Client Control Mode (CCM - Fallback when no PKI cert is available):**
    ```bash
    rpc activate -local -ccm -password "<UNIQUE_AMT_PASS>" -json
    ```
* **Strategy B (Native Rust MEI / WS-Management):** Implement direct `/dev/mei0` ioctl (`IOCTL_MEI_CONNECT_CLIENT`) communication to the Intel Local Manageability Service (LMS) / PAVP / PTHI client GUIDs and execute WS-Management (`AMT_SetupAndConfigurationService`) SOAP calls over local HECI.
* **Post-Activation Configuration:** Enable **KVM Redirection**, **IDE-R (Storage Redirection)**, **SOL (Serial-over-LAN)**, and optionally configure **CIRA (Client-Initiated Remote Access)** to connect back to an MPS (Management Presence Server) so AMT works behind NAT/firewalls.

### 2.3 Secure Credential Escrow Protocol
* **Zero Local Persistence:** Because the Live Linux USB is ephemeral and read-only, the unique AMT password **must be escrowed before rebooting**, or access to AMT will be permanently lost (requiring a physical CMOS/ME unprovision reset).
* **Atomic Two-Phase Commit:**
  1. Generate password in memory -> Escrow to Central Vault/Server (`POST /api/v1/provision/escrow`) with status `PENDING_ACTIVATION`.
  2. Execute AMT activation via `/dev/mei0`.
  3. Confirm activation (`POST /api/v1/provision/confirm`) with status `ACTIVE` and commit the secret. (If activation fails, roll back or mark the escrowed entry `FAILED` so operators aren't handed dead credentials).
* **Payload Schema (JSON over mTLS):**
  ```json
  {
    "hardware_uuid": "4c4c4544-0046-4810-8052-b5c04f383332",
    "serial_number": "ABC1234",
    "primary_mac": "00:1b:21:ab:cd:ef",
    "amt_firmware_version": "16.1.30.2269",
    "amt_mode": "ACM",
    "amt_ip": "192.168.10.45",
    "amt_fqdn": "node-abc1234.corp.example.com",
    "amt_username": "admin",
    "amt_password": "<CSPRNG_UNIQUE_PASSWORD>",
    "rustdesk_id": "198472615",
    "ephemeral_session": true,
    "timestamp_utc": "2026-12-01T16:56:00Z"
  }
  ```

---

## 3. Extending RustDesk Core for AMT & OS Assertion

### 3.1 Architecture Extensions in the RustDesk Codebase
Locate the appropriate modules in the RustDesk repository (`rustdesk/src/` and `rustdesk/libs/hbb_common/`):
1. **Ephemeral Provisioning Mode (`--provision-mode` CLI flag):**
   * Add a dedicated headless flag to RustDesk (`src/main.rs` / `src/server.rs`) that suppresses persistent disk writes to `/etc/rustdesk` or `~/.config/rustdesk`, runs entirely in `tmpfs`, auto-registers with the Rendezvous server (`hbbs`), and triggers the AMT provisioning + escrow routine on startup.
2. **AMT Out-of-Band (OOB) Bridge Module (`src/amt/`):**
   * Extend RustDesk's peer metadata (`PeerInfo` in `hbb_common/protos/rendezvous.proto` or custom peer tags) to flag whether an endpoint supports **Intel AMT OOB**.
   * **Power & Boot Control:** Implement WS-Management (`CIM_PowerManagementService`, `AMT_BootSettingData`) calls in Rust (using `reqwest` with HTTP Digest auth over TLS port `16993`) to trigger:
     * Hard Power On / Off / Power Cycle
     * Next-boot override to **IDE-R CD/DVD (Remote ISO)** or **PXE Network Boot**
   * **IDE-R (Remote ISO Mounting) & KVM Bridge:**
     * Integrate an AMT VNC/RFB proxy (AMT KVM uses RFB on ports `16994`/`16995` with Redirection protocol headers) so the RustDesk desktop/web client can open an OOB KVM session seamlessly when the host OS is offline or inside the OS installer.
     * Implement an **IDE-R block device streamer** allowing the RustDesk operator (or relay server) to stream an `.iso` image directly to the target hardware's virtual CD-ROM drive over TCP `16994`/`16995`.

### 3.2 OS Assertion & Handover Lifecycle
To replace static USB OS images with dynamic, always-current OS deployment:
1. **Stage 1 (Ephemeral Discovery):** Target boots Live Linux USB -> RustDesk connects to `hbbs` -> AMT activated with unique password & escrowed -> Peer appears in RustDesk console as `ONLINE [EPHEMERAL / AMT-READY]`.
2. **Stage 2 (OS Assertion):** Operator (or automated orchestrator) triggers **"Assert OS Image"** from RustDesk:
   * RustDesk fetches the escrowed unique AMT password for that `hardware_uuid` from the vault.
   * RustDesk initiates an AMT **IDE-R** session mounting the latest gold OS ISO (or sets AMT boot order to PXE/HTTP netboot) and issues a graceful reboot.
3. **Stage 3 (OOB Monitoring):** While the host OS is offline/installing, RustDesk automatically fails over the viewer canvas from the in-band RustDesk video stream to the **AMT KVM / SOL stream** using the escrowed unique password.
4. **Stage 4 (In-Band Handover):** Once the newly installed OS boots and the persistent RustDesk agent registers with the same `hardware_uuid`, RustDesk tears down the IDE-R mount, closes the OOB AMT session, and transitions the peer status to `ONLINE [MANAGED]`.

---

## 4. Recommended Rust Crates & Implementation Guidelines
* **Cryptography & Secrets:** `rand` (`OsRng`), `zeroize` (memory clearing), `rustls` (mTLS escrow client).
* **WS-Management / AMT HTTP Digest:** `reqwest` (with `rustls-tls`), `digest_auth` crate (for RFC 2617/7616 HTTP Digest authentication required by Intel AMT ports `16992`/`16993`), `quick-xml` (parsing WS-MAN SOAP envelopes).
* **Hardware Discovery:** `dmidecode` parsing or `/sys/class/dmi/id/product_uuid`, `/sys/class/dmi/id/product_serial`, and `/sys/class/net/*/address` for deterministic hardware identity across ephemeral and persistent boots.
* **Security Guardrails:**
  * Never log `amt_password` to stdout, stderr, journald, or `RUST_LOG=debug` traces.
  * Enforce TLS certificate validation (`16993`) when communicating with AMT in production; only allow self-signed pinning during initial provisioning handover before AMT TLS certs are enrolled.
  * Rate-limit failed AMT auth attempts—Intel AMT firmware enforces an exponential lockout timer after consecutive bad Digest logins.

---

## 5. Deliverables Expected from the Implementing LLM
When generating code or pull requests against this specification, structure the work into discrete, testable milestones:
1. **`amt_password_gen` & `mei_provisioner` crate/module:** Unit-tested MEBx password generator + `/dev/mei0` (`rpc-go` wrapper or native HECI) activator with mockable traits for CI testing without vPro hardware.
2. **`escrow_client` module:** Atomic two-phase mTLS client with retry/backoff and `zeroize` memory protection.
3. **RustDesk `--provision-mode` entrypoint:** Headless ephemeral execution mode with `tmpfs` state isolation.
4. **AMT OOB Controller (`wsman_client` + `ider_bridge`):** Power control, boot-device override, and RFB/KVM session proxy integrated into RustDesk's connection manager.
