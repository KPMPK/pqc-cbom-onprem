# PQC Readiness & CBOM Generator (Self-Hosted Edition)

Self-hosted **Post-Quantum Cryptography (PQC) Readiness & Cryptographic Bill of Materials (CBOM) Generator** designed for on-premise / self-hosted deployment with Docker Compose — **no external SSO / Google login required**.

## Key Capabilities

- **Direct FQDN / IP & Custom TLS Port Scanning (`Generate CBOM`):** Assess public FQDNs, internal hostnames, or IPv4/IPv6 VIPs across port `443` or custom TLS ports (e.g. `443, 8443`).
- **Active Post-Quantum Probing (OpenSSL 3.5.7 + `liboqs` / `oqsprovider`):** Transmits genuine NIST FIPS 203 ML-KEM hybrid key shares (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and classifies servers into 4 policy tiers:
  - **PQC only** (Green)
  - **PQC first (legacy fallback)** (Yellow)
  - **Client-driven PQC** (Orange)
  - **Classical Only** (Red)
- **Parallel TLS 1.0 / 1.1 / 1.2 / 1.3 Detection:** Identifies all accepted TLS versions and flags deprecated TLS 1.0 / 1.1 (RFC 8996).
- **Subdomain Discovery (`Built-in Fast Recon` & `XC Recon BYOK`):** Run zero-key 4-stage local subdomain discovery (CT Logs + Smart DNS + TLS Port Probe + SAN mining) across custom ports right out of the box, or optionally configure your personal XC Recon API key (encrypted at rest inside `/data`) for external deep EASM enumeration.
- **Audit-Ready Outputs (`Asset Inventory`):** Export schema-validated **Level-2 OWASP CycloneDX v1.6 CBOM JSON** (all 4 asset types, official OIDs, `classicalSecurityLevel`, and `nistQuantumSecurityLevel` — compatible with sbomify, OWASP Sunshine & CBOMkit) and **English A4 Assessment Reports (`Download Report`)**.
- **Interactive Presentation Guide (`How It Works`):** Built-in Flowscape-style interactive architecture walkthrough, live 3-level PQC policy simulator, and NIST Quantum Security Levels (0–5) reference table.

---

## Prerequisites

- Docker Engine 24+ and Docker Compose v2 (`docker compose`)
- Outbound internet access during initial `docker compose build` (to download Python packages, `liboqs`, and `oqs-provider`)

---

## Quick Start (Self-Hosted Installation)

```bash
# 1. Clone this repository
git clone https://github.com/KPMPK/pqc-cbom-selfhost.git
cd pqc-cbom-selfhost

# 2. (Optional) Customize port or organization name
cp .env.example .env

# 3. Build and start the container (first build compiles liboqs + oqs-provider, ~3-5 min)
docker compose up -d --build
```

Verify the service is healthy:

```bash
docker compose ps
curl http://localhost:8080/healthz
# Expected output: {"status": "ok"}
```

Open **`http://<your-server-ip>:8080`** in your browser to start scanning immediately.

---

## Updating to a Newer Release

```bash
git pull
docker compose up -d --build
```

Your scan history, Asset Inventory (`pqc.db`), and encrypted XC Recon BYOK key are stored in the persistent Docker volume `pqc_data` (`/data`) and are preserved across upgrades.

---

## Stopping & Management

```bash
# View logs
docker compose logs -f

# Restart
docker compose restart

# Stop (keeps /data volume intact)
docker compose down
```

> **Reverse Proxy / HTTPS Note:** If you expose this tool behind an internal reverse proxy (e.g., F5 BIG-IP, NGINX, or Envoy) with TLS termination, forward traffic to `http://<docker-host>:8080` and preserve the `Host` header.
